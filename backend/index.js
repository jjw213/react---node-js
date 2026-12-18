/**
 * 실시간 채팅 서버 백엔드 진입점
 *
 * 역할 분리
 * - 도메인 데이터: ./src/store.js (users / rooms / messages / attachments / 사용자 상태)
 * - 첨부 검증·설정: ./src/services/attachments.js (환경변수 설정, base64 검증, 파일명 정리, 오류)
 * - 보안 설정·마스킹 규칙: ./src/config/security.js
 * - 메시지 암복호화: ./src/services/crypto.js
 * - 감사 로그·활동 집계: ./src/services/auditLog.js
 * - 보안 미들웨어(헤더·속도 제한·로그인 시도 제한): ./src/middleware/security.js
 * - 이 파일: HTTP 라우팅, WebSocket 라우팅, 첨부 파일 스트리밍, 브로드캐스트编排,
 *   보안 모듈의 배선(암복호화 시점, 감사 로그 기록 지점, 보안 로그 조회 라우터)
 *
 * 라우터는 서비스의 검증 결과를 그대로 쓰고, 검증 규칙이나 저장 위치를 다시 계산하지 않습니다.
 * 첨부의 디스크 입출력과 HTTP 헤더 설정만 이 모듈의 HTTP 책임으로 남깁니다.
 */
import express from 'express';
import { WebSocketServer, WebSocket } from 'ws';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import store from './src/store.js';
import {
  API_PREFIX,
  AttachmentError,
  UNKNOWN_MIME_TYPE,
  createAttachmentConfig,
  decodeBase64Payload,
  extensionFromMimeType,
  getExtensionFromFileName,
  isImageMimeType,
  mimeTypeFromExtension,
  sanitizeFileName,
  toErrorResponse,
} from './src/services/attachments.js';
import {
  SecurityConfigError,
  createSecurityConfig,
  maskSensitive,
  toPublicSecurityPolicy,
} from './src/config/security.js';
import {
  DECRYPT_STATUS,
  ENCRYPTION_MODE,
  MessageCryptoError,
  UNREADABLE_CONTENT,
  decryptMessage,
  encryptMessage,
  isEncrypted,
  resolveEncryptionPolicy,
} from './src/services/crypto.js';
import * as auditLogModule from './src/services/auditLog.js';
import * as securityMiddleware from './src/middleware/security.js';

const PORT = Number(process.env.PORT) || 3000;
const WS_PORT = Number(process.env.WS_PORT) || 3001;
const TOKEN_TTL = process.env.JWT_TTL || '1h';

/**
 * JWT_SECRET 을 코드에 두지 않습니다.
 * 환경변수가 없으면 프로세스마다 임시 시크릿을 만들어 사용하며, 이 경우 서버를
 * 재시작하면 기존 토큰이 무효화됩니다.
 */
function resolveJwtSecret() {
  const secret = typeof process.env.JWT_SECRET === 'string' ? process.env.JWT_SECRET.trim() : '';
  if (secret !== '') {
    return secret;
  }
  console.warn('[chat] JWT_SECRET 이 설정되지 않아 임시 시크릿을 사용합니다. 재시작 시 로그인 상태가 초기화됩니다.');
  return crypto.randomBytes(32).toString('hex');
}

const JWT_SECRET = resolveJwtSecret();

/** 첨부 설정은 서비스에서 환경변수를 읽어온 결과를 그대로 사용합니다. */
const attachmentConfig = createAttachmentConfig(process.env);
const STORAGE_DIR = path.resolve(attachmentConfig.dir);

/** base64 업로드를 감당하기 위한 JSON 본문 한도 (원본 용량의 4/3 + 여유) */
const JSON_BODY_LIMIT = `${Math.ceil((attachmentConfig.maxSize * 4) / 3 / 1024 / 1024) + 1}mb`;

/** 보안 정책 설정. 파싱·검증·기본값은 보안 설정 모듈이 소유합니다. */
let securityConfig;
try {
  securityConfig = createSecurityConfig(process.env);
} catch (error) {
  if (error instanceof SecurityConfigError) {
    console.error(`[chat] 보안 설정 값이 올바르지 않습니다: ${error.message}`);
    process.exitCode = 1;
    throw error;
  }
  throw error;
}
for (const warning of securityConfig.warnings) {
  console.warn(`[chat] 보안 경고: ${warning}`);
}

/** 도메인 규칙 위반 오류. status 는 그대로 HTTP 응답 코드로 쓰입니다. */
class AppError extends Error {
  constructor(status, message, code = 'REQUEST_ERROR') {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
  }
}

const toId = (value) => {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
};

const generateToken = (userId) => jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: TOKEN_TTL });

/* -------------------------------------------------------------------------- */
/* 보안 모듈 바인딩                                                           */
/* -------------------------------------------------------------------------- */

/**
 * 감사 로그·보안 미들웨어 모듈에서 이번 단계에 맞는 노출을 찾아 바인딩합니다.
 * 모듈이 제공하는 이름이 바뀌어도 배선 코드(라우트·이벤트 기록 지점)는 그대로 유지됩니다.
 */
function resolveFunction(scope, names) {
  for (const name of names) {
    const candidate = scope && scope[name];
    if (typeof candidate === 'function') {
      return { name, fn: candidate };
    }
  }
  return null;
}

function createAuditBinding() {
  const fallback = {
    record() {},
    query() {
      return [];
    },
    activity() {
      return null;
    },
  };

  const factory = resolveFunction(auditLogModule, [
    'createAuditLog',
    'createAuditLogger',
    'initAuditLog',
  ]);
  if (factory) {
    try {
      const created = factory.fn(securityConfig);
      if (created && typeof created.record === 'function') {
        return created;
      }
    } catch (error) {
      console.warn(`[chat] 감사 로그 인스턴스 생성 실패: ${error.message}`);
    }
  }

  const candidates = [auditLogModule.default, auditLogModule.auditLog, auditLogModule.logger];
  for (const candidate of candidates) {
    if (candidate && typeof candidate.record === 'function') {
      return candidate;
    }
  }

  console.warn('[chat] 감사 로그 모듈을 찾지 못해 로그 적재를 건너뜁니다.');
  return fallback;
}

const auditLog = createAuditBinding();

/** 감사 로그 조회·활동 요약 호출 (모듈 노출 이름 차이를 한 곳에서 흡수) */
function queryAuditEntries(filters) {
  const resolver = resolveFunction(auditLog, [
    'query',
    'list',
    'listEvents',
    'recent',
    'findEvents',
  ]);
  if (!resolver) {
    return [];
  }
  const result = resolver.fn.call(auditLog, filters);
  return Array.isArray(result) ? result : [];
}

function summarizeActivity(filters) {
  const resolver = resolveFunction(auditLog, [
    'activity',
    'summarizeActivity',
    'summarize',
    'userActivity',
    'getActivitySummary',
  ]);
  if (!resolver) {
    return null;
  }
  return resolver.fn.call(auditLog, filters);
}

/** 미들웨어 팩토리/미들웨어 본체 모두 마운트할 수 있도록 정규화 */
function resolveMiddleware(names) {
  for (const name of names) {
    const candidate = securityMiddleware[name];
    if (typeof candidate !== 'function') {
      continue;
    }
    if (candidate.length === 0) {
      return candidate;
    }
    try {
      const produced = candidate(securityConfig);
      if (typeof produced === 'function') {
        return produced;
      }
    } catch (error) {
      console.warn(`[chat] 보안 미들웨어 초기화 실패(${name}): ${error.message}`);
    }
    return candidate;
  }
  return null;
}

const securityHeadersMiddleware = resolveMiddleware([
  'securityHeaders',
  'applySecurityHeaders',
  'securityResponseHeaders',
]);
const requestAuditMiddleware = resolveMiddleware(['requestLogger', 'auditRequestLogger', 'requestAuditLogger']);
const apiRateLimitMiddleware = resolveMiddleware(['rateLimit', 'apiRateLimit', 'createRateLimit']);
const loginThrottleMiddleware = resolveMiddleware([
  'loginThrottle',
  'createLoginThrottle',
  'loginAttemptGuard',
]);

function warnMissingMiddleware(label, middleware) {
  if (!middleware) {
    console.warn(`[chat] ${label} 미들웨어를 보안 모듈에서 찾지 못해 건너뜁니다.`);
  }
}

warnMissingMiddleware('보안 응답 헤더', securityHeadersMiddleware);
warnMissingMiddleware('요청 감사 로그', requestAuditMiddleware);
warnMissingMiddleware('API 요청 속도 제한', apiRateLimitMiddleware);
warnMissingMiddleware('로그인 시도 제한', loginThrottleMiddleware);

/** 감사 로그에 남길 사건 유형 (auditLog 모듈 상수와 문자열 값이 일치) */
const AUDIT_EVENTS = {
  HTTP_REQUEST: 'HTTP_REQUEST',
  AUTH_LOGIN_SUCCESS: 'AUTH_LOGIN_SUCCESS',
  AUTH_LOGIN_FAILED: 'AUTH_LOGIN_FAILED',
  AUTH_TOKEN_REJECTED: 'AUTH_TOKEN_REJECTED',
  RATE_LIMITED: 'RATE_LIMITED',
  MESSAGE_SENT: 'MESSAGE_SENT',
  MESSAGE_ENCRYPTED: 'MESSAGE_ENCRYPTED',
  MESSAGE_CONTENT_REJECTED: 'MESSAGE_CONTENT_REJECTED',
  ROOM_DELETED: 'ROOM_DELETED',
  SECURITY_ERROR: 'SECURITY_ERROR',
};

/** 이벤트 기록. 로그 실패가 요청 처리를 막지 않도록 예외는 삼킵니다. */
function recordAuditEvent(event, meta = {}) {
  try {
    auditLog.record(event, { ...meta, at: new Date().toISOString() });
  } catch (error) {
    console.warn(`[chat] 감사 로그 기록 실패(${event}): ${error.message}`);
  }
}

/* -------------------------------------------------------------------------- */
/* 메시지 암호화 배선                                                         */
/* -------------------------------------------------------------------------- */

/** 정책 판단 결과에서 모드 문자열만 꺼냅니다. */
function normalizeEncryptionMode(policy) {
  if (typeof policy === 'string') {
    return policy;
  }
  if (policy && typeof policy === 'object') {
    if (typeof policy.mode === 'string') {
      return policy.mode;
    }
    if (typeof policy.status === 'string') {
      return policy.status;
    }
  }
  return ENCRYPTION_MODE.PLAIN;
}

function currentEncryptionMode() {
  try {
    return normalizeEncryptionMode(resolveEncryptionPolicy(securityConfig));
  } catch (error) {
    if (error instanceof MessageCryptoError) {
      console.warn(`[chat] 암호화 정책 판단 실패: ${error.message}`);
    }
    return ENCRYPTION_MODE.PLAIN;
  }
}

/**
 * 저장 직전 내용 암호화.
 * 반환: `{ content, encrypted }` — content 는 저장 형식(`enc:v1:...`) 또는 평문.
 */
function encryptContent(text) {
  const mode = currentEncryptionMode();
  if (mode === ENCRYPTION_MODE.REJECTED) {
    throw new AppError(
      503,
      'Message encryption is required but MESSAGE_ENCRYPTION_KEY is not configured',
      'ENCRYPTION_KEY_MISSING'
    );
  }
  if (mode !== ENCRYPTION_MODE.ENABLED) {
    return { content: text, encrypted: false };
  }

  const result = encryptMessage(text, securityConfig);
  const payload = typeof result === 'string' ? result : result && result.content;
  if (typeof payload !== 'string' || payload === '') {
    throw new AppError(500, 'Message encryption failed', 'MESSAGE_ENCRYPTION_FAILED');
  }
  return { content: payload, encrypted: true };
}

/** 조회·응답 직전 내용 복호화. 되돌릴 수 없으면 빈 문자열로 대체합니다. */
function decryptContent(stored) {
  if (typeof stored !== 'string' || stored === '' || !isEncrypted(stored)) {
    return typeof stored === 'string' ? stored : UNREADABLE_CONTENT;
  }

  try {
    const result = decryptMessage(stored, securityConfig);
    if (typeof result === 'string') {
      return result;
    }
    if (result && typeof result === 'object' && typeof result.content === 'string') {
      return result.content;
    }
    return UNREADABLE_CONTENT;
  } catch (error) {
    console.warn(`[chat] 메시지 복호화 실패: ${error.message}`);
    return UNREADABLE_CONTENT;
  }
}

/** 클라이언트로 내려가는 메시지 객체 (API.md 의 메시지 스키마와 동일) */
function toMessageResponse(message) {
  if (!message) {
    return message;
  }
  return { ...message, content: decryptContent(message.content) };
}

function toMessageResponses(messages) {
  return (Array.isArray(messages) ? messages : []).map(toMessageResponse);
}

/* -------------------------------------------------------------------------- */
/* 첨부 저장 / 응답 형식                                                       */
/* -------------------------------------------------------------------------- */

function ensureStorageDir() {
  fs.mkdirSync(STORAGE_DIR, { recursive: true });
}

/** 감사 로그 디렉터리(환경변수 SECURITY_LOG_DIR)도 함께 준비합니다. */
function ensureLogDir() {
  const dir = securityConfig.log.dir;
  if (typeof dir !== 'string' || dir === '') {
    return null;
  }
  const resolved = path.resolve(dir);
  fs.mkdirSync(resolved, { recursive: true });
  return resolved;
}

/** 저장 파일명은 중복을 피하기 위해 무작위 접두어를 붙이고 확장자를 유지합니다. */
function buildStoredName(extension) {
  const token = crypto.randomBytes(8).toString('hex');
  return `${Date.now()}-${token}${extension ? `.${extension}` : ''}`;
}

/** 저장 디렉터리 밖으로 벗어나지 않는지 확인한 뒤 절대 경로를 반환합니다. */
function resolveStoredPath(storedName) {
  if (typeof storedName !== 'string' || storedName === '') {
    throw new AttachmentError('Attachment not found', 404);
  }
  const target = path.resolve(STORAGE_DIR, path.basename(storedName));
  if (!target.startsWith(STORAGE_DIR + path.sep)) {
    throw new AttachmentError('Attachment not found', 404);
  }
  if (!fs.existsSync(target)) {
    throw new AttachmentError('Attachment not found', 404);
  }
  return target;
}

/** 사람이 읽는 용량 표기를 만듭니다 (B / KB / MB / GB). */
export function formatSizeLabel(size) {
  const units = ['B', 'KB', 'MB', 'GB'];
  let value = Number(size) || 0;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  const label = unitIndex === 0 ? String(Math.round(value)) : value.toFixed(1);
  return `${label} ${units[unitIndex]}`;
}

/** 클라이언트로 내려가는 첨부 객체 (API.md 의 첨부 스키마와 동일) */
export function toAttachmentResponse(attachment) {
  const baseUrl = `${API_PREFIX}/attachments/${attachment.id}`;
  return {
    id: attachment.id,
    fileName: attachment.fileName,
    extension: attachment.extension,
    mimeType: attachment.mimeType,
    size: attachment.size,
    kind: attachment.kind,
    downloadUrl: baseUrl,
    previewUrl: `${baseUrl}/inline`,
    uploaderId: attachment.uploaderId,
    createdAt: attachment.createdAt,
  };
}

/** 미리보기 메타 응답 (용량 표기 포함) */
export function toPreviewResponse(attachment) {
  return { ...toAttachmentResponse(attachment), sizeLabel: formatSizeLabel(attachment.size) };
}

/**
 * 첨부를 검증하고 디스크에 저장한 뒤 저장소에 레코드를 등록합니다.
 * 검증 규칙(용량·허용 타입·base64 형식)은 첨부 서비스가 판단하고,
 * 이 함수는 그 결과를 파일 저장과 레코드 등록으로 연결합니다.
 */
function saveAttachment({ fileName, mimeType, data }, uploaderId) {
  if (typeof fileName !== 'string' || fileName.trim() === '' || typeof data !== 'string') {
    throw new AttachmentError('fileName and data are required');
  }

  const buffer = Buffer.from(decodeBase64Payload(data));
  if (buffer.length === 0) {
    throw new AttachmentError('Empty attachment data');
  }
  if (buffer.length > attachmentConfig.maxSize) {
    throw new AttachmentError('Attachment size exceeds the limit', 413, 'ATTACHMENT_TOO_LARGE');
  }

  const extension =
    getExtensionFromFileName(fileName) || extensionFromMimeType(mimeType) || '';
  const rawMime = typeof mimeType === 'string' ? mimeType.trim().toLowerCase() : '';
  const resolvedMime = rawMime || mimeTypeFromExtension(extension) || UNKNOWN_MIME_TYPE;

  if (!attachmentConfig.allowedTypes.includes(resolvedMime)) {
    throw new AttachmentError('Attachment type is not allowed', 415, 'ATTACHMENT_TYPE_NOT_ALLOWED');
  }

  const safeName =
    sanitizeFileName(fileName) || `attachment${extension ? `.${extension}` : ''}`;
  const storedName = buildStoredName(extension);

  ensureStorageDir();
  fs.writeFileSync(path.join(STORAGE_DIR, storedName), buffer);

  const record = store.attachments.add({
    fileName: safeName,
    extension,
    mimeType: resolvedMime,
    size: buffer.length,
    kind: isImageMimeType(resolvedMime) ? 'image' : 'file',
    storedName,
    uploaderId,
    createdAt: new Date().toISOString(),
  });

  return record;
}

/** 저장된 첨부를 스트리밍합니다. disposition 은 attachment | inline */
function streamAttachment(req, res, disposition) {
  const attachment = store.attachments.byId(req.params.id);
  if (!attachment) {
    throw new AttachmentError('Attachment not found', 404);
  }

  const filePath = resolveStoredPath(attachment.storedName);
  res.setHeader('Content-Type', attachment.mimeType || UNKNOWN_MIME_TYPE);
  res.setHeader('Content-Disposition', `${disposition}; filename="${attachment.fileName}"`);
  res.setHeader('Content-Length', String(attachment.size));

  const stream = fs.createReadStream(filePath);
  stream.on('error', () => {
    if (!res.headersSent) {
      res.status(404).json({ message: 'Attachment not found' });
      return;
    }
    res.destroy();
  });
  stream.pipe(res);
}

/* -------------------------------------------------------------------------- */
/* 메시지 도메인                                                                */
/* -------------------------------------------------------------------------- */

function resolveMessageAttachments(attachmentIds, uploaderId) {
  if (!Array.isArray(attachmentIds) || attachmentIds.length === 0) {
    return [];
  }
  return attachmentIds.map((id) => {
    const attachment = store.attachments.byId(id);
    if (!attachment) {
      throw new AttachmentError('Attachment not found', 404);
    }
    if (attachment.uploaderId !== uploaderId) {
      throw new AppError(403, 'Permission denied');
    }
    return toAttachmentResponse(attachment);
  });
}

/**
 * 메시지 내용 보안 검사.
 * 금지 패턴 목록과 최대 길이는 보안 설정이 소유하고, 거부 판단만 여기서 합니다.
 * HTTP(미들웨어)과 WebSocket 양쪽에서 같은 규칙을 쓰기 위해 도메인 함수에도 둡니다.
 */
function assertMessageContent(text) {
  if (typeof text !== 'string' || text === '') {
    return;
  }
  if (text.length > securityConfig.message.maxLength) {
    throw new AppError(
      400,
      `Message content must be ${securityConfig.message.maxLength} characters or less`,
      'MESSAGE_TOO_LONG'
    );
  }
  for (const rule of securityConfig.message.forbiddenPatterns) {
    if (rule.pattern.test(text)) {
      throw new AppError(
        400,
        `Message content contains a forbidden pattern (${rule.reason})`,
        'MESSAGE_CONTENT_REJECTED'
      );
    }
  }
}

/** 메시지 생성 규칙: 방 존재·참여 여부·내용 또는 첨부 중 하나 이상 */
function createMessage({ roomId, userId, content, attachmentIds }) {
  const room = store.rooms.byId(roomId);
  if (!room) {
    throw new AppError(404, 'Room not found');
  }
  if (!store.rooms.hasParticipant(room.id, userId)) {
    throw new AppError(403, 'Permission denied');
  }

  const text = typeof content === 'string' ? content.trim() : '';
  const attachments = resolveMessageAttachments(attachmentIds, userId);
  if (text === '' && attachments.length === 0) {
    throw new AppError(400, 'Content or attachmentIds is required');
  }

  assertMessageContent(text);
  const { content: storedContent, encrypted } = encryptContent(text);

  const record = store.messages.add({
    roomId: room.id,
    userId,
    content: storedContent,
    attachments,
  });

  recordAuditEvent(AUDIT_EVENTS.MESSAGE_SENT, {
    userId,
    roomId: room.id,
    messageId: record.id,
    contentLength: text.length,
    attachmentCount: attachments.length,
  });
  if (encrypted) {
    recordAuditEvent(AUDIT_EVENTS.MESSAGE_ENCRYPTED, {
      userId,
      roomId: room.id,
      messageId: record.id,
    });
  }

  return record;
}

/* -------------------------------------------------------------------------- */
/* WebSocket                                                                  */
/* -------------------------------------------------------------------------- */

/** roomId -> Set<socket>, userId -> Set<socket> */
const socketsByRoom = new Map();
const socketsByUser = new Map();
let wss = null;

function sendTo(socket, payload) {
  if (socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify(payload));
  }
}

function broadcastToRoom(roomId, payload, except) {
  const sockets = socketsByRoom.get(Number(roomId));
  if (!sockets) {
    return;
  }
  for (const socket of sockets) {
    if (socket !== except) {
      sendTo(socket, payload);
    }
  }
}

function broadcastToAll(payload, except) {
  if (!wss) {
    return;
  }
  for (const socket of wss.clients) {
    if (socket !== except) {
      sendTo(socket, payload);
    }
  }
}

function detachSocket(socket) {
  if (socket.roomId !== null && socketsByRoom.has(socket.roomId)) {
    socketsByRoom.get(socket.roomId).delete(socket);
    if (socketsByRoom.get(socket.roomId).size === 0) {
      socketsByRoom.delete(socket.roomId);
    }
  }
  socket.roomId = null;

  if (socket.userId !== null && socketsByUser.has(socket.userId)) {
    socketsByUser.get(socket.userId).delete(socket);
    if (socketsByUser.get(socket.userId).size === 0) {
      socketsByUser.delete(socket.userId);
      store.setUserStatus(socket.userId, store.DEFAULT_USER_STATUS);
      broadcastToAll({
        type: 'statusUpdate',
        data: { userId: socket.userId, status: store.DEFAULT_USER_STATUS },
      });
    }
  }
  socket.userId = null;
}

function attachSocket(socket, { roomId = null, userId = null } = {}) {
  if (roomId !== null) {
    detachSocket(socket);
    socket.roomId = Number(roomId);
    if (!socketsByRoom.has(socket.roomId)) {
      socketsByRoom.set(socket.roomId, new Set());
    }
    socketsByRoom.get(socket.roomId).add(socket);
  }
  if (userId !== null) {
    socket.userId = Number(userId);
    if (!socketsByUser.has(socket.userId)) {
      socketsByUser.set(socket.userId, new Set());
    }
    socketsByUser.get(socket.userId).add(socket);
  }
}

/** 메시지 생성 후 방 참여자에게 message / attachment 이벤트를 알립니다. */
function publishMessage(message) {
  broadcastToRoom(message.roomId, { type: 'message', data: { message } });
  for (const attachment of message.attachments) {
    broadcastToRoom(message.roomId, {
      type: 'attachment',
      data: { roomId: message.roomId, attachment },
    });
  }
}

function publishMessageRead(messageId, userId) {
  const message = store.messages.byId(messageId);
  if (!message) {
    return false;
  }
  if (!store.messages.markRead(messageId, userId)) {
    return false;
  }
  broadcastToRoom(message.roomId, { type: 'messageRead', data: { messageId, userId } });
  return true;
}

function handleSocketEvent(socket, payload) {
  const { type, data } = payload;

  if (type === 'join') {
    const room = store.rooms.byId(data && data.roomId);
    const userId = toId(data && data.userId) ?? socket.userId;
    if (!room || !store.rooms.hasParticipant(room.id, userId)) {
      console.warn('[chat] join 거부:', { roomId: data && data.roomId, userId });
      recordAuditEvent(AUDIT_EVENTS.SECURITY_ERROR, {
        channel: 'websocket',
        event: 'join-rejected',
        roomId: data && data.roomId,
        userId,
      });
      return;
    }
    attachSocket(socket, { roomId: room.id, userId });
    return;
  }

  if (type === 'status') {
    const userId = toId(data && data.userId);
    const status = data && data.status;
    if (userId === null || typeof status !== 'string') {
      return;
    }
    attachSocket(socket, { userId });
    store.setUserStatus(userId, status);
    broadcastToAll({ type: 'statusUpdate', data: { userId, status } }, socket);
    return;
  }

  if (type === 'message') {
    const userId = toId(data && data.userId) ?? socket.userId;
    if (userId === null) {
      return;
    }
    try {
      const message = createMessage({
        roomId: data.roomId,
        userId,
        content: data.content,
        attachmentIds: data.attachmentIds,
      });
      // 저장본은 암호화 상태이므로 브로드캐스트는 복호화한 객체로 보냅니다.
      publishMessage(toMessageResponse(message));
    } catch (error) {
      console.warn('[chat] WebSocket 메시지 전송 실패:', error.message);
      recordAuditEvent(AUDIT_EVENTS.SECURITY_ERROR, {
        channel: 'websocket',
        event: 'message-rejected',
        userId,
        roomId: data.roomId,
        code: error.code || 'REQUEST_ERROR',
        reason: error.message,
      });
    }
    return;
  }

  if (type === 'read') {
    const messageId = toId(data && data.messageId);
    const userId = toId(data && data.userId) ?? socket.userId;
    if (messageId === null || userId === null) {
      return;
    }
    try {
      publishMessageRead(messageId, userId);
    } catch (error) {
      console.warn('[chat] 읽음 표시 실패:', error.message);
    }
  }
}

function startWebSocketServer() {
  wss = new WebSocketServer({ port: WS_PORT });

  wss.on('connection', (socket) => {
    socket.roomId = null;
    socket.userId = null;

    socket.on('message', (raw) => {
      let payload;
      try {
        payload = JSON.parse(raw.toString());
      } catch (error) {
        console.warn('[chat] 잘못된 WebSocket 페이로드:', error.message);
        recordAuditEvent(AUDIT_EVENTS.SECURITY_ERROR, {
          channel: 'websocket',
          event: 'malformed-payload',
          reason: error.message,
        });
        return;
      }
      handleSocketEvent(socket, payload);
    });

    socket.on('close', () => detachSocket(socket));
    socket.on('error', () => detachSocket(socket));
  });

  return wss;
}

/* -------------------------------------------------------------------------- */
/* 라우트                                                                      */
/* -------------------------------------------------------------------------- */

const app = express();
app.use(
  cors({
    origin: true,
    credentials: true,
    exposedHeaders: securityConfig.headers.exposed,
  })
);

if (securityHeadersMiddleware) {
  app.use(securityHeadersMiddleware);
} else {
  app.use((req, res, next) => {
    for (const [header, value] of Object.entries(securityConfig.headers.response)) {
      res.setHeader(header, value);
    }
    next();
  });
}

app.use(express.json({ limit: JSON_BODY_LIMIT }));

const apiRouter = express.Router();

if (requestAuditMiddleware) {
  apiRouter.use(requestAuditMiddleware);
}
if (apiRateLimitMiddleware) {
  apiRouter.use(apiRateLimitMiddleware);
}

apiRouter.get('/', (req, res) => {
  res.json({ message: 'Chat server is running' });
});

/* 인증 */
apiRouter.post('/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    throw new AppError(400, 'Username and password are required');
  }
  if (store.users.byUsername(username)) {
    throw new AppError(409, 'User already exists');
  }

  const user = store.users.add({ username, password, nickname: username, theme: 'light' });
  res.status(201).json({
    message: 'User registered successfully',
    user: { id: user.id, username: user.username },
    token: generateToken(user.id),
  });
});

const loginRoute = loginThrottleMiddleware
  ? [loginThrottleMiddleware, loginHandler]
  : [loginHandler];

apiRouter.post('/auth/login', ...loginRoute);

function loginHandler(req, res) {
  const { username, password } = req.body || {};
  if (!username || !password) {
    throw new AppError(400, 'Username and password are required');
  }

  const user = store.users.byUsername(username);
  if (!user || user.password !== password) {
    recordAuditEvent(AUDIT_EVENTS.AUTH_LOGIN_FAILED, {
      username: typeof username === 'string' ? username : undefined,
      ip: req.ip,
    });
    throw new AppError(401, 'Invalid credentials', 'INVALID_CREDENTIALS');
  }

  store.setUserStatus(user.id, 'online');
  broadcastToAll({ type: 'statusUpdate', data: { userId: user.id, status: 'online' } });
  recordAuditEvent(AUDIT_EVENTS.AUTH_LOGIN_SUCCESS, { userId: user.id, username: user.username });

  res.json({
    message: 'Login successful',
    user: { id: user.id, username: user.username },
    token: generateToken(user.id),
  });
}

/* 사용자 */
apiRouter.get('/users', authenticateToken, (req, res) => {
  res.json(
    store.users.all().map((user) => ({
      id: user.id,
      username: user.username,
      nickname: user.nickname,
      status: store.getUserStatus(user.id),
    }))
  );
});

apiRouter.get('/users/status', authenticateToken, (req, res) => {
  res.json(
    store.users.all().map((user) => ({
      id: user.id,
      username: user.username,
      nickname: user.nickname,
      status: store.getUserStatus(user.id),
    }))
  );
});

apiRouter.get('/users/:id', authenticateToken, (req, res) => {
  const user = store.users.byId(req.params.id);
  if (!user) {
    throw new AppError(404, 'User not found');
  }
  res.json({
    id: user.id,
    username: user.username,
    nickname: user.nickname,
    theme: user.theme,
  });
});

apiRouter.get('/users/:id/rooms', authenticateToken, (req, res) => {
  const userId = toId(req.params.id);
  if (userId === null || !store.users.byId(userId)) {
    throw new AppError(404, 'User not found');
  }
  res.json(store.rooms.all().filter((room) => room.participants.includes(userId)));
});

apiRouter.put('/users/:id/profile', authenticateToken, (req, res) => {
  const userId = toId(req.params.id);
  const user = userId === null ? null : store.users.byId(userId);
  if (!user) {
    throw new AppError(404, 'User not found');
  }
  if (req.user.id !== user.id) {
    throw new AppError(403, 'Permission denied');
  }

  const { nickname } = req.body || {};
  if (typeof nickname === 'string' && nickname.trim() !== '') {
    store.users.update(user.id, { nickname: nickname.trim() });
  }

  res.json({
    message: 'Profile updated successfully',
    user: {
      id: user.id,
      username: user.username,
      nickname: store.users.byId(user.id).nickname,
    },
  });
});

apiRouter.put('/users/:id/theme', authenticateToken, (req, res) => {
  const userId = toId(req.params.id);
  const user = userId === null ? null : store.users.byId(userId);
  if (!user) {
    throw new AppError(404, 'User not found');
  }
  if (req.user.id !== user.id) {
    throw new AppError(403, 'Permission denied');
  }

  const { theme } = req.body || {};
  if (theme !== 'light' && theme !== 'dark') {
    throw new AppError(400, 'Invalid theme. Use light or dark.');
  }

  store.users.update(user.id, { theme });
  res.json({
    message: 'Theme updated successfully',
    user: { id: user.id, username: user.username, theme },
  });
});

/* 채팅방 */
apiRouter.get('/rooms', authenticateToken, (req, res) => {
  res.json(store.rooms.all());
});

apiRouter.post('/rooms', authenticateToken, (req, res) => {
  const { name, description } = req.body || {};
  if (typeof name !== 'string' || name.trim() === '') {
    throw new AppError(400, 'Room name is required');
  }

  const room = store.rooms.add({
    name: name.trim(),
    creatorId: req.user.id,
    description,
  });

  res.status(201).json({ message: 'Room created successfully', room });
});

apiRouter.get('/rooms/:id', authenticateToken, (req, res) => {
  const room = store.rooms.byId(req.params.id);
  if (!room) {
    throw new AppError(404, 'Room not found');
  }
  res.json(room);
});

apiRouter.put('/rooms/:id', authenticateToken, (req, res) => {
  const room = store.rooms.byId(req.params.id);
  if (!room) {
    throw new AppError(404, 'Room not found');
  }
  if (room.creatorId !== req.user.id) {
    throw new AppError(403, 'Permission denied');
  }

  const { name, description } = req.body || {};
  const changes = {};
  if (typeof name === 'string' && name.trim() !== '') {
    changes.name = name.trim();
  }
  if (typeof description === 'string') {
    changes.description = description;
  }
  if (Object.keys(changes).length > 0) {
    store.rooms.update(room.id, changes);
  }

  res.json({ message: 'Room updated successfully', room: store.rooms.byId(room.id) });
});

apiRouter.delete('/rooms/:id', authenticateToken, (req, res) => {
  const room = store.rooms.byId(req.params.id);
  if (!room) {
    throw new AppError(404, 'Room not found');
  }
  if (room.creatorId !== req.user.id) {
    throw new AppError(403, 'Permission denied', 'PERMISSION_DENIED');
  }

  const removedMessages = store.messages.removeByRoom(room.id);
  store.rooms.remove(room.id);
  socketsByRoom.delete(room.id);

  recordAuditEvent(AUDIT_EVENTS.ROOM_DELETED, {
    userId: req.user.id,
    roomId: room.id,
    roomName: room.name,
    removedMessages,
  });

  res.json({
    message: 'Room deleted successfully',
    removedMessages,
  });
});

/* 메시지 */
apiRouter.get('/messages/:roomId', authenticateToken, (req, res) => {
  const room = store.rooms.byId(req.params.roomId);
  if (!room) {
    throw new AppError(404, 'Room not found');
  }
  res.json(toMessageResponses(store.messages.byRoom(room.id)));
});

apiRouter.post('/messages', authenticateToken, (req, res) => {
  const { roomId, content, attachmentIds } = req.body || {};

  const message = createMessage({
    roomId,
    userId: req.user.id,
    content,
    attachmentIds,
  });
  const publicMessage = toMessageResponse(message);
  publishMessage(publicMessage);

  res.status(201).json({ message: 'Message sent successfully', message: publicMessage });
});

apiRouter.put('/messages/:id', authenticateToken, (req, res) => {
  const message = store.messages.byId(req.params.id);
  if (!message) {
    throw new AppError(404, 'Message not found');
  }
  if (message.userId !== req.user.id) {
    throw new AppError(403, 'Permission denied', 'PERMISSION_DENIED');
  }

  const { content } = req.body || {};
  if (typeof content !== 'string' || content.trim() === '') {
    throw new AppError(400, 'Content is required');
  }

  const text = content.trim();
  assertMessageContent(text);
  const { content: storedContent } = encryptContent(text);

  const updated = store.messages.update(message.id, { content: storedContent });
  res.json({ message: 'Message updated successfully', message: toMessageResponse(updated) });
});

apiRouter.delete('/messages/:id', authenticateToken, (req, res) => {
  const message = store.messages.byId(req.params.id);
  if (!message) {
    throw new AppError(404, 'Message not found');
  }
  const room = store.rooms.byId(message.roomId);
  const allowed = message.userId === req.user.id || (room && room.creatorId === req.user.id);
  if (!allowed) {
    throw new AppError(403, 'Permission denied', 'PERMISSION_DENIED');
  }

  store.messages.remove(message.id);
  res.json({ message: 'Message deleted successfully' });
});

apiRouter.put('/messages/:id/read', authenticateToken, (req, res) => {
  const message = store.messages.byId(req.params.id);
  if (!message) {
    throw new AppError(404, 'Message not found');
  }
  if (!store.rooms.hasParticipant(message.roomId, req.user.id)) {
    throw new AppError(403, 'Permission denied', 'PERMISSION_DENIED');
  }

  publishMessageRead(message.id, req.user.id);
  res.json({ message: 'Message marked as read' });
});

/* 첨부 파일 */
apiRouter.post('/attachments/upload', authenticateToken, (req, res) => {
  const { fileName, mimeType, data } = req.body || {};
  const attachment = saveAttachment({ fileName, mimeType, data }, req.user.id);

  res.status(201).json({
    message: 'Attachment uploaded successfully',
    attachment: toAttachmentResponse(attachment),
  });
});

apiRouter.get('/attachments/:id', (req, res) => {
  streamAttachment(req, res, 'attachment');
});

apiRouter.get('/attachments/:id/inline', (req, res) => {
  streamAttachment(req, res, 'inline');
});

apiRouter.get('/attachments/:id/preview', authenticateToken, (req, res) => {
  const attachment = store.attachments.byId(req.params.id);
  if (!attachment) {
    throw new AttachmentError('Attachment not found', 404);
  }
  res.json(toPreviewResponse(attachment));
});

/* 보안 로그 조회 */
apiRouter.get('/security/policy', authenticateToken, (req, res) => {
  res.json({ policy: toPublicSecurityPolicy(securityConfig) });
});

apiRouter.get('/security/logs', authenticateToken, (req, res) => {
  const { level, userId, limit } = req.query || {};
  const entries = queryAuditEntries({
    level: typeof level === 'string' ? level : undefined,
    userId: toId(userId) ?? undefined,
    limit: toId(limit) ?? undefined,
  });
  res.json({
    level: typeof level === 'string' ? level : securityConfig.log.level,
    count: entries.length,
    entries,
  });
});

apiRouter.get('/security/activity', authenticateToken, (req, res) => {
  const { userId, limit } = req.query || {};
  const summary = summarizeActivity({
    userId: toId(userId) ?? undefined,
    limit: toId(limit) ?? undefined,
  });
  res.json({
    userId: toId(userId),
    activity: summary,
  });
});

/* -------------------------------------------------------------------------- */
/* 인증 / 오류 응답                                                           */
/* -------------------------------------------------------------------------- */

function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const [scheme, token] = authHeader.split(' ');

  if (!token || scheme !== 'Bearer') {
    recordAuditEvent(AUDIT_EVENTS.AUTH_TOKEN_REJECTED, {
      reason: 'missing-token',
      method: req.method,
      path: req.originalUrl,
    });
    throw new AppError(401, 'Access token required', 'TOKEN_REQUIRED');
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch (error) {
    recordAuditEvent(AUDIT_EVENTS.AUTH_TOKEN_REJECTED, {
      reason: 'invalid-token',
      method: req.method,
      path: req.originalUrl,
    });
    throw new AppError(403, 'Invalid or expired token', 'TOKEN_INVALID');
  }
}

/**
 * 프론트는 Vite proxy 로 `/api` 접두어를 유지한 채 전달하므로
 * `/api/...` 경로와 루트 경로 모두에서 동일한 라우터에 접근할 수 있게 합니다.
 */
app.use('/', apiRouter);
app.use(API_PREFIX, apiRouter);

app.use((error, req, res, next) => {
  const status =
    error instanceof AttachmentError
      ? toErrorResponse(error).status
      : error instanceof AppError
        ? error.status
        : error instanceof MessageCryptoError
          ? error.status
          : error && error.type === 'entity.too.large'
            ? 413
            : 500;

  recordAuditEvent(AUDIT_EVENTS.SECURITY_ERROR, {
    status,
    method: req.method,
    path: req.originalUrl,
    code: (error && (error.code || error.name)) || 'UNHANDLED_ERROR',
    reason: error && error.message,
    // 본문·헤더에는 비밀번호·토큰이 섞일 수 있으므로 마스킹한 복사본만 남깁니다.
    body: maskSensitive(req.body),
    headers: maskSensitive(req.headers),
  });

  if (error instanceof AttachmentError) {
    const { body } = toErrorResponse(error);
    res.status(status).json(body);
    return;
  }
  if (error instanceof AppError) {
    res.status(status).json({ message: error.message, code: error.code });
    return;
  }
  if (error instanceof MessageCryptoError) {
    res.status(status).json({ message: 'Message crypto error', code: error.code });
    return;
  }
  if (error && error.type === 'entity.too.large') {
    res.status(413).json({ message: 'Attachment size exceeds the limit', code: 'ATTACHMENT_TOO_LARGE' });
    return;
  }
  console.error('[chat] 처리되지 않은 오류:', error);
  res.status(500).json({ message: 'Internal server error', code: 'INTERNAL_ERROR' });
});

/* -------------------------------------------------------------------------- */
/* 기동                                                                       */
/* -------------------------------------------------------------------------- */

function startServer() {
  ensureStorageDir();
  const logDir = ensureLogDir();
  startWebSocketServer();
  app.listen(PORT, () => {
    console.log(`[chat] HTTP 서버 실행: http://localhost:${PORT}`);
    console.log(`[chat] WebSocket 서버 실행: ws://localhost:${WS_PORT}`);
    console.log(`[chat] 첨부 저장 경로: ${STORAGE_DIR}`);
    console.log(
      `[chat] 메시지 암호화: ${securityConfig.encryption.enabled ? '활성' : '비활성'} (키 설정: ${
        securityConfig.encryption.keyConfigured ? '예' : '아니오'
      })`
    );
    console.log(`[chat] 감사 로그 레벨: ${securityConfig.log.level}`);
    if (logDir) {
      console.log(`[chat] 감사 로그 디렉터리: ${logDir}`);
    }
  });
}

const isMainModule =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainModule) {
  startServer();
}

export {
  app,
  startServer,
  store,
  attachmentConfig,
  securityConfig,
  auditLog,
  toMessageResponse,
  toMessageResponses,
  encryptContent,
  decryptContent,
  assertMessageContent,
};
export default app;

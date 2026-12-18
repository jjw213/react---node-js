/**
 * 메시지 내용 암호화 서비스
 *
 * 책임
 * - 메시지 `content` 를 AES-256-GCM 으로 암호화/복호화하고 저장 형식을 고정
 *   저장 형식: `enc:v1:<iv>:<tag>:<cipher>` (각 부분 base64)
 * - 암호화 문자열 판별(`isEncrypted`)과 평문 데이터(암호화 이전 레코드) 폴백
 * - 키 미설정·암호화 비활성 등 설정 상태에 따른 저장/복호화 정책 판단(`resolveEncryptionPolicy`)
 * - 메시지 객체를 저장 시점(암호화)·응답 시점(복호화)으로 변환하는 헬퍼
 *
 * 판단 로직은 이 모듈이 소유합니다.
 * - "설정과 규칙"(환경변수 파싱·마스킹·정책 상수): ../config/security.js
 * - "거부 여부·속도 제한": ../middleware/security.js
 * - "로그 적재": ./auditLog.js
 * 이 모듈은 요청을 거부하지 않고, 정책상 복구가 불가능한 경우에만
 * `MessageCryptoError`(status/code 포함)를 던집니다.
 */
import crypto from 'node:crypto';

import {
  ENCRYPTION_ALGORITHM,
  ENCRYPTION_KEY_LENGTH,
  ENCRYPTION_PREFIX,
  createSecurityConfig,
} from '../config/security.js';

/* -------------------------------------------------------------------------- */
/* 상수                                                                        */
/* -------------------------------------------------------------------------- */

/** GCM 권장 IV 길이(바이트) */
export const IV_LENGTH = 12;
/** GCM 인증 태그 길이(바이트) */
export const AUTH_TAG_LENGTH = 16;
/** 저장 문자열의 페이로드 부분 개수 (iv / tag / cipher) */
export const PAYLOAD_PART_COUNT = 3;

/** 암호화 정책 판단 결과 */
export const ENCRYPTION_MODE = {
  /** 암호화 활성 + 키 설정됨 */
  ENABLED: 'enabled',
  /** MESSAGE_ENCRYPTION_ENABLED=false → 평문 저장 */
  DISABLED: 'disabled',
  /** 키 미설정 + SECURITY_ENCRYPTION_FALLBACK=true → 평문 저장 */
  PLAIN: 'plain',
  /** 키 미설정 + 폴백 금지 → 암호화 대상 작업 거부 */
  REJECTED: 'rejected',
};

/** 복호화 결과 상태 */
export const DECRYPT_STATUS = {
  /** 입력이 평문(암호화 이전 데이터)이라 그대로 반환 */
  PLAIN: 'plain',
  /** 암호문 복호화 성공 */
  DECRYPTED: 'decrypted',
  /** 키 없음·복호화 실패로 내용을 되돌릴 수 없어 빈 문자열로 대체 */
  FALLBACK: 'fallback',
};

/** 복호화가 불가능할 때 클라이언트로 내보내는 내용 */
export const UNREADABLE_CONTENT = '';

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

/* -------------------------------------------------------------------------- */
/* 오류                                                                        */
/* -------------------------------------------------------------------------- */

/** 암호화/복호화 처리 중 발생하는 오류. status 는 HTTP 응답 코드로 쓸 수 있습니다. */
export class MessageCryptoError extends Error {
  constructor(message, { code = 'MESSAGE_CRYPTO_ERROR', status = 500 } = {}) {
    super(message);
    this.name = 'MessageCryptoError';
    this.code = code;
    this.status = status;
  }
}

/* -------------------------------------------------------------------------- */
/* 내부 유틸                                                                   */
/* -------------------------------------------------------------------------- */

function toText(content) {
  if (content === null || content === undefined) {
    return '';
  }
  return typeof content === 'string' ? content : String(content);
}

function prefixOf(config) {
  const prefix = config && config.encryption && config.encryption.prefix;
  return typeof prefix === 'string' && prefix !== '' ? prefix : ENCRYPTION_PREFIX;
}

function isBase64Part(value) {
  return typeof value === 'string' && value !== '' && BASE64_PATTERN.test(value);
}

function assertUsableConfig(config) {
  if (!config || !config.encryption) {
    throw new MessageCryptoError(
      'Security config is required for message crypto',
      { code: 'SECURITY_CONFIG_MISSING', status: 500 }
    );
  }
  return config;
}

function requireKey(config) {
  const key = config.encryption.key;
  if (!Buffer.isBuffer(key) || key.length !== ENCRYPTION_KEY_LENGTH) {
    throw new MessageCryptoError(
      `MESSAGE_ENCRYPTION_KEY must produce a ${ENCRYPTION_KEY_LENGTH} byte key`,
      { code: 'ENCRYPTION_KEY_INVALID', status: 500 }
    );
  }
  return key;
}

/* -------------------------------------------------------------------------- */
/* 저장 형식                                                                   */
/* -------------------------------------------------------------------------- */

/** `{ iv, tag, cipher }` 를 `enc:v1:<iv>:<tag>:<cipher>` 문자열로 조립합니다. */
export function buildEncryptionPayload(payload, config) {
  const prefix = prefixOf(config);
  return [
    prefix,
    Buffer.from(payload.iv).toString('base64'),
    Buffer.from(payload.tag).toString('base64'),
    Buffer.from(payload.cipher).toString('base64'),
  ].join(':');
}

/**
 * 저장 문자열을 페이로드로 분해합니다.
 * 형식이 맞지 않으면 null 을 반환합니다(오류 대신 판별 실패로 취급하기 위함).
 */
export function parseEncryptionPayload(value, config) {
  if (typeof value !== 'string' || value === '') {
    return null;
  }
  const prefix = prefixOf(config);
  if (!value.startsWith(`${prefix}:`)) {
    return null;
  }

  const prefixParts = prefix.split(':');
  const parts = value.split(':');
  if (parts.length !== prefixParts.length + PAYLOAD_PART_COUNT) {
    return null;
  }
  if (parts.slice(0, prefixParts.length).join(':') !== prefix) {
    return null;
  }

  const [iv, tag, cipher] = parts.slice(prefixParts.length);
  if (!isBase64Part(iv) || !isBase64Part(tag) || !isBase64Part(cipher)) {
    return null;
  }
  return {
    iv: Buffer.from(iv, 'base64'),
    tag: Buffer.from(tag, 'base64'),
    cipher: Buffer.from(cipher, 'base64'),
  };
}

/** 값이 이 서비스의 암호화 저장 형식인지 판별합니다. */
export function isEncrypted(value, config) {
  return parseEncryptionPayload(value, config) !== null;
}

/* -------------------------------------------------------------------------- */
/* 정책 판단                                                                   */
/* -------------------------------------------------------------------------- */

/**
 * 설정 상태로부터 "지금 암호화를 어떻게 취급할지" 판단합니다.
 * @param {object} config createSecurityConfig() 결과
 * @returns {{ mode: string, enabled: boolean, keyConfigured: boolean,
 *             fallbackToPlain: boolean, reason: string }}
 */
export function resolveEncryptionPolicy(config) {
  assertUsableConfig(config);
  const { enabled, keyConfigured, fallbackToPlain } = config.encryption;

  if (!enabled) {
    return {
      mode: ENCRYPTION_MODE.DISABLED,
      enabled: false,
      keyConfigured,
      fallbackToPlain,
      reason: 'MESSAGE_ENCRYPTION_ENABLED 가 꺼져 있어 평문으로 저장합니다.',
    };
  }
  if (!keyConfigured) {
    return fallbackToPlain
      ? {
          mode: ENCRYPTION_MODE.PLAIN,
          enabled: true,
          keyConfigured: false,
          fallbackToPlain: true,
          reason: 'MESSAGE_ENCRYPTION_KEY 가 없어 평문으로 저장합니다.',
        }
      : {
          mode: ENCRYPTION_MODE.REJECTED,
          enabled: true,
          keyConfigured: false,
          fallbackToPlain: false,
          reason: 'MESSAGE_ENCRYPTION_KEY 가 없어 암호화 요청을 거부합니다.',
        };
  }
  return {
    mode: ENCRYPTION_MODE.ENABLED,
    enabled: true,
    keyConfigured: true,
    fallbackToPlain,
    reason: `AES-256-GCM 으로 저장합니다 (키 지문 ${config.encryption.keyFingerprint || 'n/a'}).`,
  };
}

/* -------------------------------------------------------------------------- */
/* 암호화 / 복호화                                                             */
/* -------------------------------------------------------------------------- */

/**
 * 메시지 내용을 암호화합니다.
 * - 비어 있는 내용은 그대로 반환합니다(첨부만 있는 메시지).
 * - 정책이 평문 저장(꺼짐/키 없음+폴백)이면 원문을 그대로 반환합니다.
 * - 정책이 거부이면 `MessageCryptoError`(503)를 던집니다.
 *
 * @param {string} content 평문 내용
 * @param {object} config createSecurityConfig() 결과
 * @returns {string} 평문 또는 `enc:v1:<iv>:<tag>:<cipher>`
 */
export function encryptMessage(content, config) {
  assertUsableConfig(config);
  const text = toText(content);
  if (text === '') {
    return '';
  }

  const policy = resolveEncryptionPolicy(config);
  if (policy.mode === ENCRYPTION_MODE.DISABLED || policy.mode === ENCRYPTION_MODE.PLAIN) {
    return text;
  }
  if (policy.mode === ENCRYPTION_MODE.REJECTED) {
    throw new MessageCryptoError('Message encryption is unavailable', {
      code: 'ENCRYPTION_KEY_MISSING',
      status: 503,
    });
  }

  const key = requireKey(config);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ENCRYPTION_ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);

  return buildEncryptionPayload(
    { iv, tag: cipher.getAuthTag(), cipher: encrypted },
    config
  );
}

/**
 * 저장된 내용을 복호화합니다.
 * - 평문(암호화 이전 데이터)은 그대로 반환합니다.
 * - 암호문인데 키가 없거나 인증 태그가 맞지 않으면 폴백 설정에 따라
 *   빈 문자열 반환 또는 `MessageCryptoError`(500)를 던집니다.
 *
 * @param {string} value 저장된 내용(평문 또는 암호문)
 * @param {object} config createSecurityConfig() 결과
 * @returns {string} 복호화된 내용
 */
export function decryptMessage(value, config) {
  const result = decryptSafely(value, config);
  if (result.status === DECRYPT_STATUS.FALLBACK && result.error) {
    throw result.error;
  }
  return result.content;
}

/**
 * `decryptMessage` 와 동일한 판단을 예외 없이 수행하고 결과를 상태와 함께 반환합니다.
 * 조회 응답처럼 실패가 전체 요청을 깨뜨리면 안 되는 경로에서 사용합니다.
 *
 * @param {string} value 저장된 내용
 * @param {object} config createSecurityConfig() 결과
 * @returns {{ content: string, status: string, reason: string, error: MessageCryptoError|null }}
 */
export function decryptSafely(value, config) {
  assertUsableConfig(config);
  const raw = toText(value);

  if (raw === '' || !isEncrypted(raw, config)) {
    return {
      content: raw,
      status: DECRYPT_STATUS.PLAIN,
      reason: '암호화되어 저장되지 않은 내용입니다.',
      error: null,
    };
  }

  const policy = resolveEncryptionPolicy(config);
  const unavailable = new MessageCryptoError(
    'Stored message cannot be decrypted',
    { code: 'ENCRYPTION_DECRYPT_FAILED', status: 500 }
  );

  if (policy.mode === ENCRYPTION_MODE.REJECTED) {
    return {
      content: UNREADABLE_CONTENT,
      status: DECRYPT_STATUS.FALLBACK,
      reason: policy.reason,
      error: new MessageCryptoError('Message encryption is unavailable', {
        code: 'ENCRYPTION_KEY_MISSING',
        status: 503,
      }),
    };
  }

  if (policy.mode === ENCRYPTION_MODE.DISABLED) {
    return {
      content: UNREADABLE_CONTENT,
      status: DECRYPT_STATUS.FALLBACK,
      reason: '암호화가 꺼져 있어 이전 암호문을 복호화할 수 없습니다.',
      error: policy.fallbackToPlain ? null : unavailable,
    };
  }

  const payload = parseEncryptionPayload(raw, config);
  if (!payload) {
    return {
      content: UNREADABLE_CONTENT,
      status: DECRYPT_STATUS.FALLBACK,
      reason: '저장 형식이 깨진 암호문입니다.',
      error: policy.fallbackToPlain ? null : unavailable,
    };
  }

  try {
    const key = requireKey(config);
    if (payload.iv.length !== IV_LENGTH || payload.tag.length !== AUTH_TAG_LENGTH) {
      throw new Error('invalid payload length');
    }
    const decipher = crypto.createDecipheriv(ENCRYPTION_ALGORITHM, key, payload.iv);
    decipher.setAuthTag(payload.tag);
    const plain = Buffer.concat([decipher.update(payload.cipher), decipher.final()]);
    return {
      content: plain.toString('utf8'),
      status: DECRYPT_STATUS.DECRYPTED,
      reason: '암호문을 복호화했습니다.',
      error: null,
    };
  } catch (error) {
    return {
      content: UNREADABLE_CONTENT,
      status: DECRYPT_STATUS.FALLBACK,
      reason: `복호화 실패: ${error.message}`,
      error: policy.fallbackToPlain ? null : unavailable,
    };
  }
}

/* -------------------------------------------------------------------------- */
/* 메시지 객체 헬퍼                                                            */
/* -------------------------------------------------------------------------- */

/** 저장 직전 메시지 사본을 만듭니다. `content` 만 암호화하고 나머지 필드는 유지합니다. */
export function toStoredMessage(message, config) {
  if (!message || typeof message !== 'object') {
    return message;
  }
  return { ...message, content: encryptMessage(message.content, config) };
}

/** 조회 결과에서 클라이언트로 보낼 메시지 사본을 만듭니다. `content` 를 복호화합니다. */
export function toClientMessage(message, config) {
  if (!message || typeof message !== 'object') {
    return message;
  }
  return { ...message, content: decryptSafely(message.content, config).content };
}

/** 메시지 목록 일괄 변환 */
export function toClientMessages(messages, config) {
  if (!Array.isArray(messages)) {
    return messages;
  }
  return messages.map((message) => toClientMessage(message, config));
}

/* -------------------------------------------------------------------------- */
/* 서비스 인스턴스                                                             */
/* -------------------------------------------------------------------------- */

function createCounters() {
  return { encrypted: 0, decrypted: 0, plain: 0, fallbacks: 0, rejected: 0 };
}

/**
 * 설정을 바인딩한 암호화 서비스 인스턴스를 만듭니다.
 * 테스트는 환경변수와 무관한 독립 인스턴스를 만들 때 이 함수를 사용합니다.
 *
 * @param {object} [config] createSecurityConfig() 결과. 생략하면 process.env 로 생성
 */
export function createMessageCrypto(config = createSecurityConfig(process.env)) {
  assertUsableConfig(config);
  const policy = resolveEncryptionPolicy(config);
  const counters = createCounters();

  const encrypt = (content) => {
    const value = encryptMessage(content, config);
    if (value === '' || value === toText(content)) {
      counters.plain += 1;
    } else {
      counters.encrypted += 1;
    }
    return value;
  };

  const decryptSafelyForInstance = (value) => {
    const result = decryptSafely(value, config);
    if (result.status === DECRYPT_STATUS.DECRYPTED) {
      counters.decrypted += 1;
    } else if (result.status === DECRYPT_STATUS.PLAIN) {
      counters.plain += 1;
    } else {
      counters.fallbacks += 1;
    }
    return result;
  };

  const decrypt = (value) => {
    const result = decryptSafelyForInstance(value);
    if (result.status === DECRYPT_STATUS.FALLBACK && result.error) {
      counters.rejected += 1;
      throw result.error;
    }
    return result.content;
  };

  return {
    config,
    policy,
    algorithm: ENCRYPTION_ALGORITHM,
    prefix: prefixOf(config),
    isEnabled: policy.mode === ENCRYPTION_MODE.ENABLED,
    isKeyConfigured: Boolean(config.encryption.keyConfigured),
    encrypt,
    decrypt,
    decryptSafely: decryptSafelyForInstance,
    isEncrypted: (value) => isEncrypted(value, config),
    toStoredMessage: (message) => toStoredMessage(message, config),
    toClientMessage: (message) => toClientMessage(message, config),
    toClientMessages: (messages) => toClientMessages(messages, config),
    stats: () => ({ ...counters }),
    resetStats: () => {
      Object.assign(counters, createCounters());
    },
    /** 기동 로그·감사 로그에 남길 요약 */
    describe: () => ({
      mode: policy.mode,
      enabled: policy.enabled,
      keyConfigured: policy.keyConfigured,
      fallbackToPlain: policy.fallbackToPlain,
      algorithm: ENCRYPTION_ALGORITHM,
      storagePrefix: prefixOf(config),
      keyFingerprint: config.encryption.keyFingerprint,
      reason: policy.reason,
      stats: { ...counters },
    }),
  };
}

/** 환경변수에서 설정을 읽어 서비스 인스턴스를 만듭니다. */
export function createMessageCryptoService(env = process.env) {
  return createMessageCrypto(createSecurityConfig(env));
}

let defaultInstance = null;

/** process.env 기준 기본 인스턴스(필요할 때까지 생성하지 않습니다). */
export function getDefaultMessageCrypto() {
  if (defaultInstance === null) {
    defaultInstance = createMessageCryptoService(process.env);
  }
  return defaultInstance;
}

export default createMessageCrypto;

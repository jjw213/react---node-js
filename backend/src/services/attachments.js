import fs from 'node:fs';
import path from 'node:path';
import store from '../store.js';

/**
 * 첨부 파일 도메인 서비스
 *
 * 환경변수 기반 설정(저장 경로·최대 용량·허용 타입), base64 디코딩·검증,
 * 파일 저장/불러오기, 미리보기 메타와 다운로드 URL 생성, 오류 처리를 담당합니다.
 * 라우터는 이 서비스가 만든 첨부 레코드와 AttachmentError만 다루고,
 * 저장 위치나 검증 규칙은 이 모듈 안에서만 관리합니다.
 */

/** 첨부 저장 기본 디렉터리 (ATTACHMENT_DIR 로 덮어씀) */
export const DEFAULT_ATTACHMENT_DIR = './data/attachments';

/** 파일당 기본 최대 용량: 5MB (ATTACHMENT_MAX_SIZE 로 덮어씀) */
export const DEFAULT_ATTACHMENT_MAX_SIZE = 5 * 1024 * 1024;

/** 기본 허용 MIME 타입 (ATTACHMENT_ALLOWED_TYPES 로 덮어씀) */
export const DEFAULT_ALLOWED_TYPES = [
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'application/pdf',
  'text/plain',
];

/** 프론트엔드 Vite proxy 접두어. downloadUrl/previewUrl 생성에 사용됩니다. */
export const API_PREFIX = '/api';

/** 저장 파일명으로 쓸 수 있는 최대 길이 */
export const MAX_FILE_NAME_LENGTH = 120;

/** 확장자로 허용하는 최대 길이 */
export const MAX_EXTENSION_LENGTH = 10;

/** 확장자 → MIME 타입 표 */
export const EXTENSION_MIME_MAP = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  pdf: 'application/pdf',
  txt: 'text/plain',
};

/** MIME 타입 → 확장자 표 (EXTENSION_MIME_MAP 의 역방향) */
export const MIME_EXTENSION_MAP = Object.entries(EXTENSION_MIME_MAP).reduce(
  (acc, [extension, mimeType]) => {
    if (!acc[mimeType]) {
      acc[mimeType] = extension;
    }
    return acc;
  },
  {}
);

/** MIME 타입을 지정하지 않았을 때 사용하는 값 */
export const UNKNOWN_MIME_TYPE = 'application/octet-stream';

/** 첨부 처리 중 발생하는 오류. status 는 그대로 HTTP 응답 코드로 사용됩니다. */
export class AttachmentError extends Error {
  constructor(message, status = 400, code = 'ATTACHMENT_ERROR') {
    super(message);
    this.name = 'AttachmentError';
    this.status = status;
    this.code = code;
  }
}

/** 라우터에서 바로 쓰기 좋은 { status, body } 형태로 변환합니다. */
export const toErrorResponse = (error) => ({
  status: error instanceof AttachmentError ? error.status : 500,
  body: {
    message:
      error instanceof AttachmentError ? error.message : 'Internal server error',
  },
});

function parseSizeLimit(value, fallback) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return Math.floor(parsed);
}

function parseAllowedTypes(value) {
  if (typeof value !== 'string' || value.trim() === '') {
    return [...DEFAULT_ALLOWED_TYPES];
  }
  const types = value
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  return types.length > 0 ? types : [...DEFAULT_ALLOWED_TYPES];
}

/**
 * 환경변수에서 첨부 설정을 읽어옵니다.
 * 잘못된 값이 들어오면 기본값으로 되돌립니다.
 */
export function createAttachmentConfig(env = process.env) {
  const rawDir = typeof env.ATTACHMENT_DIR === 'string' ? env.ATTACHMENT_DIR.trim() : '';
  return {
    dir: rawDir === '' ? DEFAULT_ATTACHMENT_DIR : rawDir,
    maxSize: parseSizeLimit(env.ATTACHMENT_MAX_SIZE, DEFAULT_ATTACHMENT_MAX_SIZE),
    allowedTypes: parseAllowedTypes(env.ATTACHMENT_ALLOWED_TYPES),
  };
}

/** 파일명에서 확장자를 소문자로 추출합니다. 없으면 빈 문자열입니다. */
export function getExtensionFromFileName(fileName) {
  if (typeof fileName !== 'string') {
    return '';
  }
  const base = fileName.trim().replace(/\\/g, '/');
  const lastDot = base.lastIndexOf('.');
  if (lastDot === -1 || lastDot === base.length - 1) {
    return '';
  }
  const extension = base.slice(lastDot + 1).toLowerCase();
  if (extension.length === 0 || extension.length > MAX_EXTENSION_LENGTH) {
    return '';
  }
  return /^[a-z0-9]+$/.test(extension) ? extension : '';
}

/** 확장자에 대응하는 MIME 타입을 반환합니다. 없으면 빈 문자열입니다. */
export function mimeTypeFromExtension(extension) {
  if (typeof extension !== 'string') {
    return '';
  }
  return EXTENSION_MIME_MAP[extension.toLowerCase()] || '';
}

/** MIME 타입에 대응하는 확장자를 반환합니다. 없으면 빈 문자열입니다. */
export function extensionFromMimeType(mimeType) {
  if (typeof mimeType !== 'string') {
    return '';
  }
  return MIME_EXTENSION_MAP[mimeType.trim().toLowerCase()] || '';
}

/** MIME 타입이 이미지 여부로 판별됩니다. 프론트 미리보기 분기 기준입니다. */
export const isImageMimeType = (mimeType) =>
  typeof mimeType === 'string' && mimeType.trim().toLowerCase().startsWith('image/');

/**
 * 파일명을 저장 가능한 형태로 정리합니다.
 * 경로 구분자·제어 문자를 제거하고, 남는 문자는 허용 문자로만 남깁니다.
 */
export function sanitizeFileName(rawName) {
  if (typeof rawName !== 'string') {
    return '';
  }
  const withoutControl = rawName.replace(/\p{Cc}/gu, '');
  const basename = path.basename(withoutControl.trim().replace(/\\/g, '/'));
  const cleaned = basename.replace(/[^\p{L}\p{N}._\-() \[\]]/gu, '').replace(/\s+/g, ' ').trim();
  return cleaned.replace(/^\.+/, '');
}

/** 길이 제한을 지키되 확장자를 유지하도록 파일명을 자릅니다. */
function truncateFileName(fileName, extension) {
  if (fileName.length <= MAX_FILE_NAME_LENGTH) {
    return fileName;
  }
  const suffix = extension ? `.${extension}` : '';
  const limit = Math.max(1, MAX_FILE_NAME_LENGTH - suffix.length);
  return `${fileName.slice(0, limit)}${suffix}`;
}

/**
 * base64 문자열을 Buffer 로 디코딩합니다.
 * data URL 접두어와 공백을 허용하고, 형식이 맞지 않으면 AttachmentError 를 던집니다.
 */
export function decodeBase64Payload(data) {
  if (typeof data !== 'string' || data.trim() === '') {
    throw new AttachmentError('Invalid base64 data', 400, 'INVALID_BASE64');
  }
  const normalized = data.trim().replace(/\s+/g, '');
  const withoutPrefix = normalized.replace(/^data:[^;,]*;base64,/i, '');
  if (withoutPrefix === '') {
    throw new AttachmentError('Empty attachment data', 400, 'EMPTY_ATTACHMENT');
  }
  if (withoutPrefix.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(withoutPrefix)) {
    throw new AttachmentError('Invalid base64 data', 400, 'INVALID_BASE64');
  }
  const buffer = Buffer.from(withoutPrefix, 'base64');
  if (buffer.length === 0) {
    throw new AttachmentError('Empty attachment data', 400, 'EMPTY_ATTACHMENT');
  }
  return buffer;
}

/** 용량을 사람이 읽는 표기로 변환합니다. (B / KB / MB / GB) */
export function formatFileSize(size) {
  const bytes = Number(size);
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  const units = ['B', 'KB', 'MB', 'GB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  if (unitIndex === 0) {
    return `${Math.round(value)} B`;
  }
  const rounded = Math.round(value * 10) / 10;
  return `${rounded} ${units[unitIndex]}`;
}

/** 저장소 레코드에서 외부에 노출할 필드만 골라냅니다. */
function toPublicAttachment(attachment) {
  return {
    id: attachment.id,
    fileName: attachment.fileName,
    extension: attachment.extension,
    mimeType: attachment.mimeType,
    size: attachment.size,
    kind: attachment.kind,
    downloadUrl: attachment.downloadUrl,
    previewUrl: attachment.previewUrl,
    uploaderId: attachment.uploaderId,
    createdAt: attachment.createdAt,
  };
}

/**
 * 첨부 서비스 인스턴스를 만듭니다.
 * @param {{ store?: object, config?: object, env?: object }} options
 */
export function createAttachmentService(options = {}) {
  const domainStore = options.store || store;
  const config = { ...createAttachmentConfig(options.env || process.env), ...(options.config || {}) };

  const baseDir = () => path.resolve(config.dir);

  const ensureDir = () => {
    fs.mkdirSync(baseDir(), { recursive: true });
    return baseDir();
  };

  const storedFileName = (attachment) =>
    `${attachment.id}${attachment.extension ? `.${attachment.extension}` : ''}`;

  /** 저장 디렉터리 밖으로 경향이 새지 않는지 확인한 절대 경로를 반환합니다. */
  const resolveStoredPath = (attachment) => {
    const target = path.resolve(baseDir(), storedFileName(attachment));
    if (!target.startsWith(`${baseDir()}${path.sep}`)) {
      throw new AttachmentError('Attachment path is invalid', 500, 'INVALID_PATH');
    }
    return target;
  };

  const findOrThrow = (id) => {
    const attachment = domainStore.attachments.byId(id);
    if (!attachment) {
      throw new AttachmentError('Attachment not found', 404, 'ATTACHMENT_NOT_FOUND');
    }
    return attachment;
  };

  const downloadUrlFor = (id) => `${API_PREFIX}/attachments/${id}`;
  const previewUrlFor = (id) => `${API_PREFIX}/attachments/${id}/inline`;

  /** MIME 타입과 확장자를 상호 추론해 최종 값을 정합니다. */
  const resolveType = ({ fileName, mimeType }) => {
    const extension = getExtensionFromFileName(fileName) || extensionFromMimeType(mimeType);
    const declared = typeof mimeType === 'string' ? mimeType.trim().toLowerCase() : '';
    const resolvedMime =
      declared !== '' ? declared : mimeTypeFromExtension(extension) || UNKNOWN_MIME_TYPE;
    const resolvedExtension = extension || extensionFromMimeType(resolvedMime);
    return { extension: resolvedExtension, mimeType: resolvedMime };
  };

  const assertAllowedType = (mimeType) => {
    if (!config.allowedTypes.includes(mimeType)) {
      throw new AttachmentError('Attachment type is not allowed', 415, 'TYPE_NOT_ALLOWED');
    }
  };

  const assertSize = (size) => {
    if (size > config.maxSize) {
      throw new AttachmentError('Attachment size exceeds the limit', 413, 'SIZE_EXCEEDED');
    }
  };

  /**
   * 업로드된 base64 데이터를 검증해 디스크에 저장하고 첨부 레코드를 반환합니다.
   * @param {{ fileName: string, mimeType?: string, data: string, uploaderId: number }} payload
   */
  const upload = ({ fileName, mimeType, data, uploaderId } = {}) => {
    if (!fileName || typeof data !== 'string' || data.trim() === '') {
      throw new AttachmentError('fileName and data are required', 400, 'MISSING_FIELDS');
    }

    const buffer = decodeBase64Payload(data);
    assertSize(buffer.length);

    const { extension, mimeType: resolvedMime } = resolveType({ fileName, mimeType });
    assertAllowedType(resolvedMime);

    const safeName = truncateFileName(sanitizeFileName(fileName) || 'attachment', extension);
    const record = domainStore.attachments.add({
      fileName: safeName,
      extension,
      mimeType: resolvedMime,
      size: buffer.length,
      kind: isImageMimeType(resolvedMime) ? 'image' : 'file',
      downloadUrl: downloadUrlFor(0),
      previewUrl: previewUrlFor(0),
      uploaderId,
      storedName: '',
      createdAt: new Date().toISOString(),
    });

    record.downloadUrl = downloadUrlFor(record.id);
    record.previewUrl = previewUrlFor(record.id);

    try {
      ensureDir();
      record.storedName = storedFileName(record);
      domainStore.attachments.update(record.id, { storedName: record.storedName });
      fs.writeFileSync(resolveStoredPath(record), buffer);
    } catch (error) {
      domainStore.attachments.remove(record.id);
      if (error instanceof AttachmentError) {
        throw error;
      }
      throw new AttachmentError('Failed to store attachment', 500, 'STORE_FAILED');
    }

    return toPublicAttachment(record);
  };

  /** id 로 첨부를 조회하고, 없으면 404 오류를 던집니다. */
  const get = (id) => toPublicAttachment(findOrThrow(id));

  /** 미리보기 메타: 공개 필드 + sizeLabel */
  const preview = (id) => {
    const attachment = findOrThrow(id);
    return { ...toPublicAttachment(attachment), sizeLabel: formatFileSize(attachment.size) };
  };

  /** 첨부 목록 (필터: uploaderId) */
  const list = (uploaderId) => {
    const target = domainStore.attachments.all();
    const filtered =
      uploaderId === undefined || uploaderId === null
        ? target
        : target.filter((item) => item.uploaderId === Number(uploaderId));
    return filtered.map(toPublicAttachment);
  };

  /** 저장된 파일 내용을 읽습니다. 레코드나 파일이 없으면 404 오류입니다. */
  const readContent = (id) => {
    const attachment = findOrThrow(id);
    const filePath = resolveStoredPath(attachment);
    if (!fs.existsSync(filePath)) {
      throw new AttachmentError('Attachment not found', 404, 'FILE_MISSING');
    }
    try {
      return { attachment: toPublicAttachment(attachment), buffer: fs.readFileSync(filePath) };
    } catch (error) {
      if (error instanceof AttachmentError) {
        throw error;
      }
      throw new AttachmentError('Failed to read attachment', 500, 'READ_FAILED');
    }
  };

  /**
   * 다운로드 응답에 쓸 스트림 내용과 헤더를 한 번에 만듭니다.
   * @param {number|string} id
   * @param {'attachment'|'inline'} disposition
   */
  const readForResponse = (id, disposition = 'attachment') => {
    const { attachment, buffer } = readContent(id);
    return {
      attachment,
      buffer,
      headers: {
        'Content-Type': attachment.mimeType,
        'Content-Disposition': `${disposition}; filename="${attachment.fileName}"`,
        'Content-Length': buffer.length,
      },
    };
  };

  /** 첨부를 삭제합니다. 레코드와 저장 파일을 함께 지웁니다. */
  const remove = (id) => {
    const attachment = findOrThrow(id);
    const filePath = resolveStoredPath(attachment);
    if (fs.existsSync(filePath)) {
      try {
        fs.rmSync(filePath);
      } catch (error) {
        // 파일 삭제 실패가 레코드 삭제까지 막지 않도록 무시합니다.
      }
    }
    domainStore.attachments.remove(attachment.id);
    return true;
  };

  return {
    config,
    upload,
    get,
    preview,
    list,
    readContent,
    readForResponse,
    remove,
    isImage: (attachment) => isImageMimeType(attachment && attachment.mimeType),
    formatSize: formatFileSize,
    resolveStoredPath,
  };
}

export default createAttachmentService;

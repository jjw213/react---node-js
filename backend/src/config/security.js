/**
 * 보안 정책 환경변수 설정 모듈
 *
 * 책임
 * - MESSAGE_ENCRYPTION_* / SECURITY_* 환경변수를 읽어 기본값과 함께 보안 설정 객체를 만듦
 *   (첨부 설정 `createAttachmentConfig(process.env)` 와 동일한 형태)
 * - 설정값 검증(`SecurityConfigError`)과 값의 정규화
 * - 마스킹 규칙(민감 필드명·민감 문자열 패턴)과 마스킹 유틸
 * - 정책 상수(보안 응답 헤더, 허용 요청 헤더, 메시지 금지 패턴)
 *
 * 판단 로직은 각 모듈이 소유합니다.
 * - 암복호화: ./src/services/crypto.js
 * - 로그 적재·활동 집계: ./src/services/auditLog.js
 * - 거부 여부·속도 제한 판단: ./src/middleware/security.js
 * 이 모듈은 "설정과 규칙"만 제공하며 요청을 거부하지 않습니다.
 */
import crypto from 'node:crypto';

/* -------------------------------------------------------------------------- */
/* 오류 형식                                                                    */
/* -------------------------------------------------------------------------- */

/** 보안 설정값이 잘못됐을 때 던지는 오류. 기동 시점에 즉시 실패시키기 위한 용도 */
export class SecurityConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SecurityConfigError';
  }
}

/* -------------------------------------------------------------------------- */
/* 정책 상수                                                                    */
/* -------------------------------------------------------------------------- */

/** 메시지 암호화 저장 형식: `enc:v1:<iv>:<tag>:<cipher>` (각 부분 base64) */
export const ENCRYPTION_ALGORITHM = 'aes-256-gcm';
export const ENCRYPTION_KEY_LENGTH = 32;
export const ENCRYPTION_PREFIX = 'enc:v1';

/** 감사 로그 레벨 (낮을수록 먼저 남는 중요한 이벤트) */
export const LOG_LEVELS = ['error', 'warn', 'info', 'debug'];
export const LOG_LEVEL_RANK = { error: 0, warn: 1, info: 2, debug: 3 };

/** 환경변수가 없을 때 쓰는 기본값 */
export const DEFAULT_SECURITY_SETTINGS = {
  encryptionEnabled: true,
  encryptionFallback: true,
  rateLimitWindowMs: 60000,
  rateLimitMax: 120,
  loginMaxAttempts: 5,
  loginWindowMs: 300000,
  loginDelayMs: 500,
  messageMaxLength: 2000,
  logLevel: 'info',
  logMaxEntries: 500,
  logDir: './data/logs',
};

/** 민감 필드명 (감사 로그·오류 기록에서 값 대신 마스킹 표기를 넣는 대상) */
export const MASK_PLACEHOLDER = '***';
export const SENSITIVE_FIELD_NAMES = [
  'password',
  'passwd',
  'pwd',
  'token',
  'accessToken',
  'access_token',
  'refreshToken',
  'refresh_token',
  'authorization',
  'auth',
  'secret',
  'jwtSecret',
  'apiKey',
  'api_key',
  'privateKey',
  'session',
  'cookie',
  'setCookie',
];

/** 문자열 안에 섞인 비밀 값을 마스킹하는 규칙 */
export const SENSITIVE_STRING_PATTERNS = [
  {
    id: 'bearer-token',
    pattern: /((?:authorization|bearer)\s*[:=]\s*(?:bearer\s+)?)[^\s,;"']+/gi,
    replacement: `$1${MASK_PLACEHOLDER}`,
  },
  {
    id: 'secret-assignment',
    pattern:
      /\b(password|passwd|pwd|token|secret|api[_-]?key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)/gi,
    replacement: `$1$2${MASK_PLACEHOLDER}`,
  },
  {
    id: 'jwt-value',
    pattern: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
    replacement: MASK_PLACEHOLDER,
  },
];

/** 모든 응답에 붙이는 보안 헤더 */
export const SECURITY_RESPONSE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-DNS-Prefetch-Control': 'off',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cache-Control': 'no-store',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
};

/** 클라이언트가 보낼 수 있는 요청 헤더 (그 외 헤더는 로그·처리 대상에서 제외) */
export const ALLOWED_REQUEST_HEADERS = [
  'authorization',
  'content-type',
  'content-length',
  'accept',
  'accept-language',
  'origin',
  'x-requested-with',
];

/** 클라이언트가 읽을 수 있는 응답 헤더 */
export const EXPOSED_RESPONSE_HEADERS = ['content-length', 'content-type', 'content-disposition'];

/** 메시지 내용 금지 패턴 (XSS·주입 시도 차단용 최소 규칙) */
export const FORBIDDEN_MESSAGE_PATTERNS = [
  { id: 'script-tag', pattern: /<\s*script/i, reason: 'script 태그' },
  { id: 'script-protocol', pattern: /javascript\s*:/i, reason: 'javascript: 프로토콜' },
  {
    id: 'inline-event',
    pattern: /\son[a-z]{3,}\s*=\s*["']/i,
    reason: '인라인 이벤트 핸들러',
  },
  {
    id: 'sql-injection',
    pattern: /\b(union\s+select|drop\s+table|insert\s+into)\b/i,
    reason: 'SQL 문장 조각',
  },
  {
    id: 'control-character',
    pattern: /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/,
    reason: '제어 문자',
  },
];

/* -------------------------------------------------------------------------- */
/* 환경변수 파싱                                                                */
/* -------------------------------------------------------------------------- */

function trimValue(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function readEnv(env, name) {
  const raw = env && env[name];
  return typeof raw === 'string' ? raw.trim() : '';
}

function parseBoolean(value, name, fallback) {
  const text = value.toLowerCase();
  if (text === '') {
    return fallback;
  }
  if (['true', '1', 'on', 'yes'].includes(text)) {
    return true;
  }
  if (['false', '0', 'off', 'no'].includes(text)) {
    return false;
  }
  throw new SecurityConfigError(`${name} must be a boolean value (true/false)`);
}

function parseInteger(value, name, { fallback, min, max }) {
  if (value === '') {
    return fallback;
  }
  if (!/^-?\d+$/.test(value)) {
    throw new SecurityConfigError(`${name} must be an integer`);
  }
  const parsed = Number(value);
  if (Number.isNaN(parsed)) {
    throw new SecurityConfigError(`${name} must be an integer`);
  }
  if (typeof min === 'number' && parsed < min) {
    throw new SecurityConfigError(`${name} must be greater than or equal to ${min}`);
  }
  if (typeof max === 'number' && parsed > max) {
    throw new SecurityConfigError(`${name} must be less than or equal to ${max}`);
  }
  return parsed;
}

/* -------------------------------------------------------------------------- */
/* 암호화 키                                                                    */
/* -------------------------------------------------------------------------- */

/** 키로 쓰는 임의 문자열을 32바이트 키로 고정 변환합니다. */
export function deriveEncryptionKey(material) {
  const text = trimValue(material);
  if (text === '') {
    return null;
  }
  return crypto.createHash('sha256').update(text, 'utf8').digest();
}

/** 로그에 남길 수 있도록 키의 앞 8자리 지문만 계산합니다. */
export function fingerprintEncryptionKey(keyBuffer) {
  if (!Buffer.isBuffer(keyBuffer)) {
    return null;
  }
  return crypto.createHash('sha256').update(keyBuffer).digest('hex').slice(0, 8);
}

/* -------------------------------------------------------------------------- */
/* 마스킹                                                                       */
/* -------------------------------------------------------------------------- */

/** 필드명이 민감 정보를 담고 있는지 판별 */
export function isSensitiveField(name) {
  if (typeof name !== 'string') {
    return false;
  }
  const normalized = name.trim().toLowerCase();
  return SENSITIVE_FIELD_NAMES.some((field) => field.toLowerCase() === normalized);
}

/** 문자열 안에 섞인 토큰·비밀값을 마스킹 */
export function maskString(value) {
  if (typeof value !== 'string' || value === '') {
    return value;
  }
  return SENSITIVE_STRING_PATTERNS.reduce(
    (acc, rule) => acc.replace(rule.pattern, rule.replacement),
    value
  );
}

/**
 * 요청 본문·헤더·오류 객체에서 민감 값을 마스킹한 복사본을 만듭니다.
 * 원본은 수정하지 않고, 순환 참조는 표기로 대체합니다.
 */
export function maskSensitive(value, { maxDepth = 6 } = {}) {
  const seen = new WeakSet();

  const walk = (input, depth) => {
    if (typeof input === 'string') {
      return maskString(input);
    }
    if (Array.isArray(input)) {
      return input.map((item) => walk(item, depth + 1));
    }
    if (input && typeof input === 'object') {
      if (depth >= maxDepth) {
        return MASK_PLACEHOLDER;
      }
      if (seen.has(input)) {
        return '[circular]';
      }
      seen.add(input);
      const result = {};
      for (const [key, item] of Object.entries(input)) {
        result[key] = isSensitiveField(key) ? MASK_PLACEHOLDER : walk(item, depth + 1);
      }
      return result;
    }
    return input;
  };

  return walk(value, 0);
}

/** HTTP 헤더를 마스킹한 평면 객체 */
export function maskHeaders(headers) {
  if (!headers || typeof headers !== 'object') {
    return {};
  }
  const plain = {};
  for (const [key, item] of Object.entries(headers)) {
    plain[key] = isSensitiveField(key) ? MASK_PLACEHOLDER : maskString(String(item));
  }
  return plain;
}

/* -------------------------------------------------------------------------- */
/* 설정 생성                                                                    */
/* -------------------------------------------------------------------------- */

/**
 * 환경변수에서 보안 설정을 읽어 검증된 설정 객체를 만듭니다.
 * @param {Record<string, string|undefined>} [env] 기본값 process.env
 * @returns {{
 *   encryption: { enabled: boolean, fallbackToPlain: boolean, algorithm: string,
 *                 keyLength: number, prefix: string, key: Buffer|null,
 *                 keyConfigured: boolean, keyFingerprint: string|null },
 *   rateLimit: { windowMs: number, max: number },
 *   login: { maxAttempts: number, windowMs: number, delayMs: number },
 *   message: { maxLength: number, forbiddenPatterns: Array },
 *   log: { level: string, levelRank: number, maxEntries: number, dir: string },
 *   headers: { response: object, allowed: string[], exposed: string[] },
 *   warnings: string[]
 * }}
 */
export function createSecurityConfig(env = process.env) {
  const warnings = [];

  const encryptionEnabled = parseBoolean(
    readEnv(env, 'MESSAGE_ENCRYPTION_ENABLED'),
    'MESSAGE_ENCRYPTION_ENABLED',
    DEFAULT_SECURITY_SETTINGS.encryptionEnabled
  );
  const fallbackToPlain = parseBoolean(
    readEnv(env, 'SECURITY_ENCRYPTION_FALLBACK'),
    'SECURITY_ENCRYPTION_FALLBACK',
    DEFAULT_SECURITY_SETTINGS.encryptionFallback
  );

  const rawKey = readEnv(env, 'MESSAGE_ENCRYPTION_KEY');
  if (rawKey !== '' && rawKey.length < 16) {
    throw new SecurityConfigError(
      'MESSAGE_ENCRYPTION_KEY must be at least 16 characters long'
    );
  }
  const key = deriveEncryptionKey(rawKey);
  const keyConfigured = key !== null;

  if (encryptionEnabled && !keyConfigured) {
    warnings.push(
      fallbackToPlain
        ? 'MESSAGE_ENCRYPTION_KEY 가 없어 메시지를 평문으로 저장합니다.'
        : 'MESSAGE_ENCRYPTION_KEY 가 없어 암호화 대상 요청을 거부합니다.'
    );
  }

  const rateLimitWindowMs = parseInteger(
    readEnv(env, 'SECURITY_RATE_LIMIT_WINDOW_MS'),
    'SECURITY_RATE_LIMIT_WINDOW_MS',
    { fallback: DEFAULT_SECURITY_SETTINGS.rateLimitWindowMs, min: 1000, max: 3600000 }
  );
  const rateLimitMax = parseInteger(
    readEnv(env, 'SECURITY_RATE_LIMIT_MAX'),
    'SECURITY_RATE_LIMIT_MAX',
    { fallback: DEFAULT_SECURITY_SETTINGS.rateLimitMax, min: 1, max: 100000 }
  );

  const loginMaxAttempts = parseInteger(
    readEnv(env, 'SECURITY_LOGIN_MAX_ATTEMPTS'),
    'SECURITY_LOGIN_MAX_ATTEMPTS',
    { fallback: DEFAULT_SECURITY_SETTINGS.loginMaxAttempts, min: 1, max: 1000 }
  );
  const loginWindowMs = parseInteger(
    readEnv(env, 'SECURITY_LOGIN_WINDOW_MS'),
    'SECURITY_LOGIN_WINDOW_MS',
    { fallback: DEFAULT_SECURITY_SETTINGS.loginWindowMs, min: 1000, max: 86400000 }
  );
  const loginDelayMs = parseInteger(
    readEnv(env, 'SECURITY_LOGIN_DELAY_MS'),
    'SECURITY_LOGIN_DELAY_MS',
    { fallback: DEFAULT_SECURITY_SETTINGS.loginDelayMs, min: 0, max: 60000 }
  );

  const messageMaxLength = parseInteger(
    readEnv(env, 'SECURITY_MESSAGE_MAX_LENGTH'),
    'SECURITY_MESSAGE_MAX_LENGTH',
    { fallback: DEFAULT_SECURITY_SETTINGS.messageMaxLength, min: 1, max: 100000 }
  );

  const logLevelText = readEnv(env, 'SECURITY_LOG_LEVEL').toLowerCase();
  const logLevel = logLevelText === '' ? DEFAULT_SECURITY_SETTINGS.logLevel : logLevelText;
  if (!LOG_LEVELS.includes(logLevel)) {
    throw new SecurityConfigError(
      `SECURITY_LOG_LEVEL must be one of ${LOG_LEVELS.join(', ')}`
    );
  }
  const logMaxEntries = parseInteger(
    readEnv(env, 'SECURITY_LOG_MAX_ENTRIES'),
    'SECURITY_LOG_MAX_ENTRIES',
    { fallback: DEFAULT_SECURITY_SETTINGS.logMaxEntries, min: 10, max: 100000 }
  );
  const logDirText = readEnv(env, 'SECURITY_LOG_DIR');
  const logDir = logDirText === '' ? DEFAULT_SECURITY_SETTINGS.logDir : logDirText;

  return {
    encryption: {
      enabled: encryptionEnabled,
      fallbackToPlain,
      algorithm: ENCRYPTION_ALGORITHM,
      keyLength: ENCRYPTION_KEY_LENGTH,
      prefix: ENCRYPTION_PREFIX,
      key,
      keyConfigured,
      keyFingerprint: fingerprintEncryptionKey(key),
    },
    rateLimit: {
      windowMs: rateLimitWindowMs,
      max: rateLimitMax,
    },
    login: {
      maxAttempts: loginMaxAttempts,
      windowMs: loginWindowMs,
      delayMs: loginDelayMs,
    },
    message: {
      maxLength: messageMaxLength,
      forbiddenPatterns: FORBIDDEN_MESSAGE_PATTERNS,
    },
    log: {
      level: logLevel,
      levelRank: LOG_LEVEL_RANK[logLevel],
      maxEntries: logMaxEntries,
      dir: logDir,
    },
    headers: {
      response: { ...SECURITY_RESPONSE_HEADERS },
      allowed: [...ALLOWED_REQUEST_HEADERS],
      exposed: [...EXPOSED_RESPONSE_HEADERS],
    },
    warnings,
  };
}

/* -------------------------------------------------------------------------- */
/* 정책 스냅샷                                                                   */
/* -------------------------------------------------------------------------- */

/**
 * GET /security/policy 응답용 공개 정책 스냅샷.
 * 키 값·지문 대신 활성 여부만 노출하고, 마스킹 규칙은 필드명 목록으로만 노출합니다.
 */
export function toPublicSecurityPolicy(config) {
  return {
    encryption: {
      enabled: config.encryption.enabled,
      configured: config.encryption.keyConfigured,
      algorithm: config.encryption.algorithm,
      storagePrefix: config.encryption.prefix,
      fallbackToPlain: config.encryption.fallbackToPlain,
    },
    rateLimit: { ...config.rateLimit },
    login: { ...config.login },
    message: {
      maxLength: config.message.maxLength,
      forbiddenPatterns: config.message.forbiddenPatterns.map((rule) => ({
        id: rule.id,
        reason: rule.reason,
      })),
    },
    log: {
      level: config.log.level,
      maxEntries: config.log.maxEntries,
    },
    headers: {
      response: { ...config.headers.response },
      allowed: [...config.headers.allowed],
      exposed: [...config.headers.exposed],
    },
    maskedFields: [...SENSITIVE_FIELD_NAMES],
  };
}

export default createSecurityConfig;

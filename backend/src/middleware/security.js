/**
 * 보안 정책 미들웨어 모음
 *
 * 책임
 * - 모든 응답에 붙이는 보안 헤더 설정
 * - 요청 단위 활동 로깅(메서드·경로·상태 코드·소요 시간·마스킹된 본문/헤더)
 * - 로그인 엔드포인트 전용 시도 제한(실패 횟수 기반 지연 + 한도 초과 거부)
 * - API 요청 속도 제한(윈도우 카운터)
 * - 메시지 길이·금지 패턴 검사
 *
 * "거부 여부·속도 제한·지연 시간" 같은 판단 로직은 이 모듈이 소유합니다.
 * - "설정과 규칙"(환경변수 파싱, 마스킹, 정책 상수): ../config/security.js
 * - "로그 적재·활동 집계": ../services/auditLog.js
 * - 라우팅·오류 응답 형식: ../../index.js
 *
 * 이 모듈이 쓰는 감사 로그 계약 (./auditLog.js 가 소유)
 * - `createAuditLog(config, options)` → `record(event)` 를 제공하는 객체
 * - `AUDIT_EVENTS` → 이벤트 유형 상수
 * - 감사 로그가 없거나 `record` 가 없으면 로그만 생략하고 판단은 그대로 수행합니다.
 *
 * 거부 오류는 index.js 의 `AppError` 와 같은 형태(status / message / code)로
 * `SecurityError` 를 내보내며, 상태 코드는 400 / 403 / 429 를 씁니다.
 */
import {
  createSecurityConfig,
  maskHeaders,
  maskSensitive,
} from '../config/security.js';
import {
  AUDIT_EVENTS,
  createAuditLog,
} from '../services/auditLog.js';

/* -------------------------------------------------------------------------- */
/* 상수                                                                        */
/* -------------------------------------------------------------------------- */

/** 보안 거부에 쓰는 HTTP 상태 코드 */
export const SECURITY_STATUS = {
  BAD_REQUEST: 400,
  FORBIDDEN: 403,
  TOO_MANY_REQUESTS: 429,
};

/** 거부 오류 코드 */
export const SECURITY_CODES = {
  LOGIN_ATTEMPTS_EXCEEDED: 'LOGIN_ATTEMPTS_EXCEEDED',
  RATE_LIMIT_EXCEEDED: 'RATE_LIMIT_EXCEEDED',
  MESSAGE_TOO_LONG: 'MESSAGE_TOO_LONG',
  MESSAGE_FORBIDDEN_CONTENT: 'MESSAGE_FORBIDDEN_CONTENT',
  MESSAGE_REQUIRED: 'MESSAGE_REQUIRED',
};

/** 속도 제한 헤더 이름 */
export const RATE_LIMIT_HEADERS = {
  limit: 'X-RateLimit-Limit',
  remaining: 'X-RateLimit-Remaining',
  reset: 'X-RateLimit-Reset',
  retryAfter: 'Retry-After',
};

/** 로그인 시도 지연 상한 배수 (delayMs * maxAttempts 를 넘지 않게) */
export const LOGIN_DELAY_MAX_MULTIPLIER = 3;

/** 기본 대기 함수. 테스트에서는 `sleep` 옵션으로 교체합니다. */
const defaultSleep = (ms) =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

const defaultNow = () => Date.now();

/* -------------------------------------------------------------------------- */
/* 오류                                                                        */
/* -------------------------------------------------------------------------- */

/**
 * 보안 정책 위반 오류.
 * index.js 의 `AppError` 와 동일하게 `status` / `message` / `code` 를 가지며,
 * 클라이언트가 판단에 쓸 수 있는 부가 정보(`details`)를 함께 담습니다.
 */
export class SecurityError extends Error {
  constructor(status, message, code = 'SECURITY_REJECTED', details = undefined) {
    super(message);
    this.name = 'SecurityError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/** 오류를 index.js 오류 응답 형식으로 변환합니다. */
export function toSecurityErrorResponse(error) {
  const status =
    typeof error.status === 'number' && error.status >= 400 ? error.status : 400;
  const body = { message: error.message };
  if (error.details && typeof error.details === 'object') {
    body.details = maskSensitive(error.details);
  }
  return { status, body };
}

/* -------------------------------------------------------------------------- */
/* 내부 유틸                                                                   */
/* -------------------------------------------------------------------------- */

function resolveOptions(options) {
  const config = (options && options.config) || createSecurityConfig(process.env);
  const auditLog = options && Object.prototype.hasOwnProperty.call(options, 'auditLog')
    ? options.auditLog
    : createAuditLog(config);
  const now = (options && typeof options.now === 'function' && options.now) || defaultNow;
  const sleep =
    (options && typeof options.sleep === 'function' && options.sleep) || defaultSleep;
  return { config, auditLog, now, sleep };
}

function recordEvent(auditLog, event) {
  if (auditLog && typeof auditLog.record === 'function') {
    auditLog.record(event);
  }
}

function resolveUserId(req) {
  if (!req) {
    return null;
  }
  const fromAuth = req.user && req.user.id;
  if (fromAuth !== undefined && fromAuth !== null) {
    const parsed = Number(fromAuth);
    return Number.isFinite(parsed) ? parsed : String(fromAuth);
  }
  const fromBody = req.body && req.body.userId;
  if (fromBody !== undefined && fromBody !== null) {
    const parsed = Number(fromBody);
    return Number.isFinite(parsed) ? parsed : String(fromBody);
  }
  return null;
}

/**
 * 제한 대상 식별자.
 * 로그인한 사용자는 사용자 기준, 아니면 원본 소스 주소 기준으로 잡습니다.
 * (`X-Forwarded-For` 는 위조가 쉬우므로 신뢰하지 않습니다.)
 */
export function resolveClientKey(req) {
  const userId = resolveUserId(req);
  if (userId !== null) {
    return `user:${userId}`;
  }
  const ip =
    (req && typeof req.ip === 'string' && req.ip !== '' && req.ip) ||
    (req && req.socket && typeof req.socket.remoteAddress === 'string' && req.socket.remoteAddress) ||
    '';
  return ip === '' ? 'unknown' : `ip:${ip}`;
}

/** 요청에서 로그에 남길 수 있는 최소 정보만 마스킹해 추출합니다. */
export function buildRequestDescriptor(req) {
  if (!req) {
    return { method: null, path: null, userId: null, ip: null, headers: {}, body: null };
  }
  const ip =
    (typeof req.ip === 'string' && req.ip !== '' && req.ip) ||
    (req.socket && typeof req.socket.remoteAddress === 'string' && req.socket.remoteAddress) ||
    null;
  return {
    method: typeof req.method === 'string' ? req.method.toUpperCase() : null,
    path: typeof req.originalUrl === 'string' ? req.originalUrl : req.url || null,
    userId: resolveUserId(req),
    ip,
    headers: maskHeaders(req.headers),
    body: maskSensitive(req.body),
  };
}

/** 상태 코드에 맞는 로그 레벨을 고릅니다. */
export function levelForStatus(status) {
  const code = Number(status) || 0;
  if (code >= 500) {
    return 'error';
  }
  if (code >= 400) {
    return 'warn';
  }
  return 'info';
}

/** 오류 객체를 감사 로그 이벤트로 변환합니다. 본문·헤더는 마스킹된 상태로 남습니다. */
export function buildErrorAuditEvent(error, req) {
  const status = typeof error && typeof error.status === 'number' ? error.status : 500;
  return {
    type: AUDIT_EVENTS.HTTP_REQUEST,
    level: levelForStatus(status),
    message: error && error.message ? String(error.message) : 'Unhandled error',
    userId: resolveUserId(req),
    data: {
      ...(buildRequestDescriptor(req)),
      status,
      code: error && error.code ? error.code : undefined,
    },
  };
}

function setHeaderIfAbsent(res, name, value) {
  if (typeof res.getHeader !== 'function') {
    return;
  }
  if (res.getHeader(name) === undefined || res.getHeader(name) === null) {
    res.setHeader(name, value);
  }
}

/* -------------------------------------------------------------------------- */
/* 보안 응답 헤더                                                              */
/* -------------------------------------------------------------------------- */

/** 모든 응답에 보안 헤더를 붙입니다. */
export function createSecurityHeadersMiddleware(options = {}) {
  const { config } = resolveOptions(options);
  const exposed = config.headers.exposed.join(', ');

  return function securityHeaders(req, res, next) {
    for (const [name, value] of Object.entries(config.headers.response)) {
      setHeaderIfAbsent(res, name, value);
    }
    if (exposed !== '') {
      setHeaderIfAbsent(res, 'Access-Control-Expose-Headers', exposed);
    }
    next();
  };
}

/* -------------------------------------------------------------------------- */
/* 요청 단위 활동 로깅                                                         */
/* -------------------------------------------------------------------------- */

/** 응답이 끝난 시점에 HTTP_REQUEST 이벤트를 남깁니다. */
export function createRequestLoggerMiddleware(options = {}) {
  const { config, auditLog, now } = resolveOptions(options);

  return function requestLogger(req, res, next) {
    const startedAt = now();
    const descriptor = buildRequestDescriptor(req);

    if (typeof res.once !== 'function') {
      next();
      return;
    }

    res.once('finish', () => {
      recordEvent(auditLog, {
        type: AUDIT_EVENTS.HTTP_REQUEST,
        level: levelForStatus(res.statusCode),
        message: `${descriptor.method || 'UNKNOWN'} ${descriptor.path || '/'}`,
        userId: descriptor.userId,
        data: {
          ...descriptor,
          status: res.statusCode,
          durationMs: Math.max(0, now() - startedAt),
        },
      });
    });

    next();
  };
}

/* -------------------------------------------------------------------------- */
/* API 요청 속도 제한 (윈도우 카운터)                                           */
/* -------------------------------------------------------------------------- */

/**
 * 키별 고정 윈도우 카운터.
 * - `inspect(key)` 는 카운터를 올리지 않고 현재 상태만 반환합니다.
 * - `consume(key)` 는 요청 1건을 차감하고 한도 초과 여부를 반환합니다.
 */
export function createRateLimitGuard(options = {}) {
  const { config, auditLog, now } = resolveOptions(options);
  const buckets = new Map();

  function entryFor(key, at) {
    const windowMs = config.rateLimit.windowMs;
    let entry = buckets.get(key);
    if (!entry || at >= entry.resetAt) {
      entry = { count: 0, resetAt: at + windowMs };
      buckets.set(key, entry);
    }
    return entry;
  }

  function inspect(key, at = now()) {
    const entry = entryFor(key, at);
    return {
      key,
      count: entry.count,
      limit: config.rateLimit.max,
      remaining: Math.max(0, config.rateLimit.max - entry.count),
      resetAt: entry.resetAt,
      retryAfterMs: Math.max(0, entry.resetAt - at),
    };
  }

  function consume(key, at = now()) {
    const entry = entryFor(key, at);
    entry.count += 1;
    const state = {
      key,
      count: entry.count,
      limit: config.rateLimit.max,
      remaining: Math.max(0, config.rateLimit.max - entry.count),
      resetAt: entry.resetAt,
      retryAfterMs: Math.max(0, entry.resetAt - at),
    };
    state.allowed = state.count <= state.limit;
    return state;
  }

  function reset(key) {
    if (key === undefined) {
      buckets.clear();
      return;
    }
    buckets.delete(key);
  }

  function snapshot() {
    return Array.from(buckets.entries()).map(([bucketKey, entry]) => ({
      key: bucketKey,
      count: entry.count,
      limit: config.rateLimit.max,
      resetAt: entry.resetAt,
    }));
  }

  /** 속도 제한 미들웨어. 초과하면 429 로 거부하고 RATE_LIMITED 이벤트를 남깁니다. */
  function middleware(req, res, next) {
    const key = resolveClientKey(req);
    const state = consume(key);

    if (typeof res.setHeader === 'function') {
      res.setHeader(RATE_LIMIT_HEADERS.limit, String(state.limit));
      res.setHeader(RATE_LIMIT_HEADERS.remaining, String(state.remaining));
      res.setHeader(RATE_LIMIT_HEADERS.reset, String(state.resetAt));
    }

    if (!state.allowed) {
      recordEvent(auditLog, {
        type: AUDIT_EVENTS.RATE_LIMITED,
        level: 'warn',
        message: `요청 한도 초과: ${key}`,
        userId: resolveUserId(req),
        data: {
          key,
          count: state.count,
          limit: state.limit,
          windowMs: config.rateLimit.windowMs,
          retryAfterMs: state.retryAfterMs,
          path: req.originalUrl || req.url,
        },
      });
      if (typeof res.setHeader === 'function') {
        res.setHeader(
          RATE_LIMIT_HEADERS.retryAfter,
          String(Math.ceil(state.retryAfterMs / 1000))
        );
      }
      next(
        new SecurityError(
          SECURITY_STATUS.TOO_MANY_REQUESTS,
          'Too many requests',
          SECURITY_CODES.RATE_LIMIT_EXCEEDED,
          { retryAfterMs: state.retryAfterMs, limit: state.limit }
        )
      );
      return;
    }

    next();
  }

  return { middleware, inspect, consume, reset, snapshot };
}

/* -------------------------------------------------------------------------- */
/* 로그인 시도 제한                                                            */
/* -------------------------------------------------------------------------- */

/**
 * 실패 횟수 기반 로그인 제한.
 * - 시도 횟수가 늘수록 지연 시간이 길어집니다(상한: delayMs * maxAttempts).
 * - 한도 초과 시 윈도우가 끝날 때까지 거부합니다.
 */
export function createLoginAttemptGuard(options = {}) {
  const { config, auditLog, now, sleep } = resolveOptions(options);
  const attempts = new Map();

  function entryFor(key, at) {
    const windowMs = config.login.windowMs;
    let entry = attempts.get(key);
    if (!entry || at - entry.startedAt >= windowMs) {
      entry = { failures: 0, startedAt: at, blockedUntil: 0 };
      attempts.set(key, entry);
    }
    return entry;
  }

  function inspect(key, at = now()) {
    const entry = attempts.get(key);
    if (!entry) {
      return {
        key,
        failures: 0,
        blocked: false,
        attemptsLeft: config.login.maxAttempts,
        delayMs: 0,
        retryAfterMs: 0,
      };
    }
    if (at - entry.startedAt >= config.login.windowMs) {
      attempts.delete(key);
      return {
        key,
        failures: 0,
        blocked: false,
        attemptsLeft: config.login.maxAttempts,
        delayMs: 0,
        retryAfterMs: 0,
      };
    }
    const blocked = entry.blockedUntil > at;
    const delayFactor = Math.min(
      entry.failures,
      config.login.maxAttempts * LOGIN_DELAY_MAX_MULTIPLIER
    );
    return {
      key,
      failures: entry.failures,
      blocked,
      attemptsLeft: Math.max(0, config.login.maxAttempts - entry.failures),
      delayMs: blocked ? 0 : config.login.delayMs * delayFactor,
      retryAfterMs: blocked ? Math.max(0, entry.blockedUntil - at) : 0,
    };
  }

  function registerFailure(key, at = now()) {
    const entry = entryFor(key, at);
    entry.failures += 1;
    if (entry.failures >= config.login.maxAttempts) {
      entry.blockedUntil = at + config.login.windowMs;
    }
    return {
      ...inspect(key, at),
      blocked: entry.blockedUntil > at,
      retryAfterMs: entry.blockedUntil > at ? entry.blockedUntil - at : 0,
    };
  }

  function registerSuccess(key) {
    attempts.delete(key);
  }

  function reset(key) {
    if (key === undefined) {
      attempts.clear();
      return;
    }
    attempts.delete(key);
  }

  function snapshot() {
    return Array.from(attempts.entries()).map(([key, entry]) => ({
      key,
      failures: entry.failures,
      startedAt: entry.startedAt,
      blockedUntil: entry.blockedUntil,
    }));
  }

  /** 로그인 라우터 앞에 붙이는 미들웨어. 한도 초과 거부, 그 외에는 지연 후 통과시킵니다. */
  async function middleware(req, res, next) {
    const key = resolveClientKey(req);
    const state = inspect(key);

    if (state.blocked) {
      recordEvent(auditLog, {
        type: AUDIT_EVENTS.RATE_LIMITED,
        level: 'warn',
        message: `로그인 시도 한도 초과: ${key}`,
        userId: resolveUserId(req),
        data: {
          key,
          failures: state.failures,
          maxAttempts: config.login.maxAttempts,
          windowMs: config.login.windowMs,
          retryAfterMs: state.retryAfterMs,
          path: req.originalUrl || req.url,
        },
      });
      if (typeof res.setHeader === 'function') {
        res.setHeader(
          RATE_LIMIT_HEADERS.retryAfter,
          String(Math.ceil(state.retryAfterMs / 1000))
        );
      }
      next(
        new SecurityError(
          SECURITY_STATUS.TOO_MANY_REQUESTS,
          'Too many login attempts',
          SECURITY_CODES.LOGIN_ATTEMPTS_EXCEEDED,
          { retryAfterMs: state.retryAfterMs, maxAttempts: config.login.maxAttempts }
        )
      );
      return;
    }

    if (state.delayMs > 0) {
      await sleep(state.delayMs);
    }
    next();
  }

  return { middleware, inspect, registerFailure, registerSuccess, reset, snapshot };
}

/* -------------------------------------------------------------------------- */
/* 메시지 내용 검사                                                            */
/* -------------------------------------------------------------------------- */

/**
 * 메시지 내용 검사(판단 로직).
 * - 공백만 있는 내용은 "필요 없음"으로 보고 통과시킵니다(첨부 전용 메시지 허용).
 * - 길이는 `SECURITY_MESSAGE_MAX_LENGTH`, 금지 패턴은 정책 상수를 씁니다.
 */
export function inspectMessageContent(content, config) {
  const policy = config || createSecurityConfig(process.env);
  const text = typeof content === 'string' ? content : '';
  const trimmed = text.trim();

  if (trimmed === '') {
    return { ok: true, empty: true, length: 0, reason: null, ruleId: null };
  }
  if (trimmed.length > policy.message.maxLength) {
    return {
      ok: false,
      empty: false,
      length: trimmed.length,
      reason: `Message content must be ${policy.message.maxLength} characters or fewer`,
      ruleId: 'message-length',
    };
  }
  for (const rule of policy.message.forbiddenPatterns) {
    if (rule.pattern.test(trimmed)) {
      return {
        ok: false,
        empty: false,
        length: trimmed.length,
        reason: `Message content is not allowed: ${rule.reason}`,
        ruleId: rule.id,
      };
    }
  }
  return { ok: true, empty: false, length: trimmed.length, reason: null, ruleId: null };
}

/** 본문에 금지된 패턴이 있는지 판별합니다. */
export function findForbiddenPattern(content, config) {
  const result = inspectMessageContent(content, config);
  if (result.ok || result.ruleId === 'message-length') {
    return null;
  }
  const policy = config || createSecurityConfig(process.env);
  return (
    policy.message.forbiddenPatterns.find((rule) => rule.id === result.ruleId) || null
  );
}

/** 메시지 전송 라우터 앞에 붙이는 내용 검사 미들웨어. */
export function createMessageValidatorMiddleware(options = {}) {
  const { config, auditLog } = resolveOptions(options);

  return function messageValidator(req, res, next) {
    const content = req.body ? req.body.content : '';
    const result = inspectMessageContent(content, config);

    if (result.ok) {
      next();
      return;
    }

    const isLengthViolation = result.ruleId === 'message-length';
    recordEvent(auditLog, {
      type: isLengthViolation ? AUDIT_EVENTS.MESSAGE_REJECTED : AUDIT_EVENTS.MESSAGE_REJECTED,
      level: 'warn',
      message: `메시지 내용 거부: ${result.ruleId}`,
      userId: resolveUserId(req),
      data: {
        ruleId: result.ruleId,
        length: result.length,
        maxLength: config.message.maxLength,
        reason: result.reason,
        path: req.originalUrl || req.url,
      },
    });

    next(
      new SecurityError(
        isLengthViolation ? SECURITY_STATUS.BAD_REQUEST : SECURITY_STATUS.FORBIDDEN,
        result.reason,
        isLengthViolation
          ? SECURITY_CODES.MESSAGE_TOO_LONG
          : SECURITY_CODES.MESSAGE_FORBIDDEN_CONTENT,
        { ruleId: result.ruleId, maxLength: config.message.maxLength }
      )
    );
  };
}

/* -------------------------------------------------------------------------- */
/* 묶음 생성                                                                   */
/* -------------------------------------------------------------------------- */

/**
 * 보안 미들웨어 일괄 생성.
 * index.js 는 이 함수로 자기 설정·감사 로그를 주입해 사용합니다.
 */
export function createSecurityMiddleware(options = {}) {
  const { config, auditLog } = resolveOptions(options);

  const headers = createSecurityHeadersMiddleware({ config, auditLog });
  const requestLogger = createRequestLoggerMiddleware({ config, auditLog });
  const rateLimit = createRateLimitGuard({ config, auditLog });
  const loginAttempts = createLoginAttemptGuard({ config, auditLog });
  const messageValidator = createMessageValidatorMiddleware({ config, auditLog });

  return {
    config,
    auditLog,
    headers,
    requestLogger,
    rateLimit,
    loginAttempts,
    messageValidator,
    /** 라우터 등록용 단축 별칭 */
    rateLimitMiddleware: rateLimit.middleware,
    loginThrottleMiddleware: loginAttempts.middleware,
    resetAll() {
      rateLimit.reset();
      loginAttempts.reset();
    },
  };
}

let defaultSecurity = null;

/** 기본 설정(process.env)으로 만든 미들웨어 묶음. 필요할 때까지 만들지 않습니다. */
export function getDefaultSecurityMiddleware() {
  if (defaultSecurity === null) {
    defaultSecurity = createSecurityMiddleware();
  }
  return defaultSecurity;
}

export default createSecurityMiddleware;

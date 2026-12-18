/**
 * 감사 로그 기록·사용자 활동 모니터링 서비스
 *
 * 책임
 * - SECURITY_LOG_LEVEL / SECURITY_LOG_MAX_ENTRIES 에 따라 메모리 순환 버퍼에 감사 이벤트를 적재
 * - 레벨별 필터(설정 레벨보다 상세한 이벤트는 적재하지 않음)와 순환 한계 관리
 * - 레벨·유형·사용자·소스·검색어·시각 조건 조회와 최근 N건 조회
 * - 사용자별 활동 요약(요청 수, 로그인 성공/실패, 메시지 전송 수, 거부 수, 최근 활동 시각) 집계
 * - 이벤트 본문에 섞인 비밀번호·토큰을 마스킹한 뒤 기록 (`maskSensitive`)
 *
 * 판단 로직은 이 모듈이 소유합니다.
 * - "설정과 규칙"(환경변수 파싱·마스킹·정책 상수): ../config/security.js
 * - "암복호화 정책": ./crypto.js
 * - "거부 여부·속도 제한": ../middleware/security.js
 * 이 모듈은 요청을 거부하지 않고, 기록 대상이 아니면 조용히 적재만 건너뜁니다.
 *
 * SECURITY_LOG_DIR 은 파일 저장 기능의 위치 설정으로 남겨 두었습니다.
 * 기본 동작은 메모리 순환 버퍼만 사용하며, 옵션으로 켜야 파일에도 남깁니다.
 */
import fs from 'node:fs';
import path from 'node:path';

import {
  LOG_LEVELS,
  LOG_LEVEL_RANK,
  MASK_PLACEHOLDER,
  createSecurityConfig,
  maskSensitive,
  maskString,
} from '../config/security.js';

/* -------------------------------------------------------------------------- */
/* 이벤트 유형 상수                                                            */
/* -------------------------------------------------------------------------- */

/** 감사 이벤트 유형. 로그 조회·활동 집계는 이 문자열을 기준으로 동작합니다. */
export const AUDIT_EVENT_TYPES = Object.freeze({
  HTTP_REQUEST: 'HTTP_REQUEST',
  AUTH_REGISTERED: 'AUTH_REGISTERED',
  AUTH_LOGIN_SUCCESS: 'AUTH_LOGIN_SUCCESS',
  AUTH_LOGIN_FAILED: 'AUTH_LOGIN_FAILED',
  AUTH_TOKEN_MISSING: 'AUTH_TOKEN_MISSING',
  AUTH_TOKEN_REJECTED: 'AUTH_TOKEN_REJECTED',
  RATE_LIMITED: 'RATE_LIMITED',
  LOGIN_ATTEMPT_LIMITED: 'LOGIN_ATTEMPT_LIMITED',
  PERMISSION_DENIED: 'PERMISSION_DENIED',
  MESSAGE_REJECTED: 'MESSAGE_REJECTED',
  MESSAGE_SENT: 'MESSAGE_SENT',
  MESSAGE_ENCRYPTED: 'MESSAGE_ENCRYPTED',
  MESSAGE_DECRYPT_FAILED: 'MESSAGE_DECRYPT_FAILED',
  ROOM_CREATED: 'ROOM_CREATED',
  ROOM_DELETED: 'ROOM_DELETED',
  ATTACHMENT_REJECTED: 'ATTACHMENT_REJECTED',
  SECURITY_CONFIG_ERROR: 'SECURITY_CONFIG_ERROR',
  ERROR_HANDLED: 'ERROR_HANDLED',
});

/** 이벤트가 남긴 주체(요청 경로) */
export const AUDIT_SOURCES = Object.freeze({
  HTTP: 'http',
  WEBSOCKET: 'websocket',
  SYSTEM: 'system',
});

const EVENT_TYPE_VALUES = Object.freeze(Object.values(AUDIT_EVENT_TYPES));
const SOURCE_VALUES = Object.freeze(Object.values(AUDIT_SOURCES));

/** 유형별 기본 로그 레벨. 호출부가 레벨을 생략하면 이 값을 씁니다. */
export const TYPE_DEFAULT_LEVEL = Object.freeze({
  [AUDIT_EVENT_TYPES.HTTP_REQUEST]: 'debug',
  [AUDIT_EVENT_TYPES.AUTH_REGISTERED]: 'info',
  [AUDIT_EVENT_TYPES.AUTH_LOGIN_SUCCESS]: 'info',
  [AUDIT_EVENT_TYPES.AUTH_LOGIN_FAILED]: 'warn',
  [AUDIT_EVENT_TYPES.AUTH_TOKEN_MISSING]: 'warn',
  [AUDIT_EVENT_TYPES.AUTH_TOKEN_REJECTED]: 'warn',
  [AUDIT_EVENT_TYPES.RATE_LIMITED]: 'warn',
  [AUDIT_EVENT_TYPES.LOGIN_ATTEMPT_LIMITED]: 'warn',
  [AUDIT_EVENT_TYPES.PERMISSION_DENIED]: 'warn',
  [AUDIT_EVENT_TYPES.MESSAGE_REJECTED]: 'warn',
  [AUDIT_EVENT_TYPES.MESSAGE_SENT]: 'info',
  [AUDIT_EVENT_TYPES.MESSAGE_ENCRYPTED]: 'debug',
  [AUDIT_EVENT_TYPES.MESSAGE_DECRYPT_FAILED]: 'warn',
  [AUDIT_EVENT_TYPES.ROOM_CREATED]: 'info',
  [AUDIT_EVENT_TYPES.ROOM_DELETED]: 'warn',
  [AUDIT_EVENT_TYPES.ATTACHMENT_REJECTED]: 'warn',
  [AUDIT_EVENT_TYPES.SECURITY_CONFIG_ERROR]: 'error',
  [AUDIT_EVENT_TYPES.ERROR_HANDLED]: 'error',
});

/** 활동 요약에서 "거부"로 세는 유형 */
export const REJECTED_EVENT_TYPES = Object.freeze([
  AUDIT_EVENT_TYPES.AUTH_TOKEN_MISSING,
  AUDIT_EVENT_TYPES.AUTH_TOKEN_REJECTED,
  AUDIT_EVENT_TYPES.RATE_LIMITED,
  AUDIT_EVENT_TYPES.LOGIN_ATTEMPT_LIMITED,
  AUDIT_EVENT_TYPES.PERMISSION_DENIED,
  AUDIT_EVENT_TYPES.MESSAGE_REJECTED,
  AUDIT_EVENT_TYPES.ATTACHMENT_REJECTED,
]);

/** 활동 요약에서 "요청"으로 세는 유형 */
export const REQUEST_EVENT_TYPES = Object.freeze([AUDIT_EVENT_TYPES.HTTP_REQUEST]);

/** 조회 기본/상한 건수 */
export const DEFAULT_QUERY_LIMIT = 50;
export const MAX_QUERY_LIMIT = 500;
/** 요약 집계에 사용할 기본 조회 폭(순환 버퍼 한도 이내) */
export const DEFAULT_SUMMARY_SCAN = 1000;

/* -------------------------------------------------------------------------- */
/* 정규화 유틸                                                                 */
/* -------------------------------------------------------------------------- */

function normalizeLevel(level) {
  const text = typeof level === 'string' ? level.trim().toLowerCase() : '';
  return LOG_LEVELS.includes(text) ? text : 'info';
}

function normalizeType(type) {
  const text = typeof type === 'string' ? type.trim().toUpperCase() : '';
  return EVENT_TYPE_VALUES.includes(text) ? text : 'HTTP_REQUEST';
}

function normalizeSource(source) {
  const text = typeof source === 'string' ? source.trim().toLowerCase() : '';
  return SOURCE_VALUES.includes(text) ? text : AUDIT_SOURCES.SYSTEM;
}

function normalizeUserId(value) {
  if (value === null || value === undefined || value === '') {
    return null;
  }
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function normalizeText(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return maskString(value.trim());
}

function normalizeLimit(value, fallback = DEFAULT_QUERY_LIMIT) {
  if (value === null || value === undefined || value === '') {
    return fallback;
  }
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return Math.min(Math.floor(parsed), MAX_QUERY_LIMIT);
}

function normalizeTimestamp(value) {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  if (typeof value === 'string' || typeof value === 'number') {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }
  return null;
}

function emptyCounters() {
  return {
    requestCount: 0,
    loginSuccessCount: 0,
    loginFailedCount: 0,
    messageSentCount: 0,
    rejectedCount: 0,
    eventCount: 0,
  };
}

function countInto(counters, type) {
  if (REQUEST_EVENT_TYPES.includes(type)) {
    counters.requestCount += 1;
  } else if (type === AUDIT_EVENT_TYPES.AUTH_LOGIN_SUCCESS) {
    counters.loginSuccessCount += 1;
  } else if (type === AUDIT_EVENT_TYPES.AUTH_LOGIN_FAILED) {
    counters.loginFailedCount += 1;
  } else if (type === AUDIT_EVENT_TYPES.MESSAGE_SENT) {
    counters.messageSentCount += 1;
  } else if (REJECTED_EVENT_TYPES.includes(type)) {
    counters.rejectedCount += 1;
  }
}

/* -------------------------------------------------------------------------- */
/* 파일 sink (선택 사항)                                                       */
/* -------------------------------------------------------------------------- */

/**
 * SECURITY_LOG_DIR 에 JSON Lines 형태로 남기는 sink 를 만듭니다.
 * 기본 동작에는 포함되지 않으며 `createAuditLog(config, { persist: true })` 일 때만 사용합니다.
 * 기록 실패는 감사 로그 자체를 깨뜨리지 않으므로 경고만 남기고 넘어갑니다.
 */
export function createFileSink(dir) {
  const target = typeof dir === 'string' && dir.trim() !== '' ? dir.trim() : './data/logs';

  return function write(entry) {
    try {
      fs.mkdirSync(path.resolve(target), { recursive: true });
      const line = `${JSON.stringify(entry)}\n`;
      fs.appendFileSync(path.join(path.resolve(target), 'audit.log'), line, 'utf8');
    } catch (error) {
      console.warn('[audit] 감사 로그 파일 기록 실패:', error.message);
    }
  };
}

/** 레벨이 warn 이상일 때 표준 오류 스트림에도 남기는 sink */
export function createConsoleSink() {
  return function write(entry) {
    if (LOG_LEVEL_RANK[entry.level] <= LOG_LEVEL_RANK.warn) {
      console.warn(`[audit] ${entry.level.toUpperCase()} ${entry.type}`, {
        userId: entry.userId,
        message: entry.message,
      });
    }
  };
}

/* -------------------------------------------------------------------------- */
/* 감사 로그                                                                   */
/* -------------------------------------------------------------------------- */

/**
 * 감사 로그 인스턴스를 만듭니다.
 * 테스트는 설정을 주입한 독립 인스턴스를 쓰면 실행 중인 서버 데이터와 간섭하지 않습니다.
 *
 * @param {object} config createSecurityConfig() 결과
 * @param {{ persist?: boolean, sink?: ((entry: object) => void)|null, console?: boolean }} [options]
 */
export function createAuditLog(config, options = {}) {
  if (!config || !config.log) {
    throw new Error('Security config with log settings is required for audit log');
  }

  const levelRank = LOG_LEVEL_RANK[normalizeLevel(config.log.level)];
  const maxEntries = Math.max(1, Number(config.log.maxEntries) || 500);

  const sinks = [];
  if (typeof options.sink === 'function') {
    sinks.push(options.sink);
  }
  if (options.console === true) {
    sinks.push(createConsoleSink());
  }
  if (options.persist === true) {
    sinks.push(createFileSink(config.log.dir));
  }

  const entries = [];
  const counters = {
    recorded: 0,
    droppedByLevel: 0,
    evicted: 0,
  };
  let sequence = 0;

  /** 순환 버퍼에 한 건을 넣고 한도를 넘긴 오래된 항목을 버립니다. */
  function push(entry) {
    entries.push(entry);
    while (entries.length > maxEntries) {
      entries.shift();
      counters.evicted += 1;
    }
  }

  /**
   * 감사 이벤트를 기록합니다.
   * 설정 레벨보다 상세한 이벤트는 적재하지 않고 건너뜁니다(건수는 stats 로 확인).
   *
   * @param {{
   *   type?: string, level?: string, userId?: number|string|null,
   *   message?: string, data?: object|null, source?: string, at?: string|Date
   * }} input
   * @returns {object|null} 적재된 항목, 건너뜀이면 null
   */
  function record(input = {}) {
    const type = normalizeType(input.type);
    const level = normalizeLevel(input.level ?? TYPE_DEFAULT_LEVEL[type]);

    if (LOG_LEVEL_RANK[level] > levelRank) {
      counters.droppedByLevel += 1;
      return null;
    }

    const atDate = normalizeTimestamp(input.at) || new Date();
    const entry = {
      id: (sequence += 1),
      at: atDate.toISOString(),
      level,
      type,
      message: normalizeText(input.message),
      userId: normalizeUserId(input.userId),
      source: normalizeSource(input.source),
      data: input.data === undefined ? null : maskSensitive(input.data),
    };

    push(entry);
    counters.recorded += 1;
    for (const sink of sinks) {
      sink(entry);
    }
    return entry;
  }

  /** 조회 조건을 만족하는 항목을 최신순으로 반환합니다. */
  function query(filter = {}) {
    const limit = normalizeLimit(filter.limit);
    const level = normalizeLevel(filter.level);
    const minRank = LOG_LEVEL_RANK[level];
    const types = Array.isArray(filter.types)
      ? filter.types.map((item) => normalizeType(item))
      : [];
    const userId = normalizeUserId(filter.userId);
    const source = normalizeSource(filter.source);
    const since = normalizeTimestamp(filter.since);
    const beforeId =
      filter.beforeId === null || filter.beforeId === undefined
        ? null
        : Number(filter.beforeId) || null;
    const search = typeof filter.search === 'string' ? filter.search.trim().toLowerCase() : '';

    const matched = [];
    for (let index = entries.length - 1; index >= 0; index -= 1) {
      const entry = entries[index];
      if (LOG_LEVEL_RANK[entry.level] > minRank) {
        continue;
      }
      if (types.length > 0 && !types.includes(entry.type)) {
        continue;
      }
      if (userId !== null && entry.userId !== userId) {
        continue;
      }
      if (filter.source !== undefined && entry.source !== source) {
        continue;
      }
      if (since !== null && new Date(entry.at) < since) {
        continue;
      }
      if (beforeId !== null && entry.id >= beforeId) {
        continue;
      }
      if (search !== '') {
        const haystack = `${entry.type} ${entry.message}`.toLowerCase();
        if (!haystack.includes(search)) {
          continue;
        }
      }
      matched.push(entry);
      if (matched.length >= limit) {
        break;
      }
    }
    return matched;
  }

  /** 최근 N건 조회 */
  function recent(limit = DEFAULT_QUERY_LIMIT) {
    return query({ limit });
  }

  /**
   * 사용자 활동 요약.
   * 순환 버퍼에 남아 있는 항목만 스캔하므로 "최근 활동" 관점의 집계입니다.
   */
  function summarize(userId, filter = {}) {
    const target = normalizeUserId(userId);
    const scan = normalizeLimit(filter.scan || DEFAULT_SUMMARY_SCAN, DEFAULT_SUMMARY_SCAN);
    const since = normalizeTimestamp(filter.since);

    const countersByUser = emptyCounters();
    const countsByType = {};
    const countsByLevel = {};
    let firstActivityAt = null;
    let lastActivityAt = null;

    const scanned = entries.slice(Math.max(0, entries.length - scan));
    for (const entry of scanned) {
      if (target !== null && entry.userId !== target) {
        continue;
      }
      if (since !== null && new Date(entry.at) < since) {
        continue;
      }

      countersByUser.eventCount += 1;
      countInto(countersByUser, entry.type);
      countsByType[entry.type] = (countsByType[entry.type] || 0) + 1;
      countsByLevel[entry.level] = (countsByLevel[entry.level] || 0) + 1;
      if (firstActivityAt === null || entry.at < firstActivityAt) {
        firstActivityAt = entry.at;
      }
      if (lastActivityAt === null || entry.at > lastActivityAt) {
        lastActivityAt = entry.at;
      }
    }

    return {
      userId: target,
      ...countersByUser,
      countsByType,
      countsByLevel,
      firstActivityAt,
      lastActivityAt,
    };
  }

  /** 활동이 많은 사용자 순 요약 목록 (모니터링 대시보드용) */
  function summarizeAll(filter = {}) {
    const scan = normalizeLimit(filter.scan || DEFAULT_SUMMARY_SCAN, DEFAULT_SUMMARY_SCAN);
    const since = normalizeTimestamp(filter.since);
    const scanned = entries.slice(Math.max(0, entries.length - scan));

    const byUser = new Map();
    const anonymous = emptyCounters();
    let anonymousLastActivityAt = null;

    for (const entry of scanned) {
      if (since !== null && new Date(entry.at) < since) {
        continue;
      }
      if (entry.userId === null) {
        anonymous.eventCount += 1;
        countInto(anonymous, entry.type);
        if (anonymousLastActivityAt === null || entry.at > anonymousLastActivityAt) {
          anonymousLastActivityAt = entry.at;
        }
        continue;
      }
      if (!byUser.has(entry.userId)) {
        byUser.set(entry.userId, {
          userId: entry.userId,
          ...emptyCounters(),
          lastActivityAt: null,
        });
      }
      const summary = byUser.get(entry.userId);
      summary.eventCount += 1;
      countInto(summary, entry.type);
      if (summary.lastActivityAt === null || entry.at > summary.lastActivityAt) {
        summary.lastActivityAt = entry.at;
      }
    }

    const list = [...byUser.values()].sort((a, b) => {
      if (b.eventCount !== a.eventCount) {
        return b.eventCount - a.eventCount;
      }
      return String(b.lastActivityAt).localeCompare(String(a.lastActivityAt));
    });

    if (anonymous.eventCount > 0) {
      list.push({ userId: null, ...anonymous, lastActivityAt: anonymousLastActivityAt });
    }
    return list;
  }

  /** 적재 상태 통계 (순환 버퍼가 몇 건을 버렸는지 포함) */
  function stats() {
    const byLevel = {};
    const byType = {};
    for (const entry of entries) {
      byLevel[entry.level] = (byLevel[entry.level] || 0) + 1;
      byType[entry.type] = (byType[entry.type] || 0) + 1;
    }
    return {
      level: config.log.level,
      maxEntries,
      size: entries.length,
      recorded: counters.recorded,
      droppedByLevel: counters.droppedByLevel,
      evicted: counters.evicted,
      byLevel,
      byType,
    };
  }

  /** GET /security/policy 에 붙일 감사 로그 정책 스냅샷 */
  function policy() {
    return {
      level: config.log.level,
      maxEntries,
      size: entries.length,
      eventTypes: [...EVENT_TYPE_VALUES],
      defaultLevels: { ...TYPE_DEFAULT_LEVEL },
      rejectedTypes: [...REJECTED_EVENT_TYPES],
      maskedPlaceholder: MASK_PLACEHOLDER,
      maskedFields: [...config.log.maskedFields || []],
    };
  }

  /** 버퍼를 비우고 통계를 초기화합니다. 테스트·운영 초기화에 씁니다. */
  function clear() {
    const removed = entries.length;
    entries.length = 0;
    counters.recorded = 0;
    counters.droppedByLevel = 0;
    counters.evicted = 0;
    sequence = 0;
    return removed;
  }

  /* ---------------------------- 편의 기록 메서드 ---------------------------- */

  /** HTTP 요청 1건의 활동 로그. 본문·헤더는 마스킹된 요약만 남깁니다. */
  function recordRequest(req, { statusCode = null, durationMs = null, userId = null, level = null } = {}) {
    if (!req || typeof req !== 'object') {
      return null;
    }
    const data = {
      method: typeof req.method === 'string' ? req.method.toUpperCase() : '',
      route: normalizeText(req.originalUrl || req.url || ''),
      query: maskSensitive(req.query ?? {}),
    };
    if (statusCode !== null) {
      data.statusCode = Number(statusCode) || 0;
    }
    if (durationMs !== null) {
      data.durationMs = Math.max(0, Math.round(Number(durationMs) || 0));
    }
    return record({
      type: AUDIT_EVENT_TYPES.HTTP_REQUEST,
      level: level ?? TYPE_DEFAULT_LEVEL[AUDIT_EVENT_TYPES.HTTP_REQUEST],
      source: AUDIT_SOURCES.HTTP,
      userId: userId ?? normalizeUserId(req.user && req.user.id),
      message: data.route,
      data,
    });
  }

  /** 처리된 오류를 마스킹된 본문과 함께 기록 */
  function recordError(error, req, { userId = null, level = 'error' } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.ERROR_HANDLED,
      level,
      userId,
      message: error && typeof error.message === 'string' ? error.message : 'Unknown error',
      data: {
        code: error && error.code ? error.code : '',
        status: error && error.status ? Number(error.status) || null : null,
        route: req ? normalizeText(req.originalUrl || req.url || '') : '',
        method: req && req.method ? String(req.method).toUpperCase() : '',
        body: req ? maskSensitive(req.body ?? null) : null,
      },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logLoginSuccess({ userId, username } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.AUTH_LOGIN_SUCCESS,
      userId,
      message: 'login success',
      data: { username: normalizeText(username) },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logLoginFailed({ username, userId = null, reason = 'invalid credentials' } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.AUTH_LOGIN_FAILED,
      userId,
      message: normalizeText(reason) || 'login failed',
      data: { username: normalizeText(username) },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logTokenRejected({ reason = 'invalid or expired token', route = '' } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.AUTH_TOKEN_REJECTED,
      message: normalizeText(reason),
      data: { route: normalizeText(route) },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logRateLimited({ key = '', route = '', count = 0, windowMs = 0 } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.RATE_LIMITED,
      message: 'rate limit exceeded',
      data: {
        key: normalizeText(key),
        route: normalizeText(route),
        count: Number(count) || 0,
        windowMs: Number(windowMs) || 0,
      },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logMessageSent({ userId, roomId, messageId, encrypted = false, length = 0 } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.MESSAGE_SENT,
      userId,
      message: 'message sent',
      data: {
        roomId: normalizeUserId(roomId),
        messageId: normalizeUserId(messageId),
        encrypted: Boolean(encrypted),
        length: Number(length) || 0,
      },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logMessageEncrypted({ userId = null, roomId = null, count = 1 } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.MESSAGE_ENCRYPTED,
      userId,
      message: 'message content encrypted',
      data: { roomId: normalizeUserId(roomId), count: Number(count) || 0 },
    });
  }

  function logDecryptFailure({ messageId = null, userId = null, reason = 'decrypt failed' } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.MESSAGE_DECRYPT_FAILED,
      userId,
      message: normalizeText(reason),
      data: { messageId: normalizeUserId(messageId) },
    });
  }

  function logRoomDeleted({ userId, roomId, removedMessages = 0 } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.ROOM_DELETED,
      userId,
      message: 'room deleted',
      data: {
        roomId: normalizeUserId(roomId),
        removedMessages: Number(removedMessages) || 0,
      },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logPermissionDenied({ userId = null, route = '', reason = 'permission denied' } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.PERMISSION_DENIED,
      userId,
      message: normalizeText(reason),
      data: { route: normalizeText(route) },
      source: AUDIT_SOURCES.HTTP,
    });
  }

  function logMessageRejected({ userId = null, reason = 'message rejected', data = null } = {}) {
    return record({
      type: AUDIT_EVENT_TYPES.MESSAGE_REJECTED,
      userId,
      message: normalizeText(reason),
      data,
    });
  }

  return {
    level: config.log.level,
    maxEntries,
    record,
    query,
    recent,
    summarize,
    summarizeAll,
    stats,
    policy,
    clear,
    recordRequest,
    recordError,
    logLoginSuccess,
    logLoginFailed,
    logTokenRejected,
    logRateLimited,
    logMessageSent,
    logMessageEncrypted,
    logDecryptFailure,
    logRoomDeleted,
    logPermissionDenied,
    logMessageRejected,
  };
}

/* -------------------------------------------------------------------------- */
/* 기본 인스턴스                                                               */
/* -------------------------------------------------------------------------- */

function resolveDefaultConfig() {
  try {
    return createSecurityConfig(process.env);
  } catch (error) {
    console.warn(
      '[audit] 보안 설정을 읽지 못해 기본값으로 감사 로그를 초기화합니다:',
      error.message
    );
    return createSecurityConfig({});
  }
}

/** 서버 전역에서 쓰는 감사 로그 인스턴스 */
export const defaultAuditLog = createAuditLog(resolveDefaultConfig());

export default createAuditLog;

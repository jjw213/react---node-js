/**
 * 11단계(보안 강화 및 로그 관리) 단위 테스트
 *
 * 검증 대상
 * - src/config/security.js : 환경변수 파싱·검증, 마스킹 규칙, 정책 스냅샷
 * - src/services/crypto.js : 메시지 암호화 왕복, 저장 형식, 키 미설정 정책, 평문 폴백
 * - src/services/auditLog.js : 이벤트 적재, 레벨/사용자 필터, 순환 한계, 민감정보 마스킹,
 *   사용자 활동 요약 집계
 * - src/middleware/security.js : 로그인 시도 제한, 요청速率 제한, 메시지 내용 검사
 *
 * 독립성
 * - 서버 인스턴스·포트·디스크를 쓰지 않습니다.
 * - 설정은 `createSecurityConfig(환경변수 객체)` 로 직접 만들어 주입하므로
 *   실행 중인 프로세스의 process.env 에 영향을 받지 않습니다.
 * - 테스트 인스턴스는 매 케이스마다 새로 만들어 서로 상태를 공유하지 않습니다.
 *
 * 이 테스트가 요구하는 외부 계약(다른 모듈이 맞춰야 하는 형태)
 * - createAuditLog({ level, maxEntries }) → {
 *     record(event, payload, level='info'), entries(), recent(n),
 *     byLevel(level), byUser(userId), summarizeActivity(userId), clear() }
 * - createRateLimiter(config) → { consume(key, now) → { allowed, remaining, retryAfterMs, limit } }
 * - createLoginGuard(config) → {
 *     registerFailure(key, now), registerSuccess(key), status(key, now) }
 * - validateMessageContent(content, config) → { allowed, status, code, reason }
 */
import { test, describe } from 'node:test';
import assert from 'node:assert';

import * as securityConfigModule from '../src/config/security.js';
import * as cryptoModule from '../src/services/crypto.js';
import * as auditLogModule from '../src/services/auditLog.js';
import * as middlewareModule from '../src/middleware/security.js';

const {
  DEFAULT_SECURITY_SETTINGS,
  ENCRYPTION_PREFIX,
  LOG_LEVELS,
  MASK_PLACEHOLDER,
  SecurityConfigError,
  createSecurityConfig,
  deriveEncryptionKey,
  fingerprintEncryptionKey,
  isSensitiveField,
  maskHeaders,
  maskSensitive,
  maskString,
  toPublicSecurityPolicy,
} = securityConfigModule;

const {
  DECRYPT_STATUS,
  ENCRYPTION_MODE,
  MessageCryptoError,
  UNREADABLE_CONTENT,
  buildEncryptionPayload,
  decryptMessage,
  encryptMessage,
  isEncrypted,
  parseEncryptionPayload,
  resolveEncryptionPolicy,
} = cryptoModule;

/* -------------------------------------------------------------------------- */
/* 테스트용 상수·헬퍼                                                          */
/* -------------------------------------------------------------------------- */

/** 키로 쓰는 임의 문자열. 실제 서비스 키가 아니며 테스트 전용 값입니다. */
const TEST_KEY = 'unit-test-encryption-key-material';

function baseEnv(overrides = {}) {
  return {
    MESSAGE_ENCRYPTION_KEY: TEST_KEY,
    ...overrides,
  };
}

function namedFunction(module, candidates) {
  for (const name of candidates) {
    if (typeof module[name] === 'function') {
      return module[name];
    }
  }
  assert.fail(
    `사용 가능한 함수를 찾지 못했습니다. 기대 이름: ${candidates.join(', ')}`
  );
}

/** 감사 로그 팩토리 (이름 변형에 대비해 후보 목록으로 찾습니다) */
const createAuditLog = namedFunction(auditLogModule, [
  'createAuditLog',
  'createAuditLogger',
  'createSecurityLogger',
]);

const AUDIT_EVENT = auditLogModule.AUDIT_EVENT;

/**速率 제한·로그인 제한·메시지 검사 함수 (이름 변형에 대비) */
const createRateLimiter = namedFunction(middlewareModule, [
  'createRateLimiter',
  'createRateLimitGuard',
]);
const createLoginGuard = namedFunction(middlewareModule, [
  'createLoginGuard',
  'createLoginAttemptGuard',
]);
const validateMessageContent = namedFunction(middlewareModule, [
  'validateMessageContent',
  'inspectMessageContent',
]);

/** 복호화 결과가 문자열인지 `{ content, status }` 객체인지 함께 받아 내용을 꺼냅니다. */
function decryptContent(result) {
  if (typeof result === 'string') {
    return { content: result, status: undefined };
  }
  if (result && typeof result === 'object') {
    return {
      content: typeof result.content === 'string' ? result.content : '',
      status: result.status,
    };
  }
  return { content: '', status: undefined };
}

/** 복호화 실패를 폴백 결과로 정규화합니다. (오류 던지기 구현에도 대응) */
function decryptContentSafely(value, config) {
  try {
    return decryptContent(decryptMessage(value, config));
  } catch (error) {
    if (error instanceof MessageCryptoError) {
      return { content: UNREADABLE_CONTENT, status: DECRYPT_STATUS.FALLBACK };
    }
    throw error;
  }
}

/* -------------------------------------------------------------------------- */
/* 보안 설정                                                                  */
/* -------------------------------------------------------------------------- */

describe('보안 설정 (config/security)', () => {
  test('환경변수가 없으면 기본값으로 설정을 만든다', () => {
    const config = createSecurityConfig({});

    assert.equal(config.encryption.enabled, DEFAULT_SECURITY_SETTINGS.encryptionEnabled);
    assert.equal(config.encryption.fallbackToPlain, DEFAULT_SECURITY_SETTINGS.encryptionFallback);
    assert.equal(config.encryption.keyConfigured, false);
    assert.equal(config.encryption.key, null);
    assert.equal(config.rateLimit.windowMs, DEFAULT_SECURITY_SETTINGS.rateLimitWindowMs);
    assert.equal(config.rateLimit.max, DEFAULT_SECURITY_SETTINGS.rateLimitMax);
    assert.equal(config.login.maxAttempts, DEFAULT_SECURITY_SETTINGS.loginMaxAttempts);
    assert.equal(config.message.maxLength, DEFAULT_SECURITY_SETTINGS.messageMaxLength);
    assert.equal(config.log.level, DEFAULT_SECURITY_SETTINGS.logLevel);
    assert.equal(config.log.maxEntries, DEFAULT_SECURITY_SETTINGS.logMaxEntries);
  });

  test('키 미설정 + 암호화 활성이면 경고 문구를 남긴다', () => {
    const config = createSecurityConfig({});

    assert.equal(config.warnings.length, 1);
    assert.match(config.warnings[0], /MESSAGE_ENCRYPTION_KEY/);
  });

  test('환경변수 값으로 설정을 덮어쓰고 키를 32바이트로 고정 변환한다', () => {
    const config = createSecurityConfig(
      baseEnv({
        SECURITY_RATE_LIMIT_WINDOW_MS: '30000',
        SECURITY_RATE_LIMIT_MAX: '10',
        SECURITY_LOGIN_MAX_ATTEMPTS: '3',
        SECURITY_MESSAGE_MAX_LENGTH: '100',
        SECURITY_LOG_LEVEL: 'debug',
        SECURITY_LOG_MAX_ENTRIES: '50',
        SECURITY_LOG_DIR: './data/test-logs',
      })
    );

    assert.equal(config.encryption.keyConfigured, true);
    assert.equal(Buffer.isBuffer(config.encryption.key), true);
    assert.equal(config.encryption.key.length, 32);
    assert.equal(config.encryption.keyFingerprint.length, 8);
    assert.equal(config.rateLimit.windowMs, 30000);
    assert.equal(config.rateLimit.max, 10);
    assert.equal(config.login.maxAttempts, 3);
    assert.equal(config.message.maxLength, 100);
    assert.equal(config.log.level, 'debug');
    assert.equal(config.log.levelRank, LOG_LEVELS.indexOf('debug') >= 0 ? 3 : 0);
    assert.equal(config.log.maxEntries, 50);
    assert.equal(config.log.dir, './data/test-logs');
    assert.deepEqual(config.warnings, []);
  });

  test('잘못된 설정값은 SecurityConfigError 로 즉시 실패한다', () => {
    assert.throws(
      () => createSecurityConfig(baseEnv({ SECURITY_RATE_LIMIT_MAX: '0' })),
      SecurityConfigError
    );
    assert.throws(
      () => createSecurityConfig(baseEnv({ SECURITY_RATE_LIMIT_WINDOW_MS: 'abc' })),
      SecurityConfigError
    );
    assert.throws(
      () => createSecurityConfig(baseEnv({ SECURITY_LOG_LEVEL: 'trace' })),
      SecurityConfigError
    );
    assert.throws(
      () => createSecurityConfig(baseEnv({ MESSAGE_ENCRYPTION_ENABLED: 'maybe' })),
      SecurityConfigError
    );
    assert.throws(
      () => createSecurityConfig({ MESSAGE_ENCRYPTION_KEY: 'short' }),
      SecurityConfigError
    );
  });

  test('키 파생은 입력마다 같은 결과를 내고 빈 입력은 키가 없다', () => {
    const first = deriveEncryptionKey(TEST_KEY);
    const second = deriveEncryptionKey(TEST_KEY);

    assert.equal(Buffer.isBuffer(first), true);
    assert.equal(first.length, 32);
    assert.deepEqual(first, second);
    assert.equal(deriveEncryptionKey('   '), null);
    assert.equal(fingerprintEncryptionKey(null), null);
    assert.equal(fingerprintEncryptionKey(first).length, 8);
  });

  test('민감 필드 판별과 문자열 마스킹이 동작한다', () => {
    assert.equal(isSensitiveField('password'), true);
    assert.equal(isSensitiveField('Authorization'), true);
    assert.equal(isSensitiveField('nickname'), false);

    const masked = maskString('login password=hunter2 token: abc123');
    assert.doesNotMatch(masked, /hunter2/);
    assert.doesNotMatch(masked, /abc123/);
    assert.match(masked, /\*\*\*/);

    const jwtMasked = maskString(
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.sig'
    );
    assert.doesNotMatch(jwtMasked, /eyJhbGciOiJIUzI1NiJ9/);
  });

  test('요청 본문 마스킹은 필드 단위·순환 참조까지 처리한다', () => {
    const masked = maskSensitive({
      username: 'kim',
      password: 'hunter2',
      nested: { token: 'abc.def', memo: 'ok' },
    });

    assert.equal(masked.username, 'kim');
    assert.equal(masked.password, MASK_PLACEHOLDER);
    assert.equal(masked.nested.token, MASK_PLACEHOLDER);
    assert.equal(masked.nested.memo, 'ok');

    const circular = { name: 'root' };
    circular.self = circular;
    assert.equal(maskSensitive(circular).self, '[circular]');

    assert.equal(maskHeaders({ authorization: 'Bearer abc', 'content-type': 'application/json' }).authorization, MASK_PLACEHOLDER);
    assert.equal(
      maskHeaders({ 'content-type': 'application/json' })['content-type'],
      'application/json'
    );
  });

  test('공개 정책 스냅샷에는 키 값과 키 지문이 노출되지 않는다', () => {
    const config = createSecurityConfig(baseEnv());
    const policy = toPublicSecurityPolicy(config);
    const serialized = JSON.stringify(policy);

    assert.equal(policy.encryption.enabled, true);
    assert.equal(policy.encryption.configured, true);
    assert.equal(policy.encryption.storagePrefix, ENCRYPTION_PREFIX);
    assert.equal(policy.rateLimit.max, config.rateLimit.max);
    assert.ok(Array.isArray(policy.maskedFields));
    assert.ok(policy.maskedFields.includes('password'));
    assert.doesNotMatch(serialized, new RegExp(TEST_KEY));
    assert.doesNotMatch(serialized, new RegExp(config.encryption.keyFingerprint));
  });
});

/* -------------------------------------------------------------------------- */
/* 메시지 암호화                                                               */
/* -------------------------------------------------------------------------- */

describe('메시지 암호화 (services/crypto)', () => {
  test('암호화 → 복호화 왕복이 원문을 유지한다', () => {
    const config = createSecurityConfig(baseEnv());
    const original = '스크린샷 공유합니다';

    const stored = encryptMessage(original, config);
    assert.equal(typeof stored, 'string');
    assert.notEqual(stored, original);
    assert.ok(stored.startsWith(`${ENCRYPTION_PREFIX}:`));

    const { content } = decryptContent(decryptMessage(stored, config));
    assert.equal(content, original);
  });

  test('저장 형식은 enc:v1:<iv>:<tag>:<cipher> 를 유지한다', () => {
    const config = createSecurityConfig(baseEnv());
    const stored = encryptMessage('형식 확인', config);
    const parts = stored.split(':');

    assert.equal(parts.length, 2 + 3);
    assert.equal(parts[0], ENCRYPTION_PREFIX);
    assert.equal(isEncrypted(stored, config), true);
    assert.equal(isEncrypted('평문 메시지', config), false);
    assert.equal(isEncrypted('', config), false);

    const payload = parseEncryptionPayload(stored, config);
    assert.ok(payload);
    assert.equal(Buffer.from(payload.iv, 'base64').length, 12);
    assert.equal(Buffer.from(payload.tag, 'base64').length, 16);
    assert.ok(Buffer.from(payload.cipher, 'base64').length > 0);

    const rebuilt = buildEncryptionPayload(payload, config);
    assert.equal(rebuilt, stored);
    assert.equal(parseEncryptionPayload('평문', config), null);
    assert.equal(parseEncryptionPayload('enc:v1:!!!:!!!:!!!', config), null);
  });

  test('같은 내용도 암호화할 때마다 다른 저장 문자열이 나온다', () => {
    const config = createSecurityConfig(baseEnv());
    const first = encryptMessage('같은 문장', config);
    const second = encryptMessage('같은 문장', config);

    assert.notEqual(first, second);
    assert.equal(decryptContent(decryptMessage(first, config)).content, '같은 문장');
    assert.equal(decryptContent(decryptMessage(second, config)).content, '같은 문장');
  });

  test('암호화 비활성 설정이면 평문으로 저장한다', () => {
    const config = createSecurityConfig(
      baseEnv({ MESSAGE_ENCRYPTION_ENABLED: 'false' })
    );

    assert.equal(resolveEncryptionPolicy(config), ENCRYPTION_MODE.DISABLED);
    assert.equal(encryptMessage('평문 저장', config), '평문 저장');
    assert.equal(isEncrypted('평문 저장', config), false);
  });

  test('키 미설정 + 폴백 허용이면 평문 저장으로 대체한다', () => {
    const config = createSecurityConfig({});

    assert.equal(resolveEncryptionPolicy(config), ENCRYPTION_MODE.PLAIN);
    assert.equal(encryptMessage('평문 저장', config), '평문 저장');
    assert.equal(decryptContent(decryptMessage('평문 저장', config)).content, '평문 저장');
  });

  test('키 미설정 + 폴백 금지이면 암호화 작업을 거부한다', () => {
    const config = createSecurityConfig({
      MESSAGE_ENCRYPTION_ENABLED: 'true',
      SECURITY_ENCRYPTION_FALLBACK: 'false',
    });

    assert.equal(resolveEncryptionPolicy(config), ENCRYPTION_MODE.REJECTED);
    assert.throws(
      () => encryptMessage('거부 대상', config),
      (error) => {
        assert.ok(error instanceof MessageCryptoError);
        return true;
      }
    );
  });

  test('암호화 이전 평문 데이터는 폴백으로 그대로 통과한다', () => {
    const config = createSecurityConfig(baseEnv());
    const result = decryptContent(decryptMessage('10단계 이전 메시지', config));

    assert.equal(result.content, '10단계 이전 메시지');
  });

  test('위조·변조된 암호문은 빈 내용으로 폴백한다', () => {
    const config = createSecurityConfig(baseEnv());
    const stored = encryptMessage('정본 내용', config);
    const [prefix, iv, tag, cipher] = stored.split(':');

    const tamperedTag = Buffer.from('00').toString('base64');
    const tamperedCipher = Buffer.from('위조된 페이로드').toString('base64');
    const tampered = [prefix, iv, tamperedTag, tamperedCipher].join(':');

    const result = decryptContentSafely(tampered, config);
    assert.equal(result.content, UNREADABLE_CONTENT);

    const wrongKey = deriveEncryptionKey('another-test-key-material');
    const otherConfig = createSecurityConfig(baseEnv());
    otherConfig.encryption.key = wrongKey;
    assert.equal(decryptContentSafely(stored, otherConfig).content, UNREADABLE_CONTENT);
  });

  test('빈 내용은 암호화 대상이 아니므로 그대로 유지한다', () => {
    const config = createSecurityConfig(baseEnv());

    assert.equal(encryptMessage('', config), '');
    assert.equal(decryptContent(decryptMessage('', config)).content, '');
  });
});

/* -------------------------------------------------------------------------- */
/* 감사 로그                                                                  */
/* -------------------------------------------------------------------------- */

describe('감사 로그 (services/auditLog)', () => {
  test('이벤트를 적재하고 조회한다', () => {
    const audit = createAuditLog({ level: 'info', maxEntries: 50 });

    audit.record(AUDIT_EVENT.AUTH_LOGIN_SUCCESS, { userId: 1, username: 'kim' });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, roomId: 1 });
    audit.record(AUDIT_EVENT.AUTH_TOKEN_REJECTED, { userId: 2 }, 'warn');

    assert.equal(audit.entries().length, 3);
    assert.equal(audit.entries()[0].event, AUDIT_EVENT.AUTH_LOGIN_SUCCESS);
    assert.equal(audit.entries()[2].level, 'warn');
    assert.equal(typeof audit.entries()[0].at, 'string');
  });

  test('레벨 필터가 설정 레벨보다 낮은 상세 이벤트는 적재하지 않는다', () => {
    const warnOnly = createAuditLog({ level: 'warn', maxEntries: 50 });
    warnOnly.record(AUDIT_EVENT.HTTP_REQUEST, { method: 'GET', path: '/api/users' }, 'info');
    warnOnly.record(AUDIT_EVENT.RATE_LIMITED, { key: '127.0.0.1' }, 'warn');

    assert.equal(warnOnly.entries().length, 1);
    assert.equal(warnOnly.entries()[0].event, AUDIT_EVENT.RATE_LIMITED);
    assert.equal(warnOnly.byLevel('warn').length, 1);
    assert.equal(warnOnly.byLevel('error').length, 0);
  });

  test('최근 n건 조회는 최신 이벤트부터 반환한다', () => {
    const audit = createAuditLog({ level: 'debug', maxEntries: 50 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, seq: 1 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, seq: 2 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, seq: 3 });

    const recent = audit.recent(2);
    assert.equal(recent.length, 2);
    assert.equal(recent[0].payload.seq, 3);
    assert.equal(recent[1].payload.seq, 2);
  });

  test('사용자별 필터가 해당 사용자의 이벤트만 추린다', () => {
    const audit = createAuditLog({ level: 'info', maxEntries: 50 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 2 });
    audit.record(AUDIT_EVENT.AUTH_LOGIN_FAILED, { userId: 1 });

    assert.equal(audit.byUser(1).length, 2);
    assert.equal(audit.byUser(2).length, 1);
    assert.equal(audit.byUser(3).length, 0);
  });

  test('순환 버퍼가 한계를 넘으면 오래된 이벤트부터 버린다', () => {
    const audit = createAuditLog({ level: 'debug', maxEntries: 10 });
    for (let index = 1; index <= 25; index += 1) {
      audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, seq: index });
    }

    const entries = audit.entries();
    assert.equal(entries.length, 10);
    assert.equal(entries[0].payload.seq, 16);
    assert.equal(entries[entries.length - 1].payload.seq, 25);
  });

  test('적재된 이벤트에서 비밀번호·토큰을 마스킹한다', () => {
    const audit = createAuditLog({ level: 'debug', maxEntries: 50 });
    audit.record(AUDIT_EVENT.AUTH_LOGIN_FAILED, {
      username: 'kim',
      password: 'hunter2',
      token: 'abc.def.ghi',
      memo: 'authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.sig',
    });

    const serialized = JSON.stringify(audit.entries()[0]);
    assert.doesNotMatch(serialized, /hunter2/);
    assert.doesNotMatch(serialized, /abc\.def\.ghi/);
    assert.doesNotMatch(serialized, /eyJhbGciOiJIUzI1NiJ9/);
    assert.match(serialized, /\*\*\*/);
    assert.equal(audit.entries()[0].payload.username, 'kim');
  });

  test('사용자 활동 요약을 집계한다', () => {
    const audit = createAuditLog({ level: 'info', maxEntries: 100 });

    audit.record(AUDIT_EVENT.HTTP_REQUEST, { userId: 1, method: 'POST', path: '/api/messages' });
    audit.record(AUDIT_EVENT.HTTP_REQUEST, { userId: 1, method: 'GET', path: '/api/rooms' });
    audit.record(AUDIT_EVENT.AUTH_LOGIN_FAILED, { userId: 1, username: 'kim' });
    audit.record(AUDIT_EVENT.AUTH_LOGIN_SUCCESS, { userId: 1, username: 'kim' });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, roomId: 1 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 1, roomId: 1 });
    audit.record(AUDIT_EVENT.AUTH_TOKEN_REJECTED, { userId: 1 });
    audit.record(AUDIT_EVENT.MESSAGE_SENT, { userId: 2, roomId: 1 });

    const summary = audit.summarizeActivity(1);
    assert.equal(summary.userId, 1);
    assert.equal(summary.requests, 2);
    assert.equal(summary.loginSuccess, 1);
    assert.equal(summary.loginFailed, 1);
    assert.equal(summary.messagesSent, 2);
    assert.equal(summary.rejected, 1);
    assert.equal(typeof summary.lastActivityAt, 'string');

    const other = audit.summarizeActivity(2);
    assert.equal(other.messagesSent, 1);
    assert.equal(other.requests, 0);

    const unknown = audit.summarizeActivity(99);
    assert.equal(unknown.requests, 0);
    assert.equal(unknown.messagesSent, 0);
  });

  test('clear 는 버퍼를 비운다', () => {
    const audit = createAuditLog({ level: 'info', maxEntries: 50 });
    audit.record(AUDIT_EVENT.ROOM_DELETED, { userId: 1, roomId: 1 });
    assert.equal(audit.entries().length, 1);

    audit.clear();
    assert.equal(audit.entries().length, 0);
  });
});

/* -------------------------------------------------------------------------- */
/* 보안 미들웨어 판단 로직                                                     */
/* -------------------------------------------------------------------------- */

describe('보안 미들웨어 (middleware/security)', () => {
  test('요청速率 제한은 윈도우 안에서 허용 횟수를 넘기면 거부한다', () => {
    const config = createSecurityConfig(
      baseEnv({ SECURITY_RATE_LIMIT_MAX: '3', SECURITY_RATE_LIMIT_WINDOW_MS: '60000' })
    );
    const limiter = createRateLimiter(config);
    const now = Date.now();

    assert.equal(limiter.consume('127.0.0.1', now).allowed, true);
    assert.equal(limiter.consume('127.0.0.1', now + 1000).allowed, true);
    const third = limiter.consume('127.0.0.1', now + 2000);
    assert.equal(third.allowed, true);
    assert.equal(third.remaining, 0);

    const blocked = limiter.consume('127.0.0.1', now + 3000);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterMs > 0);
    assert.equal(blocked.limit, 3);

    // 다른 키는 카운터가 분리된다
    assert.equal(limiter.consume('127.0.0.2', now + 3000).allowed, true);

    // 윈도우가 지나면 카운터가 초기화된다
    const afterWindow = limiter.consume('127.0.0.1', now + 61000);
    assert.equal(afterWindow.allowed, true);
    assert.equal(afterWindow.remaining, 2);
  });

  test('로그인 시도 제한은 실패 횟수 초과 후 차단하고 성공 시 초기화한다', () => {
    const config = createSecurityConfig(
      baseEnv({ SECURITY_LOGIN_MAX_ATTEMPTS: '2', SECURITY_LOGIN_WINDOW_MS: '300000' })
    );
    const guard = createLoginGuard(config);
    const now = Date.now();

    const first = guard.status('kim', now);
    assert.equal(first.allowed, true);
    assert.equal(first.attempts, 0);
    assert.equal(first.remainingAttempts, 2);

    guard.registerFailure('kim', now);
    assert.equal(guard.status('kim', now).remainingAttempts, 1);

    guard.registerFailure('kim', now + 1000);
    const blocked = guard.status('kim', now + 2000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.blocked, true);
    assert.ok(blocked.retryAfterMs > 0);

    // 다른 사용자는 영향이 없다
    assert.equal(guard.status('lee', now).allowed, true);

    guard.registerSuccess('kim');
    const reset = guard.status('kim', now + 3000);
    assert.equal(reset.allowed, true);
    assert.equal(reset.attempts, 0);

    // 윈도우가 지나면 실패 기록이 초기화된다
    const guard2 = createLoginGuard(config);
    guard2.registerFailure('park', now);
    guard2.registerFailure('park', now + 1000);
    assert.equal(guard2.status('park', now + 301000).allowed, true);
  });

  test('메시지 내용 검사는 길이와 금지 패턴을 판단한다', () => {
    const config = createSecurityConfig(baseEnv({ SECURITY_MESSAGE_MAX_LENGTH: '20' }));

    assert.equal(validateMessageContent('안녕하세요', config).allowed, true);

    const script = validateMessageContent('<script>alert(1)</script>', config);
    assert.equal(script.allowed, false);
    assert.equal(script.status, 400);
    assert.ok(typeof script.reason === 'string');

    const protocol = validateMessageContent('javascript:alert(1)', config);
    assert.equal(protocol.allowed, false);

    const injection = validateMessageContent("select * from t where 1=1 drop table users", config);
    assert.equal(injection.allowed, false);

    const tooLong = validateMessageContent('가'.repeat(21), config);
    assert.equal(tooLong.allowed, false);
    assert.equal(tooLong.status, 400);

    const empty = validateMessageContent('', config);
    assert.equal(empty.allowed, true);
  });

  test('거부 오류는 429/403/400 코드로 표현할 수 있다', () => {
    const config = createSecurityConfig(
      baseEnv({ SECURITY_RATE_LIMIT_MAX: '1', SECURITY_RATE_LIMIT_WINDOW_MS: '60000' })
    );
    const limiter = createRateLimiter(config);
    const now = Date.now();

    limiter.consume('127.0.0.1', now);
    const blocked = limiter.consume('127.0.0.1', now);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.status ?? 429, 429);

    const invalid = validateMessageContent('<script>x</script>', config);
    assert.equal(invalid.status, 400);
  });
});

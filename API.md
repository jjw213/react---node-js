# 채팅 서버 API 명세

이 문서는 프론트엔드와 백엔드가 함께 참조하는 단일 기준 명세입니다.

## 공통 사항
- 백엔드 베이스 URL: `http://localhost:3000`
- 프론트엔드는 Vite proxy를 통해 `/api` 접두어 요청을 백엔드로 전달하며, 아래 경로는 프록시 적용 기준임
- WebSocket 주소: `ws://localhost:3001`
- 인증이 필요한 요청은 `Authorization: Bearer <token>` 헤더 포함
- 오류 응답 형식: `{ "message": "<오류 설명>" }`
- 보안 오류는 식별을 위해 `code` 필드를 함께 포함: `{ "message": "<오류 설명>", "code": "<오류 코드>" }`
- 시간 값은 ISO 8601 문자열(`new Date().toISOString()`) 사용
- 상태 코드
  - `200` 조회/수정 성공
  - `201` 생성 성공
  - `400` 요청 값 누락·형식 오류·제한 초과
  - `401` 인증 토큰 없음
  - `403` 토큰 무효·권한 없음·보안 정책 위반
  - `404` 대상 리소스 없음
  - `409` 중복 리소스
  - `413` 첨부 용량 초과
  - `415` 허용되지 않은 첨부 타입
  - `429` 요청 한도 초과 (API 요청 속도 제한·로그인 시도 제한)

### 보안 응답 헤더
모든 HTTP 응답에 아래 헤더를 붙임 (`src/config/security.js`의 `SECURITY_RESPONSE_HEADERS`)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-DNS-Prefetch-Control: off`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cache-Control: no-store`
- `Permissions-Policy: geolocation=(), microphone=(), camera=()`

클라이언트가 보낼 수 있는 요청 헤더는 `authorization`, `content-type`, `content-length`, `accept`, `accept-language`, `origin`, `x-requested-with` 이고, 로그에는 이 목록 안의 헤더만 마스킹해서 기록함

## 인증
- POST /auth/register - 사용자 등록
- POST /auth/login - 로그인

### 로그인 시도 제한
- 로그인 실패 횟수가 `SECURITY_LOGIN_MAX_ATTEMPTS`(기본 `5`)를 넘으면 `SECURITY_LOGIN_WINDOW_MS`(기본 `300000`) 윈도우 안에서 `429 LOGIN_ATTEMPTS_EXCEEDED` 로 거부
- 거부 판단 시 `SECURITY_LOGIN_DELAY_MS`(기본 `500`) 만큼 지연을 적용해 짧은 시간의 반복 시도를 완화
- 로그인 성공 시 실패 횟수를 초기화하고 감사 로그에 `AUTH_LOGIN_SUCCESS` / 실패 시 `AUTH_LOGIN_FAILED` 를 기록
- 토큰 없음은 `401 ACCESS_TOKEN_REQUIRED`, 토큰 무효·만료는 `403 INVALID_TOKEN` 이고 두 경우 모두 `AUTH_TOKEN_REJECTED` 로그를 남김

## 채팅방
- GET /rooms - 채팅방 목록 조회
- POST /rooms - 채팅방 생성
- GET /rooms/{id} - 채팅방 정보 조회
- PUT /rooms/{id} - 채팅방 정보 수정
- DELETE /rooms/{id} - 채팅방 삭제

## 메시지
- GET /messages/{roomId} - 메시지 목록 조회
- POST /messages - 메시지 전송
- PUT /messages/{id} - 메시지 수정
- DELETE /messages/{id} - 메시지 삭제
- PUT /messages/{id}/read - 메시지 읽음 표시

### 메시지 스키마
```json
{
  "id": 1,
  "roomId": 1,
  "userId": 1,
  "content": "스크린샷 공유합니다",
  "attachments": [
    {
      "id": 1,
      "fileName": "screenshot.png",
      "extension": "png",
      "mimeType": "image/png",
      "size": 20480,
      "kind": "image",
      "downloadUrl": "/api/attachments/1",
      "previewUrl": "/api/attachments/1/inline",
      "uploaderId": 1,
      "createdAt": "2024-05-01T12:00:00.000Z"
    }
  ],
  "timestamp": "2024-05-01T12:00:01.000Z",
  "readBy": [1, 2]
}
```
- `attachments`는 첨부 없는 메시지에서도 빈 배열 `[]`로 항상 존재
- `kind`는 `image` | `file` 값으로, 프론트 미리보기 컴포넌트의 렌더링 분기 기준
- `content`는 위 표와 같이 **응답 기준 평문** 값임 (저장 형식은 아래 암호화 규칙 참조)

### 메시지 내용 암호화 규칙
- `MESSAGE_ENCRYPTION_ENABLED=true` 이고 `MESSAGE_ENCRYPTION_KEY` 가 설정된 경우 저장 시점에만 `content` 를 AES-256-GCM 으로 암호화
- 저장 형식: `enc:v1:<iv>:<tag>:<cipher>` (각 부분 base64, IV 12바이트 / 인증 태그 16바이트)
- 키는 환경변수 문자열을 SHA-256 으로 digest 해 32바이트 키로 고정 변환하며, 키 원문과 지문은 어떤 응답에도 노출하지 않음
- HTTP 응답과 WebSocket `message` 이벤트의 `content` 는 항상 복호화된 평문으로 내보냄
- 암호화 이전 형식의 평문 레코드는 접두어(`enc:v1`)가 없어 평문 그대로 반환됨 (히스토리 폴백)
- 복호화에 실패한 항목은 `content` 가 빈 문자열 `""` 로 대체되고 나머지 필드는 그대로 반환 (메시지가 사라지지는 않음)
- `MESSAGE_ENCRYPTION_ENABLED=false` 이거나 키 미설정 + `SECURITY_ENCRYPTION_FALLBACK=true` 인 경우 평문 저장
- 키 미설정 + `SECURITY_ENCRYPTION_FALLBACK=false` 인 경우 메시지 저장 요청을 `403 ENCRYPTION_UNAVAILABLE` 로 거부
- 암호화 성공 시 감사 로그에 `MESSAGE_ENCRYPTED`, 메시지 저장 성공 시 `MESSAGE_SENT` 를 기록

### 메시지 입력 제한
- `content` 길이는 암호화 전 평문 기준이며 `SECURITY_MESSAGE_MAX_LENGTH`(기본 `2000`) 초과 시 `400 MESSAGE_TOO_LONG`
- 금지 패턴 검출 시 `403 SECURITY_POLICY_VIOLATION`
  - `script-tag` - `<script` 태그
  - `script-protocol` - `javascript:` 프로토콜
  - `inline-event` - 인라인 이벤트 핸들러 (`onclick=` 등)
  - `sql-injection` - SQL 문장 조각 (`union select`, `drop table`, `insert into`)
  - `control-character` - 제어 문자
- WebSocket 으로 전송된 메시지가 거부되면 브로드캐스트되지 않고 서버 감사 로그(`MESSAGE_SENT` 실패 기록)에만 남음

### POST /messages - 메시지 전송
요청
```json
{
  "roomId": 1,
  "content": "스크린샷 공유합니다",
  "attachmentIds": [1, 2]
}
```
- `content`와 `attachmentIds` 중 하나는 필수
- `attachmentIds`에 지정된 첨부는 업로드 시점의 소유자 확인 후 메시지에 연결됨

응답 `201`
```json
{
  "message": "Message sent successfully",
  "message": {
    "id": 1,
    "roomId": 1,
    "userId": 1,
    "content": "스크린샷 공유합니다",
    "attachments": [],
    "timestamp": "2024-05-01T12:00:01.000Z",
    "readBy": []
  }
}
```

오류
- `400` `{ "message": "Content or attachmentIds is required" }`
- `400` `{ "message": "Message content exceeds the length limit", "code": "MESSAGE_TOO_LONG" }`
- `403` `{ "message": "Permission denied" }`
- `403` `{ "message": "Message contains forbidden content", "code": "SECURITY_POLICY_VIOLATION" }`
- `403` `{ "message": "Message encryption is not available", "code": "ENCRYPTION_UNAVAILABLE" }`
- `404` `{ "message": "Attachment not found" }`
- `429` `{ "message": "Too many requests", "code": "RATE_LIMIT_EXCEEDED" }`

## 첨부 파일
- POST /attachments/upload - 파일 첨부 업로드 (base64)
- GET /attachments/{id} - 첨부 파일 다운로드 (원본 스트림)
- GET /attachments/{id}/inline - 첨부 파일 인라인 스트림 (이미지 미리보기용)
- GET /attachments/{id}/preview - 첨부 미리보기 메타 조회

### 첨부 제한 (환경변수)
- `ATTACHMENT_DIR` - 첨부 저장 디렉터리 (기본값 `./data/attachments`)
- `ATTACHMENT_MAX_SIZE` - 파일당 최대 용량, 바이트 단위 (기본값 `5242880`, 5MB)
- `ATTACHMENT_ALLOWED_TYPES` - 허용 MIME 타입, 쉼표 구분 (기본값 `image/png,image/jpeg,image/gif,image/webp,application/pdf,text/plain`)

### POST /attachments/upload - 파일 첨부 업로드
요청
```json
{
  "fileName": "screenshot.png",
  "mimeType": "image/png",
  "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
}
```
- `data`는 base64 인코딩된 파일 내용
- `mimeType` 미지정 시 `fileName` 확장자로 추론

응답 `201`
```json
{
  "message": "Attachment uploaded successfully",
  "attachment": {
    "id": 1,
    "fileName": "screenshot.png",
    "extension": "png",
    "mimeType": "image/png",
    "size": 70,
    "kind": "image",
    "downloadUrl": "/api/attachments/1",
    "previewUrl": "/api/attachments/1/inline",
    "uploaderId": 1,
    "createdAt": "2024-05-01T12:00:00.000Z"
  }
}
```

오류
- `400` `{ "message": "fileName and data are required" }`
- `400` `{ "message": "Invalid base64 data" }`
- `400` `{ "message": "Empty attachment data" }`
- `413` `{ "message": "Attachment size exceeds the limit" }`
- `415` `{ "message": "Attachment type is not allowed" }`

### GET /attachments/{id} - 첨부 파일 다운로드
- 응답: 저장된 파일 원본 스트림
- 헤더: `Content-Type`은 첨부의 `mimeType`, `Content-Disposition: attachment; filename="<fileName>"`
- `404` `{ "message": "Attachment not found" }`

### GET /attachments/{id}/inline - 첨부 파일 인라인 스트림
- 응답: 저장된 파일 원본 스트림
- 헤더: `Content-Type`은 첨부의 `mimeType`, `Content-Disposition: inline; filename="<fileName>"`
- 이미지 첨부는 `<img src>`에 직접 사용 가능
- `404` `{ "message": "Attachment not found" }`

### GET /attachments/{id}/preview - 첨부 미리보기 메타 조회
응답 `200`
```json
{
  "id": 1,
  "fileName": "screenshot.png",
  "extension": "png",
  "mimeType": "image/png",
  "size": 70,
  "sizeLabel": "70 B",
  "kind": "image",
  "downloadUrl": "/api/attachments/1",
  "previewUrl": "/api/attachments/1/inline",
  "uploaderId": 1,
  "createdAt": "2024-05-01T12:00:00.000Z"
}
```
- `sizeLabel`은 사람이 읽는 용량 표기 (`B`, `KB`, `MB`)
- `kind`가 `file`이면 프론트에서 확장자/용량 중심 카드 형태로 표시
- `404` `{ "message": "Attachment not found" }`

## 사용자
- GET /users - 사용자 목록 조회
- GET /users/{id} - 사용자 정보 조회
- PUT /users/{id} - 사용자 정보 수정
- GET /users/{id}/rooms - 사용자 채팅방 목록 조회
- GET /users/status - 사용자 상태 목록 조회 (실시간)
- PUT /users/{id}/profile - 사용자 프로필 수정
- PUT /users/{id}/theme - 사용자 테마 설정

## 보안
- GET /security/logs - 감사 로그 조회
- GET /security/activity - 사용자 활동 요약 조회
- GET /security/policy - 현재 적용 중인 보안 정책 조회

세 엔드포인트 모두 인증이 필요하며, 요청 한도(`SECURITY_RATE_LIMIT_*`)의 적용 대상임

### 감사 로그 스키마
```json
{
  "id": 12,
  "level": "warn",
  "type": "AUTH_LOGIN_FAILED",
  "message": "Login failed for username 'tester'",
  "userId": 2,
  "method": "POST",
  "path": "/api/auth/login",
  "statusCode": 401,
  "details": {
    "username": "tester"
  },
  "createdAt": "2024-05-01T12:00:00.000Z"
}
```
- `level`은 `error` | `warn` | `info` | `debug` 중 하나이고, 설정한 `SECURITY_LOG_LEVEL` 이상만 적재됨
- `type`은 아래 이벤트 유형 상수 중 하나
- `userId`는 식별된 사용자가 없으면 `null`, `method`/`path`/`statusCode`는 HTTP 요청과 관련 없는 이벤트면 `null`
- `details`에는 요청 본문·헤더를 마스킹한 값만 기록
  - 민감 필드(`password`, `token`, `accessToken`, `refreshToken`, `authorization`, `secret`, `apiKey`, `cookie` 등) 값은 `***`
  - 문자열 안의 `Bearer <token>`, `password=...`, JWT 형태(`eyJ...`) 값도 `***`
- 클라이언트 IP 주소는 기록하지 않음
- 로그는 메모리 순환 버퍼에 유지되며 `SECURITY_LOG_MAX_ENTRIES`(기본 `500`)를 넘으면 가장 오래된 항목부터 버림

### 이벤트 유형
| 유형 | 레벨 | 발생 시점 |
| --- | --- | --- |
| `HTTP_REQUEST` | `debug` | 모든 API 요청 처리 완료 |
| `AUTH_LOGIN_SUCCESS` | `info` | 로그인 성공 |
| `AUTH_LOGIN_FAILED` | `warn` | 로그인 자격 증명 불일치·입력 누락 |
| `AUTH_TOKEN_REJECTED` | `warn` | 토큰 없음·무효·만료 |
| `RATE_LIMITED` | `warn` | API 요청 한도 또는 로그인 시도 한도 초과 |
| `MESSAGE_SENT` | `info` | 메시지 저장 성공 |
| `MESSAGE_ENCRYPTED` | `debug` | 메시지 내용 암호화 성공 |
| `MESSAGE_REJECTED` | `warn` | 메시지 길이·금지 패턴 검사 거부 |
| `ROOM_DELETED` | `info` | 채팅방 삭제 |
| `SECURITY_POLICY` | `error` | 보안 설정·암복호화 처리 오류 |

### GET /security/logs - 감사 로그 조회
쿼리 파라미터 (모두 선택)
- `level` - `error` | `warn` | `info` | `debug`, 지정 시 해당 레벨 이상(더 중요)인 항목만 반환
- `type` - 이벤트 유형
- `userId` - 특정 사용자의 이벤트만
- `limit` - 반환 최대 건수, 기본값 `50`, 최대 `500`

응답 `200`
```json
{
  "total": 2,
  "returned": 2,
  "level": "info",
  "logs": [
    {
      "id": 12,
      "level": "warn",
      "type": "AUTH_LOGIN_FAILED",
      "message": "Login failed for username 'tester'",
      "userId": 2,
      "method": "POST",
      "path": "/api/auth/login",
      "statusCode": 401,
      "details": { "username": "tester" },
      "createdAt": "2024-05-01T12:00:00.000Z"
    },
    {
      "id": 13,
      "level": "info",
      "type": "MESSAGE_SENT",
      "message": "Message sent in room 1",
      "userId": 1,
      "method": "POST",
      "path": "/api/messages",
      "statusCode": 201,
      "details": { "roomId": 1, "messageId": 1, "encrypted": true, "length": 18 },
      "createdAt": "2024-05-01T12:00:01.000Z"
    }
  ]
}
```
- `total`은 필터 조건에 맞는 전체 건수, `returned`는 이번 응답에 담은 건수
- 정렬은 최신 항목이 앞

오류
- `401` `{ "message": "Access token required" }`
- `400` `{ "message": "Invalid log level" }`

### GET /security/activity - 사용자 활동 요약 조회
쿼리 파라미터 (모두 선택)
- `userId` - 지정 시 해당 사용자 요약 1건, 미지정 시 활동이 기록된 전체 사용자 요약 목록
- `limit` - 사용자별 최근 이벤트 건수, 기본값 `10`, 최대 `50`

응답 `200` (`userId` 지정 시 `activities` 배열에 1건)
```json
{
  "total": 1,
  "activities": [
    {
      "userId": 1,
      "username": "tester",
      "summary": {
        "requests": 42,
        "loginSuccess": 3,
        "loginFailed": 1,
        "messagesSent": 12,
        "rejected": 2,
        "lastActivityAt": "2024-05-01T12:00:01.000Z"
      },
      "recent": [
        {
          "id": 13,
          "level": "info",
          "type": "MESSAGE_SENT",
          "message": "Message sent in room 1",
          "userId": 1,
          "method": "POST",
          "path": "/api/messages",
          "statusCode": 201,
          "details": { "roomId": 1, "messageId": 1, "encrypted": true, "length": 18 },
          "createdAt": "2024-05-01T12:00:01.000Z"
        }
      ]
    }
  ]
}
```
- `requests`는 `HTTP_REQUEST` 누적 수
- `loginSuccess` / `loginFailed`는 로그인 성공·실패 누적 수
- `messagesSent`는 `MESSAGE_SENT` 누적 수
- `rejected`는 `RATE_LIMITED` + `MESSAGE_REJECTED` + `AUTH_TOKEN_REJECTED` + `AUTH_LOGIN_FAILED` 누적 수
- `lastActivityAt`은 해당 사용자의 가장 최근 이벤트 시각, 이벤트가 없으면 `null`

오류
- `401` `{ "message": "Access token required" }`
- `404` `{ "message": "User not found" }`

### GET /security/policy - 보안 정책 조회
- 키 원문·키 지문은 노출하지 않고 활성 여부와 공개 가능한 규칙만 반환

응답 `200`
```json
{
  "encryption": {
    "enabled": true,
    "configured": true,
    "algorithm": "aes-256-gcm",
    "storagePrefix": "enc:v1",
    "fallbackToPlain": true
  },
  "rateLimit": {
    "windowMs": 60000,
    "max": 120
  },
  "login": {
    "maxAttempts": 5,
    "windowMs": 300000,
    "delayMs": 500
  },
  "message": {
    "maxLength": 2000,
    "forbiddenPatterns": [
      { "id": "script-tag", "reason": "script 태그" },
      { "id": "script-protocol", "reason": "javascript: 프로토콜" },
      { "id": "inline-event", "reason": "인라인 이벤트 핸들러" },
      { "id": "sql-injection", "reason": "SQL 문장 조각" },
      { "id": "control-character", "reason": "제어 문자" }
    ]
  },
  "log": {
    "level": "info",
    "maxEntries": 500
  },
  "headers": {
    "response": {
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "X-DNS-Prefetch-Control": "off",
      "Referrer-Policy": "no-referrer",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cache-Control": "no-store",
      "Permissions-Policy": "geolocation=(), microphone=(), camera=()"
    },
    "allowed": [
      "authorization",
      "content-type",
      "content-length",
      "accept",
      "accept-language",
      "origin",
      "x-requested-with"
    ],
    "exposed": ["content-length", "content-type", "content-disposition"]
  },
  "maskedFields": [
    "password",
    "passwd",
    "pwd",
    "token",
    "accessToken",
    "access_token",
    "refreshToken",
    "refresh_token",
    "authorization",
    "auth",
    "secret",
    "jwtSecret",
    "apiKey",
    "api_key",
    "privateKey",
    "session",
    "cookie",
    "setCookie"
  ]
}
```

### 보안 오류 코드
| 코드 | HTTP | 발생 조건 |
| --- | --- | --- |
| `RATE_LIMIT_EXCEEDED` | `429` | 윈도우(`SECURITY_RATE_LIMIT_WINDOW_MS`) 내 요청 수 초과 |
| `LOGIN_ATTEMPTS_EXCEEDED` | `429` | 로그인 실패 횟수 초과 |
| `MESSAGE_TOO_LONG` | `400` | 메시지 내용 길이 초과 |
| `SECURITY_POLICY_VIOLATION` | `403` | 메시지 금지 패턴 검출 |
| `ENCRYPTION_UNAVAILABLE` | `403` | 암호화 활성 + 키 미설정 + 평문 폴백 금지 |
| `ACCESS_TOKEN_REQUIRED` | `401` | `Authorization: Bearer` 헤더 없음 |
| `INVALID_TOKEN` | `403` | 토큰 무효 또는 만료 |
| `ENCRYPTION_KEY_INVALID` | `500` | 환경변수 키가 32바이트 키로 변환 불가 |
| `MESSAGE_CRYPTO_ERROR` | `500` | 암복호화 처리 중 오류 |
| `SECURITY_CONFIG_MISSING` | `500` | 보안 설정 객체 없이 암복호화 요청 |

`429` 응답 예시
```json
{
  "message": "Too many requests",
  "code": "RATE_LIMIT_EXCEEDED",
  "retryAfterMs": 45000
}
```
- `retryAfterMs`는 현재 윈도우가 만료까지 남은 시간
- 로그인 시도 제한 초과 시 `{ "message": "Too many login attempts", "code": "LOGIN_ATTEMPTS_EXCEEDED", "retryAfterMs": 120000 }`

### 보안 환경변수
| 변수 | 설명 | 기본값 |
| --- | --- | --- |
| `MESSAGE_ENCRYPTION_ENABLED` | 메시지 내용 암호화 저장 여부 | `true` |
| `MESSAGE_ENCRYPTION_KEY` | 암호화 키 원문 (16자 이상) | 미설정 시 폴백 정책 적용 |
| `SECURITY_ENCRYPTION_FALLBACK` | 키 미설정 시 평문 저장 허용 여부 | `true` |
| `SECURITY_RATE_LIMIT_WINDOW_MS` | API 요청 한도 집계 윈도우 (ms) | `60000` |
| `SECURITY_RATE_LIMIT_MAX` | 윈도우 내 허용 요청 수 | `120` |
| `SECURITY_LOGIN_MAX_ATTEMPTS` | 로그인 최대 실패 시도 수 | `5` |
| `SECURITY_LOGIN_WINDOW_MS` | 로그인 시도 집계 윈도우 (ms) | `300000` |
| `SECURITY_LOGIN_DELAY_MS` | 로그인 시도 제한 시 지연 시간 (ms) | `500` |
| `SECURITY_MESSAGE_MAX_LENGTH` | 메시지 내용 최대 길이 | `2000` |
| `SECURITY_LOG_LEVEL` | 감사 로그 최소 레벨 (`error`/`warn`/`info`/`debug`) | `info` |
| `SECURITY_LOG_MAX_ENTRIES` | 감사 로그 최대 보관 건수 | `500` |
| `SECURITY_LOG_DIR` | 로그 디렉터리 기준값 | `./data/logs` |

- `SECURITY_LOG_DIR`는 현재 메모리 순환 버퍼 기록만 사용하며, 파일 기록을 위한 경로 기준값으로만 읽어 둠
- 환경변수 값이 형식에 맞지 않으면 기동 시점에 `SecurityConfigError` 로 즉시 실패함
- 키 값·IP 주소·비밀번호는 코드에 두지 않고 환경변수로만 전달함

## 실시간 통신
- WebSocket 연결 주소: ws://localhost:3001

### 클라이언트 → 서버
- 메시지 전송: `{ type: 'message', data: { roomId, content } }`
- 채팅방 입장: `{ type: 'join', data: { roomId, userId } }`
- 사용자 상태 변경: `{ type: 'status', data: { userId, status } }`
- 메시지 읽음 표시: `{ type: 'read', data: { messageId, userId } }`

### 서버 → 클라이언트
- 상태 변경 알림: `{ type: 'statusUpdate', data: { userId, status } }`
- 메시지 수신: `{ type: 'message', data: { message: <메시지 스키마 객체> } }`
- 읽음 표시 알림: `{ type: 'messageRead', data: { messageId, userId } }`
- 첨부 업로드 알림: `{ type: 'attachment', data: { roomId, attachment: <첨부 객체> } }`
- WebSocket 으로 보내는 메시지 `content` 는 암호화 여부와 무관하게 복호화된 평문이며, 보안 검사를 통과하지 못한 메시지는 어떤 이벤트로도 브로드캐스트되지 않음

### 첨부 관련 실시간 흐름
1. 클라이언트가 `POST /attachments/upload`로 첨부를 업로드하면 첨부 객체를 응답 받음
2. 클라이언트가 `POST /messages`로 `attachmentIds`를 포함해 메시지 전송
3. 서버는 방 참여자에게 `message` 이벤트를 브로드캐스트하며, `message.attachments`에 첨부 객체 배열 포함
4. 첨부가 방에 연결된 시점에는 참여자 목록 갱신용 `attachment` 이벤트를 함께 브로드캐스트 가능: `{ type: 'attachment', data: { roomId, attachment } }`
5. 프론트는 `message.attachments`의 `previewUrl`/`downloadUrl`로 미리보기와 다운로드 링크를 생성함

### 메시지 보안 처리 흐름
1. 클라이언트가 `POST /messages` 또는 WebSocket `message` 이벤트로 내용 전송
2. 서버는 길이 검사·금지 패턴 검사를 통과하는지 먼저 판단하고, 위반 시 `400 MESSAGE_TOO_LONG` / `403 SECURITY_POLICY_VIOLATION` 으로 거부
3. 통과한 내용은 저장 시점에 AES-256-GCM 으로 암호화되어 `enc:v1:<iv>:<tag>:<cipher>` 형식으로 저장됨
4. 조회(`GET /messages/{roomId}`)와 브로드캐스트 시점에 복호화해 평문 `content` 로 내보냄
5. 각 단계의 결과는 감사 로그(`MESSAGE_SENT`, `MESSAGE_ENCRYPTED`, `MESSAGE_REJECTED`)에 마스킹된 형태로 기록됨

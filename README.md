# 실시간 채팅 서버

Node.js(Express) 백엔드와 Vite + React 프론트엔드로 구성한 실시간 채팅 서버

## 프로젝트 소개
- 백엔드: Node.js 20 / ESM / Express + ws (WebSocket)
- 프론트엔드: Vite + React (JSX), Vite proxy 경유로 로컬 백엔드만 호출
- 저장: 도메인 데이터는 인메모리 저장소, 첨부 파일과 감사 로그는 로컬 디스크 경로 기준 저장
- API 기준 문서: `API.md` (프론트·백엔드 공통 명세)
- 진행 상태 문서: `ROADMAP.md`

## 프로젝트 구조
```
backend/
  index.js                       Express 앱·WebSocket 서버·라우트·보안 모듈 연결
  src/store.js                   인메모리 도메인 저장소 (users/rooms/messages/attachments)
  src/config/security.js         보안 환경변수 설정·검증, 마스킹 규칙, 정책 상수
  src/services/attachments.js    첨부 업로드·검증·저장·미리보기 메타 서비스
  src/services/crypto.js         메시지 내용 AES-256-GCM 암복호화 서비스
  src/services/auditLog.js       감사 로그 적재·필터·사용자 활동 집계 서비스
  src/middleware/security.js     보안 헤더·요청 로깅·속도 제한·메시지 검사 미들웨어
  test/                          node:test 기반 단위 테스트
frontend/
  src/App.jsx                    로그인·채팅방·메시지·첨부 업로드 흐름
  src/components/                AttachmentPreview 등 UI 컴포넌트
  src/index.css                  전역 스타일
API.md                           엔드포인트·요청/응답 JSON 명세
ROADMAP.md                       단계별 진행 기록
```

## 현재까지 구현된 기능
- 프로젝트 초기 설정 및 뼈대 구성
  - Express 서버 초기화
  - Vite + React 프론트엔드 구조 설정
  - API 명세 정의
  - CORS 및 WebSocket 연결 준비
- 사용자 등록, 로그인, JWT 토큰 기반 인증
  - 프론트엔드 로그인 상태 관리
- 채팅방 생성 및 메시지 전송
  - WebSocket을 통한 메시지 라우팅
- 사용자 목록 및 온라인/오프라인 상태 관리
  - 사용자 리스트 UI, 실시간 상태 업데이트
- 채팅방 저장 및 메시지 히스토리 조회
- 사용자 프로필 및 설정
  - 프로필 수정, 닉네임 변경, 테마 설정 저장
- 채팅방 참여 및 관리
  - 채팅방 초대, 참여자 목록, 관리자 권한 부여, 채팅방 삭제
- 실시간 알림 및 메시지 읽음 표시
  - 읽음 표시 API, WebSocket 실시간 읽음 전송, 읽음 상태 UI
- 다중 채팅방 및 그룹 채팅
  - 그룹 채팅방 생성, 멀티플 채팅방 지원, 방 정보 수정
- 메시지 파일 첨부 및 미리보기 (10단계)
  - base64 페이로드 기반 파일 첨부 업로드 API (`POST /api/attachments/upload`)
  - 이미지/일반 파일 판별(`kind`) 및 확장자·MIME 타입 추론
  - 파일명 정리, 최대 용량 검사, 허용 MIME 타입 검사
  - 첨부 파일을 로컬 디스크에 저장하고 원본 스트림으로 재제공
  - 다운로드 URL(`GET /api/attachments/{id}`) 및 인라인 미리보기 URL(`GET /api/attachments/{id}/inline`)
  - 미리보기 메타 조회 API (`GET /api/attachments/{id}/preview`, 사람이 읽는 용량 표기 포함)
  - 메시지 스키마의 `attachments` 배열 연동 및 메시지 전송 시 첨부 연결
  - WebSocket 첨부 업로드 알림(`attachment` 이벤트) 브로드캐스트
  - 프론트엔드 파일 선택·base64 변환·업로드 후 메시지 전송 흐름
  - 이미지 썸네일 / 일반 파일 카드 미리보기 컴포넌트(`AttachmentPreview`)
  - 첨부 실패(용량 초과, 허용되지 않은 타입, 업로드 실패) 오류 상태 표시
  - 첨부 다운로드 링크를 통한 파일 공유
- 보안 강화 및 로그 관리 (11단계)
  - 메시지 내용 AES-256-GCM 암호화 저장 및 저장 형식 고정(`enc:v1:<iv>:<tag>:<cipher>`)
  - 저장 시점 암호화·조회 시점 복호화 헬퍼와 암호화 이전 평문 데이터 폴백
  - 암호화 키 미설정 시 평문 저장 또는 거부 정책 선택(`SECURITY_ENCRYPTION_FALLBACK`)
  - 감사 로그 적재(HTTP 요청, 로그인 성공/실패, 토큰 거부, 속도 제한 초과, 메시지 전송, 방 삭제)
  - 로그 레벨 필터, 사용자별 필터, 최근 N건 조회, 최대 항목 수 기준 순환 버퍼
  - 비밀번호·토큰·키 필드 및 문자열 속 비밀값 마스킹 규칙
  - 모든 응답에 적용하는 보안 헤더(`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control` 등)
  - 요청 단위 활동 로깅 미들웨어와 마스킹된 요청 기록
  - 로그인 시도 횟수 기반 지연·거부 정책
  - API 요청 속도 제한(윈도우 카운터, 초과 시 `429`)
  - 메시지 최대 길이 검사와 금지 패턴(script 태그, `javascript:` 프로토콜, 인라인 이벤트, SQL 문장 조각, 제어 문자)
  - 사용자별 활동 요약 집계(요청 수, 로그인 성공/실패, 메시지 전송 수, 거부 수, 최근 활동 시각)
  - 보안 조회 API(`GET /api/security/logs`, `GET /api/security/activity`, `GET /api/security/policy`)
  - 오류 응답 시 마스킹된 로그 남기기와 보안 설정값 검증(기동 시 즉시 실패)

## 실행 방법

### 요구 사항
- Node.js 20 이상
- npm

### 백엔드 실행
```
cd backend
npm install
npm run dev
```

### 프론트엔드 실행
```
cd frontend
npm install
npm run dev
```

### 주소
- 백엔드 HTTP 서버: `http://localhost:3000`
- WebSocket 서버: `ws://localhost:3001`
- 프론트엔드 개발 서버: `http://localhost:5173` (Vite proxy가 `/api` 요청을 백엔드로 전달)

### 테스트 실행
```
cd backend
npm test
```
- `node:test` 기반 단위 테스트로 첨부 검증·용량 초과·허용되지 않은 타입·저장/조회·미리보기 메타를 확인
- `backend/test/security.test.js` 로 암호화 왕복(암호화 → 복호화), 암호화 문자열 형식 판별, 키 미설정 정책, 평문 메시지 폴백, 감사 로그 적재·레벨 필터·순환 한계·민감정보 마스킹, 로그인 시도 제한 및 속도 제한 판단, 사용자 활동 요약 집계를 확인
- 테스트는 별도 저장소 인스턴스·임시 디렉터리·독립 보안 설정 객체를 사용하므로 실행 중인 서버 데이터에 영향을 주지 않음

## 환경변수
코드가 아닌 환경변수로만 설정하며, 커밋 대상이 아닙니다.

### 서버 / 첨부
| 변수 | 설명 | 기본값 |
| --- | --- | --- |
| `PORT` | 백엔드 HTTP 서버 포트 | `3000` |
| `WS_PORT` | WebSocket 서버 포트 | `3001` |
| `JWT_SECRET` | JWT 서명 키 | 미설정 시 경고 후 거부 |
| `JWT_TTL` | JWT 유효 기간 | `1h` |
| `ATTACHMENT_DIR` | 첨부 파일 저장 디렉터리 | `./data/attachments` |
| `ATTACHMENT_MAX_SIZE` | 파일당 최대 용량 (바이트) | `5242880` (5MB) |
| `ATTACHMENT_ALLOWED_TYPES` | 허용 MIME 타입, 쉼표 구분 | `image/png,image/jpeg,image/gif,image/webp,application/pdf,text/plain` |

### 보안 / 로그
| 변수 | 설명 | 기본값 |
| --- | --- | --- |
| `MESSAGE_ENCRYPTION_KEY` | 메시지 암호화 키 원문 (최소 16자, SHA-256으로 32바이트 키 변환) | 미설정 |
| `MESSAGE_ENCRYPTION_ENABLED` | 메시지 암호화 저장 활성 여부 (`true`/`false`) | `true` |
| `SECURITY_ENCRYPTION_FALLBACK` | 키 미설정 시 평문 저장 허용 여부 (`true`=평문, `false`=거부) | `true` |
| `SECURITY_RATE_LIMIT_WINDOW_MS` | API 요청 속도 제한 윈도우 (ms) | `60000` |
| `SECURITY_RATE_LIMIT_MAX` | 윈도우당 허용 요청 수 | `120` |
| `SECURITY_LOGIN_MAX_ATTEMPTS` | 로그인 허용 시도 횟수 | `5` |
| `SECURITY_LOGIN_WINDOW_MS` | 로그인 시도 집계 윈도우 (ms) | `300000` |
| `SECURITY_LOGIN_DELAY_MS` | 시도 초과 시 응답 지연 (ms) | `500` |
| `SECURITY_MESSAGE_MAX_LENGTH` | 메시지 내용 최대 길이 | `2000` |
| `SECURITY_LOG_LEVEL` | 감사 로그 레벨 (`error`/`warn`/`info`/`debug`) | `info` |
| `SECURITY_LOG_MAX_ENTRIES` | 감사 로그 메모리 버퍼 최대 항목 수 | `500` |
| `SECURITY_LOG_DIR` | 감사 로그 파일 저장 디렉터리 | `./data/logs` |

설정 예시 (PowerShell)
```
$env:JWT_SECRET = "<직접 입력>"
$env:MESSAGE_ENCRYPTION_KEY = "<직접 입력>"
$env:ATTACHMENT_DIR = "./data/attachments"
$env:ATTACHMENT_MAX_SIZE = "5242880"
$env:SECURITY_RATE_LIMIT_WINDOW_MS = "60000"
$env:SECURITY_RATE_LIMIT_MAX = "120"
$env:SECURITY_LOG_LEVEL = "info"
```

설정 예시 (macOS/Linux)
```
export JWT_SECRET="<직접 입력>"
export MESSAGE_ENCRYPTION_KEY="<직접 입력>"
export ATTACHMENT_DIR="./data/attachments"
export ATTACHMENT_MAX_SIZE="5242880"
export SECURITY_RATE_LIMIT_WINDOW_MS="60000"
export SECURITY_RATE_LIMIT_MAX="120"
export SECURITY_LOG_LEVEL="info"
```

- 첨부 저장 디렉터리와 로그 디렉터리는 `.gitignore`의 `data/` 규칙에서 제외되어 커밋되지 않음
- 허용 타입에 없는 MIME 또는 최대 용량을 초과한 업로드는 `415` / `413` 응답으로 거부됨
- 암호화 키 미설정 시 `SECURITY_ENCRYPTION_FALLBACK=true` 면 평문 저장 경고, `false` 면 암호화 대상 요청 거부
- 보안 설정값 오류(불린·정수 형식 오류, 키 길이 부족, 알 수 없는 로그 레벨)는 기동 시 `SecurityConfigError` 로 즉시 실패
- 감사 로그에는 비밀번호·토큰·키 필드가 `***` 로 마스킹되어 기록됨

## API 명세
- 엔드포인트 목록, 요청/응답 JSON 예시, 오류 코드 정의는 `API.md` 참조
- 첨부 업로드 요청 본문은 `{ fileName, mimeType, data }` 형식의 base64 문자열 사용
- 메시지 응답의 `attachments`는 첨부 없는 경우에도 빈 배열 `[]`로 항상 존재
- 메시지 `content` 는 저장 시점 암호화, 응답 시점 복호화 규칙을 따르며 클라이언트는 평문 문자열을 받음
- 보안 조회 엔드포인트: `GET /api/security/logs` (레벨·사용자 필터 로그 목록), `GET /api/security/activity` (사용자별 활동 요약), `GET /api/security/policy` (현재 적용 중인 보안 정책 스냅샷)
- 보안 관련 오류 코드: `400` 메시지 길이 초과·금지 패턴, `401` 토큰 없음, `403` 토큰 무효·권한 없음·암호화 거부, `429` 요청 한도 초과

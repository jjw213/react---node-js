# 실시간 채팅 서버

Node.js(Express) 백엔드와 Vite + React 프론트엔드로 구성한 실시간 채팅 서버

## 프로젝트 소개
- 백엔드: Node.js 20 / ESM / Express + ws (WebSocket)
- 프론트엔드: Vite + React (JSX), Vite proxy 경유로 로컬 백엔드만 호출
- 저장: 도메인 데이터는 인메모리 저장소, 첨부 파일은 로컬 디스크 저장
- API 기준 문서: `API.md` (프론트·백엔드 공통 명세)
- 진행 상태 문서: `ROADMAP.md`

## 프로젝트 구조
```
backend/
  index.js                 Express 앱·WebSocket 서버·라우트 연결
  src/store.js             인메모리 도메인 저장소 (users/rooms/messages/attachments)
  src/services/attachments.js  첨부 업로드·검증·저장·미리보기 메타 서비스
  test/                    node:test 기반 단위 테스트
frontend/
  src/App.jsx              로그인·채팅방·메시지·첨부 업로드 흐름
  src/components/          AttachmentPreview 등 UI 컴포넌트
  src/index.css            전역 스타일
API.md                     엔드포인트·요청/응답 JSON 명세
ROADMAP.md                 단계별 진행 기록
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
- 테스트는 별도 저장소 인스턴스와 임시 디렉터리를 사용하므로 실행 중인 서버 데이터에 영향을 주지 않음

## 환경변수
코드가 아닌 환경변수로만 설정하며, 커밋 대상이 아닙니다.

| 변수 | 설명 | 기본값 |
| --- | --- | --- |
| `PORT` | 백엔드 HTTP 서버 포트 | `3000` |
| `JWT_SECRET` | JWT 서명 키 | 미설정 시 경고 후 거부 |
| `ATTACHMENT_DIR` | 첨부 파일 저장 디렉터리 | `./data/attachments` |
| `ATTACHMENT_MAX_SIZE` | 파일당 최대 용량 (바이트) | `5242880` (5MB) |
| `ATTACHMENT_ALLOWED_TYPES` | 허용 MIME 타입, 쉼표 구분 | `image/png,image/jpeg,image/gif,image/webp,application/pdf,text/plain` |

설정 예시 (PowerShell)
```
$env:JWT_SECRET = "<직접 입력>"
$env:ATTACHMENT_DIR = "./data/attachments"
$env:ATTACHMENT_MAX_SIZE = "5242880"
```

설정 예시 (macOS/Linux)
```
export JWT_SECRET="<직접 입력>"
export ATTACHMENT_DIR="./data/attachments"
export ATTACHMENT_MAX_SIZE="5242880"
```

- 첨부 저장 디렉터리는 `.gitignore`의 `data/` 규칙에서 제외되어 커밋되지 않음
- 허용 타입에 없는 MIME 또는 최대 용량을 초과한 업로드는 `415` / `413` 응답으로 거부됨

## API 명세
- 엔드포인트 목록, 요청/응답 JSON 예시, 오류 코드 정의는 `API.md` 참조
- 첨부 업로드 요청 본문은 `{ fileName, mimeType, data }` 형식의 base64 문자열 사용
- 메시지 응답의 `attachments`는 첨부 없는 경우에도 빈 배열 `[]`로 항상 존재

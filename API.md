# 채팅 서버 API 명세

이 문서는 프론트엔드와 백엔드가 함께 참조하는 단일 기준 명세입니다.

## 공통 사항
- 백엔드 베이스 URL: `http://localhost:3000`
- 프론트엔드는 Vite proxy를 통해 `/api` 접두어 요청을 백엔드로 전달하며, 아래 경로는 프록시 적용 기준임
- WebSocket 주소: `ws://localhost:3001`
- 인증이 필요한 요청은 `Authorization: Bearer <token>` 헤더 포함
- 오류 응답 형식: `{ "message": "<오류 설명>" }`
- 시간 값은 ISO 8601 문자열(`new Date().toISOString()`) 사용
- 상태 코드
  - `200` 조회/수정 성공
  - `201` 생성 성공
  - `400` 요청 값 누락·형식 오류·제한 초과
  - `401` 인증 토큰 없음
  - `403` 토큰 무효·권한 없음
  - `404` 대상 리소스 없음
  - `409` 중복 리소스
  - `413` 첨부 용량 초과
  - `415` 허용되지 않은 첨부 타입

## 인증
- POST /auth/register - 사용자 등록
- POST /auth/login - 로그인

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
- `404` `{ "message": "Attachment not found" }`
- `403` `{ "message": "Permission denied" }`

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

### 첨부 관련 실시간 흐름
1. 클라이언트가 `POST /attachments/upload`로 첨부를 업로드하면 첨부 객체를 응답 받음
2. 클라이언트가 `POST /messages`로 `attachmentIds`를 포함해 메시지 전송
3. 서버는 방 참여자에게 `message` 이벤트를 브로드캐스트하며, `message.attachments`에 첨부 객체 배열 포함
4. 첨부가 방에 연결된 시점에는 참여자 목록 갱신용 `attachment` 이벤트를 함께 브로드캐스트 가능: `{ type: 'attachment', data: { roomId, attachment } }`
5. 프론트는 `message.attachments`의 `previewUrl`/`downloadUrl`로 미리보기와 다운로드 링크를 생성함

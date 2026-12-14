# 채팅 서버 API 명세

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
  - 메시지 전송: { type: 'message', data: { roomId, content } }
  - 채팅방 입장: { type: 'join', data: { roomId, userId } }
  - 사용자 상태 변경: { type: 'status', data: { userId, status } }
  - 메시지 읽음 표시: { type: 'read', data: { messageId, userId } }
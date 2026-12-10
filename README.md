# 실시간 채팅 서버

Node.js Express 백엔드와 Vite + React 프론트엔드로 구축된 실시간 채팅 서버입니다.

## 현재까지 구현된 기능
- 프로젝트 초기 설정 및 뼈대 구성
- Express 서버 초기화
- Vite + React 프론트엔드 구조 설정
- API 명세 정의
- CORS 및 WebSocket 연결 준비
- 사용자 등록, 로그인, JWT 토큰 기반 인증 시스템 구현
- 프론트엔드에서 로그인 상태 관리
- 채팅방 생성 API 구현
- 실시간 메시지 전송 기능
- WebSocket 통한 메시지 라우팅 구현
- 사용자 목록 조회 및 실시간 상태 관리 기능
- 채팅방 저장 및 메시지 히스토리 조회 기능
- 사용자 프로필 수정, 닉네임 변경, 테마 설정 기능
- 채팅방 참여 및 관리 기능
  - 채팅방 초대 기능
  - 참여자 목록 조회 기능
  - 관리자 권한 부여 기능
  - 채팅방 삭제 기능

## 실행 방법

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

백엔드 서버는 localhost:3000에서 실행됩니다.
프론트엔드는 localhost:5173에서 실행됩니다.
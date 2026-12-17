import React, { useState, useEffect, useRef } from 'react';
import AttachmentPreview from './components/AttachmentPreview.jsx';

// 허용 타입은 백엔드 ATTACHMENT_ALLOWED_TYPES 기본값과 맞춥니다.
const ATTACHMENT_ACCEPT = 'image/png,image/jpeg,image/gif,image/webp,application/pdf,text/plain';

// 한 메시지에 함께 보낼 수 있는 첨부 개수 상한
const MAX_PENDING_ATTACHMENTS = 5;

/** 파일을 base64 문자열로 변환합니다. data URL 접두어는 제거한 값만 반환합니다. */
function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIndex = result.indexOf(',');
      const base64 = commaIndex === -1 ? result : result.slice(commaIndex + 1);
      if (base64 === '') {
        reject(new Error('빈 파일은 첨부할 수 없습니다.'));
        return;
      }
      resolve(base64);
    };

    reader.onerror = () => {
      reject(new Error('파일을 읽지 못했습니다.'));
    };

    reader.readAsDataURL(file);
  });
}

function App() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  const [users, setUsers] = useState([]);
  const [ws, setWs] = useState(null);
  const [currentUser, setCurrentUser] = useState(null);
  const [nickname, setNickname] = useState('');
  const [theme, setTheme] = useState('light');
  const [rooms, setRooms] = useState([]);
  const [messages, setMessages] = useState({});
  const [currentRoomId, setCurrentRoomId] = useState(null);
  const [newMessage, setNewMessage] = useState('');
  const [newRoomName, setNewRoomName] = useState('');
  const [editingRoomId, setEditingRoomId] = useState(null);
  const [editRoomName, setEditRoomName] = useState('');
  // 업로드 완료 후 메시지 전송까지 대기 중인 첨부 목록
  const [pendingAttachments, setPendingAttachments] = useState([]);
  const [isUploading, setIsUploading] = useState(false);
  const [attachmentError, setAttachmentError] = useState('');
  const fileInputRef = useRef(null);

  // Initialize WebSocket connection
  useEffect(() => {
    if (isLoggedIn) {
      const websocket = new WebSocket('ws://localhost:3001');

      websocket.onopen = () => {
        console.log('WebSocket connected');
        // Send login status to server
        websocket.send(JSON.stringify({
          type: 'status',
          data: { userId: JSON.parse(atob(token.split('.')[1])).id, status: 'online' }
        }));
      };

      websocket.onmessage = (event) => {
        const data = JSON.parse(event.data);
        console.log('Received WebSocket message:', data);

        if (data.type === 'statusUpdate') {
          setUsers(prevUsers =>
            prevUsers.map(user =>
              user.id === data.data.userId
                ? { ...user, status: data.data.status }
                : user
            )
          );
        }

        if (data.type === 'messageRead') {
          const { messageId, userId } = data.data;
          // Update message read status in UI
          setMessages(prevMessages => {
            const roomMessages = prevMessages[currentRoomId] || [];
            const updatedMessages = roomMessages.map(msg => {
              if (msg.id === messageId) {
                const isRead = msg.readBy.includes(userId);
                return { ...msg, readBy: isRead ? msg.readBy : [...msg.readBy, userId] };
              }
              return msg;
            });
            return { ...prevMessages, [currentRoomId]: updatedMessages };
          });
        }
      };

      websocket.onclose = () => {
        console.log('WebSocket disconnected');
      };

      setWs(websocket);
    }

    return () => {
      if (ws) {
        ws.close();
      }
    };
  }, [isLoggedIn, token]);

  const handleRegister = async (e) => {
    e.preventDefault();
    try {
      const response = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });

      const data = await response.json();
      if (response.ok) {
        setToken(data.token);
        setIsLoggedIn(true);
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Registration failed');
    }
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });

      const data = await response.json();
      if (response.ok) {
        setToken(data.token);
        setIsLoggedIn(true);
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Login failed');
    }
  };

  const handleLogout = () => {
    if (ws) {
      // Send offline status before logout
      ws.send(JSON.stringify({
        type: 'status',
        data: { userId: JSON.parse(atob(token.split('.')[1])).id, status: 'offline' }
      }));
    }

    setToken('');
    setIsLoggedIn(false);
    setUsername('');
    setPassword('');
    setUsers([]);
    setCurrentUser(null);
    setPendingAttachments([]);
    setAttachmentError('');
    setIsUploading(false);
  };

  // Fetch users list when logged in
  useEffect(() => {
    if (isLoggedIn && token) {
      const fetchUsers = async () => {
        try {
          const response = await fetch('/api/users', {
            headers: { 'Authorization': `Bearer ${token}` }
          });

          const data = await response.json();
          if (response.ok) {
            setUsers(data);
          } else {
            setError(data.message);
          }
        } catch (err) {
          setError('Failed to fetch users');
        }
      };

      fetchUsers();

      // Fetch current user profile
      const fetchCurrentUser = async () => {
        try {
          const userId = JSON.parse(atob(token.split('.')[1])).id;
          const response = await fetch(`/api/users/${userId}`, {
            headers: { 'Authorization': `Bearer ${token}` }
          });

          const data = await response.json();
          if (response.ok) {
            setCurrentUser(data);
            setNickname(data.nickname);
            setTheme(data.theme);
          } else {
            setError(data.message);
          }
        } catch (err) {
          setError('Failed to fetch user profile');
        }
      };

      fetchCurrentUser();

      // Fetch rooms
      const fetchRooms = async () => {
        try {
          const response = await fetch('/api/rooms', {
            headers: { 'Authorization': `Bearer ${token}` }
          });

          const data = await response.json();
          if (response.ok) {
            setRooms(data);
          } else {
            setError(data.message);
          }
        } catch (err) {
          setError('Failed to fetch rooms');
        }
      };

      fetchRooms();
    }
  }, [isLoggedIn, token]);

  const handleProfileUpdate = async () => {
    if (!token || !currentUser) return;

    try {
      const userId = currentUser.id;
      const response = await fetch(`/api/users/${userId}/profile`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ nickname })
      });

      const data = await response.json();
      if (response.ok) {
        setCurrentUser({ ...currentUser, nickname });
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to update profile');
    }
  };

  const handleThemeUpdate = async () => {
    if (!token || !currentUser) return;

    try {
      const userId = currentUser.id;
      const response = await fetch(`/api/users/${userId}/theme`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ theme })
      });

      const data = await response.json();
      if (response.ok) {
        setCurrentUser({ ...currentUser, theme });
        setError('');
        // Apply theme to body
        document.body.className = theme;
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to update theme');
    }
  };

  const handleCreateRoom = async () => {
    if (!newRoomName.trim()) return;

    try {
      const response = await fetch('/api/rooms', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ name: newRoomName })
      });

      const data = await response.json();
      if (response.ok) {
        setRooms(prev => [...prev, data.room]);
        setNewRoomName('');
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to create room');
    }
  };

  const handleJoinRoom = async (roomId) => {
    setCurrentRoomId(roomId);
    setAttachmentError('');
    setPendingAttachments([]);
    // Fetch messages for the room
    try {
      const response = await fetch(`/api/messages/${roomId}`, {
        headers: { 'Authorization': `Bearer ${token}` }
      });

      const data = await response.json();
      if (response.ok) {
        setMessages(prev => ({ ...prev, [roomId]: data }));
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to fetch messages');
    }
  };

  /** Upload a single file and return the attachment record from the server. */
  const uploadAttachment = async (file) => {
    const data = await readFileAsBase64(file);

    const response = await fetch('/api/attachments/upload', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`
      },
      body: JSON.stringify({
        fileName: file.name,
        mimeType: file.type,
        data
      })
    });

    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error((payload && payload.message) || '첨부 업로드에 실패했습니다.');
    }
    return payload.attachment;
  };

  const resetFileInput = () => {
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  // Read selected files, upload them, and keep results as pending attachments
  const handleFileChange = async (event) => {
    const files = Array.from(event.target.files || []);
    if (files.length === 0) return;

    if (pendingAttachments.length + files.length > MAX_PENDING_ATTACHMENTS) {
      setAttachmentError(`첨부는 한 메시지당 ${MAX_PENDING_ATTACHMENTS}개까지 보낼 수 있습니다.`);
      resetFileInput();
      return;
    }

    setIsUploading(true);
    setAttachmentError('');

    const uploaded = [];
    for (const file of files) {
      try {
        uploaded.push(await uploadAttachment(file));
      } catch (err) {
        setAttachmentError(err.message);
      }
    }

    if (uploaded.length > 0) {
      setPendingAttachments(prev => [...prev, ...uploaded]);
    }

    setIsUploading(false);
    resetFileInput();
  };

  const handleRemovePendingAttachment = (attachmentId) => {
    setPendingAttachments(prev => prev.filter(item => item.id !== attachmentId));
    setAttachmentError('');
  };

  const handleSendMessage = async () => {
    const content = newMessage.trim();
    if (!currentRoomId) return;

    if (content === '' && pendingAttachments.length === 0) {
      setAttachmentError('메시지 내용 또는 첨부 파일이 필요합니다.');
      return;
    }

    try {
      const response = await fetch('/api/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({
          roomId: currentRoomId,
          content,
          attachmentIds: pendingAttachments.map(item => item.id)
        })
      });

      const data = await response.json();
      if (response.ok) {
        setMessages(prev => {
          const roomMessages = prev[currentRoomId] || [];
          return { ...prev, [currentRoomId]: [...roomMessages, data.message] };
        });
        setNewMessage('');
        setPendingAttachments([]);
        setAttachmentError('');
        setError('');
      } else if (response.status === 404) {
        // 업로드는 됐지만 서버에 남지 않은 첨부는 목록에서 내려야 합니다.
        setPendingAttachments([]);
        setAttachmentError(data.message);
      } else {
        setAttachmentError(data.message);
      }
    } catch (err) {
      setError('Failed to send message');
    }
  };

  const handleMarkAsRead = async (messageId) => {
    try {
      const response = await fetch(`/api/messages/${messageId}/read`, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });

      const data = await response.json();
      if (response.ok) {
        // Update UI immediately
        setMessages(prev => {
          const roomMessages = prev[currentRoomId] || [];
          const updatedMessages = roomMessages.map(msg => {
            if (msg.id === messageId) {
              return { ...msg, readBy: [...msg.readBy, JSON.parse(atob(token.split('.')[1])).id] };
            }
            return msg;
          });
          return { ...prev, [currentRoomId]: updatedMessages };
        });
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to mark as read');
    }
  };

  const handleUpdateRoom = async (roomId, newName) => {
    try {
      const response = await fetch(`/api/rooms/${roomId}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ name: newName })
      });

      const data = await response.json();
      if (response.ok) {
        setRooms(prev =>
          prev.map(room =>
            room.id === roomId ? { ...room, name: newName } : room
          )
        );
        setEditingRoomId(null);
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to update room');
    }
  };

  const handleDeleteRoom = async (roomId) => {
    try {
      const response = await fetch(`/api/rooms/${roomId}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });

      const data = await response.json();
      if (response.ok) {
        setRooms(prev => prev.filter(room => room.id !== roomId));
        if (currentRoomId === roomId) {
          setCurrentRoomId(null);
          setPendingAttachments([]);
          setMessages(prev => {
            const newMessages = { ...prev };
            delete newMessages[roomId];
            return newMessages;
          });
        }
        setError('');
      } else {
        setError(data.message);
      }
    } catch (err) {
      setError('Failed to delete room');
    }
  };

  const currentMessages = currentRoomId ? messages[currentRoomId] || [] : [];

  return (
    <div className="app">
      <h1>채팅 서버</h1>

      {!isLoggedIn ? (
        <div>
          <h2>로그인</h2>
          <form onSubmit={handleLogin}>
            <input
              type="text"
              placeholder="사용자명"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="비밀번호"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit">로그인</button>
          </form>

          <h2>회원가입</h2>
          <form onSubmit={handleRegister}>
            <input
              type="text"
              placeholder="사용자명"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="비밀번호"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit">회원가입</button>
          </form>

          {error && <p style={{ color: 'red' }}>{error}</p>}
        </div>
      ) : (
        <div>
          <p>로그인되었습니다.</p>
          <button onClick={handleLogout}>로그아웃</button>

          {currentUser && (
            <div>
              <h2>사용자 설정</h2>
              <div>
                <label>닉네임: </label>
                <input
                  type="text"
                  value={nickname}
                  onChange={(e) => setNickname(e.target.value)}
                />
                <button onClick={handleProfileUpdate}>닉네임 변경</button>
              </div>

              <div>
                <label>테마: </label>
                <select value={theme} onChange={(e) => setTheme(e.target.value)}>
                  <option value="light">라이트</option>
                  <option value="dark">다크</option>
                </select>
                <button onClick={handleThemeUpdate}>테마 변경</button>
              </div>
            </div>
          )}

          <h2>사용자 목록</h2>
          <ul>
            {users.map(user => (
              <li key={user.id}>
                {user.username} -
                <span className={`status ${user.status}`}>
                  {user.status}
                </span>
              </li>
            ))}
          </ul>

          <div>
            <h2>채팅방</h2>
            <div>
              <input
                type="text"
                value={newRoomName}
                onChange={(e) => setNewRoomName(e.target.value)}
                placeholder="채팅방 이름"
              />
              <button onClick={handleCreateRoom}>채팅방 생성</button>
            </div>

            <ul>
              {rooms.map(room => (
                <li key={room.id}>
                  {editingRoomId === room.id ? (
                    <div>
                      <input
                        type="text"
                        value={editRoomName}
                        onChange={(e) => setEditRoomName(e.target.value)}
                      />
                      <button onClick={() => handleUpdateRoom(room.id, editRoomName)}>저장</button>
                      <button onClick={() => setEditingRoomId(null)}>취소</button>
                    </div>
                  ) : (
                    <div>
                      <span>{room.name}</span>
                      <button onClick={() => {
                        setEditingRoomId(room.id);
                        setEditRoomName(room.name);
                      }}>수정</button>
                      <button onClick={() => handleDeleteRoom(room.id)}>삭제</button>
                      <button onClick={() => handleJoinRoom(room.id)}>입장</button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </div>

          {currentRoomId && (
            <div>
              <h2>채팅방 #{currentRoomId}</h2>
              <div className="messages">
                {currentMessages.map(message => (
                  <div key={message.id}>
                    <p>{message.content}</p>
                    {Array.isArray(message.attachments) && message.attachments.length > 0 && (
                      <div className="attachments">
                        {message.attachments.map(attachment => (
                          <AttachmentPreview key={attachment.id} attachment={attachment} />
                        ))}
                      </div>
                    )}
                    <small>{new Date(message.timestamp).toLocaleString()}</small>
                    <button onClick={() => handleMarkAsRead(message.id)}>읽음 표시</button>
                    <span>읽음: {message.readBy.length}</span>
                  </div>
                ))}
              </div>

              {pendingAttachments.length > 0 && (
                <div className="pending-attachments">
                  <p>전송 대기 중인 첨부</p>
                  {pendingAttachments.map(attachment => (
                    <AttachmentPreview
                      key={attachment.id}
                      attachment={attachment}
                      onRemove={() => handleRemovePendingAttachment(attachment.id)}
                    />
                  ))}
                </div>
              )}

              <div className="send-message">
                <input
                  type="text"
                  value={newMessage}
                  onChange={(e) => setNewMessage(e.target.value)}
                  placeholder="메시지 입력"
                />
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  accept={ATTACHMENT_ACCEPT}
                  onChange={handleFileChange}
                  className="file-input"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current && fileInputRef.current.click()}
                  disabled={isUploading}
                >
                  {isUploading ? '업로드 중...' : '파일 첨부'}
                </button>
                <button onClick={handleSendMessage} disabled={isUploading}>전송</button>
              </div>

              {attachmentError && <p className="attachment-error">{attachmentError}</p>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default App;

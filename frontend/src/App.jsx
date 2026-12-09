import React, { useState, useEffect } from 'react';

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
        if (data.type === 'statusUpdate') {
          setUsers(prevUsers => 
            prevUsers.map(user => 
              user.id === data.data.userId 
                ? { ...user, status: data.data.status } 
                : user
            )
          );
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
        </div>
      )}
    </div>
  );
}

export default App;
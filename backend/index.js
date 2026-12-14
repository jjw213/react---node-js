import express from 'express';
import { WebSocketServer } from 'ws';
import cors from 'cors';
import jwt from 'jsonwebtoken';

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());

// In-memory data storage (for demo purposes)
const users = [];
const userStatuses = new Map(); // userId -> status
const rooms = [];
const messages = [];

// JWT secret
const JWT_SECRET = process.env.JWT_SECRET || 'default-secret-key';

// Helper function to generate JWT token
const generateToken = (userId) => {
  return jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: '1h' });
};

// Routes
app.get('/', (req, res) => {
  res.json({ message: 'Chat server is running' });
});

// User registration
app.post('/auth/register', (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }
  
  // Check if user already exists
  const existingUser = users.find(user => user.username === username);
  if (existingUser) {
    return res.status(409).json({ message: 'User already exists' });
  }
  
  // Create new user
  const newUser = {
    id: users.length + 1,
    username,
    password, // In production, hash the password
    theme: 'light', // Default theme
    nickname: username // Default nickname
  };
  
  users.push(newUser);
  
  const token = generateToken(newUser.id);
  
  res.status(201).json({
    message: 'User registered successfully',
    user: {
      id: newUser.id,
      username: newUser.username
    },
    token
  });
});

// User login
app.post('/auth/login', (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }
  
  // Find user
  const user = users.find(u => u.username === username && u.password === password);
  
  if (!user) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }
  
  const token = generateToken(user.id);
  
  // Set user status to online
  userStatuses.set(user.id, 'online');
  
  res.json({
    message: 'Login successful',
    user: {
      id: user.id,
      username: user.username
    },
    token
  });
});

// Middleware to verify JWT token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ message: 'Access token required' });
  }
  
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Get all users with status
app.get('/users', authenticateToken, (req, res) => {
  const usersWithStatus = users.map(user => ({
    id: user.id,
    username: user.username,
    status: userStatuses.get(user.id) || 'offline'
  }));
  
  res.json(usersWithStatus);
});

// Get user by ID
app.get('/users/:id', authenticateToken, (req, res) => {
  const userId = parseInt(req.params.id);
  const user = users.find(u => u.id === userId);
  
  if (!user) {
    return res.status(404).json({ message: 'User not found' });
  }
  
  res.json({
    id: user.id,
    username: user.username,
    nickname: user.nickname,
    theme: user.theme
  });
});

// Update user profile
app.put('/users/:id/profile', authenticateToken, (req, res) => {
  const userId = parseInt(req.params.id);
  const { nickname } = req.body;
  
  const user = users.find(u => u.id === userId);
  
  if (!user) {
    return res.status(404).json({ message: 'User not found' });
  }
  
  // Update nickname
  if (nickname) {
    user.nickname = nickname;
  }
  
  res.json({
    message: 'Profile updated successfully',
    user: {
      id: user.id,
      username: user.username,
      nickname: user.nickname
    }
  });
});

// Update user theme
app.put('/users/:id/theme', authenticateToken, (req, res) => {
  const userId = parseInt(req.params.id);
  const { theme } = req.body;
  
  const user = users.find(u => u.id === userId);
  
  if (!user) {
    return res.status(404).json({ message: 'User not found' });
  }
  
  // Update theme
  if (theme && (theme === 'light' || theme === 'dark')) {
    user.theme = theme;
  } else {
    return res.status(400).json({ message: 'Invalid theme. Use light or dark.' });
  }
  
  res.json({
    message: 'Theme updated successfully',
    user: {
      id: user.id,
      username: user.username,
      theme: user.theme
    }
  });
});

// Get user status endpoint
app.get('/users/status', authenticateToken, (req, res) => {
  const statuses = [];
  users.forEach(user => {
    statuses.push({
      id: user.id,
      username: user.username,
      status: userStatuses.get(user.id) || 'offline'
    });
  });
  
  res.json(statuses);
});

// Get all rooms
app.get('/rooms', authenticateToken, (req, res) => {
  res.json(rooms);
});

// Create a new room
app.post('/rooms', authenticateToken, (req, res) => {
  const { name } = req.body;
  const userId = req.user.id;
  
  if (!name) {
    return res.status(400).json({ message: 'Room name is required' });
  }
  
  // Create new room
  const newRoom = {
    id: rooms.length + 1,
    name,
    creatorId: userId,
    createdAt: new Date(),
    participants: [userId]
  };
  
  rooms.push(newRoom);
  
  res.status(201).json({
    message: 'Room created successfully',
    room: newRoom
  });
});

// Get a specific room by ID
app.get('/rooms/:id', authenticateToken, (req, res) => {
  const roomId = parseInt(req.params.id);
  const room = rooms.find(r => r.id === roomId);
  
  if (!room) {
    return res.status(404).json({ message: 'Room not found' });
  }
  
  res.json(room);
});

// Update room information
app.put('/rooms/:id', authenticateToken, (req, res) => {
  const roomId = parseInt(req.params.id);
  const { name } = req.body;
  const userId = req.user.id;
  
  const room = rooms.find(r => r.id === roomId);
  
  if (!room) {
    return res.status(404).json({ message: 'Room not found' });
  }
  
  // Check if user is the creator or has admin rights
  if (room.creatorId !== userId) {
    return res.status(403).json({ message: 'Permission denied' });
  }
  
  // Update room name if provided
  if (name) {
    room.name = name;
  }
  
  res.json({
    message: 'Room updated successfully',
    room
  });
});

// Delete a room
app.delete('/rooms/:id', authenticateToken, (req, res) => {
  const roomId = parseInt(req.params.id);
  const userId = req.user.id;
  
  const roomIndex = rooms.findIndex(r => r.id === roomId);
  
  if (roomIndex === -1) {
    return res.status(404).json({ message: 'Room not found' });
  }
  
  const room = rooms[roomIndex];
  
  // Check if user is the creator or has admin rights
  if (room.creatorId !== userId) {
    return res.status(403).json({ message: 'Permission denied' });
  }
  
  // Remove room
  rooms.splice(roomIndex, 1);
  
  // Remove messages in this room
  const messagesToRemove = messages.filter(msg => msg.roomId === roomId);
  const messageIds = messagesToRemove.map(msg => msg.id);
  
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messageIds.includes(messages[i].id)) {
      messages.splice(i, 1);
    }
  }
  
  res.json({
    message: 'Room deleted successfully'
  });
});

// Get messages for a room
app.get('/messages/:roomId', authenticateToken, (req, res) => {
  const roomId = parseInt(req.params.roomId);
  const roomMessages = messages.filter(msg => msg.roomId === roomId);
  
  res.json(roomMessages);
});

// Send message to a room
app.post('/messages', authenticateToken, (req, res) => {
  const { roomId, content } = req.body;
  const userId = req.user.id;
  
  if (!roomId || !content) {
    return res.status(400).json({ message: 'Room ID and content are required' });
  }
  
  // Check if user is in the room
  const room = rooms.find(r => r.id === roomId);
  if (!room || !room.participants.includes(userId)) {
    return res.status(403).json({ message: 'Permission denied' });
  }
  
  // Create new message
  const newMessage = {
    id: messages.length + 1,
    roomId,
    userId,
    content,
    timestamp: new Date(),
    readBy: []
  };
  
  messages.push(newMessage);
  
  res.status(201).json({
    message: 'Message sent successfully',
    message: newMessage
  });
});

// Mark message as read
app.put('/messages/:id/read', authenticateToken, (req, res) => {
  const messageId = parseInt(req.params.id);
  const userId = req.user.id;
  
  const message = messages.find(msg => msg.id === messageId);
  
  if (!message) {
    return res.status(404).json({ message: 'Message not found' });
  }
  
  // Check if user is in the room
  const room = rooms.find(r => r.id === message.roomId);
  if (!room || !room.participants.includes(userId)) {
    return res.status(403).json({ message: 'Permission denied' });
  }
  
  // Check if user has already read the message
  if (!message.readBy.includes(userId)) {
    message.readBy.push(userId);
    
    // Broadcast to all clients in the room
    wss.clients.forEach((client) => {
      if (client.readyState === ws.OPEN && client.roomId === message.roomId) {
        client.send(JSON.stringify({
          type: 'messageRead',
          data: { messageId, userId }
        }));
      }
    });
  }
  
  res.json({
    message: 'Message marked as read'
  });
});

// Protected route example
app.get('/protected', authenticateToken, (req, res) => {
  res.json({ message: 'This is a protected route', user: req.user });
});

// WebSocket server setup
const wss = new WebSocketServer({ port: 3001 });

wss.on('connection', (ws) => {
  console.log('New client connected');
  
  ws.on('message', (message) => {
    const data = JSON.parse(message.toString());
    console.log('Received:', data);
    
    // Handle status update
    if (data.type === 'status') {
      const { userId, status } = data.data;
      userStatuses.set(userId, status);
      
      // Broadcast updated status to all clients
      wss.clients.forEach((client) => {
        if (client.readyState === ws.OPEN) {
          client.send(JSON.stringify({
            type: 'statusUpdate',
            data: { userId, status }
          }));
        }
      });
    }
    
    // Handle message read
    if (data.type === 'read') {
      const { messageId, userId } = data.data;
      const message = messages.find(msg => msg.id === messageId);
      
      if (message && !message.readBy.includes(userId)) {
        message.readBy.push(userId);
        
        // Broadcast to all clients in the room
        wss.clients.forEach((client) => {
          if (client.readyState === ws.OPEN && client.roomId === message.roomId) {
            client.send(JSON.stringify({
              type: 'messageRead',
              data: { messageId, userId }
            }));
          }
        });
      }
    }
  });
  
  ws.on('close', () => {
    console.log('Client disconnected');
  });
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
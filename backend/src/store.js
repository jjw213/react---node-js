/**
 * 인메모리 도메인 저장소
 *
 * users / rooms / messages / attachments 컬렉션과 사용자 상태(userStatuses)를
 * 한 곳에서 관리하고, 컬렉션별 다음 id 발급을 담당하는 모듈입니다.
 * 라우터·서비스는 이 저장소만 참조하며, 저장 방식(메모리)을 다른 곳으로 교체할
 * 때도 이 모듈의 인터페이스만 유지하면 됩니다.
 */

const COLLECTION_NAMES = ['users', 'rooms', 'messages', 'attachments'];

const DEFAULT_USER_STATUS = 'offline';
const DEFAULT_THEME = 'light';

function assertCollection(name) {
  if (!COLLECTION_NAMES.includes(name)) {
    throw new Error(`Unknown collection: ${name}`);
  }
}

function toNumber(value) {
  const parsed = Number(value);
  return Number.isNaN(parsed) ? null : parsed;
}

/**
 * 격리된 저장소 인스턴스를 하나 만듭니다.
 * 테스트는 createStore()로 매번 새 인스턴스를 받아 사용합니다.
 */
export function createStore() {
  const collections = {
    users: [],
    rooms: [],
    messages: [],
    attachments: [],
  };

  const sequences = {
    users: 0,
    rooms: 0,
    messages: 0,
    attachments: 0,
  };

  // userId -> 'online' | 'offline' | ...
  const userStatuses = new Map();

  /** 컬렉션 이름으로 다음 id를 발급합니다. */
  const nextId = (collection) => {
    assertCollection(collection);
    sequences[collection] += 1;
    return sequences[collection];
  };

  const insert = (collection, record) => {
    assertCollection(collection);
    const created = { ...record, id: nextId(collection) };
    collections[collection].push(created);
    return created;
  };

  const patch = (collection, id, changes) => {
    assertCollection(collection);
    const target = collections[collection].find((item) => item.id === id);
    if (!target) {
      return null;
    }
    Object.assign(target, changes);
    return target;
  };

  const removeById = (collection, id) => {
    assertCollection(collection);
    const index = collections[collection].findIndex((item) => item.id === id);
    if (index === -1) {
      return false;
    }
    collections[collection].splice(index, 1);
    return true;
  };

  const users = {
    all: () => [...collections.users],
    count: () => collections.users.length,
    byId: (id) => {
      const numericId = toNumber(id);
      if (numericId === null) {
        return null;
      }
      return collections.users.find((user) => user.id === numericId) || null;
    },
    byUsername: (username) =>
      collections.users.find((user) => user.username === username) || null,
    add: ({ username, password, nickname, theme }) =>
      insert('users', {
        username,
        password,
        nickname: nickname || username,
        theme: theme || DEFAULT_THEME,
      }),
    update: (id, changes) => patch('users', toNumber(id), changes),
    remove: (id) => removeById('users', toNumber(id)),
  };

  const rooms = {
    all: () => [...collections.rooms],
    count: () => collections.rooms.length,
    byId: (id) => {
      const numericId = toNumber(id);
      if (numericId === null) {
        return null;
      }
      return collections.rooms.find((room) => room.id === numericId) || null;
    },
    add: ({ name, creatorId, description }) =>
      insert('rooms', {
        name,
        creatorId,
        description: description || '',
        createdAt: new Date().toISOString(),
        participants: [creatorId],
      }),
    update: (id, changes) => patch('rooms', toNumber(id), changes),
    remove: (id) => removeById('rooms', toNumber(id)),
    hasParticipant: (roomId, userId) => {
      const room = rooms.byId(roomId);
      if (!room) {
        return false;
      }
      return room.participants.includes(userId);
    },
    addParticipant: (roomId, userId) => {
      const room = rooms.byId(roomId);
      if (!room || room.participants.includes(userId)) {
        return false;
      }
      room.participants.push(userId);
      return true;
    },
    removeParticipant: (roomId, userId) => {
      const room = rooms.byId(roomId);
      if (!room) {
        return false;
      }
      const index = room.participants.indexOf(userId);
      if (index === -1) {
        return false;
      }
      room.participants.splice(index, 1);
      return true;
    },
  };

  const messages = {
    all: () => [...collections.messages],
    count: () => collections.messages.length,
    byId: (id) => {
      const numericId = toNumber(id);
      if (numericId === null) {
        return null;
      }
      return collections.messages.find((message) => message.id === numericId) || null;
    },
    byRoom: (roomId) => {
      const numericId = toNumber(roomId);
      if (numericId === null) {
        return [];
      }
      return collections.messages.filter((message) => message.roomId === numericId);
    },
    add: ({ roomId, userId, content, attachments }) =>
      insert('messages', {
        roomId,
        userId,
        content: content || '',
        attachments: Array.isArray(attachments) ? attachments : [],
        timestamp: new Date().toISOString(),
        readBy: [],
      }),
    update: (id, changes) => patch('messages', toNumber(id), changes),
    remove: (id) => removeById('messages', toNumber(id)),
    removeByRoom: (roomId) => {
      const numericId = toNumber(roomId);
      if (numericId === null) {
        return 0;
      }
      const before = collections.messages.length;
      const kept = collections.messages.filter((message) => message.roomId !== numericId);
      collections.messages = kept;
      return before - kept.length;
    },
    hasRead: (messageId, userId) => {
      const message = messages.byId(messageId);
      if (!message) {
        return false;
      }
      return message.readBy.includes(userId);
    },
    /** 읽음 처리 후 실제 상태가 바뀌었는지 여부만 반환합니다. */
    markRead: (messageId, userId) => {
      const message = messages.byId(messageId);
      if (!message || message.readBy.includes(userId)) {
        return false;
      }
      message.readBy.push(userId);
      return true;
    },
  };

  const attachments = {
    all: () => [...collections.attachments],
    count: () => collections.attachments.length,
    byId: (id) => {
      const numericId = toNumber(id);
      if (numericId === null) {
        return null;
      }
      return (
        collections.attachments.find((attachment) => attachment.id === numericId) || null
      );
    },
    add: (attachment) => insert('attachments', attachment),
    update: (id, changes) => patch('attachments', toNumber(id), changes),
    remove: (id) => removeById('attachments', toNumber(id)),
    byUploader: (userId) =>
      collections.attachments.filter((attachment) => attachment.uploaderId === userId),
  };

  /** 사용자 온라인/오프라인 상태를 조회합니다. 등록되지 않은 사용자는 offline입니다. */
  const getUserStatus = (userId) => {
    const numericId = toNumber(userId);
    if (numericId === null) {
      return DEFAULT_USER_STATUS;
    }
    return userStatuses.get(numericId) || DEFAULT_USER_STATUS;
  };

  const setUserStatus = (userId, status) => {
    const numericId = toNumber(userId);
    if (numericId === null) {
      return null;
    }
    userStatuses.set(numericId, status);
    return status;
  };

  /** { id, status } 배열을 반환합니다. */
  const getStatusEntries = () =>
    [...userStatuses.entries()].map(([id, status]) => ({ id, status }));

  const clearUserStatus = (userId) => {
    const numericId = toNumber(userId);
    if (numericId === null) {
      return false;
    }
    return userStatuses.delete(numericId);
  };

  /** 모든 컬렉션·시퀀스·상태를 비웁니다. 테스트 격리용으로 사용합니다. */
  const reset = () => {
    collections.users = [];
    collections.rooms = [];
    collections.messages = [];
    collections.attachments = [];
    sequences.users = 0;
    sequences.rooms = 0;
    sequences.messages = 0;
    sequences.attachments = 0;
    userStatuses.clear();
  };

  return {
    COLLECTION_NAMES,
    DEFAULT_USER_STATUS,
    users,
    rooms,
    messages,
    attachments,
    userStatuses,
    getUserStatus,
    setUserStatus,
    getStatusEntries,
    clearUserStatus,
    nextId,
    reset,
  };
}

/** 서버 전역에서 사용하는 기본 저장소 인스턴스 */
export const store = createStore();

export default store;

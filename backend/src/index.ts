import express from 'express';
import { createServer } from 'http';
import { Server, Socket } from 'socket.io';
import cors from 'cors';
import crypto from 'crypto';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
app.use(cors());

const httpServer = createServer(app);
const io = new Server(httpServer, {
  cors: {
    origin: process.env.CORS_ORIGIN || "*",
    methods: ["GET", "POST"]
  }
});

interface User {
  id: string;
  socket: Socket;
  publicKey?: string;
  lastActivity: number;
}

interface Channel {
  id: string;
  creator: User;
  guest?: User;
  lastActivity: number;
}

const channels = new Map<string, Channel>();
const rateLimits = new Map<string, number[]>(); // ip -> timestamps

const INACTIVITY_TIMEOUT = 60000;
const RATE_LIMIT_WINDOW = 60000; // 1 minute
const MAX_REQUESTS = 10;

const checkRateLimit = (ip: string) => {
  const now = Date.now();
  const requests = rateLimits.get(ip) || [];
  const recentRequests = requests.filter(t => now - t < RATE_LIMIT_WINDOW);
  
  if (recentRequests.length >= MAX_REQUESTS) return false;
  
  recentRequests.push(now);
  rateLimits.set(ip, recentRequests);
  return true;
};

// Cleanup inactive channels periodically
setInterval(() => {
  const now = Date.now();
  for (const [channelId, channel] of channels.entries()) {
    if (now - channel.lastActivity > INACTIVITY_TIMEOUT) {
      channel.creator.socket.emit('system-message', 'Channel expired due to inactivity.');
      channel.creator.socket.disconnect(true);
      if (channel.guest) {
        channel.guest.socket.emit('system-message', 'Channel expired due to inactivity.');
        channel.guest.socket.disconnect(true);
      }
      channels.delete(channelId);
    }
  }
  
  // Cleanup rate limits
  for (const [ip, requests] of rateLimits.entries()) {
    const recent = requests.filter(t => now - t < RATE_LIMIT_WINDOW);
    if (recent.length === 0) rateLimits.delete(ip);
    else rateLimits.set(ip, recent);
  }
}, 10000);

const generateCode = () => {
  // 10 character alphanumeric code
  return crypto.randomBytes(8).toString('base64').replace(/[^a-zA-Z0-9]/g, '').substring(0, 10).toUpperCase();
};

io.on('connection', (socket) => {
  const ip = socket.handshake.address;

  socket.on('create-channel', (publicKey: string) => {
    if (!checkRateLimit(ip)) {
      socket.emit('error-message', 'Rate limit exceeded. Try again in a minute.');
      return;
    }

    const channelId = generateCode();
    channels.set(channelId, {
      id: channelId,
      creator: {
        id: socket.id,
        socket: socket,
        publicKey: publicKey,
        lastActivity: Date.now()
      },
      lastActivity: Date.now()
    });

    socket.join(channelId);
    socket.emit('channel-created', channelId);
    console.log(`Channel ${channelId} created.`);
  });

  socket.on('join-channel', ({ channelId, publicKey }) => {
    if (!checkRateLimit(ip)) {
      socket.emit('error-message', 'Rate limit exceeded.');
      return;
    }

    const channel = channels.get(channelId);
    if (!channel) {
      socket.emit('error-message', 'Channel invalid or expired.');
      return;
    }
    if (channel.guest) {
      socket.emit('error-message', 'Channel full.');
      return;
    }

    channel.guest = {
      id: socket.id,
      socket: socket,
      publicKey: publicKey,
      lastActivity: Date.now()
    };
    channel.lastActivity = Date.now();

    socket.join(channelId);
    channel.creator.socket.emit('peer-joined', publicKey);
    socket.emit('channel-joined', channel.creator.publicKey);
    console.log(`User joined ${channelId}`);
  });

  socket.on('send-message', ({ channelId, encryptedMessage }) => {
    const channel = channels.get(channelId);
    if (channel) {
      channel.lastActivity = Date.now();
      if (channel.creator.id === socket.id && channel.guest) {
        channel.guest.socket.emit('receive-message', encryptedMessage);
      } else if (channel.guest && channel.guest.id === socket.id) {
        channel.creator.socket.emit('receive-message', encryptedMessage);
      }
    }
  });

  socket.on('activity', (channelId) => {
    const channel = channels.get(channelId);
    if (channel) channel.lastActivity = Date.now();
  });

  socket.on('disconnect', () => {
    for (const [channelId, channel] of channels.entries()) {
      if (channel.creator.id === socket.id || channel.guest?.id === socket.id) {
        const otherUser = channel.creator.id === socket.id ? channel.guest : channel.creator;
        if (otherUser) {
          otherUser.socket.emit('system-message', 'Peer disconnected. Session wiped.');
          otherUser.socket.disconnect(true);
        }
        channels.delete(channelId);
      }
    }
  });
});

const PORT = process.env.PORT || 3001;
httpServer.listen(PORT, () => {
  console.log(`Hardened server running on port ${PORT}`);
});

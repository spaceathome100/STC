import React, { useState, useEffect, useRef, KeyboardEvent } from 'react';
import { io, Socket } from 'socket.io-client';
import { 
  generateECDHKeyPair, 
  exportPublicKey, 
  importPublicKey, 
  deriveSharedSecret, 
  encryptMessage, 
  decryptMessage 
} from './crypto';

interface TerminalLine {
  id: string;
  type: 'input' | 'output' | 'system' | 'error';
  content: string;
}

type ConnectionState = 'disconnected' | 'connected' | 'secure';

const INACTIVITY_TIMEOUT = 60000;

function App() {
  const [lines, setLines] = useState<TerminalLine[]>([
    { id: 'init-1', type: 'system', content: 'SECURE TERMINAL CHAT v2.0.0 (Hybrid ECDH+AES-GCM)' },
    { id: 'init-2', type: 'system', content: 'Type "help" for a list of commands.' },
  ]);
  const [inputValue, setInputValue] = useState('');
  const [connectionState, setConnectionState] = useState<ConnectionState>('disconnected');
  const [channelId, setChannelId] = useState<string | null>(null);
  const [socket, setSocket] = useState<Socket | null>(null);

  const [keys, setKeys] = useState<CryptoKeyPair | null>(null);
  const [sessionKey, setSessionKey] = useState<CryptoKey | null>(null);
  
  const outboundSeq = useRef(0);
  const inboundSeq = useRef(-1);

  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const inactivityTimerRef = useRef<NodeJS.Timeout | null>(null);

  useEffect(() => {
    const initCrypto = async () => {
      try {
        const generatedKeys = await generateECDHKeyPair();
        setKeys(generatedKeys);
        appendLine('system', 'ECDH P-256 session keys generated locally.');
      } catch (err) {
        appendLine('error', 'Critical: Cryptographic initialization failed.');
      }
    };
    initCrypto();

    const apiUrl = import.meta.env.VITE_API_URL || 'http://localhost:3001';
    const newSocket = io(apiUrl);
    setSocket(newSocket);

    newSocket.on('connect', () => setConnectionState('connected'));
    newSocket.on('disconnect', () => {
      setConnectionState('disconnected');
      purgeSession();
      appendLine('error', 'Connection lost.');
    });

    return () => { newSocket.disconnect(); };
  }, []);

  useEffect(() => {
    if (!socket || !keys) return;

    const handleChannelCreated = (id: string) => {
      setChannelId(id);
      appendLine('system', `Channel active. Access Code: ${id}`);
    };

    const handlePeerJoined = async (peerPubKeyB64: string) => {
      try {
        const peerKey = await importPublicKey(peerPubKeyB64);
        const derivedKey = await deriveSharedSecret(keys.privateKey, peerKey);
        setSessionKey(derivedKey);
        setConnectionState('secure');
        await simulateEncryptionSequence();
        appendLine('system', 'SECURE TUNNEL ESTABLISHED (AES-256-GCM).');
      } catch (err) {
        appendLine('error', 'Key exchange protocol error.');
      }
    };

    const handleChannelJoined = async (peerPubKeyB64: string) => {
      try {
        const peerKey = await importPublicKey(peerPubKeyB64);
        const derivedKey = await deriveSharedSecret(keys.privateKey, peerKey);
        setSessionKey(derivedKey);
        setConnectionState('secure');
        await simulateEncryptionSequence();
        appendLine('system', 'SECURE TUNNEL ESTABLISHED (AES-256-GCM).');
      } catch (err) {
        appendLine('error', 'Key exchange protocol error.');
      }
    };

    const handleReceiveMessage = async (payload: string) => {
      resetInactivityTimer();
      if (!sessionKey) return;
      try {
        const { message, sequenceNumber } = await decryptMessage(sessionKey, payload);
        
        // Replay Protection
        if (sequenceNumber <= inboundSeq.current) {
          appendLine('error', 'Security Alert: Dropped replayed or out-of-order message.');
          return;
        }
        inboundSeq.current = sequenceNumber;
        
        appendLine('output', `[PEER] ${message}`);
      } catch (err) {
        appendLine('error', 'Integrity Error: Decryption failed or message tampered.');
      }
    };

    const handleSystemMessage = (msg: string) => {
      appendLine('system', msg);
      if (msg.includes('disconnected') || msg.includes('inactivity')) {
        purgeSession();
      }
    };

    socket.on('channel-created', handleChannelCreated);
    socket.on('peer-joined', handlePeerJoined);
    socket.on('channel-joined', handleChannelJoined);
    socket.on('receive-message', handleReceiveMessage);
    socket.on('system-message', handleSystemMessage);
    socket.on('error-message', (msg) => appendLine('error', msg));

    return () => {
      socket.off('channel-created');
      socket.off('peer-joined');
      socket.off('channel-joined');
      socket.off('receive-message');
      socket.off('system-message');
      socket.off('error-message');
    };
  }, [socket, keys, sessionKey]);

  const purgeSession = () => {
    setChannelId(null);
    setSessionKey(null);
    outboundSeq.current = 0;
    inboundSeq.current = -1;
    if (connectionState === 'secure') setConnectionState('connected');
  };

  const simulateEncryptionSequence = async () => {
    const steps = ['EXCHANGING DH PARAMETERS...', 'DERIVING SHARED SECRET...', 'INITIALIZING AES-GCM...'];
    for (const step of steps) {
      appendLine('system', step);
      await new Promise(r => setTimeout(r, 300));
    }
  };

  const appendLine = (type: TerminalLine['type'], content: string) => {
    setLines(prev => [...prev, { id: Math.random().toString(36).substr(2, 9), type, content }]);
  };

  const resetInactivityTimer = () => {
    if (inactivityTimerRef.current) clearTimeout(inactivityTimerRef.current);
    if (socket && connectionState === 'secure') {
      socket.emit('activity', channelId);
      inactivityTimerRef.current = setTimeout(() => {
        setLines([]);
        purgeSession();
        appendLine('system', 'Session destroyed due to inactivity.');
      }, INACTIVITY_TIMEOUT);
    }
  };

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [lines]);

  const handleCommand = async (cmd: string) => {
    const trimmed = cmd.trim();
    if (!trimmed) return;
    appendLine('input', `> ${trimmed}`);
    const [command, ...args] = trimmed.split(' ');

    switch (command.toLowerCase()) {
      case 'help':
        appendLine('output', 'Commands: help, create-channel, join-channel <code>, clear, exit');
        break;
      case 'create-channel':
        if (keys && socket) {
          const pubKeyB64 = await exportPublicKey(keys.publicKey);
          socket.emit('create-channel', pubKeyB64);
        }
        break;
      case 'join-channel':
        if (args.length !== 1) {
          appendLine('error', 'Usage: join-channel <code>');
          break;
        }
        if (keys && socket) {
          const pubKeyB64 = await exportPublicKey(keys.publicKey);
          setChannelId(args[0].toUpperCase());
          socket.emit('join-channel', { channelId: args[0].toUpperCase(), publicKey: pubKeyB64 });
        }
        break;
      case 'clear': setLines([]); break;
      case 'exit':
        if (socket) {
          socket.disconnect();
          socket.connect();
          purgeSession();
          appendLine('system', 'Session wiped from memory.');
        }
        break;
      default:
        if (connectionState === 'secure' && sessionKey && socket) {
          try {
            const encrypted = await encryptMessage(sessionKey, trimmed, outboundSeq.current++);
            socket.emit('send-message', { channelId, encryptedMessage: encrypted });
            appendLine('output', `[YOU] ${trimmed}`);
            resetInactivityTimer();
          } catch (err) {
            appendLine('error', 'Encryption failed.');
          }
        } else {
          appendLine('error', 'Enter a valid command or establish a secure tunnel first.');
        }
    }
  };

  return (
    <div className="terminal-container" onClick={() => inputRef.current?.focus()}>
      <div className="terminal-header">
        <div className="terminal-title">STC TERMINAL v2</div>
        <div className="status-badge">
          <div className={`status-dot ${connectionState === 'connected' ? 'connected' : ''} ${connectionState === 'secure' ? 'secure' : ''}`}></div>
          {connectionState.toUpperCase()} {connectionState === 'secure' && '[ECDH+AES]'}
        </div>
      </div>
      <div className="terminal-body">
        {lines.map((l) => <div key={l.id} className={`terminal-line ${l.type}-msg`}>{l.content}</div>)}
        <div ref={bottomRef} />
      </div>
      <div className="terminal-input-row">
        <span className="line-prefix">{connectionState === 'secure' ? 'SECURE>' : 'SYSTEM>'}</span>
        <input ref={inputRef} type="text" className="terminal-input" value={inputValue} 
               onChange={(e) => setInputValue(e.target.value)} onKeyDown={(e) => {
                 resetInactivityTimer();
                 if (e.key === 'Enter') { handleCommand(inputValue); setInputValue(''); }
               }} autoFocus spellCheck={false} autoComplete="off" />
        <span className="cursor"></span>
      </div>
    </div>
  );
}

export default App;

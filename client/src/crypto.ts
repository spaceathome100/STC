// crypto.ts - Security Upgrade: ECDH + AES-GCM

export const generateECDHKeyPair = async (): Promise<CryptoKeyPair> => {
  return await window.crypto.subtle.generateKey(
    {
      name: "ECDH",
      namedCurve: "P-256",
    },
    true,
    ["deriveKey", "deriveBits"]
  );
};

export const exportPublicKey = async (key: CryptoKey): Promise<string> => {
  const exported = await window.crypto.subtle.exportKey("spki", key);
  const exportedAsString = String.fromCharCode.apply(null, Array.from(new Uint8Array(exported)));
  const exportedAsBase64 = window.btoa(exportedAsString);
  return exportedAsBase64; // No headers needed for this internal protocol
};

export const importPublicKey = async (base64: string): Promise<CryptoKey> => {
  const binaryDerString = window.atob(base64);
  const binaryDer = new ArrayBuffer(binaryDerString.length);
  const bufferView = new Uint8Array(binaryDer);
  for (let i = 0; i < binaryDerString.length; i++) {
    bufferView[i] = binaryDerString.charCodeAt(i);
  }

  return await window.crypto.subtle.importKey(
    "spki",
    binaryDer,
    {
      name: "ECDH",
      namedCurve: "P-256",
    },
    true,
    []
  );
};

export const deriveSharedSecret = async (privateKey: CryptoKey, peerPublicKey: CryptoKey): Promise<CryptoKey> => {
  return await window.crypto.subtle.deriveKey(
    {
      name: "ECDH",
      public: peerPublicKey,
    },
    privateKey,
    {
      name: "AES-GCM",
      length: 256,
    },
    true,
    ["encrypt", "decrypt"]
  );
};

export const encryptMessage = async (aesKey: CryptoKey, message: string, sequenceNumber: number): Promise<string> => {
  const encoder = new TextEncoder();
  // Include sequence number in the plaintext for replay protection
  const data = JSON.stringify({ m: message, s: sequenceNumber, t: Date.now() });
  const encoded = encoder.encode(data);
  
  // Generate a random 12-byte IV for AES-GCM
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  
  const ciphertext = await window.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv,
    },
    aesKey,
    encoded
  );

  // Combine IV and Ciphertext for transport
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);

  return window.btoa(String.fromCharCode.apply(null, Array.from(combined)));
};

export const decryptMessage = async (aesKey: CryptoKey, combinedBase64: string): Promise<{ message: string, sequenceNumber: number, timestamp: number }> => {
  const binaryString = window.atob(combinedBase64);
  const combined = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    combined[i] = binaryString.charCodeAt(i);
  }

  // Extract IV (first 12 bytes) and Ciphertext
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  
  const decrypted = await window.crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: iv,
    },
    aesKey,
    ciphertext
  );

  const decoded = new TextDecoder().decode(decrypted);
  const parsed = JSON.parse(decoded);
  return { message: parsed.m, sequenceNumber: parsed.s, timestamp: parsed.t };
};

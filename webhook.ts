import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

// --- Setup ---
// 1. Generate Keys (Provider keeps private, Receiver gets public)
const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  publicKeyEncoding: { format: 'jwk' },
  privateKeyEncoding: { format: 'jwk' }
});

console.log('--- Webhook Simulation ---');

// --- Provider Side (Sender) ---
const event = {
  id: 'evt_12345',
  type: 'payment.success',
  data: {
    amount: 2000,
    currency: 'usd'
  },
  timestamp: new Date().toISOString()
};

// Important: Sign the EXACT string that will be sent as the body.
const payloadString = JSON.stringify(event);

// Sign with Private Key
const privateKeyObject = createPrivateKey({ key: privateKey, format: 'jwk' });

// For Ed25519, we pass null as the algorithm to use the key's default algorithm
const signature = sign(null, Buffer.from(payloadString), privateKeyObject);

// Encode signature (Base64 is standard for headers)
const signatureHeader = signature.toString('base64');

console.log('Provider: Sending webhook...');
console.log('Provider: Payload:', payloadString);
console.log('Provider: Signature:', signatureHeader);

// This object simulates the HTTP Request
const request = {
  headers: {
    'x-webhook-signature': signatureHeader,
    'content-type': 'application/json'
  },
  body: payloadString
};

// --- Receiver Side (Listener) ---
console.log('\nReceiver: Received webhook request');

const receivedSignature = request.headers['x-webhook-signature'];
const receivedBody = request.body;

// Verify
// The receiver loads the known Public Key
const publicKeyObject = createPublicKey({ key: publicKey, format: 'jwk' });

const isVerified = verify(
  null,
  Buffer.from(receivedBody),
  publicKeyObject,
  Buffer.from(receivedSignature, 'base64')
);

if (isVerified) {
  console.log('Receiver: ✅ Signature Verified! Processing event...');
  const receivedEvent = JSON.parse(receivedBody);
  console.log('Receiver: Event Type:', receivedEvent.type);
  console.log('Receiver: Amount:', receivedEvent.data.amount);
} else {
  console.error('Receiver: ❌ Signature Verification Failed! Rejecting request.');
}

// --- Tampering Attack Simulation ---
console.log('\n--- Tampering Attack Simulation ---');

const tamperedBody = request.body.replace('2000', '999999');
console.log('Attacker: Modified body to:', tamperedBody);

const isTamperedVerified = verify(
  null,
  Buffer.from(tamperedBody),
  publicKeyObject,
  Buffer.from(receivedSignature, 'base64')
);

if (isTamperedVerified) {
  console.log('Receiver: ✅ Signature Verified! (This should not happen)');
} else {
  console.error('Receiver: ❌ Signature Verification Failed! Rejecting request.');
}

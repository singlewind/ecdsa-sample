import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

// 1. Generate Ed25519 Key Pair in JWK format
const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
  publicKeyEncoding: { format: 'jwk' },
  privateKeyEncoding: { format: 'jwk' }
});

// save at client side
console.log('Private Key (JWK):', privateKey);
// save at server side
console.log('Public Key (JWK):', publicKey);

// 2. Create JWT Parts (Header & Payload)
// Helper to encode as Base64URL (standard for JWT)
const base64UrlEncode = (obj: any) => Buffer.from(JSON.stringify(obj)).toString('base64url');

const header = {
  alg: 'EdDSA', // Ed25519 uses EdDSA algorithm ID in JWT
  typ: 'JWT'
};

const payload = {
  sub: '1234567890',
  name: 'John Doe',
  iat: Math.floor(Date.now() / 1000) // Current time in seconds
};

const encodedHeader = base64UrlEncode(header);
const encodedPayload = base64UrlEncode(payload);

// 3. Sign the "Signing Input" (Header.Payload)
const signingInput = `${encodedHeader}.${encodedPayload}`;

// Convert JWK to KeyObject for signing
const privateKeyObject = createPrivateKey({ key: privateKey, format: 'jwk' });

const signature = sign(null, Buffer.from(signingInput), privateKeyObject);
const encodedSignature = signature.toString('base64url');

// 4. Construct the Bearer Token (JWT)
const jwtToken = `${signingInput}.${encodedSignature}`;

console.log('\n--- HTTP Authentication ---');
console.log(`Authorization: Bearer ${jwtToken}`);

// 5. Verify the token
console.log('\n--- Verification ---');
const [verifyHeader, verifyPayload, verifySig] = jwtToken.split('.');

// Decode payload first to get 'sub' (to find the user's public key)
const decodedPayload = JSON.parse(Buffer.from(verifyPayload, 'base64url').toString());
console.log('Decoded "sub" to locate key:', decodedPayload.sub);

const verifyInput = `${verifyHeader}.${verifyPayload}`;

// In a real app, you'd fetch the public key for user '1234567890' here
const publicKeyObject = createPublicKey({ key: publicKey, format: 'jwk' });

const isVerified = verify(
  null,
  Buffer.from(verifyInput),
  publicKeyObject,
  Buffer.from(verifySig, 'base64url')
);

console.log('Signature Verified:', isVerified);
if (isVerified) {
  console.log('Token is valid. Payload:', decodedPayload);
}

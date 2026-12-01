import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  exportPublicJwk,
  generateP256KeyPair,
  isValidP256PublicJwk,
  signCapabilityToken,
  verifyCapabilityToken,
} from '../src/capability.ts';
import {
  signCapabilityToken as browserSignCapabilityToken,
  tamperPayloadOneByte,
} from '../public/lib/webcrypto-cap.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

function makeClaims(overrides = {}) {
  const nowSec = 1_764_600_000;
  return {
    tokenId: 'cap_test_01',
    keyId: 'key_test_01',
    issuer: 'session:test_session',
    origin: 'https://passkey-agent-caps.kinlan-test.workers.dev',
    scopes: ['calendar:read', 'payments:transfer'],
    maxSpendUsd: 5,
    spentBefore: 0,
    iat: nowSec,
    exp: nowSec + 60,
    nonce: 'n_1234567890abcdef',
    delegationMode: 'webcrypto-p256-session',
    ...overrides,
  };
}

test('valid ECDSA P-256 capability token verifies and computes remaining budget', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims();
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  const result = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 2.25,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 10,
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, 200);
  assert.equal(result.decision, 'allow');
  assert.equal(result.reason, 'verified');
  assert.equal(result.remainingBudgetUsd, 2.75);
  assert.equal(result.claims?.tokenId, claims.tokenId);
});

test('browser webcrypto-cap helper produces wire-compatible tokens verified by server engine', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims({ delegationMode: 'webauthn-prf-bound', prfCredentialId: 'cred_abc' });
  const tokenString = await browserSignCapabilityToken(claims, keyPair.privateKey);

  const result = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 1,
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, 200);
  assert.equal(result.claims?.delegationMode, 'webauthn-prf-bound');
});

test('scope escalation returns 403 insufficient_scope', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims({ scopes: ['calendar:read'] });
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  const result = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'email:send',
    requestedSpendUsd: 0.5,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 403);
  assert.equal(result.decision, 'deny');
  assert.equal(result.reason, 'insufficient_scope');
});

test('spend cap overflow and cumulative spend overflow return 403 spend_cap_exceeded', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims({ maxSpendUsd: 5 });
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  const singleOverflow = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 25,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
  });
  assert.equal(singleOverflow.ok, false);
  assert.equal(singleOverflow.status, 403);
  assert.equal(singleOverflow.reason, 'spend_cap_exceeded');
  assert.equal(singleOverflow.remainingBudgetUsd, 5);

  const cumulativeOk = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 0.5,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
    cumulativeSpentUsd: 4.5,
  });
  assert.equal(cumulativeOk.ok, true);
  assert.equal(cumulativeOk.remainingBudgetUsd, 0);

  const cumulativeOverflow = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
    cumulativeSpentUsd: 4.5,
  });
  assert.equal(cumulativeOverflow.ok, false);
  assert.equal(cumulativeOverflow.status, 403);
  assert.equal(cumulativeOverflow.reason, 'spend_cap_exceeded');
  assert.equal(cumulativeOverflow.remainingBudgetUsd, 0.5);
});

test('expired TTL returns 401 token_expired', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims();
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  const result = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: claims.origin,
    nowSec: claims.exp,
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 401);
  assert.equal(result.reason, 'token_expired');
});

test('origin mismatch returns 403 origin_mismatch', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims({ origin: 'https://untrusted.example' });
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  const result = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: 'https://passkey-agent-caps.kinlan-test.workers.dev',
    nowSec: claims.iat + 5,
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 403);
  assert.equal(result.reason, 'origin_mismatch');
});

test('1-byte payload mutation (JSON-preserving and raw byte flip) returns 401 invalid_signature', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims();
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  // Case A: 1-byte mutation inside JSON string value
  const tamperedJsonToken = tamperPayloadOneByte(tokenString);
  const resA = await verifyCapabilityToken({
    tokenString: tamperedJsonToken,
    publicKeyJwk,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
  });
  assert.equal(resA.ok, false);
  assert.equal(resA.status, 401);
  assert.equal(resA.reason, 'invalid_signature');

  // Case B: 1-byte flip at byte 0 of payload (breaks JSON structure too)
  const [payloadB64, sigB64] = tokenString.split('.');
  const rawBytes = base64UrlToBytes(payloadB64);
  rawBytes[0] = rawBytes[0] ^ 0x01;
  const tamperedRawToken = `${bytesToBase64Url(rawBytes)}.${sigB64}`;
  const resB = await verifyCapabilityToken({
    tokenString: tamperedRawToken,
    publicKeyJwk,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
  });
  assert.equal(resB.ok, false);
  assert.equal(resB.status, 401);
  assert.equal(resB.reason, 'invalid_signature');
});

test('signature mutation, missing token, malformed token, and private JWK check', async () => {
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  const claims = makeClaims();
  const tokenString = await signCapabilityToken(claims, keyPair.privateKey);

  const [payloadB64, sigB64] = tokenString.split('.');
  const sigBytes = base64UrlToBytes(sigB64);
  sigBytes[10] = sigBytes[10] ^ 0xff;
  const mutatedSigToken = `${payloadB64}.${bytesToBase64Url(sigBytes)}`;

  const sigRes = await verifyCapabilityToken({
    tokenString: mutatedSigToken,
    publicKeyJwk,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: claims.origin,
    nowSec: claims.iat + 5,
  });
  assert.equal(sigRes.status, 401);
  assert.equal(sigRes.reason, 'invalid_signature');

  const missingRes = await verifyCapabilityToken({
    tokenString: '',
    publicKeyJwk,
  });
  assert.equal(missingRes.status, 401);
  assert.equal(missingRes.reason, 'missing_token');

  const malformedRes = await verifyCapabilityToken({
    tokenString: 'only-one-segment',
    publicKeyJwk,
  });
  assert.equal(malformedRes.status, 401);
  assert.equal(malformedRes.reason, 'malformed_token');

  const unknownKeyRes = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk: null,
  });
  assert.equal(unknownKeyRes.status, 401);
  assert.equal(unknownKeyRes.reason, 'unknown_key');

  assert.equal(isValidP256PublicJwk(publicKeyJwk), true);
  assert.equal(isValidP256PublicJwk({ ...publicKeyJwk, d: 'secret-private-key' }), false);
});

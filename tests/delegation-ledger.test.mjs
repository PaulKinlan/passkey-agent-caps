import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import {
  bytesToBase64Url,
  exportPublicJwk,
  generateP256KeyPair,
  parseStrictUsdAmount,
  sha256Base64Url,
  sha256Bytes,
  signCapabilityToken,
  signRequestProof,
  unwrapP256PrivateKeyWithPrf,
  verifyCapabilityToken,
  wrapP256PrivateKeyWithPrf,
} from '../src/capability.ts';
import { DelegationLedgerStore } from '../src/ledger-store.ts';
import {
  createPrfWrappedSigningKey,
  signRequestProof as browserSignRequestProof,
  tamperPayloadOneByte,
} from '../public/lib/webcrypto-cap.js';

const ORIGIN = 'https://passkey-agent-caps.kinlan-test.workers.dev';
const RP_ID = 'passkey-agent-caps.kinlan-test.workers.dev';

function createInMemoryAdapter() {
  let db = new DatabaseSync(':memory:');
  /** @type {number[]} */
  const scheduledAlarms = [];
  return {
    scheduledAlarms,
    adapter: {
      sqlExec(query, ...bindings) {
        const trimmed = query.trim();
        if (bindings.length === 0 && trimmed.includes(';') && /^CREATE\s+TABLE/i.test(trimmed)) {
          db.exec(trimmed);
          return [];
        }
        const stmt = db.prepare(trimmed);
        if (/^(SELECT|WITH|PRAGMA)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
          return stmt.all(...bindings);
        }
        stmt.run(...bindings);
        return [];
      },
      async setAlarm(ms) {
        scheduledAlarms.push(ms);
      },
      async deleteAll() {
        db.close();
        db = new DatabaseSync(':memory:');
      },
    },
  };
}

async function buildMockWebAuthnProof({ challengeId, challenge, origin, rpId, flags = 0x05 }) {
  const clientData = JSON.stringify({
    type: 'webauthn.create',
    challenge,
    origin,
  });
  const clientDataJSON = bytesToBase64Url(new TextEncoder().encode(clientData));
  const rpHash = await sha256Bytes(rpId);
  const authData = new Uint8Array(37);
  authData.set(rpHash, 0);
  authData[32] = flags; // 0x01 = UP, 0x04 = UV
  const authenticatorData = bytesToBase64Url(authData);
  return {
    challengeId,
    credentialId: 'cred_mock_hardware_01',
    clientDataJSON,
    authenticatorData,
  };
}

function makeClaims(keyId, overrides = {}) {
  const nowSec = 1_796_000_000;
  return {
    tokenId: `cap_${crypto.randomUUID().slice(0, 10)}`,
    keyId,
    issuer: 'session:sess_test01',
    origin: ORIGIN,
    scopes: ['calendar:read', 'payments:transfer'],
    maxSpendUsd: 5,
    spentBefore: 0,
    iat: nowSec,
    exp: nowSec + 120,
    nonce: 'n_abcdef0123456789',
    delegationMode: 'webcrypto-p256-session',
    ...overrides,
  };
}

test('WebAuthn registration enforces server-issued challenge, origin, rpIdHash, UV, single-use, and prevents key overwrite', async () => {
  const mem = createInMemoryAdapter();
  const store = new DelegationLedgerStore(mem.adapter);
  const nowSec = 1_796_000_000;
  const keyPair = await generateP256KeyPair(false);
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);

  // 1. Missing WebAuthn proof fails closed with 401
  const missingProof = await store.registerKey({
    keyId: 'key_passkey_01',
    publicKeyJwk,
    delegationMode: 'webauthn-prf-bound',
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    nowSec,
  });
  assert.equal(missingProof.ok, false);
  assert.equal(missingProof.status, 401);
  assert.equal(missingProof.reason, 'webauthn_proof_required');

  // 2. Issue server challenge
  const ch = await store.issueWebAuthnChallenge({ origin: ORIGIN, rpId: RP_ID, nowSec });

  // 3. Forged challenge value fails with 401 challenge_mismatch
  const badChallengeProof = await buildMockWebAuthnProof({
    challengeId: ch.challengeId,
    challenge: 'forged_challenge_value',
    origin: ORIGIN,
    rpId: RP_ID,
  });
  const badChallengeRes = await store.registerKey({
    keyId: 'key_passkey_01',
    publicKeyJwk,
    delegationMode: 'webauthn-prf-bound',
    webauthnProof: badChallengeProof,
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    nowSec: nowSec + 5,
  });
  assert.equal(badChallengeRes.ok, false);
  assert.equal(badChallengeRes.status, 401);
  assert.equal(badChallengeRes.reason, 'challenge_mismatch');

  // 4. Missing UV bit (flags = 0x01 UP only) fails with 401 user_verification_required
  const noUvProof = await buildMockWebAuthnProof({
    challengeId: ch.challengeId,
    challenge: ch.challenge,
    origin: ORIGIN,
    rpId: RP_ID,
    flags: 0x01,
  });
  const noUvRes = await store.registerKey({
    keyId: 'key_passkey_01',
    publicKeyJwk,
    delegationMode: 'webauthn-prf-bound',
    webauthnProof: noUvProof,
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    nowSec: nowSec + 6,
  });
  assert.equal(noUvRes.ok, false);
  assert.equal(noUvRes.status, 401);
  assert.equal(noUvRes.reason, 'user_verification_required');

  // 5. Wrong RP ID hash fails with 401 rp_id_mismatch
  const badRpProof = await buildMockWebAuthnProof({
    challengeId: ch.challengeId,
    challenge: ch.challenge,
    origin: ORIGIN,
    rpId: 'evil.example',
  });
  const badRpRes = await store.registerKey({
    keyId: 'key_passkey_01',
    publicKeyJwk,
    delegationMode: 'webauthn-prf-bound',
    webauthnProof: badRpProof,
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    nowSec: nowSec + 7,
  });
  assert.equal(badRpRes.ok, false);
  assert.equal(badRpRes.status, 401);
  assert.equal(badRpRes.reason, 'rp_id_mismatch');

  // 6. Valid proof succeeds and marks challenge consumed
  const validProof = await buildMockWebAuthnProof({
    challengeId: ch.challengeId,
    challenge: ch.challenge,
    origin: ORIGIN,
    rpId: RP_ID,
    flags: 0x05,
  });
  const okRes = await store.registerKey({
    keyId: 'key_passkey_01',
    publicKeyJwk,
    delegationMode: 'webauthn-prf-bound',
    webauthnProof: validProof,
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    nowSec: nowSec + 8,
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.status, 200);
  assert.equal(okRes.webauthnVerified, true);

  // 7. Replaying same challengeId fails with 401 challenge_replayed
  const replayRes = await store.registerKey({
    keyId: 'key_passkey_02',
    publicKeyJwk,
    delegationMode: 'webauthn-prf-bound',
    webauthnProof: validProof,
    expectedOrigin: ORIGIN,
    expectedRpId: RP_ID,
    nowSec: nowSec + 9,
  });
  assert.equal(replayRes.ok, false);
  assert.equal(replayRes.status, 401);
  assert.equal(replayRes.reason, 'challenge_replayed');

  // 8. Attempting to overwrite existing keyId with a different public key fails with 409
  const attackerPair = await generateP256KeyPair(false);
  const attackerJwk = await exportPublicJwk(attackerPair.publicKey);
  const overwriteRes = await store.registerKey({
    keyId: 'key_passkey_01',
    publicKeyJwk: attackerJwk,
    delegationMode: 'webcrypto-p256-session',
    nowSec: nowSec + 10,
  });
  assert.equal(overwriteRes.ok, false);
  assert.equal(overwriteRes.status, 409);
  assert.equal(overwriteRes.reason, 'key_already_registered');
});

test('PRF key wrapping uses HKDF-SHA-256 + AES-KW-256 and unwraps into non-extractable signing key', async () => {
  const prfOutput = crypto.getRandomValues(new Uint8Array(32));
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const wrongPrf = crypto.getRandomValues(new Uint8Array(32));

  // Server helper round-trip
  const wrappable = await generateP256KeyPair(true);
  const wrapped = await wrapP256PrivateKeyWithPrf(wrappable.privateKey, prfOutput, salt);
  assert.ok(wrapped.byteLength > 64);

  const unwrapped = await unwrapP256PrivateKeyWithPrf(wrapped, prfOutput, salt);
  assert.equal(unwrapped.extractable, false);

  // Wrong PRF secret fails AES-KW integrity check
  await assert.rejects(() => unwrapP256PrivateKeyWithPrf(wrapped, wrongPrf, salt));

  // Browser helper creates unwrapped non-extractable key whose signatures verify on server
  const browserWrapped = await createPrfWrappedSigningKey(prfOutput, salt);
  assert.equal(browserWrapped.unwrappedPrivateKey.extractable, false);
  assert.ok(browserWrapped.wrappedKeyBytes > 64);

  const pubJwk = await exportPublicJwk(browserWrapped.publicKey);
  const claims = makeClaims('key_prf_01', {
    delegationMode: 'webauthn-prf-bound',
    prfWrappedKeyBytes: browserWrapped.wrappedKeyBytes,
  });
  const tokenString = await signCapabilityToken(claims, browserWrapped.unwrappedPrivateKey);
  const verified = await verifyCapabilityToken({
    tokenString,
    publicKeyJwk: pubJwk,
    requiredScope: 'calendar:read',
    expectedOrigin: ORIGIN,
    nowSec: claims.iat + 10,
  });
  assert.equal(verified.ok, true);
});

test('Revocation runs BEFORE scope check (revoked payments-only token returns 401 token_revoked on /read-calendar)', async () => {
  const mem = createInMemoryAdapter();
  const store = new DelegationLedgerStore(mem.adapter);
  const nowSec = 1_796_000_000;
  const pair = await generateP256KeyPair(false);
  const pubJwk = await exportPublicJwk(pair.publicKey);

  await store.registerKey({
    keyId: 'key_rev_01',
    publicKeyJwk: pubJwk,
    delegationMode: 'webcrypto-p256-session',
    nowSec,
  });

  // Token ONLY has payments:transfer scope (does NOT have calendar:read!)
  const claims = makeClaims('key_rev_01', { scopes: ['payments:transfer'] });
  const tokenString = await signCapabilityToken(claims, pair.privateKey);
  store.revokeToken(claims.tokenId, nowSec + 1);

  const bodyText = '{}';
  const nonce = 'req_rev_check_01';
  const htu = `${ORIGIN}/api/protected/read-calendar`;
  const { proofString } = await browserSignRequestProof(
    { htm: 'POST', htu, bodyText, nonce, tokenString, iat: nowSec + 2 },
    pair.privateKey
  );

  const res = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/read-calendar',
    requestProof: proofString,
    requestBinding: {
      htm: 'POST',
      htu,
      bodySha256: await sha256Base64Url(bodyText),
      headerNonce: nonce,
    },
    nowSec: nowSec + 2,
  });

  assert.equal(res.ok, false);
  assert.equal(res.status, 401);
  assert.equal(res.reason, 'token_revoked');
});

test('Signed request proof rejects tampered htm, htu, bodySha256, nonce mismatch, missing proof, and replay', async () => {
  const mem = createInMemoryAdapter();
  const store = new DelegationLedgerStore(mem.adapter);
  const nowSec = 1_796_000_000;
  const pair = await generateP256KeyPair(false);
  const pubJwk = await exportPublicJwk(pair.publicKey);

  await store.registerKey({
    keyId: 'key_dpop_01',
    publicKeyJwk: pubJwk,
    delegationMode: 'webcrypto-p256-session',
    nowSec,
  });

  const claims = makeClaims('key_dpop_01', { scopes: ['payments:transfer'], maxSpendUsd: 10 });
  const tokenString = await signCapabilityToken(claims, pair.privateKey);
  const htu = `${ORIGIN}/api/protected/transfer-funds`;
  const bodyText = JSON.stringify({ amount: 1 });
  const bodySha256 = await sha256Base64Url(bodyText);
  const capSha256 = await sha256Base64Url(tokenString);

  // 1. Missing X-Cap-Proof -> 401 missing_request_proof
  const missingRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: null,
    requestBinding: { htm: 'POST', htu, bodySha256 },
    nowSec: nowSec + 2,
  });
  assert.equal(missingRes.status, 401);
  assert.equal(missingRes.reason, 'missing_request_proof');

  // 2. Tampered htm (GET signed for POST request) -> 401 request_binding_mismatch
  const wrongHtmProof = await signRequestProof(
    { htm: 'GET', htu, bodySha256, nonce: 'req_htm_01', capSha256, iat: nowSec + 2 },
    pair.privateKey
  );
  const htmRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: wrongHtmProof,
    requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_htm_01' },
    nowSec: nowSec + 2,
  });
  assert.equal(htmRes.status, 401);
  assert.equal(htmRes.reason, 'request_binding_mismatch');

  // 3. Tampered htu (signed for /read-calendar, sent to /transfer-funds) -> 401 request_binding_mismatch
  const wrongHtuProof = await signRequestProof(
    {
      htm: 'POST',
      htu: `${ORIGIN}/api/protected/read-calendar`,
      bodySha256,
      nonce: 'req_htu_01',
      capSha256,
      iat: nowSec + 2,
    },
    pair.privateKey
  );
  const htuRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: wrongHtuProof,
    requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_htu_01' },
    nowSec: nowSec + 2,
  });
  assert.equal(htuRes.status, 401);
  assert.equal(htuRes.reason, 'request_binding_mismatch');

  // 4. Tampered bodySha256 (signed for amount=1, wire body has amount=99) -> 401 request_binding_mismatch
  const signedForOne = await signRequestProof(
    { htm: 'POST', htu, bodySha256, nonce: 'req_body_01', capSha256, iat: nowSec + 2 },
    pair.privateKey
  );
  const tamperedBodyHash = await sha256Base64Url(JSON.stringify({ amount: 99 }));
  const bodyRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 99,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: signedForOne,
    requestBinding: { htm: 'POST', htu, bodySha256: tamperedBodyHash, headerNonce: 'req_body_01' },
    nowSec: nowSec + 2,
  });
  assert.equal(bodyRes.status, 401);
  assert.equal(bodyRes.reason, 'request_binding_mismatch');

  // 5. Header nonce mismatch -> 401 request_binding_mismatch
  const nonceMismatchRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: signedForOne,
    requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_different_nonce' },
    nowSec: nowSec + 2,
  });
  assert.equal(nonceMismatchRes.status, 401);
  assert.equal(nonceMismatchRes.reason, 'request_binding_mismatch');

  // 6. Valid proof succeeds, and replaying the same signed nonce fails with 401 nonce_replayed
  const goodRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: signedForOne,
    requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_body_01' },
    nowSec: nowSec + 2,
  });
  assert.equal(goodRes.ok, true);
  assert.equal(goodRes.status, 200);
  assert.equal(goodRes.remainingBudgetUsd, 9);

  const replayRes = await store.verifyAndRecord({
    tokenString,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 1,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: signedForOne,
    requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_body_01' },
    nowSec: nowSec + 3,
  });
  assert.equal(replayRes.ok, false);
  assert.equal(replayRes.status, 401);
  assert.equal(replayRes.reason, 'nonce_replayed');
});

test('Strict numeric spend validation rejects strings/null/NaN/negative and concurrent SQLite burst prevents overspend', async () => {
  assert.equal(parseStrictUsdAmount('2').ok, false);
  assert.equal(parseStrictUsdAmount(null).ok, false);
  assert.equal(parseStrictUsdAmount(undefined).ok, false);
  assert.equal(parseStrictUsdAmount(Number.NaN).ok, false);
  assert.equal(parseStrictUsdAmount(Number.POSITIVE_INFINITY).ok, false);
  assert.equal(parseStrictUsdAmount(-0.5).ok, false);
  const validAmt = parseStrictUsdAmount(2.5);
  assert.equal(validAmt.ok, true);
  if (validAmt.ok) assert.equal(validAmt.amount, 2.5);

  const mem = createInMemoryAdapter();
  const store = new DelegationLedgerStore(mem.adapter);
  const nowSec = 1_796_000_000;
  const pair = await generateP256KeyPair(false);
  const pubJwk = await exportPublicJwk(pair.publicKey);
  await store.registerKey({
    keyId: 'key_burst_01',
    publicKeyJwk: pubJwk,
    delegationMode: 'webcrypto-p256-session',
    nowSec,
  });

  const claims = makeClaims('key_burst_01', { scopes: ['payments:transfer'], maxSpendUsd: 5 });
  const tokenString = await signCapabilityToken(claims, pair.privateKey);
  const htu = `${ORIGIN}/api/protected/transfer-funds`;
  const bodyText = JSON.stringify({ amount: 3 });
  const bodySha256 = await sha256Base64Url(bodyText);
  const capSha256 = await sha256Base64Url(tokenString);

  const p1 = await signRequestProof(
    { htm: 'POST', htu, bodySha256, nonce: 'req_burst_1', capSha256, iat: nowSec + 2 },
    pair.privateKey
  );
  const p2 = await signRequestProof(
    { htm: 'POST', htu, bodySha256, nonce: 'req_burst_2', capSha256, iat: nowSec + 2 },
    pair.privateKey
  );

  // Two concurrent $3 transfers against a $5 cap: exactly 1 succeeds and 1 returns 403 spend_cap_exceeded
  const [r1, r2] = await Promise.all([
    store.verifyAndRecord({
      tokenString,
      requiredScope: 'payments:transfer',
      requestedSpendUsd: 3,
      expectedOrigin: ORIGIN,
      endpoint: '/api/protected/transfer-funds',
      requestProof: p1,
      requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_burst_1' },
      nowSec: nowSec + 2,
    }),
    store.verifyAndRecord({
      tokenString,
      requiredScope: 'payments:transfer',
      requestedSpendUsd: 3,
      expectedOrigin: ORIGIN,
      endpoint: '/api/protected/transfer-funds',
      requestProof: p2,
      requestBinding: { htm: 'POST', htu, bodySha256, headerNonce: 'req_burst_2' },
      nowSec: nowSec + 2,
    }),
  ]);

  const allowed = [r1, r2].filter((r) => r.ok);
  const denied = [r1, r2].filter((r) => !r.ok && r.reason === 'spend_cap_exceeded');
  assert.equal(allowed.length, 1);
  assert.equal(denied.length, 1);
  assert.equal(allowed[0].remainingBudgetUsd, 2);

  // Alarm purges old nonces
  const cleaned = await store.handleAlarm(nowSec + 4000);
  assert.equal(cleaned.purgedNonces, 1);
});

test('tamperPayloadOneByte handles multibyte UTF-8 payloads cleanly', async () => {
  const pair = await generateP256KeyPair(false);
  const pubJwk = await exportPublicJwk(pair.publicKey);
  const claims = makeClaims('key_utf8_01', { issuer: 'session:üñîçødé_01' });
  const token = await signCapabilityToken(claims, pair.privateKey);
  const tampered = tamperPayloadOneByte(token);
  const res = await verifyCapabilityToken({
    tokenString: tampered,
    publicKeyJwk: pubJwk,
    expectedOrigin: ORIGIN,
    nowSec: claims.iat + 5,
  });
  assert.equal(res.ok, false);
  assert.equal(res.status, 401);
  assert.equal(res.reason, 'invalid_signature');
});

test('Two-party Delegator root vs sandboxed agent (delegateKeyJwk): agent executes allowed call but cannot forge wider token', async () => {
  const mem = createInMemoryAdapter();
  const store = new DelegationLedgerStore(mem.adapter);
  const nowSec = 1_796_000_000;

  // Delegator root key registered in DelegationLedger
  const rootPair = await generateP256KeyPair(false);
  const rootPublicJwk = await exportPublicJwk(rootPair.publicKey);
  await store.registerKey({
    keyId: 'key_root_01',
    publicKeyJwk: rootPublicJwk,
    delegationMode: 'webcrypto-p256-session',
    nowSec,
  });

  // Sandboxed agent generates its own P-256 keypair inside opaque iframe (never sees rootPair.privateKey)
  const agentPair = await generateP256KeyPair(false);
  const agentPublicJwk = await exportPublicJwk(agentPair.publicKey);

  // Delegator signs narrow calendar:read token bound to agentPublicJwk
  const delegatedClaims = makeClaims('key_root_01', {
    scopes: ['calendar:read'],
    maxSpendUsd: 1,
    delegateKeyJwk: agentPublicJwk,
  });
  const delegatedToken = await signCapabilityToken(delegatedClaims, rootPair.privateKey);

  // 1. Agent signs X-Cap-Proof with its own agentPair.privateKey -> 200 OK
  const readUrl = `${ORIGIN}/api/protected/read-calendar`;
  const readBody = '{}';
  const readProof = await signRequestProof(
    {
      htm: 'POST',
      htu: readUrl,
      bodySha256: await sha256Base64Url(readBody),
      nonce: 'agent_req_01',
      capSha256: await sha256Base64Url(delegatedToken),
      iat: nowSec + 2,
    },
    agentPair.privateKey
  );
  const allowRes = await store.verifyAndRecord({
    tokenString: delegatedToken,
    requiredScope: 'calendar:read',
    requestedSpendUsd: 0,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/read-calendar',
    requestProof: readProof,
    requestBinding: {
      htm: 'POST',
      htu: readUrl,
      bodySha256: await sha256Base64Url(readBody),
      headerNonce: 'agent_req_01',
    },
    nowSec: nowSec + 2,
  });
  assert.equal(allowRes.ok, true);
  assert.equal(allowRes.status, 200);

  // 2. Agent tries to forge a $999 payments:transfer Cap token signed with agentPair.privateKey -> 401 invalid_signature
  const forgedClaims = {
    ...delegatedClaims,
    tokenId: 'cap_forged_999',
    scopes: ['calendar:read', 'payments:transfer'],
    maxSpendUsd: 999,
  };
  const forgedToken = await signCapabilityToken(forgedClaims, agentPair.privateKey);
  const transferUrl = `${ORIGIN}/api/protected/transfer-funds`;
  const transferBody = JSON.stringify({ amount: 500 });
  const forgedProof = await signRequestProof(
    {
      htm: 'POST',
      htu: transferUrl,
      bodySha256: await sha256Base64Url(transferBody),
      nonce: 'agent_forged_01',
      capSha256: await sha256Base64Url(forgedToken),
      iat: nowSec + 3,
    },
    agentPair.privateKey
  );
  const forgedRes = await store.verifyAndRecord({
    tokenString: forgedToken,
    requiredScope: 'payments:transfer',
    requestedSpendUsd: 500,
    expectedOrigin: ORIGIN,
    endpoint: '/api/protected/transfer-funds',
    requestProof: forgedProof,
    requestBinding: {
      htm: 'POST',
      htu: transferUrl,
      bodySha256: await sha256Base64Url(transferBody),
      headerNonce: 'agent_forged_01',
    },
    nowSec: nowSec + 3,
  });
  assert.equal(forgedRes.ok, false);
  assert.equal(forgedRes.status, 401);
  assert.equal(forgedRes.reason, 'invalid_signature');
});

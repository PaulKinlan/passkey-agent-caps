export type DelegationMode = 'webauthn-prf-bound' | 'webcrypto-p256-session';

export interface CapabilityClaims {
  tokenId: string;
  keyId: string;
  issuer: string;
  origin: string;
  scopes: string[];
  maxSpendUsd: number;
  spentBefore: number;
  iat: number;
  exp: number;
  nonce: string;
  delegationMode: DelegationMode;
  prfCredentialId?: string;
  prfSaltHex?: string;
  prfWrappedKeyBytes?: number;
  delegateKeyJwk?: JsonWebKey;
}

export interface RequestProofClaims {
  htm: string;
  htu: string;
  bodySha256: string;
  nonce: string;
  capSha256: string;
  iat: number;
}

export interface RequestBindingExpectation {
  htm: string;
  htu: string;
  bodySha256: string;
  headerNonce?: string | null;
}

export interface WebAuthnRegistrationProof {
  challengeId: string;
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
}

export interface WebAuthnVerifyExpectation {
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  requireUserVerification?: boolean;
}

export interface WebAuthnVerifyResult {
  ok: boolean;
  reason:
    | 'verified'
    | 'malformed_webauthn_proof'
    | 'challenge_mismatch'
    | 'origin_mismatch'
    | 'rp_id_mismatch'
    | 'user_presence_required'
    | 'user_verification_required';
  message: string;
  ceremonyType?: 'webauthn.create' | 'webauthn.get';
  flags?: { up: boolean; uv: boolean };
}

export interface VerifyCapabilityOptions {
  tokenString: string;
  publicKeyJwk: JsonWebKey | null | undefined;
  requiredScope?: string;
  requestedSpendUsd?: number;
  expectedOrigin?: string;
  nowSec?: number;
  cumulativeSpentUsd?: number;
  isTokenRevoked?: (tokenId: string) => boolean;
  requestProof?: string | null;
  requestBinding?: RequestBindingExpectation;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  detail: string;
}

export type VerifyReason =
  | 'verified'
  | 'missing_token'
  | 'malformed_token'
  | 'unknown_key'
  | 'invalid_key'
  | 'invalid_signature'
  | 'token_revoked'
  | 'missing_request_proof'
  | 'invalid_request_proof'
  | 'request_binding_mismatch'
  | 'token_expired'
  | 'token_not_yet_valid'
  | 'origin_mismatch'
  | 'insufficient_scope'
  | 'invalid_spend_amount'
  | 'spend_cap_exceeded';

export interface VerifyCapabilityResult {
  ok: boolean;
  status: number;
  decision: 'allow' | 'deny';
  reason: VerifyReason;
  message: string;
  claims: CapabilityClaims | null;
  requestProofClaims: RequestProofClaims | null;
  remainingBudgetUsd: number | null;
  priorSpentUsd: number;
  requestedSpendUsd: number;
  checks: VerificationCheck[];
}

export interface DecodedTokenSegments {
  payloadB64: string;
  signatureB64: string;
  rawPayloadBytes: Uint8Array<ArrayBuffer>;
  signatureBytes: Uint8Array<ArrayBuffer>;
  claims: CapabilityClaims | null;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const PRF_HKDF_INFO = 'passkey-agent-caps:prf-aes-kw:v1';

/** Encode bytes to unpadded base64url without relying on Node-only Buffer APIs. */
export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/** Decode unpadded base64url string into a fresh ArrayBuffer-backed Uint8Array. */
export function base64UrlToBytes(segment: string): Uint8Array<ArrayBuffer> {
  if (!segment || !BASE64URL_RE.test(segment) || segment.length % 4 === 1) {
    throw new Error('Invalid base64url segment');
  }
  const padded =
    segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const raw = typeof input === 'string' ? textEncoder.encode(input) : input;
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  const digest = await crypto.subtle.digest('SHA-256', copy);
  return new Uint8Array(digest);
}

export async function sha256Base64Url(input: string | Uint8Array): Promise<string> {
  return bytesToBase64Url(await sha256Bytes(input));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Strictly validate a JSON spend/amount field: finite non-negative number only (no string coercion). */
export function parseStrictUsdAmount(
  raw: unknown
): { ok: true; amount: number } | { ok: false; message: string } {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) {
    return {
      ok: false,
      message:
        'Spend amount must be a finite non-negative JSON number (strings, null, NaN, and negative values are rejected).',
    };
  }
  if (raw > 1_000_000) {
    return { ok: false, message: 'Spend amount exceeds maximum allowed numeric bound.' };
  }
  return { ok: true, amount: Math.round(raw * 10000) / 10000 };
}

/** Validate runtime types of decoded capability claims. */
export function isValidCapabilityClaims(value: unknown): value is CapabilityClaims {
  if (!value || typeof value !== 'object') return false;
  const c = value as Record<string, unknown>;
  if (
    typeof c.tokenId !== 'string' ||
    c.tokenId.length === 0 ||
    typeof c.keyId !== 'string' ||
    c.keyId.length === 0 ||
    typeof c.issuer !== 'string' ||
    c.issuer.length === 0 ||
    typeof c.origin !== 'string' ||
    c.origin.length === 0 ||
    !Array.isArray(c.scopes) ||
    !c.scopes.every((s) => typeof s === 'string' && s.length > 0) ||
    typeof c.maxSpendUsd !== 'number' ||
    !Number.isFinite(c.maxSpendUsd) ||
    c.maxSpendUsd < 0 ||
    typeof c.spentBefore !== 'number' ||
    !Number.isFinite(c.spentBefore) ||
    c.spentBefore < 0 ||
    typeof c.iat !== 'number' ||
    !Number.isFinite(c.iat) ||
    typeof c.exp !== 'number' ||
    !Number.isFinite(c.exp) ||
    typeof c.nonce !== 'string' ||
    c.nonce.length === 0 ||
    (c.delegationMode !== 'webauthn-prf-bound' && c.delegationMode !== 'webcrypto-p256-session')
  ) {
    return false;
  }
  if (c.prfCredentialId !== undefined && typeof c.prfCredentialId !== 'string') return false;
  if (c.prfSaltHex !== undefined && typeof c.prfSaltHex !== 'string') return false;
  if (
    c.prfWrappedKeyBytes !== undefined &&
    (typeof c.prfWrappedKeyBytes !== 'number' || !Number.isInteger(c.prfWrappedKeyBytes))
  ) {
    return false;
  }
  if (c.delegateKeyJwk !== undefined && !isValidP256PublicJwk(c.delegateKeyJwk)) {
    return false;
  }
  return true;
}

export function isValidRequestProofClaims(value: unknown): value is RequestProofClaims {
  if (!value || typeof value !== 'object') return false;
  const p = value as Record<string, unknown>;
  return (
    typeof p.htm === 'string' &&
    p.htm.length > 0 &&
    typeof p.htu === 'string' &&
    p.htu.length > 0 &&
    typeof p.bodySha256 === 'string' &&
    p.bodySha256.length >= 32 &&
    typeof p.nonce === 'string' &&
    p.nonce.length >= 6 &&
    p.nonce.length <= 128 &&
    typeof p.capSha256 === 'string' &&
    p.capSha256.length >= 32 &&
    typeof p.iat === 'number' &&
    Number.isFinite(p.iat)
  );
}

/** Validate that a JWK is a public ECDSA P-256 key (never containing private component `d`). */
export function isValidP256PublicJwk(jwk: unknown): jwk is JsonWebKey {
  if (!jwk || typeof jwk !== 'object') return false;
  const key = jwk as Record<string, unknown>;
  return (
    key.kty === 'EC' &&
    key.crv === 'P-256' &&
    typeof key.x === 'string' &&
    key.x.length > 0 &&
    typeof key.y === 'string' &&
    key.y.length > 0 &&
    key.d === undefined
  );
}

/** Generate an ECDSA P-256 signing/verification keypair via WebCrypto. */
export async function generateP256KeyPair(extractable = false): Promise<CryptoKeyPair> {
  const generated = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    extractable,
    ['sign', 'verify']
  );
  if (!('publicKey' in generated) || !('privateKey' in generated)) {
    throw new Error('Expected ECDSA CryptoKeyPair');
  }
  return generated;
}

/** Export a P-256 public key to JWK format with explicit non-private fields. */
export async function exportPublicJwk(publicKey: CryptoKey): Promise<JsonWebKey> {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  if (!isValidP256PublicJwk(jwk)) {
    throw new Error('Exported key is not a valid EC P-256 public JWK');
  }
  return {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    y: jwk.y,
    ext: true,
    key_ops: ['verify'],
  };
}

/** Derive a 256-bit AES-KW key-wrapping key from WebAuthn PRF output using HKDF-SHA-256. */
export async function derivePrfAesKwKey(
  prfOutput: Uint8Array,
  salt: Uint8Array,
  info = PRF_HKDF_INFO
): Promise<CryptoKey> {
  if (prfOutput.byteLength < 16 || salt.byteLength < 16) {
    throw new Error('PRF output and HKDF salt must each be at least 16 bytes');
  }
  const prfCopy = new Uint8Array(new ArrayBuffer(prfOutput.byteLength));
  prfCopy.set(prfOutput);
  const saltCopy = new Uint8Array(new ArrayBuffer(salt.byteLength));
  saltCopy.set(salt);
  const infoBytes = textEncoder.encode(info);
  const infoCopy = new Uint8Array(new ArrayBuffer(infoBytes.byteLength));
  infoCopy.set(infoBytes);

  const hkdfBase = await crypto.subtle.importKey('raw', prfCopy, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltCopy,
      info: infoCopy,
    },
    hkdfBase,
    { name: 'AES-KW', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

const WRAPPED_IV_BYTES = 12;
const WRAPPED_DEK_BYTES = 40; // 32-byte AES-GCM-256 DEK + 8-byte RFC 3394 AES-KW integrity block

/**
 * Wrap a P-256 private signing key (PKCS#8) using HKDF-SHA-256 -> AES-KW-256 envelope wrapping:
 * AES-KW wraps a 32-byte AES-GCM-256 DEK (40B RFC 3394 ciphertext), which wraps the PKCS#8 P-256 key.
 * Output layout: [12B IV || 40B AES-KW(DEK) || AES-GCM(PKCS#8)].
 */
export async function wrapP256PrivateKeyWithPrf(
  privateKey: CryptoKey,
  prfOutput: Uint8Array,
  salt: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const kek = await derivePrfAesKwKey(prfOutput, salt);
  const generatedDek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'wrapKey',
    'unwrapKey',
  ]);
  if ('privateKey' in generatedDek) {
    throw new Error('Expected symmetric AES-GCM CryptoKey');
  }
  const dek = generatedDek;
  const wrappedDek = new Uint8Array(await crypto.subtle.wrapKey('raw', dek, kek, 'AES-KW'));
  const iv = new Uint8Array(new ArrayBuffer(WRAPPED_IV_BYTES));
  crypto.getRandomValues(iv);
  const wrappedPkcs8 = new Uint8Array(
    await crypto.subtle.wrapKey('pkcs8', privateKey, dek, { name: 'AES-GCM', iv })
  );

  const envelope = new Uint8Array(
    new ArrayBuffer(WRAPPED_IV_BYTES + wrappedDek.byteLength + wrappedPkcs8.byteLength)
  );
  envelope.set(iv, 0);
  envelope.set(wrappedDek, WRAPPED_IV_BYTES);
  envelope.set(wrappedPkcs8, WRAPPED_IV_BYTES + wrappedDek.byteLength);
  return envelope;
}

/** Unwrap an HKDF+AES-KW envelope into a non-extractable ECDSA P-256 signing CryptoKey. */
export async function unwrapP256PrivateKeyWithPrf(
  wrappedEnvelope: Uint8Array,
  prfOutput: Uint8Array,
  salt: Uint8Array
): Promise<CryptoKey> {
  if (wrappedEnvelope.byteLength <= WRAPPED_IV_BYTES + WRAPPED_DEK_BYTES) {
    throw new Error('Wrapped key envelope is too short');
  }
  const kek = await derivePrfAesKwKey(prfOutput, salt);
  const iv = new Uint8Array(new ArrayBuffer(WRAPPED_IV_BYTES));
  iv.set(wrappedEnvelope.subarray(0, WRAPPED_IV_BYTES));

  const wrappedDek = new Uint8Array(new ArrayBuffer(WRAPPED_DEK_BYTES));
  wrappedDek.set(
    wrappedEnvelope.subarray(WRAPPED_IV_BYTES, WRAPPED_IV_BYTES + WRAPPED_DEK_BYTES)
  );

  const wrappedPkcs8Slice = wrappedEnvelope.subarray(WRAPPED_IV_BYTES + WRAPPED_DEK_BYTES);
  const wrappedPkcs8 = new Uint8Array(new ArrayBuffer(wrappedPkcs8Slice.byteLength));
  wrappedPkcs8.set(wrappedPkcs8Slice);

  const dek = await crypto.subtle.unwrapKey(
    'raw',
    wrappedDek,
    kek,
    'AES-KW',
    { name: 'AES-GCM', length: 256 },
    false,
    ['unwrapKey']
  );

  return crypto.subtle.unwrapKey(
    'pkcs8',
    wrappedPkcs8,
    dek,
    { name: 'AES-GCM', iv },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
}

/** Verify WebAuthn clientDataJSON (type, server challenge, origin) and authenticatorData (rpIdHash, UP, UV). */
export async function verifyWebAuthnRegistrationProof(
  proof: WebAuthnRegistrationProof,
  expectation: WebAuthnVerifyExpectation
): Promise<WebAuthnVerifyResult> {
  if (
    !proof ||
    typeof proof.challengeId !== 'string' ||
    typeof proof.credentialId !== 'string' ||
    proof.credentialId.length === 0 ||
    typeof proof.clientDataJSON !== 'string' ||
    typeof proof.authenticatorData !== 'string'
  ) {
    return {
      ok: false,
      reason: 'malformed_webauthn_proof',
      message: 'WebAuthn registration proof is missing required fields.',
    };
  }

  let clientData: Record<string, unknown>;
  try {
    const clientBytes = base64UrlToBytes(proof.clientDataJSON);
    const parsed: unknown = JSON.parse(textDecoder.decode(clientBytes));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        ok: false,
        reason: 'malformed_webauthn_proof',
        message: 'clientDataJSON must decode to a JSON object.',
      };
    }
    clientData = parsed as Record<string, unknown>;
  } catch {
    return {
      ok: false,
      reason: 'malformed_webauthn_proof',
      message: 'Failed to decode base64url clientDataJSON.',
    };
  }

  const ceremonyType = clientData.type;
  if (ceremonyType !== 'webauthn.create' && ceremonyType !== 'webauthn.get') {
    return {
      ok: false,
      reason: 'malformed_webauthn_proof',
      message: 'clientDataJSON.type must be webauthn.create or webauthn.get.',
    };
  }

  if (clientData.challenge !== expectation.expectedChallenge) {
    return {
      ok: false,
      reason: 'challenge_mismatch',
      message: 'clientDataJSON.challenge does not match the server-issued single-use challenge.',
    };
  }

  if (clientData.origin !== expectation.expectedOrigin) {
    return {
      ok: false,
      reason: 'origin_mismatch',
      message: `clientDataJSON.origin ("${String(clientData.origin)}") does not match "${expectation.expectedOrigin}".`,
    };
  }

  let authData: Uint8Array<ArrayBuffer>;
  try {
    authData = base64UrlToBytes(proof.authenticatorData);
  } catch {
    return {
      ok: false,
      reason: 'malformed_webauthn_proof',
      message: 'Failed to decode base64url authenticatorData.',
    };
  }

  if (authData.byteLength < 37) {
    return {
      ok: false,
      reason: 'malformed_webauthn_proof',
      message: 'authenticatorData must be at least 37 bytes.',
    };
  }

  const expectedRpHash = await sha256Bytes(expectation.expectedRpId);
  const actualRpHash = authData.subarray(0, 32);
  if (!bytesEqual(actualRpHash, expectedRpHash)) {
    return {
      ok: false,
      reason: 'rp_id_mismatch',
      message: `authenticatorData rpIdHash does not match SHA-256("${expectation.expectedRpId}").`,
    };
  }

  const flagsByte = authData[32];
  const up = (flagsByte & 0x01) !== 0;
  const uv = (flagsByte & 0x04) !== 0;
  if (!up) {
    return {
      ok: false,
      reason: 'user_presence_required',
      message: 'authenticatorData flags did not assert User Presence (UP bit).',
      flags: { up, uv },
    };
  }
  if (expectation.requireUserVerification !== false && !uv) {
    return {
      ok: false,
      reason: 'user_verification_required',
      message: 'authenticatorData flags did not assert User Verification (UV bit).',
      flags: { up, uv },
    };
  }

  return {
    ok: true,
    reason: 'verified',
    message: `Verified WebAuthn ${ceremonyType} challenge, origin, rpIdHash, UP, and UV flags.`,
    ceremonyType,
    flags: { up, uv },
  };
}

/** Sign capability claims into `<base64urlPayload>.<base64urlSignature>` with ECDSA P-256 SHA-256. */
export async function signCapabilityToken(
  claims: CapabilityClaims,
  privateKey: CryptoKey
): Promise<string> {
  if (!isValidCapabilityClaims(claims)) {
    throw new Error('Invalid CapabilityClaims payload');
  }
  const encodedPayload = textEncoder.encode(JSON.stringify(claims));
  const payloadCopy = new Uint8Array(new ArrayBuffer(encodedPayload.byteLength));
  payloadCopy.set(encodedPayload);

  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    payloadCopy
  );

  const payloadB64 = bytesToBase64Url(payloadCopy);
  const signatureB64 = bytesToBase64Url(new Uint8Array(signatureBuffer));
  return `${payloadB64}.${signatureB64}`;
}

/** Sign a per-request DPoP-style proof binding `(htm, htu, bodySha256, nonce, capSha256)` with ECDSA P-256. */
export async function signRequestProof(
  proofClaims: RequestProofClaims,
  privateKey: CryptoKey
): Promise<string> {
  if (!isValidRequestProofClaims(proofClaims)) {
    throw new Error('Invalid RequestProofClaims payload');
  }
  const encodedPayload = textEncoder.encode(JSON.stringify(proofClaims));
  const payloadCopy = new Uint8Array(new ArrayBuffer(encodedPayload.byteLength));
  payloadCopy.set(encodedPayload);

  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    payloadCopy
  );

  return `${bytesToBase64Url(payloadCopy)}.${bytesToBase64Url(new Uint8Array(signatureBuffer))}`;
}

/** Verify a signed `<payload>.<sig>` request proof against the registered P-256 public key and HTTP request tuple. */
export async function verifyRequestProof(
  proofString: string | null | undefined,
  cryptoPublicKey: CryptoKey,
  tokenString: string,
  binding: RequestBindingExpectation,
  nowSec: number
): Promise<
  | { ok: true; claims: RequestProofClaims; check: VerificationCheck }
  | {
      ok: false;
      reason: 'missing_request_proof' | 'invalid_request_proof' | 'request_binding_mismatch';
      message: string;
      check: VerificationCheck;
    }
> {
  if (typeof proofString !== 'string' || proofString.trim().length === 0) {
    return {
      ok: false,
      reason: 'missing_request_proof',
      message:
        'Missing X-Cap-Proof signature binding (htm, htu, bodySha256, nonce, capSha256) to this request.',
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: 'Missing X-Cap-Proof header',
      },
    };
  }

  const parts = proofString.trim().split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return {
      ok: false,
      reason: 'invalid_request_proof',
      message: 'X-Cap-Proof must contain <base64urlPayload>.<base64urlSignature>.',
      check: { name: 'request_binding_proof', passed: false, detail: 'Malformed X-Cap-Proof' },
    };
  }

  let rawPayloadBytes: Uint8Array<ArrayBuffer>;
  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    rawPayloadBytes = base64UrlToBytes(parts[0]);
    sigBytes = base64UrlToBytes(parts[1]);
  } catch {
    return {
      ok: false,
      reason: 'invalid_request_proof',
      message: 'X-Cap-Proof base64url decoding failed.',
      check: { name: 'request_binding_proof', passed: false, detail: 'Invalid base64url' },
    };
  }

  let sigValid = false;
  if (sigBytes.byteLength === 64) {
    try {
      sigValid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        cryptoPublicKey,
        sigBytes,
        rawPayloadBytes
      );
    } catch {
      sigValid = false;
    }
  }

  if (!sigValid) {
    return {
      ok: false,
      reason: 'invalid_request_proof',
      message: 'ECDSA P-256 verification of X-Cap-Proof failed.',
      check: { name: 'request_binding_proof', passed: false, detail: 'Invalid proof signature' },
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(rawPayloadBytes));
  } catch {
    return {
      ok: false,
      reason: 'invalid_request_proof',
      message: 'Signed X-Cap-Proof payload is not valid JSON.',
      check: { name: 'request_binding_proof', passed: false, detail: 'Invalid proof JSON' },
    };
  }

  if (!isValidRequestProofClaims(parsed)) {
    return {
      ok: false,
      reason: 'invalid_request_proof',
      message: 'Signed X-Cap-Proof payload is missing (htm, htu, bodySha256, nonce, capSha256, iat).',
      check: { name: 'request_binding_proof', passed: false, detail: 'Incomplete proof claims' },
    };
  }

  const expectedCapSha256 = await sha256Base64Url(tokenString.trim());

  if (parsed.htm.toUpperCase() !== binding.htm.toUpperCase()) {
    return {
      ok: false,
      reason: 'request_binding_mismatch',
      message: `Signed proof method "${parsed.htm}" does not match HTTP method "${binding.htm}".`,
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: `htm mismatch (${parsed.htm} != ${binding.htm})`,
      },
    };
  }

  if (parsed.htu !== binding.htu) {
    return {
      ok: false,
      reason: 'request_binding_mismatch',
      message: `Signed proof target "${parsed.htu}" does not match request URL "${binding.htu}".`,
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: `htu mismatch`,
      },
    };
  }

  if (parsed.bodySha256 !== binding.bodySha256) {
    return {
      ok: false,
      reason: 'request_binding_mismatch',
      message:
        'Signed bodySha256 does not match the actual HTTP request body bytes (payload tampered in transit).',
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: 'bodySha256 mismatch',
      },
    };
  }

  if (parsed.capSha256 !== expectedCapSha256) {
    return {
      ok: false,
      reason: 'request_binding_mismatch',
      message: 'Signed capSha256 does not match the presented Authorization Cap token.',
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: 'capSha256 mismatch',
      },
    };
  }

  if (binding.headerNonce && binding.headerNonce !== parsed.nonce) {
    return {
      ok: false,
      reason: 'request_binding_mismatch',
      message: 'X-Request-Nonce header does not match signed X-Cap-Proof nonce.',
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: 'nonce header mismatch',
      },
    };
  }

  if (Math.abs(nowSec - parsed.iat) > 120) {
    return {
      ok: false,
      reason: 'invalid_request_proof',
      message: `X-Cap-Proof timestamp (${parsed.iat}) is outside the 120s freshness window (now=${nowSec}).`,
      check: {
        name: 'request_binding_proof',
        passed: false,
        detail: 'Stale proof iat',
      },
    };
  }

  return {
    ok: true,
    claims: parsed,
    check: {
      name: 'request_binding_proof',
      passed: true,
      detail: `Verified signed (${parsed.htm}, ${new URL(parsed.htu).pathname}, bodySha256, ${parsed.nonce})`,
    },
  };
}

/** Parse `<payload>.<signature>` segments without trusting claims prior to signature verification. */
export function decodeCapabilityToken(tokenString: string): DecodedTokenSegments | null {
  if (typeof tokenString !== 'string') return null;
  const trimmed = tokenString.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return null;
  }

  let rawPayloadBytes: Uint8Array<ArrayBuffer>;
  let signatureBytes: Uint8Array<ArrayBuffer>;
  try {
    rawPayloadBytes = base64UrlToBytes(parts[0]);
    signatureBytes = base64UrlToBytes(parts[1]);
  } catch {
    return null;
  }

  let claims: CapabilityClaims | null = null;
  try {
    const jsonText = textDecoder.decode(rawPayloadBytes);
    const parsed: unknown = JSON.parse(jsonText);
    if (isValidCapabilityClaims(parsed)) {
      claims = parsed;
    }
  } catch {
    claims = null;
  }

  return {
    payloadB64: parts[0],
    signatureB64: parts[1],
    rawPayloadBytes,
    signatureBytes,
    claims,
  };
}

function roundUsd(value: number): number {
  return Math.round(value * 10000) / 10000;
}

function toCentsTenThousandths(value: number): number {
  return Math.round(value * 10000);
}

/**
 * Verify ECDSA P-256 capability token signature, revocation (BEFORE scope!), optional
 * request-binding proof `(htm, htu, bodySha256, nonce)`, expiry, origin, scope, and spend cap.
 */
export async function verifyCapabilityToken(
  options: VerifyCapabilityOptions
): Promise<VerifyCapabilityResult> {
  const {
    tokenString,
    publicKeyJwk,
    requiredScope,
    requestedSpendUsd = 0,
    expectedOrigin,
    nowSec = Math.floor(Date.now() / 1000),
    cumulativeSpentUsd = 0,
    isTokenRevoked,
    requestProof,
    requestBinding,
  } = options;

  const checks: VerificationCheck[] = [];

  if (typeof tokenString !== 'string' || tokenString.trim().length === 0) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'missing_token',
      message: 'Missing capability token in Authorization: Cap <token> header or request body.',
      claims: null,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [{ name: 'token_present', passed: false, detail: 'No token provided' }],
    };
  }
  checks.push({ name: 'token_present', passed: true, detail: 'Token header parsed' });

  const decoded = decodeCapabilityToken(tokenString);
  if (!decoded) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'malformed_token',
      message: 'Capability token must have two valid base64url segments (<payload>.<signature>).',
      claims: null,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'token_syntax', passed: false, detail: 'Malformed <payload>.<sig>' }],
    };
  }
  checks.push({ name: 'token_syntax', passed: true, detail: 'Valid two-segment base64url envelope' });

  if (!publicKeyJwk) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'unknown_key',
      message: 'No registered ECDSA P-256 public JWK matches this capability token keyId.',
      claims: decoded.claims,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'key_lookup', passed: false, detail: 'Key ID not registered' }],
    };
  }

  if (!isValidP256PublicJwk(publicKeyJwk)) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'invalid_key',
      message: 'Registered key is not a valid ECDSA P-256 public JWK.',
      claims: decoded.claims,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'key_lookup', passed: false, detail: 'Invalid P-256 public JWK' }],
    };
  }
  checks.push({ name: 'key_lookup', passed: true, detail: 'Matched registered P-256 public JWK' });

  let cryptoPublicKey: CryptoKey;
  try {
    cryptoPublicKey = await crypto.subtle.importKey(
      'jwk',
      publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  } catch {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'invalid_key',
      message: 'crypto.subtle.importKey rejected the registered P-256 public JWK.',
      claims: decoded.claims,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'key_import', passed: false, detail: 'WebCrypto importKey failed' }],
    };
  }

  // Always verify ECDSA signature over raw payload bytes before trusting any decoded claim.
  let signatureValid = false;
  if (decoded.signatureBytes.byteLength === 64) {
    try {
      signatureValid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        cryptoPublicKey,
        decoded.signatureBytes,
        decoded.rawPayloadBytes
      );
    } catch {
      signatureValid = false;
    }
  }

  if (!signatureValid) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'invalid_signature',
      message: 'ECDSA P-256 SHA-256 signature verification failed.',
      claims: decoded.claims,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [
        ...checks,
        { name: 'ecdsa_p256_signature', passed: false, detail: 'Signature mismatch on raw payload' },
      ],
    };
  }
  checks.push({
    name: 'ecdsa_p256_signature',
    passed: true,
    detail: 'Verified ECDSA P-256 SHA-256 proof',
  });

  if (!decoded.claims) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'malformed_token',
      message: 'Signed payload does not match required CapabilityClaims schema.',
      claims: null,
      requestProofClaims: null,
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'claims_schema', passed: false, detail: 'Invalid CapabilityClaims JSON' }],
    };
  }
  const claims = decoded.claims;
  checks.push({ name: 'claims_schema', passed: true, detail: `keyId=${claims.keyId}` });

  const priorSpentUsd = roundUsd(Math.max(claims.spentBefore, cumulativeSpentUsd));

  // Revocation MUST run BEFORE scope and spend checks so revoked tokens always return 401 token_revoked.
  if (isTokenRevoked) {
    if (isTokenRevoked(claims.tokenId)) {
      return {
        ok: false,
        status: 401,
        decision: 'deny',
        reason: 'token_revoked',
        message: `Token ${claims.tokenId} was explicitly revoked in the edge ledger.`,
        claims,
        requestProofClaims: null,
        remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
        priorSpentUsd,
        requestedSpendUsd,
        checks: [...checks, { name: 'revocation_check', passed: false, detail: 'Token revoked' }],
      };
    }
    checks.push({ name: 'revocation_check', passed: true, detail: 'Token active' });
  }

  let requestProofClaims: RequestProofClaims | null = null;
  if (requestBinding) {
    let proofVerifyKey = cryptoPublicKey;
    if (claims.delegateKeyJwk) {
      try {
        proofVerifyKey = await crypto.subtle.importKey(
          'jwk',
          claims.delegateKeyJwk,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify']
        );
      } catch {
        return {
          ok: false,
          status: 401,
          decision: 'deny',
          reason: 'invalid_key',
          message: 'Delegated agent public JWK inside capability claims failed WebCrypto import.',
          claims,
          requestProofClaims: null,
          remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
          priorSpentUsd,
          requestedSpendUsd,
          checks: [...checks, { name: 'delegate_key_import', passed: false, detail: 'Invalid delegateKeyJwk' }],
        };
      }
      checks.push({
        name: 'delegate_key_binding',
        passed: true,
        detail: 'Proof verified against root-delegated sandbox agent JWK',
      });
    }

    const proofRes = await verifyRequestProof(
      requestProof,
      proofVerifyKey,
      tokenString,
      requestBinding,
      nowSec
    );
    checks.push(proofRes.check);
    if (!proofRes.ok) {
      return {
        ok: false,
        status: 401,
        decision: 'deny',
        reason: proofRes.reason,
        message: proofRes.message,
        claims,
        requestProofClaims: null,
        remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
        priorSpentUsd,
        requestedSpendUsd,
        checks,
      };
    }
    requestProofClaims = proofRes.claims;
  }

  if (nowSec >= claims.exp) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'token_expired',
      message: `Capability token expired at ${claims.exp} (now=${nowSec}).`,
      claims,
      requestProofClaims,
      remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
      priorSpentUsd,
      requestedSpendUsd,
      checks: [
        ...checks,
        { name: 'ttl_window', passed: false, detail: `nowSec (${nowSec}) >= exp (${claims.exp})` },
      ],
    };
  }

  if (claims.iat > nowSec + 30) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'token_not_yet_valid',
      message: `Capability token issued-at (${claims.iat}) is in the future (now=${nowSec}).`,
      claims,
      requestProofClaims,
      remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
      priorSpentUsd,
      requestedSpendUsd,
      checks: [
        ...checks,
        { name: 'ttl_window', passed: false, detail: `iat (${claims.iat}) > nowSec + 30 (${nowSec + 30})` },
      ],
    };
  }
  checks.push({
    name: 'ttl_window',
    passed: true,
    detail: `${claims.exp - nowSec}s remaining until exp`,
  });

  if (expectedOrigin !== undefined && claims.origin !== expectedOrigin) {
    return {
      ok: false,
      status: 403,
      decision: 'deny',
      reason: 'origin_mismatch',
      message: `Token origin "${claims.origin}" does not match expected origin "${expectedOrigin}".`,
      claims,
      requestProofClaims,
      remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
      priorSpentUsd,
      requestedSpendUsd,
      checks: [
        ...checks,
        {
          name: 'origin_binding',
          passed: false,
          detail: `claim=${claims.origin}, expected=${expectedOrigin}`,
        },
      ],
    };
  }
  checks.push({
    name: 'origin_binding',
    passed: true,
    detail: expectedOrigin ? `Bound to ${expectedOrigin}` : `Claim origin ${claims.origin}`,
  });

  if (requiredScope !== undefined && !claims.scopes.includes(requiredScope)) {
    return {
      ok: false,
      status: 403,
      decision: 'deny',
      reason: 'insufficient_scope',
      message: `Token scopes [${claims.scopes.join(', ')}] do not include required scope "${requiredScope}".`,
      claims,
      requestProofClaims,
      remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
      priorSpentUsd,
      requestedSpendUsd,
      checks: [
        ...checks,
        {
          name: 'scope_check',
          passed: false,
          detail: `required=${requiredScope}, granted=[${claims.scopes.join(', ')}]`,
        },
      ],
    };
  }
  checks.push({
    name: 'scope_check',
    passed: true,
    detail: requiredScope ? `Granted ${requiredScope}` : 'No scope required',
  });

  if (typeof requestedSpendUsd !== 'number' || !Number.isFinite(requestedSpendUsd) || requestedSpendUsd < 0) {
    return {
      ok: false,
      status: 400,
      decision: 'deny',
      reason: 'invalid_spend_amount',
      message: 'Requested spend amount must be a finite non-negative number.',
      claims,
      requestProofClaims,
      remainingBudgetUsd: roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd)),
      priorSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'spend_cap', passed: false, detail: 'Invalid spend amount' }],
    };
  }

  const nextCumulative = roundUsd(priorSpentUsd + requestedSpendUsd);
  if (toCentsTenThousandths(nextCumulative) > toCentsTenThousandths(claims.maxSpendUsd)) {
    const remaining = roundUsd(Math.max(0, claims.maxSpendUsd - priorSpentUsd));
    return {
      ok: false,
      status: 403,
      decision: 'deny',
      reason: 'spend_cap_exceeded',
      message: `Requested $${requestedSpendUsd.toFixed(2)} plus prior spend $${priorSpentUsd.toFixed(2)} exceeds maxSpendUsd $${claims.maxSpendUsd.toFixed(2)}.`,
      claims,
      requestProofClaims,
      remainingBudgetUsd: remaining,
      priorSpentUsd,
      requestedSpendUsd,
      checks: [
        ...checks,
        {
          name: 'spend_cap',
          passed: false,
          detail: `$${nextCumulative.toFixed(2)} > $${claims.maxSpendUsd.toFixed(2)} cap`,
        },
      ],
    };
  }

  const remainingBudgetUsd = roundUsd(Math.max(0, claims.maxSpendUsd - nextCumulative));
  checks.push({
    name: 'spend_cap',
    passed: true,
    detail: `$${nextCumulative.toFixed(2)} <= $${claims.maxSpendUsd.toFixed(2)} cap ($${remainingBudgetUsd.toFixed(2)} left)`,
  });

  return {
    ok: true,
    status: 200,
    decision: 'allow',
    reason: 'verified',
    message:
      'Capability proof and signed request binding verified within delegated scope, TTL, origin, and spend cap.',
    claims,
    requestProofClaims,
    remainingBudgetUsd,
    priorSpentUsd,
    requestedSpendUsd,
    checks,
  };
}

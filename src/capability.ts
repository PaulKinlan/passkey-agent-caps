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
}

export interface VerifyCapabilityOptions {
  tokenString: string;
  publicKeyJwk: JsonWebKey | null | undefined;
  requiredScope?: string;
  requestedSpendUsd?: number;
  expectedOrigin?: string;
  nowSec?: number;
  cumulativeSpentUsd?: number;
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
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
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
  return true;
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

/** Verify ECDSA P-256 capability token signature, expiry, origin, scope, and spend cap. */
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
      remainingBudgetUsd: null,
      priorSpentUsd: cumulativeSpentUsd,
      requestedSpendUsd,
      checks: [...checks, { name: 'claims_schema', passed: false, detail: 'Invalid CapabilityClaims JSON' }],
    };
  }
  const claims = decoded.claims;
  checks.push({ name: 'claims_schema', passed: true, detail: `keyId=${claims.keyId}` });

  const priorSpentUsd = roundUsd(Math.max(claims.spentBefore, cumulativeSpentUsd));

  if (nowSec >= claims.exp) {
    return {
      ok: false,
      status: 401,
      decision: 'deny',
      reason: 'token_expired',
      message: `Capability token expired at ${claims.exp} (now=${nowSec}).`,
      claims,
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
    message: 'Capability proof verified and within delegated scope, TTL, origin, and spend cap.',
    claims,
    remainingBudgetUsd,
    priorSpentUsd,
    requestedSpendUsd,
    checks,
  };
}

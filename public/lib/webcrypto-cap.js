// @ts-check
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const PRF_HKDF_INFO = 'passkey-agent-caps:prf-aes-kw:v1';

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * @param {string} segment
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function base64UrlToBytes(segment) {
  if (!segment || !BASE64URL_RE.test(segment) || segment.length % 4 === 1) {
    throw new Error('Invalid base64url segment');
  }
  const padded =
    segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * @param {string | Uint8Array} input
 * @returns {Promise<string>}
 */
export async function sha256Base64Url(input) {
  const raw = typeof input === 'string' ? textEncoder.encode(input) : input;
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  const digest = await crypto.subtle.digest('SHA-256', copy);
  return bytesToBase64Url(new Uint8Array(digest));
}

/**
 * @param {boolean} [extractable]
 * @returns {Promise<CryptoKeyPair>}
 */
export async function generateSessionKeyPair(extractable = false) {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    extractable,
    ['sign', 'verify']
  );
  if (!('publicKey' in pair) || !('privateKey' in pair)) {
    throw new Error('Expected ECDSA P-256 CryptoKeyPair');
  }
  return pair;
}

/**
 * @param {CryptoKey} publicKey
 * @returns {Promise<JsonWebKey>}
 */
export async function exportPublicJwk(publicKey) {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  return {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    y: jwk.y,
    ext: true,
    key_ops: ['verify'],
  };
}

/**
 * Derive an AES-KW-256 key-wrapping key from WebAuthn PRF output using HKDF-SHA-256.
 * @param {Uint8Array} prfOutput
 * @param {Uint8Array} salt
 * @returns {Promise<CryptoKey>}
 */
export async function derivePrfAesKwKey(prfOutput, salt) {
  const prfCopy = new Uint8Array(new ArrayBuffer(prfOutput.byteLength));
  prfCopy.set(prfOutput);
  const saltCopy = new Uint8Array(new ArrayBuffer(salt.byteLength));
  saltCopy.set(salt);
  const infoRaw = textEncoder.encode(PRF_HKDF_INFO);
  const infoCopy = new Uint8Array(new ArrayBuffer(infoRaw.byteLength));
  infoCopy.set(infoRaw);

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
const WRAPPED_DEK_BYTES = 40;

/**
 * Wrap a PKCS#8 P-256 private key using HKDF-SHA-256 -> AES-KW-256 envelope wrapping
 * (AES-KW wraps a 32-byte AES-GCM DEK, which wraps the PKCS#8 key), then unwrap back as non-extractable.
 * @param {Uint8Array} prfOutput
 * @param {Uint8Array} salt
 * @returns {Promise<{
 *   publicKey: CryptoKey,
 *   unwrappedPrivateKey: CryptoKey,
 *   wrappedKeyB64: string,
 *   wrappedKeyBytes: number,
 *   hkdfWrapMs: number,
 * }>}
 */
export async function createPrfWrappedSigningKey(prfOutput, salt) {
  const t0 = performance.now();
  const ephemeralPair = await generateSessionKeyPair(true);
  const kek = await derivePrfAesKwKey(prfOutput, salt);
  const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'wrapKey',
    'unwrapKey',
  ]);
  const wrappedDek = new Uint8Array(await crypto.subtle.wrapKey('raw', dek, kek, 'AES-KW'));
  const iv = new Uint8Array(new ArrayBuffer(WRAPPED_IV_BYTES));
  crypto.getRandomValues(iv);
  const wrappedPkcs8 = new Uint8Array(
    await crypto.subtle.wrapKey('pkcs8', ephemeralPair.privateKey, dek, { name: 'AES-GCM', iv })
  );

  const envelope = new Uint8Array(
    new ArrayBuffer(WRAPPED_IV_BYTES + wrappedDek.byteLength + wrappedPkcs8.byteLength)
  );
  envelope.set(iv, 0);
  envelope.set(wrappedDek, WRAPPED_IV_BYTES);
  envelope.set(wrappedPkcs8, WRAPPED_IV_BYTES + wrappedDek.byteLength);

  const unwrappedDek = await crypto.subtle.unwrapKey(
    'raw',
    wrappedDek,
    kek,
    'AES-KW',
    { name: 'AES-GCM', length: 256 },
    false,
    ['unwrapKey']
  );
  const unwrappedPrivateKey = await crypto.subtle.unwrapKey(
    'pkcs8',
    wrappedPkcs8,
    unwrappedDek,
    { name: 'AES-GCM', iv },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const hkdfWrapMs = Number((performance.now() - t0).toFixed(1));
  return {
    publicKey: ephemeralPair.publicKey,
    unwrappedPrivateKey,
    wrappedKeyB64: bytesToBase64Url(envelope),
    wrappedKeyBytes: envelope.byteLength,
    hkdfWrapMs,
  };
}

/**
 * @param {Record<string, unknown>} claims
 * @param {CryptoKey} privateKey
 * @returns {Promise<string>}
 */
export async function signCapabilityToken(claims, privateKey) {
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

/**
 * Sign a per-request DPoP-style proof binding `(htm, htu, bodySha256, nonce, capSha256)`.
 * @param {{
 *   htm: string,
 *   htu: string,
 *   bodyText: string,
 *   nonce: string,
 *   tokenString: string,
 *   iat?: number,
 * }} params
 * @param {CryptoKey} privateKey
 * @returns {Promise<{ proofString: string, proofClaims: Record<string, unknown> }>}
 */
export async function signRequestProof(params, privateKey) {
  const bodySha256 = await sha256Base64Url(params.bodyText);
  const capSha256 = await sha256Base64Url(params.tokenString.trim());
  const proofClaims = {
    htm: params.htm.toUpperCase(),
    htu: params.htu,
    bodySha256,
    nonce: params.nonce,
    capSha256,
    iat: typeof params.iat === 'number' ? params.iat : Math.floor(Date.now() / 1000),
  };

  const encodedPayload = textEncoder.encode(JSON.stringify(proofClaims));
  const payloadCopy = new Uint8Array(new ArrayBuffer(encodedPayload.byteLength));
  payloadCopy.set(encodedPayload);

  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    payloadCopy
  );

  return {
    proofString: `${bytesToBase64Url(payloadCopy)}.${bytesToBase64Url(new Uint8Array(signatureBuffer))}`,
    proofClaims,
  };
}

/**
 * @param {string} tokenString
 * @returns {{ payloadB64: string, signatureB64: string, signatureByteLength: number, claims: Record<string, any> | null } | null}
 */
export function decodeCapabilityToken(tokenString) {
  if (typeof tokenString !== 'string') return null;
  const parts = tokenString.trim().split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  try {
    const rawPayload = base64UrlToBytes(parts[0]);
    const rawSig = base64UrlToBytes(parts[1]);
    /** @type {Record<string, any> | null} */
    let claims = null;
    try {
      claims = JSON.parse(textDecoder.decode(rawPayload));
    } catch {
      claims = null;
    }
    return {
      payloadB64: parts[0],
      signatureB64: parts[1],
      signatureByteLength: rawSig.byteLength,
      claims,
    };
  } catch {
    return null;
  }
}

/**
 * Find byte sequence inside a Uint8Array (avoids UTF-16 code-unit vs UTF-8 byte-offset mismatch).
 * @param {Uint8Array} haystack
 * @param {Uint8Array} needle
 * @returns {number}
 */
function findByteSubsequence(haystack, needle) {
  outer: for (let i = 0; i <= haystack.length - needle.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

/**
 * Mutate exactly one UTF-8 byte in the base64url payload while preserving valid base64url syntax.
 * @param {string} tokenString
 * @returns {string}
 */
export function tamperPayloadOneByte(tokenString) {
  const parts = tokenString.split('.');
  if (parts.length !== 2 || !parts[0]) return tokenString;
  const payloadBytes = base64UrlToBytes(parts[0]);
  if (payloadBytes.length < 4) return tokenString;
  const mutated = new Uint8Array(payloadBytes);
  const marker = textEncoder.encode('"nonce":"');
  const nonceByteIdx = findByteSubsequence(mutated, marker);
  const targetOffset =
    nonceByteIdx >= 0
      ? Math.min(nonceByteIdx + marker.length + 2, mutated.length - 2)
      : Math.floor(mutated.length / 2);
  mutated[targetOffset] = mutated[targetOffset] === 0x58 ? 0x59 : 0x58; // 'X' <-> 'Y'
  return `${bytesToBase64Url(mutated)}.${parts[1]}`;
}

export async function probeWebAuthnCapabilities() {
  const secureContext = typeof window !== 'undefined' ? Boolean(window.isSecureContext) : false;
  const subtleAvailable =
    typeof crypto !== 'undefined' && typeof crypto.subtle?.generateKey === 'function';
  const hasPublicKeyCredential =
    typeof window !== 'undefined' && typeof window.PublicKeyCredential === 'function';

  /** @type {boolean | null} */
  let platformAuthenticator = null;
  let prfCapability = 'unknown';
  /** @type {Record<string, boolean> | null} */
  let clientCapabilities = null;

  if (hasPublicKeyCredential) {
    if (
      typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function'
    ) {
      try {
        platformAuthenticator =
          await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      } catch {
        platformAuthenticator = false;
      }
    }
    const pkc = /** @type {any} */ (window.PublicKeyCredential);
    if (typeof pkc.getClientCapabilities === 'function') {
      try {
        clientCapabilities = await pkc.getClientCapabilities();
        if (clientCapabilities && 'extension:prf' in clientCapabilities) {
          prfCapability = clientCapabilities['extension:prf'] ? 'supported' : 'unsupported';
        }
      } catch {
        prfCapability = 'unknown';
      }
    }
  }

  return {
    secureContext,
    subtleAvailable,
    hasPublicKeyCredential,
    platformAuthenticator,
    prfCapability,
    clientCapabilities,
  };
}

/**
 * Execute WebAuthn Level 3 PRF ceremony using a server-issued single-use challenge,
 * returning both the server-verifiable WebAuthn proof and optional HKDF+AES-KW wrapped P-256 key.
 * @param {{
 *   rpId: string,
 *   sessionId: string,
 *   challengeId: string,
 *   serverChallenge: string,
 *   existingCredentialId?: string | null,
 * }} opts
 */
export async function runWebAuthnPrfConfirmation({
  rpId,
  sessionId,
  challengeId,
  serverChallenge,
  existingCredentialId = null,
}) {
  if (typeof window === 'undefined' || typeof window.PublicKeyCredential !== 'function') {
    throw new Error('window.PublicKeyCredential is unavailable in this browser context.');
  }

  const challengeBytes = base64UrlToBytes(serverChallenge);
  const prfSalt = new Uint8Array(new ArrayBuffer(32));
  crypto.getRandomValues(prfSalt);
  const prfSaltHex = bytesToHex(prfSalt);

  /** @type {any} */
  let credential;
  if (!existingCredentialId) {
    const userIdRaw = textEncoder.encode(sessionId.slice(0, 32));
    const userId = new Uint8Array(new ArrayBuffer(userIdRaw.byteLength));
    userId.set(userIdRaw);
    credential = await navigator.credentials.create({
      publicKey: /** @type {any} */ ({
        rp: {
          name: 'Passkey Agent Capabilities',
          id: rpId,
        },
        user: {
          id: userId,
          name: `delegator-${sessionId.slice(0, 8)}`,
          displayName: 'Capability Delegator',
        },
        challenge: challengeBytes,
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        timeout: 60000,
        authenticatorSelection: {
          userVerification: 'required',
          residentKey: 'preferred',
        },
        extensions: {
          prf: {
            eval: {
              first: prfSalt,
            },
          },
        },
      }),
    });
  } else {
    credential = await navigator.credentials.get({
      publicKey: /** @type {any} */ ({
        challenge: challengeBytes,
        rpId,
        allowCredentials: [
          {
            type: 'public-key',
            id: base64UrlToBytes(existingCredentialId),
          },
        ],
        userVerification: 'required',
        timeout: 60000,
        extensions: {
          prf: {
            eval: {
              first: prfSalt,
            },
          },
        },
      }),
    });
  }

  if (!credential || !credential.response) {
    throw new Error('Authenticator returned null credential.');
  }

  const clientDataJSON = bytesToBase64Url(new Uint8Array(credential.response.clientDataJSON));
  let authDataBuffer = null;
  if (typeof credential.response.getAuthenticatorData === 'function') {
    authDataBuffer = credential.response.getAuthenticatorData();
  } else if (credential.response.authenticatorData) {
    authDataBuffer = credential.response.authenticatorData;
  }
  if (!authDataBuffer) {
    throw new Error('Authenticator response omitted authenticatorData.');
  }
  const authenticatorData = bytesToBase64Url(new Uint8Array(authDataBuffer));

  const extResults =
    typeof credential.getClientExtensionResults === 'function'
      ? credential.getClientExtensionResults()
      : {};
  const prfExt = extResults && extResults.prf ? extResults.prf : null;

  /** @type {string | null} */
  let prfOutputFingerprint = null;
  let prfEvaluated = false;
  /** @type {{ publicKey: CryptoKey, unwrappedPrivateKey: CryptoKey, wrappedKeyB64: string, wrappedKeyBytes: number, hkdfWrapMs: number } | null} */
  let prfWrappedKey = null;

  if (prfExt && prfExt.results && prfExt.results.first) {
    prfEvaluated = true;
    const prfBytes = new Uint8Array(prfExt.results.first);
    const digest = await crypto.subtle.digest('SHA-256', prfBytes);
    prfOutputFingerprint = bytesToHex(new Uint8Array(digest)).slice(0, 16);
    prfWrappedKey = await createPrfWrappedSigningKey(prfBytes, prfSalt);
  }

  const credentialId = bytesToBase64Url(new Uint8Array(credential.rawId));
  return {
    credentialId,
    prfSaltHex,
    prfEnabled: Boolean(prfExt && prfExt.enabled),
    prfEvaluated,
    prfOutputFingerprint,
    prfWrappedKey,
    webauthnProof: {
      challengeId,
      credentialId,
      clientDataJSON,
      authenticatorData,
    },
  };
}

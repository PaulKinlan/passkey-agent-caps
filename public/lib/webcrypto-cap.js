const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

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

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function generateSessionKeyPair() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify']
  );
}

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

export function decodeCapabilityToken(tokenString) {
  if (typeof tokenString !== 'string') return null;
  const parts = tokenString.trim().split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  try {
    const rawPayload = base64UrlToBytes(parts[0]);
    const rawSig = base64UrlToBytes(parts[1]);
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

/** Mutate exactly one character in the base64url payload while preserving valid base64url syntax. */
export function tamperPayloadOneByte(tokenString) {
  const parts = tokenString.split('.');
  if (parts.length !== 2 || !parts[0]) return tokenString;
  const payloadBytes = base64UrlToBytes(parts[0]);
  if (payloadBytes.length < 4) return tokenString;
  const mutated = new Uint8Array(payloadBytes);
  // Pick a character inside the JSON body near the middle/end and flip 1 bit without breaking keyId if possible.
  const jsonStr = textDecoder.decode(payloadBytes);
  const nonceIdx = jsonStr.indexOf('"nonce":"');
  const targetOffset = nonceIdx >= 0 ? Math.min(nonceIdx + 10, mutated.length - 2) : Math.floor(mutated.length / 2);
  mutated[targetOffset] = mutated[targetOffset] === 0x58 ? 0x59 : 0x58; // 'X' <-> 'Y'
  return `${bytesToBase64Url(mutated)}.${parts[1]}`;
}

export async function probeWebAuthnCapabilities() {
  const secureContext = typeof window !== 'undefined' ? Boolean(window.isSecureContext) : false;
  const subtleAvailable =
    typeof crypto !== 'undefined' && typeof crypto.subtle?.generateKey === 'function';
  const hasPublicKeyCredential =
    typeof window !== 'undefined' && typeof window.PublicKeyCredential === 'function';

  let platformAuthenticator = null;
  let prfCapability = 'unknown';
  let clientCapabilities = null;

  if (hasPublicKeyCredential) {
    if (typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
      try {
        platformAuthenticator =
          await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      } catch {
        platformAuthenticator = false;
      }
    }
    if (typeof window.PublicKeyCredential.getClientCapabilities === 'function') {
      try {
        clientCapabilities = await window.PublicKeyCredential.getClientCapabilities();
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

export async function runWebAuthnPrfConfirmation({
  rpId,
  sessionId,
  existingCredentialId = null,
}) {
  if (typeof window === 'undefined' || typeof window.PublicKeyCredential !== 'function') {
    throw new Error('window.PublicKeyCredential is unavailable in this browser context.');
  }

  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const prfSalt = new Uint8Array(32);
  crypto.getRandomValues(prfSalt);
  const prfSaltHex = bytesToHex(prfSalt);

  let credential;
  if (!existingCredentialId) {
    const userId = textEncoder.encode(sessionId.slice(0, 32));
    credential = await navigator.credentials.create({
      publicKey: {
        rp: {
          name: 'Passkey Agent Capabilities',
          id: rpId,
        },
        user: {
          id: userId,
          name: `delegator-${sessionId.slice(0, 8)}`,
          displayName: 'Capability Delegator',
        },
        challenge,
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
      },
    });
  } else {
    credential = await navigator.credentials.get({
      publicKey: {
        challenge,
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
      },
    });
  }

  if (!credential) {
    throw new Error('Authenticator returned null credential.');
  }

  const extResults =
    typeof credential.getClientExtensionResults === 'function'
      ? credential.getClientExtensionResults()
      : {};
  const prfExt = extResults && extResults.prf ? extResults.prf : null;

  let prfOutputFingerprint = null;
  let prfEvaluated = false;
  if (prfExt && prfExt.results && prfExt.results.first) {
    prfEvaluated = true;
    const digest = await crypto.subtle.digest('SHA-256', prfExt.results.first);
    prfOutputFingerprint = bytesToHex(new Uint8Array(digest)).slice(0, 16);
  }

  const credentialId = bytesToBase64Url(new Uint8Array(credential.rawId));
  return {
    credentialId,
    prfSaltHex,
    prfEnabled: Boolean(prfExt && prfExt.enabled),
    prfEvaluated,
    prfOutputFingerprint,
  };
}

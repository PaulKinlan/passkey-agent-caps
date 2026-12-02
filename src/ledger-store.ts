import {
  bytesToBase64Url,
  decodeCapabilityToken,
  isValidP256PublicJwk,
  verifyCapabilityToken,
  verifyWebAuthnRegistrationProof,
  type CapabilityClaims,
  type DelegationMode,
  type RequestBindingExpectation,
  type VerificationCheck,
  type VerifyReason,
  type WebAuthnRegistrationProof,
} from './capability.ts';

export type SqlRowValue = string | number | null | ArrayBuffer;

export interface DurableStorageAdapter {
  sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
    query: string,
    ...bindings: unknown[]
  ): T[];
  setAlarm(scheduledTimeMs: number): Promise<void>;
  deleteAll(): Promise<void>;
}

export interface LedgerEventRow {
  id: number;
  ts: number;
  endpoint: string;
  requiredScope: string;
  requestedSpendUsd: number;
  decision: 'allow' | 'deny';
  status: number;
  reason: string;
  tokenId: string | null;
  keyId: string | null;
  delegationMode: string | null;
  remainingBudgetUsd: number | null;
  requestNonce: string | null;
  claims: CapabilityClaims | null;
}

export interface RegisteredKeySummary {
  keyId: string;
  publicKeyJwk: JsonWebKey;
  delegationMode: DelegationMode;
  prfCredentialId: string | null;
  webauthnVerified: boolean;
  createdAt: number;
}

export interface TokenSpendSummary {
  tokenId: string;
  spentUsd: number;
  maxSpendUsd: number;
  revoked: boolean;
  updatedAt: number;
}

export interface WebAuthnChallengeRecord {
  challengeId: string;
  challenge: string;
  origin: string;
  rpId: string;
  expiresAt: number;
}

export interface VerifyAndRecordParams {
  tokenString: string;
  requiredScope: string;
  requestedSpendUsd: number;
  expectedOrigin: string;
  endpoint: string;
  requestProof?: string | null;
  requestBinding?: RequestBindingExpectation;
  requestNonce?: string | null;
  dryRun?: boolean;
  overridePublicKeyJwk?: JsonWebKey | null;
  hintKeyId?: string | null;
  nowSec?: number;
}

export interface VerifyAndRecordResponse {
  ok: boolean;
  status: number;
  decision: 'allow' | 'deny';
  reason: VerifyReason | 'nonce_replayed';
  message: string;
  endpoint: string;
  requiredScope: string;
  requestedSpendUsd: number;
  remainingBudgetUsd: number | null;
  cumulativeSpentUsd: number;
  claimsVerified: CapabilityClaims | null;
  checks: VerificationCheck[];
  ledgerEvents: LedgerEventRow[];
}

const CHALLENGE_TTL_SEC = 60;
const NONCE_RETENTION_SEC = 3600;

function roundUsd(value: number): number {
  return Math.round(value * 10000) / 10000;
}

export class DelegationLedgerStore {
  private readonly storage: DurableStorageAdapter;

  constructor(storage: DurableStorageAdapter) {
    this.storage = storage;
  }

  ensureSchema(): void {
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS registered_keys (
        key_id TEXT PRIMARY KEY,
        public_key_jwk TEXT NOT NULL,
        delegation_mode TEXT NOT NULL,
        prf_credential_id TEXT,
        webauthn_verified INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS webauthn_challenges (
        challenge_id TEXT PRIMARY KEY,
        challenge TEXT NOT NULL,
        origin TEXT NOT NULL,
        rp_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS token_spend (
        token_id TEXT PRIMARY KEY,
        spent_usd REAL NOT NULL DEFAULT 0,
        max_spend_usd REAL NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS used_request_nonces (
        nonce TEXT PRIMARY KEY,
        token_id TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ledger_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        endpoint TEXT NOT NULL,
        required_scope TEXT NOT NULL,
        requested_spend_usd REAL NOT NULL,
        decision TEXT NOT NULL,
        status INTEGER NOT NULL,
        reason TEXT NOT NULL,
        token_id TEXT,
        key_id TEXT,
        delegation_mode TEXT,
        remaining_budget_usd REAL,
        request_nonce TEXT,
        claims_json TEXT
      );
    `);

    // Backwards-compatible column migration for existing Durable Object SQLite instances.
    const cols = this.storage.sqlExec<{ name: string }>('PRAGMA table_info(registered_keys)');
    if (!cols.some((c) => c.name === 'webauthn_verified')) {
      this.storage.sqlExec(
        'ALTER TABLE registered_keys ADD COLUMN webauthn_verified INTEGER NOT NULL DEFAULT 0'
      );
    }
  }

  private queryLedgerEvents(limit = 30): LedgerEventRow[] {
    const rows = this.storage.sqlExec<{
      id: number;
      ts: number;
      endpoint: string;
      required_scope: string;
      requested_spend_usd: number;
      decision: 'allow' | 'deny';
      status: number;
      reason: string;
      token_id: string | null;
      key_id: string | null;
      delegation_mode: string | null;
      remaining_budget_usd: number | null;
      request_nonce: string | null;
      claims_json: string | null;
    }>(
      `SELECT id, ts, endpoint, required_scope, requested_spend_usd, decision, status, reason,
              token_id, key_id, delegation_mode, remaining_budget_usd, request_nonce, claims_json
       FROM ledger_events ORDER BY id DESC LIMIT ?`,
      limit
    );

    return rows.map((row) => {
      let claims: CapabilityClaims | null = null;
      if (row.claims_json) {
        try {
          claims = JSON.parse(row.claims_json) as CapabilityClaims;
        } catch {
          claims = null;
        }
      }
      return {
        id: row.id,
        ts: row.ts,
        endpoint: row.endpoint,
        requiredScope: row.required_scope,
        requestedSpendUsd: row.requested_spend_usd,
        decision: row.decision,
        status: row.status,
        reason: row.reason,
        tokenId: row.token_id,
        keyId: row.key_id,
        delegationMode: row.delegation_mode,
        remainingBudgetUsd: row.remaining_budget_usd,
        requestNonce: row.request_nonce,
        claims,
      };
    });
  }

  async issueWebAuthnChallenge(input: {
    origin: string;
    rpId: string;
    nowSec?: number;
  }): Promise<WebAuthnChallengeRecord> {
    this.ensureSchema();
    const nowSec = typeof input.nowSec === 'number' ? input.nowSec : Math.floor(Date.now() / 1000);
    const challengeBytes = new Uint8Array(32);
    crypto.getRandomValues(challengeBytes);
    const challenge = bytesToBase64Url(challengeBytes);
    const challengeId = `ch_${crypto.randomUUID().slice(0, 16)}`;
    const expiresAt = nowSec + CHALLENGE_TTL_SEC;

    this.storage.sqlExec(
      'DELETE FROM webauthn_challenges WHERE expires_at <= ? OR used = 1',
      nowSec
    );
    this.storage.sqlExec(
      `INSERT INTO webauthn_challenges (challenge_id, challenge, origin, rp_id, created_at, expires_at, used)
       VALUES (?, ?, ?, ?, ?, ?, 0)`,
      challengeId,
      challenge,
      input.origin,
      input.rpId,
      nowSec,
      expiresAt
    );

    await this.storage.setAlarm((expiresAt + 30) * 1000);

    return {
      challengeId,
      challenge,
      origin: input.origin,
      rpId: input.rpId,
      expiresAt,
    };
  }

  async registerKey(input: {
    keyId: string;
    publicKeyJwk: JsonWebKey;
    delegationMode: DelegationMode;
    prfCredentialId?: string | null;
    webauthnProof?: WebAuthnRegistrationProof | null;
    expectedOrigin?: string;
    expectedRpId?: string;
    nowSec?: number;
  }): Promise<{
    ok: boolean;
    status: number;
    reason?: string;
    keyId?: string;
    webauthnVerified?: boolean;
    message?: string;
    totalKeys?: number;
  }> {
    this.ensureSchema();
    const nowSec = typeof input.nowSec === 'number' ? input.nowSec : Math.floor(Date.now() / 1000);

    if (!input.keyId || typeof input.keyId !== 'string' || input.keyId.length > 128) {
      return { ok: false, status: 400, reason: 'invalid_key_id', message: 'keyId is required.' };
    }
    if (
      input.delegationMode !== 'webauthn-prf-bound' &&
      input.delegationMode !== 'webcrypto-p256-session'
    ) {
      return {
        ok: false,
        status: 400,
        reason: 'invalid_delegation_mode',
        message: 'Invalid delegationMode.',
      };
    }
    if (!isValidP256PublicJwk(input.publicKeyJwk)) {
      return {
        ok: false,
        status: 400,
        reason: 'invalid_key',
        message: 'publicKeyJwk must be a public ECDSA P-256 JWK without private field d.',
      };
    }

    try {
      await crypto.subtle.importKey(
        'jwk',
        input.publicKeyJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
    } catch {
      return {
        ok: false,
        status: 400,
        reason: 'invalid_key',
        message: 'WebCrypto rejected publicKeyJwk.',
      };
    }

    let webauthnVerified = false;
    let verifiedCredentialId = input.prfCredentialId ?? null;

    if (input.delegationMode === 'webauthn-prf-bound') {
      if (!input.webauthnProof) {
        return {
          ok: false,
          status: 401,
          reason: 'webauthn_proof_required',
          message:
            'Registering a webauthn-prf-bound key requires a server-issued challenge from POST /api/delegate/challenge and a verified WebAuthn proof.',
        };
      }

      const challengeRows = this.storage.sqlExec<{
        challenge_id: string;
        challenge: string;
        origin: string;
        rp_id: string;
        expires_at: number;
        used: number;
      }>(
        `SELECT challenge_id, challenge, origin, rp_id, expires_at, used
         FROM webauthn_challenges
         WHERE challenge_id = ?`,
        input.webauthnProof.challengeId
      );

      if (challengeRows.length === 0) {
        return {
          ok: false,
          status: 401,
          reason: 'unknown_challenge',
          message: 'WebAuthn challengeId was not issued by this DelegationLedger or was purged.',
        };
      }

      const challengeRow = challengeRows[0];
      if (challengeRow.used === 1) {
        return {
          ok: false,
          status: 401,
          reason: 'challenge_replayed',
          message: 'WebAuthn registration challenge has already been consumed.',
        };
      }
      if (nowSec >= challengeRow.expires_at) {
        return {
          ok: false,
          status: 401,
          reason: 'challenge_expired',
          message: `WebAuthn registration challenge expired at ${challengeRow.expires_at}.`,
        };
      }

      const proofResult = await verifyWebAuthnRegistrationProof(input.webauthnProof, {
        expectedChallenge: challengeRow.challenge,
        expectedOrigin: input.expectedOrigin ?? challengeRow.origin,
        expectedRpId: input.expectedRpId ?? challengeRow.rp_id,
        requireUserVerification: true,
      });

      if (!proofResult.ok) {
        return {
          ok: false,
          status: 401,
          reason: proofResult.reason,
          message: proofResult.message,
        };
      }

      const consumed = this.storage.sqlExec<{ challenge_id: string }>(
        `UPDATE webauthn_challenges
         SET used = 1
         WHERE challenge_id = ? AND used = 0
         RETURNING challenge_id`,
        challengeRow.challenge_id
      );
      if (consumed.length === 0) {
        return {
          ok: false,
          status: 401,
          reason: 'challenge_replayed',
          message: 'WebAuthn challenge was consumed concurrently.',
        };
      }

      webauthnVerified = true;
      verifiedCredentialId = input.webauthnProof.credentialId;
    }

    const sanitizedJwk: JsonWebKey = {
      kty: input.publicKeyJwk.kty,
      crv: input.publicKeyJwk.crv,
      x: input.publicKeyJwk.x,
      y: input.publicKeyJwk.y,
      ext: true,
      key_ops: ['verify'],
    };
    const serializedJwk = JSON.stringify(sanitizedJwk);

    // Prevent silent takeover/overwrite of an existing keyId with a different public key.
    const existingRows = this.storage.sqlExec<{ public_key_jwk: string }>(
      'SELECT public_key_jwk FROM registered_keys WHERE key_id = ?',
      input.keyId
    );
    if (existingRows.length > 0 && existingRows[0].public_key_jwk !== serializedJwk) {
      return {
        ok: false,
        status: 409,
        reason: 'key_already_registered',
        message: `Key ID "${input.keyId}" is already bound to a different public JWK. Rotate to a new keyId instead of overwriting.`,
      };
    }

    this.storage.sqlExec(
      `INSERT INTO registered_keys (key_id, public_key_jwk, delegation_mode, prf_credential_id, webauthn_verified, created_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(key_id) DO UPDATE SET
         delegation_mode = excluded.delegation_mode,
         prf_credential_id = excluded.prf_credential_id,
         webauthn_verified = excluded.webauthn_verified`,
      input.keyId,
      serializedJwk,
      input.delegationMode,
      verifiedCredentialId,
      webauthnVerified ? 1 : 0,
      nowSec
    );

    const countRows = this.storage.sqlExec<{ count: number }>(
      'SELECT COUNT(*) AS count FROM registered_keys'
    );

    return {
      ok: true,
      status: 200,
      keyId: input.keyId,
      webauthnVerified,
      totalKeys: countRows[0]?.count ?? 1,
    };
  }

  revokeToken(tokenId: string, nowSec = Math.floor(Date.now() / 1000)): {
    ok: boolean;
    tokenId: string;
    revoked: boolean;
  } {
    this.ensureSchema();
    this.storage.sqlExec(
      `INSERT INTO token_spend (token_id, spent_usd, max_spend_usd, revoked, updated_at)
       VALUES (?, 0, 0, 1, ?)
       ON CONFLICT(token_id) DO UPDATE SET revoked = 1, updated_at = excluded.updated_at`,
      tokenId,
      nowSec
    );
    return { ok: true, tokenId, revoked: true };
  }

  async verifyAndRecord(params: VerifyAndRecordParams): Promise<VerifyAndRecordResponse> {
    this.ensureSchema();
    const {
      tokenString,
      requiredScope,
      requestedSpendUsd,
      expectedOrigin,
      endpoint,
      requestProof = null,
      requestBinding,
      requestNonce = null,
      dryRun = false,
      overridePublicKeyJwk = null,
      hintKeyId = null,
      nowSec = Math.floor(Date.now() / 1000),
    } = params;

    const decoded = decodeCapabilityToken(tokenString);
    const lookupKeyId = decoded?.claims?.keyId ?? (decoded && !decoded.claims ? hintKeyId : null);

    let publicKeyJwk: JsonWebKey | null = overridePublicKeyJwk ?? null;
    if (!publicKeyJwk && lookupKeyId) {
      const keyRow = this.storage.sqlExec<{ public_key_jwk: string }>(
        'SELECT public_key_jwk FROM registered_keys WHERE key_id = ?',
        lookupKeyId
      )[0];
      if (keyRow) {
        publicKeyJwk = JSON.parse(keyRow.public_key_jwk) as JsonWebKey;
      }
    } else if (!publicKeyJwk && decoded && !decoded.claims) {
      const latestKeyRow = this.storage.sqlExec<{ public_key_jwk: string }>(
        'SELECT public_key_jwk FROM registered_keys ORDER BY created_at DESC LIMIT 1'
      )[0];
      if (latestKeyRow) {
        publicKeyJwk = JSON.parse(latestKeyRow.public_key_jwk) as JsonWebKey;
      }
    }

    const tokenIdSnapshot = decoded?.claims?.tokenId ?? null;
    let priorSpendSnapshot = 0;
    if (tokenIdSnapshot) {
      const spendRow = this.storage.sqlExec<{ spent_usd: number }>(
        'SELECT spent_usd FROM token_spend WHERE token_id = ?',
        tokenIdSnapshot
      )[0];
      if (spendRow) {
        priorSpendSnapshot = spendRow.spent_usd;
      }
    }

    const isTokenRevoked = (tokenId: string): boolean => {
      const row = this.storage.sqlExec<{ revoked: number }>(
        'SELECT revoked FROM token_spend WHERE token_id = ?',
        tokenId
      )[0];
      return row?.revoked === 1;
    };

    const result = await verifyCapabilityToken({
      tokenString,
      publicKeyJwk,
      requiredScope,
      requestedSpendUsd,
      expectedOrigin,
      nowSec,
      cumulativeSpentUsd: priorSpendSnapshot,
      isTokenRevoked,
      requestProof,
      requestBinding,
    });

    // Synchronous re-check + atomic SQLite update with zero await inside storage mutations.
    let finalOk = result.ok;
    let finalStatus = result.status;
    let finalDecision: 'allow' | 'deny' = result.decision;
    let finalReason: VerifyAndRecordResponse['reason'] = result.reason;
    let finalMessage = result.message;
    let finalRemaining = result.remainingBudgetUsd;
    let finalCumulative = priorSpendSnapshot;
    const checks = [...result.checks];
    const effectiveNonce = result.requestProofClaims?.nonce ?? requestNonce;

    if (finalOk && result.claims) {
      const tokenId = result.claims.tokenId;
      const latestSpendRow = this.storage.sqlExec<{ spent_usd: number; revoked: number }>(
        'SELECT spent_usd, revoked FROM token_spend WHERE token_id = ?',
        tokenId
      )[0];

      const latestSpent = latestSpendRow?.spent_usd ?? 0;
      const revoked = latestSpendRow?.revoked === 1;
      const priorSpent = roundUsd(Math.max(result.claims.spentBefore, latestSpent));
      finalCumulative = priorSpent;

      if (revoked) {
        finalOk = false;
        finalStatus = 401;
        finalDecision = 'deny';
        finalReason = 'token_revoked';
        finalMessage = `Token ${tokenId} was explicitly revoked in the edge ledger.`;
        finalRemaining = roundUsd(Math.max(0, result.claims.maxSpendUsd - priorSpent));
        checks.push({ name: 'revocation_recheck', passed: false, detail: 'Token revoked concurrently' });
      } else {
        if (effectiveNonce) {
          const nonceRow = this.storage.sqlExec<{ nonce: string }>(
            'SELECT nonce FROM used_request_nonces WHERE nonce = ?',
            effectiveNonce
          )[0];
          if (nonceRow) {
            finalOk = false;
            finalStatus = 401;
            finalDecision = 'deny';
            finalReason = 'nonce_replayed';
            finalMessage = `Signed request nonce "${effectiveNonce}" has already been consumed by the edge ledger.`;
            finalRemaining = roundUsd(Math.max(0, result.claims.maxSpendUsd - priorSpent));
            checks.push({ name: 'replay_protection', passed: false, detail: 'Nonce already seen' });
          } else {
            checks.push({ name: 'replay_protection', passed: true, detail: `Fresh nonce ${effectiveNonce}` });
          }
        }

        if (finalOk) {
          const nextSpent = roundUsd(priorSpent + requestedSpendUsd);
          if (Math.round(nextSpent * 10000) > Math.round(result.claims.maxSpendUsd * 10000)) {
            finalOk = false;
            finalStatus = 403;
            finalDecision = 'deny';
            finalReason = 'spend_cap_exceeded';
            finalMessage = `Requested $${requestedSpendUsd.toFixed(2)} plus cumulative spend $${priorSpent.toFixed(2)} exceeds maxSpendUsd $${result.claims.maxSpendUsd.toFixed(2)}.`;
            finalRemaining = roundUsd(Math.max(0, result.claims.maxSpendUsd - priorSpent));
          } else {
            finalCumulative = nextSpent;
            finalRemaining = roundUsd(Math.max(0, result.claims.maxSpendUsd - nextSpent));
            if (!dryRun) {
              if (effectiveNonce) {
                this.storage.sqlExec(
                  'INSERT INTO used_request_nonces (nonce, token_id, created_at) VALUES (?, ?, ?)',
                  effectiveNonce,
                  tokenId,
                  nowSec
                );
              }
              this.storage.sqlExec(
                `INSERT INTO token_spend (token_id, spent_usd, max_spend_usd, revoked, updated_at)
                 VALUES (?, ?, ?, 0, ?)
                 ON CONFLICT(token_id) DO UPDATE SET
                   spent_usd = excluded.spent_usd,
                   max_spend_usd = excluded.max_spend_usd,
                   updated_at = excluded.updated_at`,
                tokenId,
                nextSpent,
                result.claims.maxSpendUsd,
                nowSec
              );
              await this.storage.setAlarm((nowSec + NONCE_RETENTION_SEC) * 1000);
            }
          }
        }
      }
    }

    if (!dryRun) {
      const nowMs = Date.now();
      this.storage.sqlExec(
        `INSERT INTO ledger_events (
          ts, endpoint, required_scope, requested_spend_usd, decision, status, reason,
          token_id, key_id, delegation_mode, remaining_budget_usd, request_nonce, claims_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        nowMs,
        endpoint,
        requiredScope,
        requestedSpendUsd,
        finalDecision,
        finalStatus,
        finalReason,
        result.claims?.tokenId ?? null,
        result.claims?.keyId ?? lookupKeyId ?? null,
        result.claims?.delegationMode ?? null,
        finalRemaining,
        effectiveNonce,
        result.claims ? JSON.stringify(result.claims) : null
      );
      this.storage.sqlExec(
        'DELETE FROM ledger_events WHERE id NOT IN (SELECT id FROM ledger_events ORDER BY id DESC LIMIT 50)'
      );
    }

    const ledgerEvents = this.queryLedgerEvents(30);

    return {
      ok: finalOk,
      status: finalStatus,
      decision: finalDecision,
      reason: finalReason,
      message: finalMessage,
      endpoint,
      requiredScope,
      requestedSpendUsd,
      remainingBudgetUsd: finalRemaining,
      cumulativeSpentUsd: finalCumulative,
      claimsVerified: finalOk ? result.claims : null,
      checks,
      ledgerEvents,
    };
  }

  getLedger(): {
    keys: RegisteredKeySummary[];
    tokens: TokenSpendSummary[];
    ledgerEvents: LedgerEventRow[];
  } {
    this.ensureSchema();
    const keyRows = this.storage.sqlExec<{
      key_id: string;
      public_key_jwk: string;
      delegation_mode: DelegationMode;
      prf_credential_id: string | null;
      webauthn_verified: number;
      created_at: number;
    }>(
      'SELECT key_id, public_key_jwk, delegation_mode, prf_credential_id, webauthn_verified, created_at FROM registered_keys ORDER BY created_at DESC'
    );

    const tokenRows = this.storage.sqlExec<{
      token_id: string;
      spent_usd: number;
      max_spend_usd: number;
      revoked: number;
      updated_at: number;
    }>(
      'SELECT token_id, spent_usd, max_spend_usd, revoked, updated_at FROM token_spend ORDER BY updated_at DESC LIMIT 20'
    );

    return {
      keys: keyRows.map((row) => ({
        keyId: row.key_id,
        publicKeyJwk: JSON.parse(row.public_key_jwk) as JsonWebKey,
        delegationMode: row.delegation_mode,
        prfCredentialId: row.prf_credential_id,
        webauthnVerified: row.webauthn_verified === 1,
        createdAt: row.created_at,
      })),
      tokens: tokenRows.map((row) => ({
        tokenId: row.token_id,
        spentUsd: row.spent_usd,
        maxSpendUsd: row.max_spend_usd,
        revoked: row.revoked === 1,
        updatedAt: row.updated_at,
      })),
      ledgerEvents: this.queryLedgerEvents(30),
    };
  }

  resetLedger(): { ok: boolean } {
    this.ensureSchema();
    this.storage.sqlExec('DELETE FROM ledger_events');
    this.storage.sqlExec('DELETE FROM used_request_nonces');
    this.storage.sqlExec('DELETE FROM webauthn_challenges');
    this.storage.sqlExec('DELETE FROM token_spend');
    this.storage.sqlExec('DELETE FROM registered_keys');
    return { ok: true };
  }

  async handleAlarm(nowSec = Math.floor(Date.now() / 1000)): Promise<{
    purgedChallenges: number;
    purgedNonces: number;
  }> {
    this.ensureSchema();
    const expiredChallenges = this.storage.sqlExec<{ challenge_id: string }>(
      'DELETE FROM webauthn_challenges WHERE expires_at <= ? OR used = 1 RETURNING challenge_id',
      nowSec
    );
    const oldNonces = this.storage.sqlExec<{ nonce: string }>(
      'DELETE FROM used_request_nonces WHERE created_at <= ? RETURNING nonce',
      nowSec - NONCE_RETENTION_SEC
    );
    return {
      purgedChallenges: expiredChallenges.length,
      purgedNonces: oldNonces.length,
    };
  }
}

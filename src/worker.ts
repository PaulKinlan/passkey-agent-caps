import { DurableObject } from 'cloudflare:workers';
import {
  decodeCapabilityToken,
  isValidP256PublicJwk,
  verifyCapabilityToken,
  type CapabilityClaims,
  type DelegationMode,
  type VerificationCheck,
  type VerifyReason,
} from './capability.ts';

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
  createdAt: number;
}

export interface TokenSpendSummary {
  tokenId: string;
  spentUsd: number;
  maxSpendUsd: number;
  revoked: boolean;
  updatedAt: number;
}

export interface VerifyAndRecordParams {
  tokenString: string;
  requiredScope: string;
  requestedSpendUsd: number;
  expectedOrigin: string;
  endpoint: string;
  requestNonce?: string | null;
  dryRun?: boolean;
  overridePublicKeyJwk?: JsonWebKey | null;
  hintKeyId?: string | null;
}

export interface VerifyAndRecordResponse {
  ok: boolean;
  status: number;
  decision: 'allow' | 'deny';
  reason: VerifyReason | 'nonce_replayed' | 'token_revoked';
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

const SESSION_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;
const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join('; ') + ';';

function sanitizeSessionId(raw: string | null | undefined): string {
  if (typeof raw === 'string' && SESSION_ID_RE.test(raw.trim())) {
    return raw.trim();
  }
  return 'default-session';
}

function deriveSessionIdFromClaims(claims: CapabilityClaims | null): string | null {
  if (!claims) return null;
  if (claims.issuer.startsWith('session:')) {
    const candidate = claims.issuer.slice('session:'.length);
    if (SESSION_ID_RE.test(candidate)) return candidate;
  }
  return null;
}

function getLedgerStub(env: Env, sessionId: string): DurableObjectStub<DelegationLedger> {
  return env.DELEGATION_LEDGER.get(env.DELEGATION_LEDGER.idFromName(sessionId));
}

function roundUsd(value: number): number {
  return Math.round(value * 10000) / 10000;
}

function applySecurityHeaders(response: Response, isHtml: boolean): Response {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set(
    'Permissions-Policy',
    'camera=(), geolocation=(), microphone=(), focus-without-user-activation=()'
  );
  headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  if (isHtml) {
    headers.set('Content-Security-Policy', CSP_POLICY);
    headers.set('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    headers.set('Cache-Control', 'no-store');
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(payload: unknown, status = 200): Response {
  return applySecurityHeaders(
    new Response(JSON.stringify(payload, null, 2), {
      status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    }),
    false
  );
}

/** SQLite-backed Durable Object maintaining per-session keys, nonces, cumulative spend, and audit ledger. */
export class DelegationLedger extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS registered_keys (
          key_id TEXT PRIMARY KEY,
          public_key_jwk TEXT NOT NULL,
          delegation_mode TEXT NOT NULL,
          prf_credential_id TEXT,
          created_at INTEGER NOT NULL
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
    });
  }

  private queryLedgerEvents(limit = 30): LedgerEventRow[] {
    const rows = this.ctx.storage.sql
      .exec<{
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
      )
      .toArray();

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

  async registerKey(input: {
    keyId: string;
    publicKeyJwk: JsonWebKey;
    delegationMode: DelegationMode;
    prfCredentialId?: string | null;
  }): Promise<{ ok: boolean; status: number; keyId?: string; message?: string; totalKeys?: number }> {
    if (!input.keyId || typeof input.keyId !== 'string' || input.keyId.length > 128) {
      return { ok: false, status: 400, message: 'keyId is required.' };
    }
    if (
      input.delegationMode !== 'webauthn-prf-bound' &&
      input.delegationMode !== 'webcrypto-p256-session'
    ) {
      return { ok: false, status: 400, message: 'Invalid delegationMode.' };
    }
    if (!isValidP256PublicJwk(input.publicKeyJwk)) {
      return {
        ok: false,
        status: 400,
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
      return { ok: false, status: 400, message: 'WebCrypto rejected publicKeyJwk.' };
    }

    const sanitizedJwk: JsonWebKey = {
      kty: input.publicKeyJwk.kty,
      crv: input.publicKeyJwk.crv,
      x: input.publicKeyJwk.x,
      y: input.publicKeyJwk.y,
      ext: true,
      key_ops: ['verify'],
    };

    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec(
      `INSERT INTO registered_keys (key_id, public_key_jwk, delegation_mode, prf_credential_id, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(key_id) DO UPDATE SET
         public_key_jwk = excluded.public_key_jwk,
         delegation_mode = excluded.delegation_mode,
         prf_credential_id = excluded.prf_credential_id`,
      input.keyId,
      JSON.stringify(sanitizedJwk),
      input.delegationMode,
      input.prfCredentialId ?? null,
      now
    );

    const countRow = this.ctx.storage.sql
      .exec<{ count: number }>('SELECT COUNT(*) AS count FROM registered_keys')
      .one();

    return {
      ok: true,
      status: 200,
      keyId: input.keyId,
      totalKeys: countRow.count,
    };
  }

  async revokeToken(tokenId: string): Promise<{ ok: boolean; tokenId: string; revoked: boolean }> {
    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec(
      `INSERT INTO token_spend (token_id, spent_usd, max_spend_usd, revoked, updated_at)
       VALUES (?, 0, 0, 1, ?)
       ON CONFLICT(token_id) DO UPDATE SET revoked = 1, updated_at = excluded.updated_at`,
      tokenId,
      now
    );
    return { ok: true, tokenId, revoked: true };
  }

  async verifyAndRecord(params: VerifyAndRecordParams): Promise<VerifyAndRecordResponse> {
    const {
      tokenString,
      requiredScope,
      requestedSpendUsd,
      expectedOrigin,
      endpoint,
      requestNonce = null,
      dryRun = false,
      overridePublicKeyJwk = null,
      hintKeyId = null,
    } = params;

    const decoded = decodeCapabilityToken(tokenString);
    const lookupKeyId = decoded?.claims?.keyId ?? (decoded && !decoded.claims ? hintKeyId : null);

    let publicKeyJwk: JsonWebKey | null = overridePublicKeyJwk ?? null;
    if (!publicKeyJwk && lookupKeyId) {
      const keyRow = this.ctx.storage.sql
        .exec<{ public_key_jwk: string }>(
          'SELECT public_key_jwk FROM registered_keys WHERE key_id = ?',
          lookupKeyId
        )
        .toArray()[0];
      if (keyRow) {
        publicKeyJwk = JSON.parse(keyRow.public_key_jwk) as JsonWebKey;
      }
    } else if (!publicKeyJwk && decoded && !decoded.claims) {
      // If payload bytes were tampered in a way that broke JSON, look up most recent key for verification
      // so verifyCapabilityToken returns invalid_signature rather than unknown_key when session has a key.
      const latestKeyRow = this.ctx.storage.sql
        .exec<{ public_key_jwk: string }>(
          'SELECT public_key_jwk FROM registered_keys ORDER BY created_at DESC LIMIT 1'
        )
        .toArray()[0];
      if (latestKeyRow) {
        publicKeyJwk = JSON.parse(latestKeyRow.public_key_jwk) as JsonWebKey;
      }
    }

    const tokenIdSnapshot = decoded?.claims?.tokenId ?? null;
    let priorSpendSnapshot = 0;
    if (tokenIdSnapshot) {
      const spendRow = this.ctx.storage.sql
        .exec<{ spent_usd: number }>('SELECT spent_usd FROM token_spend WHERE token_id = ?', tokenIdSnapshot)
        .toArray()[0];
      if (spendRow) {
        priorSpendSnapshot = spendRow.spent_usd;
      }
    }

    const result = await verifyCapabilityToken({
      tokenString,
      publicKeyJwk,
      requiredScope,
      requestedSpendUsd,
      expectedOrigin,
      nowSec: Math.floor(Date.now() / 1000),
      cumulativeSpentUsd: priorSpendSnapshot,
    });

    // Synchronous re-check + atomic SQLite update with zero await inside storage transaction.
    let finalOk = result.ok;
    let finalStatus = result.status;
    let finalDecision: 'allow' | 'deny' = result.decision;
    let finalReason: VerifyAndRecordResponse['reason'] = result.reason;
    let finalMessage = result.message;
    let finalRemaining = result.remainingBudgetUsd;
    let finalCumulative = priorSpendSnapshot;
    const checks = [...result.checks];

    if (finalOk && result.claims) {
      const tokenId = result.claims.tokenId;
      const latestSpendRow = this.ctx.storage.sql
        .exec<{ spent_usd: number; revoked: number }>(
          'SELECT spent_usd, revoked FROM token_spend WHERE token_id = ?',
          tokenId
        )
        .toArray()[0];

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
        checks.push({ name: 'revocation_check', passed: false, detail: 'Token revoked' });
      } else {
        checks.push({ name: 'revocation_check', passed: true, detail: 'Token active' });

        if (requestNonce) {
          const nonceRow = this.ctx.storage.sql
            .exec<{ nonce: string }>('SELECT nonce FROM used_request_nonces WHERE nonce = ?', requestNonce)
            .toArray()[0];
          if (nonceRow) {
            finalOk = false;
            finalStatus = 401;
            finalDecision = 'deny';
            finalReason = 'nonce_replayed';
            finalMessage = `Request nonce "${requestNonce}" has already been consumed by the edge ledger.`;
            finalRemaining = roundUsd(Math.max(0, result.claims.maxSpendUsd - priorSpent));
            checks.push({ name: 'replay_protection', passed: false, detail: 'Nonce already seen' });
          } else {
            checks.push({ name: 'replay_protection', passed: true, detail: `Fresh nonce ${requestNonce}` });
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
              const now = Math.floor(Date.now() / 1000);
              if (requestNonce) {
                this.ctx.storage.sql.exec(
                  'INSERT INTO used_request_nonces (nonce, token_id, created_at) VALUES (?, ?, ?)',
                  requestNonce,
                  tokenId,
                  now
                );
              }
              this.ctx.storage.sql.exec(
                `INSERT INTO token_spend (token_id, spent_usd, max_spend_usd, revoked, updated_at)
                 VALUES (?, ?, ?, 0, ?)
                 ON CONFLICT(token_id) DO UPDATE SET
                   spent_usd = excluded.spent_usd,
                   max_spend_usd = excluded.max_spend_usd,
                   updated_at = excluded.updated_at`,
                tokenId,
                nextSpent,
                result.claims.maxSpendUsd,
                now
              );
            }
          }
        }
      }
    }

    if (!dryRun) {
      const nowMs = Date.now();
      this.ctx.storage.sql.exec(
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
        requestNonce,
        result.claims ? JSON.stringify(result.claims) : null
      );
      this.ctx.storage.sql.exec(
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

  async getLedger(): Promise<{
    keys: RegisteredKeySummary[];
    tokens: TokenSpendSummary[];
    ledgerEvents: LedgerEventRow[];
  }> {
    const keyRows = this.ctx.storage.sql
      .exec<{
        key_id: string;
        public_key_jwk: string;
        delegation_mode: DelegationMode;
        prf_credential_id: string | null;
        created_at: number;
      }>(
        'SELECT key_id, public_key_jwk, delegation_mode, prf_credential_id, created_at FROM registered_keys ORDER BY created_at DESC'
      )
      .toArray();

    const tokenRows = this.ctx.storage.sql
      .exec<{
        token_id: string;
        spent_usd: number;
        max_spend_usd: number;
        revoked: number;
        updated_at: number;
      }>(
        'SELECT token_id, spent_usd, max_spend_usd, revoked, updated_at FROM token_spend ORDER BY updated_at DESC LIMIT 20'
      )
      .toArray();

    return {
      keys: keyRows.map((row) => ({
        keyId: row.key_id,
        publicKeyJwk: JSON.parse(row.public_key_jwk) as JsonWebKey,
        delegationMode: row.delegation_mode,
        prfCredentialId: row.prf_credential_id,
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

  async resetLedger(): Promise<{ ok: boolean }> {
    this.ctx.storage.sql.exec('DELETE FROM ledger_events');
    this.ctx.storage.sql.exec('DELETE FROM used_request_nonces');
    this.ctx.storage.sql.exec('DELETE FROM token_spend');
    this.ctx.storage.sql.exec('DELETE FROM registered_keys');
    return { ok: true };
  }
}

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  const contentType = request.headers.get('Content-Type') ?? '';
  if (!contentType.includes('application/json')) {
    return {};
  }
  const text = await request.text();
  if (!text.trim()) return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return {};
  }
  return {};
}

function extractToken(request: Request, body: Record<string, unknown>): string {
  const authHeader = request.headers.get('Authorization') ?? '';
  const match = authHeader.match(/^Cap\s+(.+)$/i);
  if (match && match[1]) {
    return match[1].trim();
  }
  if (typeof body.token === 'string') {
    return body.token.trim();
  }
  return '';
}

function resolveSessionId(
  request: Request,
  url: URL,
  body: Record<string, unknown>,
  tokenString?: string
): string {
  const explicit =
    request.headers.get('X-Session-Id') ??
    url.searchParams.get('sessionId') ??
    (typeof body.sessionId === 'string' ? body.sessionId : null);
  if (explicit && SESSION_ID_RE.test(explicit.trim())) {
    return explicit.trim();
  }
  if (tokenString) {
    const decoded = decodeCapabilityToken(tokenString);
    const derived = deriveSessionIdFromClaims(decoded?.claims ?? null);
    if (derived) return derived;
  }
  return 'default-session';
}

const PROTECTED_ROUTES: Record<
  string,
  {
    requiredScope: string;
    fixedCostUsd?: number;
    effect: (body: Record<string, unknown>) => Record<string, unknown>;
  }
> = {
  '/api/protected/read-calendar': {
    requiredScope: 'calendar:read',
    fixedCostUsd: 0,
    effect: () => ({
      calendarOwner: 'agent-sandbox@passkey-caps.example',
      events: [
        {
          id: 'evt_01',
          window: '09:30–10:15 UTC',
          title: 'Browser Capability Boundary Review',
        },
        {
          id: 'evt_02',
          window: '14:00–14:30 UTC',
          title: 'Edge Signature Verification Sync',
        },
      ],
    }),
  },
  '/api/protected/send-email': {
    requiredScope: 'email:send',
    fixedCostUsd: 0.5,
    effect: (body) => ({
      queued: true,
      messageId: `msg_${crypto.randomUUID().slice(0, 8)}`,
      recipient: typeof body.to === 'string' && body.to.trim() ? body.to.trim() : 'ops@example.com',
      subject:
        typeof body.subject === 'string' && body.subject.trim()
          ? body.subject.trim()
          : 'Delegated summary',
      meteredFeeUsd: 0.5,
    }),
  },
  '/api/protected/transfer-funds': {
    requiredScope: 'payments:transfer',
    effect: (body) => ({
      settled: true,
      transferId: `tx_${crypto.randomUUID().slice(0, 8)}`,
      amountUsd: typeof body.amount === 'number' ? body.amount : 0,
      destination:
        typeof body.destination === 'string' && body.destination.trim()
          ? body.destination.trim()
          : 'acct_vendor_sandbox',
    }),
  },
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (pathname === '/api/health' && request.method === 'GET') {
      return jsonResponse({
        ok: true,
        service: 'passkey-agent-caps',
        runtime: 'cloudflare-workers',
        crypto: 'ECDSA-P256-SHA256',
        ledger: 'durable-object-sqlite',
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === '/api/delegate/register' && request.method === 'POST') {
      const body = await readJsonBody(request);
      const sessionId = resolveSessionId(request, url, body);
      const stub = getLedgerStub(env, sessionId);
      const res = await stub.registerKey({
        keyId: typeof body.keyId === 'string' ? body.keyId : '',
        publicKeyJwk: (body.publicKeyJwk as JsonWebKey) ?? ({} as JsonWebKey),
        delegationMode:
          body.delegationMode === 'webauthn-prf-bound'
            ? 'webauthn-prf-bound'
            : 'webcrypto-p256-session',
        prfCredentialId: typeof body.prfCredentialId === 'string' ? body.prfCredentialId : null,
      });
      return jsonResponse({ sessionId, ...res }, res.status);
    }

    if (pathname === '/api/delegate/verify-preview' && request.method === 'POST') {
      const body = await readJsonBody(request);
      const tokenString = extractToken(request, body);
      const sessionId = resolveSessionId(request, url, body, tokenString);
      const stub = getLedgerStub(env, sessionId);
      const requiredScope =
        typeof body.requiredScope === 'string' && body.requiredScope.length > 0
          ? body.requiredScope
          : 'calendar:read';
      const requestedSpendUsd =
        typeof body.requestedSpendUsd === 'number' ? body.requestedSpendUsd : 0;
      const expectedOrigin =
        typeof body.expectedOrigin === 'string' && body.expectedOrigin.length > 0
          ? body.expectedOrigin
          : url.origin;
      const res = await stub.verifyAndRecord({
        tokenString,
        requiredScope,
        requestedSpendUsd,
        expectedOrigin,
        endpoint: '/api/delegate/verify-preview',
        dryRun: true,
        overridePublicKeyJwk: isValidP256PublicJwk(body.publicKeyJwk) ? body.publicKeyJwk : null,
      });
      return jsonResponse({ sessionId, ...res }, res.status);
    }

    if (pathname === '/api/delegate/revoke' && request.method === 'POST') {
      const body = await readJsonBody(request);
      const sessionId = resolveSessionId(request, url, body);
      const tokenId = typeof body.tokenId === 'string' ? body.tokenId.trim() : '';
      if (!tokenId) {
        return jsonResponse({ ok: false, message: 'tokenId is required.' }, 400);
      }
      const stub = getLedgerStub(env, sessionId);
      const res = await stub.revokeToken(tokenId);
      return jsonResponse({ sessionId, ...res }, 200);
    }

    if (pathname === '/api/delegate/reset' && request.method === 'POST') {
      const body = await readJsonBody(request);
      const sessionId = resolveSessionId(request, url, body);
      const stub = getLedgerStub(env, sessionId);
      const res = await stub.resetLedger();
      return jsonResponse({ sessionId, ...res }, 200);
    }

    if (pathname.startsWith('/api/ledger/') && request.method === 'GET') {
      const rawSession = decodeURIComponent(pathname.slice('/api/ledger/'.length));
      const sessionId = sanitizeSessionId(rawSession);
      const stub = getLedgerStub(env, sessionId);
      const ledger = await stub.getLedger();
      return jsonResponse({ ok: true, sessionId, ...ledger }, 200);
    }

    const protectedConfig = PROTECTED_ROUTES[pathname];
    if (protectedConfig) {
      const body = request.method === 'POST' ? await readJsonBody(request) : {};
      const tokenString = extractToken(request, body);
      const sessionId = resolveSessionId(request, url, body, tokenString);

      if (!tokenString) {
        return jsonResponse(
          {
            ok: false,
            status: 401,
            decision: 'deny',
            reason: 'missing_token',
            message: 'Missing capability proof. Supply Authorization: Cap <payload>.<signature>.',
            endpoint: pathname,
            requiredScope: protectedConfig.requiredScope,
            requestedSpendUsd:
              protectedConfig.fixedCostUsd ?? (typeof body.amount === 'number' ? body.amount : 0),
            remainingBudgetUsd: null,
            claimsVerified: null,
            ledgerEvents: [],
          },
          401
        );
      }

      if (request.method !== 'POST' && !(pathname === '/api/protected/read-calendar' && request.method === 'GET')) {
        return jsonResponse(
          { ok: false, status: 405, message: 'Use POST with application/json body.' },
          405
        );
      }

      const requestedSpendUsd =
        protectedConfig.fixedCostUsd !== undefined
          ? protectedConfig.fixedCostUsd
          : typeof body.amount === 'number'
            ? body.amount
            : Number(body.amount ?? 0);

      const requestNonce =
        request.headers.get('X-Request-Nonce') ??
        (typeof body.requestNonce === 'string' && body.requestNonce.trim()
          ? body.requestNonce.trim()
          : null);
      const hintKeyId = request.headers.get('X-Hint-Key-Id');

      const stub = getLedgerStub(env, sessionId);
      const verification = await stub.verifyAndRecord({
        tokenString,
        requiredScope: protectedConfig.requiredScope,
        requestedSpendUsd,
        expectedOrigin: url.origin,
        endpoint: pathname,
        requestNonce,
        dryRun: false,
        hintKeyId,
      });

      return jsonResponse(
        {
          sessionId,
          ...verification,
          effect: verification.ok ? protectedConfig.effect(body) : null,
        },
        verification.status
      );
    }

    if (pathname.startsWith('/api/')) {
      return jsonResponse({ ok: false, status: 404, message: `Unknown API route: ${pathname}` }, 404);
    }

    if (env.ASSETS) {
      const assetResponse = await env.ASSETS.fetch(request);
      const contentType = assetResponse.headers.get('Content-Type') ?? '';
      const isHtml =
        pathname === '/' || pathname === '/index.html' || contentType.includes('text/html');
      return applySecurityHeaders(assetResponse, isHtml);
    }

    return new Response('Not Found', { status: 404 });
  },
} satisfies ExportedHandler<Env>;

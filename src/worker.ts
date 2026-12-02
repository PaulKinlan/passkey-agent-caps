import { DurableObject } from 'cloudflare:workers';
import {
  decodeCapabilityToken,
  parseStrictUsdAmount,
  sha256Base64Url,
  type CapabilityClaims,
  type DelegationMode,
  type RequestBindingExpectation,
  type WebAuthnRegistrationProof,
} from './capability.ts';
import { applySecurityHeaders } from './headers.ts';
import {
  DelegationLedgerStore,
  type DurableStorageAdapter,
  type LedgerEventRow,
  type RegisteredKeySummary,
  type SqlRowValue,
  type TokenSpendSummary,
  type VerifyAndRecordParams,
  type VerifyAndRecordResponse,
  type WebAuthnChallengeRecord,
} from './ledger-store.ts';

export type {
  LedgerEventRow,
  RegisteredKeySummary,
  TokenSpendSummary,
  VerifyAndRecordParams,
  VerifyAndRecordResponse,
  WebAuthnChallengeRecord,
};

const SESSION_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;
const MAX_JSON_BODY_BYTES = 16_384;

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

function createStorageAdapter(ctx: DurableObjectState): DurableStorageAdapter {
  return {
    sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
      query: string,
      ...bindings: unknown[]
    ): T[] {
      return ctx.storage.sql.exec<T>(query, ...bindings).toArray();
    },
    async setAlarm(scheduledTimeMs: number): Promise<void> {
      await ctx.storage.setAlarm(scheduledTimeMs);
    },
    async deleteAll(): Promise<void> {
      await ctx.storage.deleteAll();
    },
  };
}

/** SQLite-backed Durable Object maintaining per-session keys, WebAuthn challenges, nonces, spend, and audit ledger. */
export class DelegationLedger extends DurableObject<Env> {
  private readonly store: DelegationLedgerStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.store = new DelegationLedgerStore(createStorageAdapter(ctx));
    ctx.blockConcurrencyWhile(async () => {
      this.store.ensureSchema();
    });
  }

  async issueWebAuthnChallenge(input: {
    origin: string;
    rpId: string;
  }): Promise<WebAuthnChallengeRecord> {
    return this.store.issueWebAuthnChallenge(input);
  }

  async registerKey(input: {
    keyId: string;
    publicKeyJwk: JsonWebKey;
    delegationMode: DelegationMode;
    prfCredentialId?: string | null;
    webauthnProof?: WebAuthnRegistrationProof | null;
    expectedOrigin?: string;
    expectedRpId?: string;
  }): Promise<{
    ok: boolean;
    status: number;
    reason?: string;
    keyId?: string;
    webauthnVerified?: boolean;
    message?: string;
    totalKeys?: number;
  }> {
    return this.store.registerKey(input);
  }

  async revokeToken(tokenId: string): Promise<{ ok: boolean; tokenId: string; revoked: boolean }> {
    return this.store.revokeToken(tokenId);
  }

  async verifyAndRecord(params: VerifyAndRecordParams): Promise<VerifyAndRecordResponse> {
    return this.store.verifyAndRecord(params);
  }

  async getLedger(): Promise<{
    keys: RegisteredKeySummary[];
    tokens: TokenSpendSummary[];
    ledgerEvents: LedgerEventRow[];
  }> {
    return this.store.getLedger();
  }

  async resetLedger(): Promise<{ ok: boolean }> {
    return this.store.resetLedger();
  }

  override async alarm(): Promise<void> {
    const result = await this.store.handleAlarm();
    console.log(JSON.stringify({ event: 'delegation_ledger_alarm', ...result }));
  }
}

async function readBodyWithDigest(
  request: Request
): Promise<
  | { ok: true; data: Record<string, unknown>; rawBytes: Uint8Array; bodySha256: string }
  | { ok: false; status: 400 | 413; message: string }
> {
  const contentLength = request.headers.get('Content-Length');
  if (contentLength !== null && Number(contentLength) > MAX_JSON_BODY_BYTES) {
    return { ok: false, status: 413, message: 'Request body exceeds 16 KB limit.' };
  }

  const rawBuffer = await request.arrayBuffer();
  if (rawBuffer.byteLength > MAX_JSON_BODY_BYTES) {
    return { ok: false, status: 413, message: 'Request body exceeds 16 KB limit.' };
  }

  const rawBytes = new Uint8Array(rawBuffer);
  const bodySha256 = await sha256Base64Url(rawBytes);

  if (rawBytes.byteLength === 0) {
    return { ok: true, data: {}, rawBytes, bodySha256 };
  }

  const text = new TextDecoder('utf-8').decode(rawBytes);
  if (!text.trim()) {
    return { ok: true, data: {}, rawBytes, bodySha256 };
  }

  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, status: 400, message: 'Request JSON body must be an object.' };
    }
    return { ok: true, data: parsed as Record<string, unknown>, rawBytes, bodySha256 };
  } catch {
    return { ok: false, status: 400, message: 'Malformed JSON request body.' };
  }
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

function parseWebAuthnProof(raw: unknown): WebAuthnRegistrationProof | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.challengeId !== 'string' ||
    typeof obj.credentialId !== 'string' ||
    typeof obj.clientDataJSON !== 'string' ||
    typeof obj.authenticatorData !== 'string'
  ) {
    return null;
  }
  return {
    challengeId: obj.challengeId,
    credentialId: obj.credentialId,
    clientDataJSON: obj.clientDataJSON,
    authenticatorData: obj.authenticatorData,
  };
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
    effect: (body: Record<string, unknown>, validatedSpendUsd: number) => Record<string, unknown>;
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
    effect: (body, validatedSpendUsd) => ({
      settled: true,
      transferId: `tx_${crypto.randomUUID().slice(0, 8)}`,
      amountUsd: validatedSpendUsd,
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
        crypto: 'ECDSA-P256-SHA256 + HKDF-AES-KW + Request-Proof',
        ledger: 'durable-object-sqlite',
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === '/api/delegate/challenge' && request.method === 'POST') {
      const parsed = await readBodyWithDigest(request);
      if (!parsed.ok) {
        return jsonResponse({ ok: false, status: parsed.status, message: parsed.message }, parsed.status);
      }
      const sessionId = resolveSessionId(request, url, parsed.data);
      const stub = getLedgerStub(env, sessionId);
      const challengeRecord = await stub.issueWebAuthnChallenge({
        origin: url.origin,
        rpId: url.hostname,
      });
      return jsonResponse({ ok: true, sessionId, ...challengeRecord }, 200);
    }

    if (pathname === '/api/delegate/register' && request.method === 'POST') {
      const parsed = await readBodyWithDigest(request);
      if (!parsed.ok) {
        return jsonResponse({ ok: false, status: parsed.status, message: parsed.message }, parsed.status);
      }
      const body = parsed.data;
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
        webauthnProof: parseWebAuthnProof(body.webauthnProof),
        expectedOrigin: url.origin,
        expectedRpId: url.hostname,
      });
      return jsonResponse({ sessionId, ...res }, res.status);
    }

    if (pathname === '/api/delegate/revoke' && request.method === 'POST') {
      const parsed = await readBodyWithDigest(request);
      if (!parsed.ok) {
        return jsonResponse({ ok: false, status: parsed.status, message: parsed.message }, parsed.status);
      }
      const body = parsed.data;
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
      const parsed = await readBodyWithDigest(request);
      if (!parsed.ok) {
        return jsonResponse({ ok: false, status: parsed.status, message: parsed.message }, parsed.status);
      }
      const sessionId = resolveSessionId(request, url, parsed.data);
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
      if (
        request.method !== 'POST' &&
        !(pathname === '/api/protected/read-calendar' && request.method === 'GET')
      ) {
        return jsonResponse(
          { ok: false, status: 405, message: 'Use POST with application/json body.' },
          405
        );
      }

      const parsed =
        request.method === 'POST'
          ? await readBodyWithDigest(request)
          : {
              ok: true as const,
              data: {} as Record<string, unknown>,
              rawBytes: new Uint8Array(0),
              bodySha256: await sha256Base64Url(new Uint8Array(0)),
            };

      if (!parsed.ok) {
        return jsonResponse(
          {
            ok: false,
            status: parsed.status,
            decision: 'deny',
            reason: 'invalid_request_body',
            message: parsed.message,
          },
          parsed.status
        );
      }

      const body = parsed.data;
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
            requestedSpendUsd: protectedConfig.fixedCostUsd ?? 0,
            remainingBudgetUsd: null,
            claimsVerified: null,
            ledgerEvents: [],
          },
          401
        );
      }

      let requestedSpendUsd: number;
      if (protectedConfig.fixedCostUsd !== undefined) {
        requestedSpendUsd = protectedConfig.fixedCostUsd;
      } else {
        const amountCheck = parseStrictUsdAmount(body.amount);
        if (!amountCheck.ok) {
          return jsonResponse(
            {
              ok: false,
              status: 400,
              decision: 'deny',
              reason: 'invalid_spend_amount',
              message: amountCheck.message,
              endpoint: pathname,
              requiredScope: protectedConfig.requiredScope,
              requestedSpendUsd: 0,
              remainingBudgetUsd: null,
              claimsVerified: null,
              checks: [
                {
                  name: 'strict_numeric_amount',
                  passed: false,
                  detail: amountCheck.message,
                },
              ],
            },
            400
          );
        }
        requestedSpendUsd = amountCheck.amount;
      }

      const headerNonce = request.headers.get('X-Request-Nonce');
      const requestProof = request.headers.get('X-Cap-Proof');
      const hintKeyId = request.headers.get('X-Hint-Key-Id');

      const requestBinding: RequestBindingExpectation = {
        htm: request.method.toUpperCase(),
        htu: `${url.origin}${url.pathname}`,
        bodySha256: parsed.bodySha256,
        headerNonce,
      };

      const stub = getLedgerStub(env, sessionId);
      const verification = await stub.verifyAndRecord({
        tokenString,
        requiredScope: protectedConfig.requiredScope,
        requestedSpendUsd,
        expectedOrigin: url.origin,
        endpoint: pathname,
        requestProof,
        requestBinding,
        requestNonce: headerNonce,
        dryRun: false,
        hintKeyId,
      });

      return jsonResponse(
        {
          sessionId,
          ...verification,
          effect: verification.ok ? protectedConfig.effect(body, requestedSpendUsd) : null,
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
        pathname === '/' ||
        pathname === '/index.html' ||
        pathname === '/agent-runner.html' ||
        contentType.includes('text/html');
      if (request.method === 'HEAD') {
        await assetResponse.body?.cancel();
      }
      return applySecurityHeaders(assetResponse, isHtml, pathname, request.method);
    }

    return new Response('Not Found', { status: 404 });
  },
} satisfies ExportedHandler<Env>;

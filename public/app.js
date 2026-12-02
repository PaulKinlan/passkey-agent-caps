// @ts-check
import {
  decodeCapabilityToken,
  exportPublicJwk,
  generateSessionKeyPair,
  probeWebAuthnCapabilities,
  runWebAuthnPrfConfirmation,
  signCapabilityToken,
  signRequestProof,
  tamperPayloadOneByte,
} from '/lib/webcrypto-cap.js';
import { highlightElement } from '/lib/syntax-highlight.js';

/**
 * @template {HTMLElement} T
 * @param {string} id
 * @param {new () => T} ctor
 * @returns {T}
 */
function requireEl(id, ctor) {
  const found = document.getElementById(id);
  if (!(found instanceof ctor)) {
    throw new Error(`Missing required element #${id}`);
  }
  return found;
}

/**
 * @returns {boolean}
 */
function initEmbedBridge() {
  const params = new URLSearchParams(window.location.search);
  let isFramed = false;
  try {
    isFramed = window.self !== window.top;
  } catch {
    isFramed = true;
  }
  const isEmbed = params.get('embed') === '1' || isFramed;
  if (!isEmbed) {
    return false;
  }

  document.documentElement.dataset.embed = '1';

  let lastPostedHeight = 0;
  let rafId = 0;

  const emitHeight = () => {
    rafId = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (height > 0 && height !== lastPostedHeight) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: 'aifocus:lab-height', height }, '*');
    }
  };

  const scheduleEmit = () => {
    if (rafId !== 0) return;
    rafId = window.requestAnimationFrame(emitHeight);
  };

  if (typeof ResizeObserver === 'function' && document.body) {
    const ro = new ResizeObserver(scheduleEmit);
    ro.observe(document.body);
  }
  window.addEventListener('load', scheduleEmit, { passive: true });
  window.addEventListener('resize', scheduleEmit, { passive: true });
  scheduleEmit();
  return true;
}

const isEmbeddedContext = initEmbedBridge();

function createOrLoadSessionId() {
  const storageKey = 'passkey_agent_caps_session_id';
  try {
    const existing = sessionStorage.getItem(storageKey);
    if (existing && /^[a-zA-Z0-9_-]{8,64}$/.test(existing)) {
      return existing;
    }
  } catch {
    // sessionStorage unavailable
  }
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const generated = `sess_${hex}`;
  try {
    sessionStorage.setItem(storageKey, generated);
  } catch {
    // ignore storage errors
  }
  return generated;
}

/**
 * @param {Response} resp
 * @returns {Promise<Record<string, any>>}
 */
async function readJsonSafe(resp) {
  const text = await resp.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { ok: false, reason: 'non_json_response', message: text.slice(0, 240) };
  }
}

/**
 * @type {{
 *   sessionId: string,
 *   delegationMode: 'webcrypto-p256-session' | 'webauthn-prf-bound',
 *   keyId: string | null,
 *   keyPair: { publicKey: CryptoKey, privateKey: CryptoKey } | null,
 *   publicKeyJwk: JsonWebKey | null,
 *   keyRegistered: boolean,
 *   prfConfirmation: {
 *     credentialId: string,
 *     prfSaltHex: string,
 *     prfEnabled: boolean,
 *     prfEvaluated: boolean,
 *     prfOutputFingerprint: string | null,
 *     wrappedKeyBytes: number | null,
 *     hkdfWrapMs: number | null,
 *     webauthnProof: { challengeId: string, credentialId: string, clientDataJSON: string, authenticatorData: string },
 *   } | null,
 *   activeToken: string | null,
 *   activeClaims: Record<string, any> | null,
 *   spentOnActiveToken: number,
 *   lastRequestNonce: string | null,
 *   lastEndpoint: string,
 *   lastBody: Record<string, unknown>,
 *   sandboxAgentKeyJwk: JsonWebKey | null,
 *   busy: boolean,
 * }}
 */
const state = {
  sessionId: createOrLoadSessionId(),
  delegationMode: 'webcrypto-p256-session',
  keyId: null,
  keyPair: null,
  publicKeyJwk: null,
  keyRegistered: false,
  prfConfirmation: null,
  activeToken: null,
  activeClaims: null,
  spentOnActiveToken: 0,
  lastRequestNonce: null,
  lastEndpoint: '/api/protected/read-calendar',
  lastBody: {},
  sandboxAgentKeyJwk: null,
  busy: false,
};

const el = {
  probeSecure: requireEl('probe-secure', HTMLElement),
  probeSubtle: requireEl('probe-subtle', HTMLElement),
  probeWebauthn: requireEl('probe-webauthn', HTMLElement),
  probePlatform: requireEl('probe-platform', HTMLElement),
  probePrf: requireEl('probe-prf', HTMLElement),
  badgeSession: requireEl('badge-session', HTMLElement),
  badgeKey: requireEl('badge-key', HTMLElement),
  badgeReg: requireEl('badge-reg', HTMLElement),
  badgePrf: requireEl('badge-prf', HTMLElement),
  badgeLatency: requireEl('badge-latency', HTMLElement),
  badgeTtl: requireEl('badge-ttl', HTMLElement),
  badgeWireStatus: requireEl('badge-wire-status', HTMLElement),
  badgeLedgerCount: requireEl('badge-ledger-count', HTMLElement),
  btnPasskeyGate: requireEl('btn-passkey-gate', HTMLButtonElement),
  btnRotateKey: requireEl('btn-rotate-key', HTMLButtonElement),
  btnTry1: requireEl('btn-try-1', HTMLButtonElement),
  btnTry2: requireEl('btn-try-2', HTMLButtonElement),
  btnTry3: requireEl('btn-try-3', HTMLButtonElement),
  mintForm: requireEl('mint-form', HTMLFormElement),
  scopeCalendar: requireEl('scope-calendar', HTMLInputElement),
  scopeEmail: requireEl('scope-email', HTMLInputElement),
  scopePayments: requireEl('scope-payments', HTMLInputElement),
  inputMaxSpend: requireEl('input-max-spend', HTMLInputElement),
  inputTtl: requireEl('input-ttl', HTMLInputElement),
  btnMint: requireEl('btn-mint', HTMLButtonElement),
  btnPresetFull: requireEl('btn-preset-full', HTMLButtonElement),
  btnPresetReadonly: requireEl('btn-preset-readonly', HTMLButtonElement),
  budgetSummary: requireEl('budget-summary', HTMLElement),
  budgetRemaining: requireEl('budget-remaining', HTMLElement),
  budgetProgress: requireEl('budget-progress', HTMLProgressElement),
  lastOutcome: requireEl('last-outcome', HTMLElement),
  btnCallCalendar: requireEl('btn-call-calendar', HTMLButtonElement),
  btnCallEmail: requireEl('btn-call-email', HTMLButtonElement),
  inputTransferAmount: requireEl('input-transfer-amount', HTMLInputElement),
  btnCallTransfer: requireEl('btn-call-transfer', HTMLButtonElement),
  btnAttackTamper: requireEl('btn-attack-tamper', HTMLButtonElement),
  btnAttackBodyTamper: requireEl('btn-attack-body-tamper', HTMLButtonElement),
  btnAttackExpired: requireEl('btn-attack-expired', HTMLButtonElement),
  btnAttackOrigin: requireEl('btn-attack-origin', HTMLButtonElement),
  btnAttackReplay: requireEl('btn-attack-replay', HTMLButtonElement),
  btnAttackRevoke: requireEl('btn-attack-revoke', HTMLButtonElement),
  btnAttackNoauth: requireEl('btn-attack-noauth', HTMLButtonElement),
  wireTokenRaw: requireEl('wire-token-raw', HTMLElement),
  wireClaimsJson: requireEl('wire-claims-json', HTMLElement),
  wireHttpTrace: requireEl('wire-http-trace', HTMLElement),
  wireJwkJson: requireEl('wire-jwk-json', HTMLElement),
  wireLedgerJson: requireEl('wire-ledger-json', HTMLElement),
  verificationChecks: requireEl('verification-checks', HTMLElement),
  ledgerTbody: requireEl('ledger-tbody', HTMLElement),
  btnRefreshLedger: requireEl('btn-refresh-ledger', HTMLButtonElement),
  btnResetLedger: requireEl('btn-reset-ledger', HTMLButtonElement),
  btnDelegateSandbox: requireEl('btn-delegate-sandbox', HTMLButtonElement),
  agentSandboxFrame: requireEl('agent-sandbox-frame', HTMLIFrameElement),
};

const actionButtons = [
  el.btnPasskeyGate,
  el.btnRotateKey,
  el.btnTry1,
  el.btnTry2,
  el.btnTry3,
  el.btnMint,
  el.btnPresetFull,
  el.btnPresetReadonly,
  el.btnCallCalendar,
  el.btnCallEmail,
  el.btnCallTransfer,
  el.btnAttackTamper,
  el.btnAttackBodyTamper,
  el.btnAttackExpired,
  el.btnAttackOrigin,
  el.btnAttackReplay,
  el.btnAttackRevoke,
  el.btnAttackNoauth,
  el.btnRefreshLedger,
  el.btnResetLedger,
  el.btnDelegateSandbox,
];

/**
 * Serialize UI mutations so rapid double-clicks cannot interleave token/nonce state.
 * @param {() => Promise<void>} fn
 */
async function runLocked(fn) {
  if (state.busy) return;
  state.busy = true;
  for (const btn of actionButtons) {
    btn.disabled = true;
  }
  try {
    await fn();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setOutcomeBanner('deny', `Operation failed: ${message}`);
  } finally {
    state.busy = false;
    for (const btn of actionButtons) {
      btn.disabled = false;
    }
  }
}

/**
 * @param {HTMLElement} targetEl
 * @param {unknown} value
 */
function renderJson(targetEl, value) {
  highlightElement(targetEl, JSON.stringify(value, null, 2), 'json');
}

/**
 * @param {string} text
 */
function renderWireToken(text) {
  highlightElement(el.wireTokenRaw, text, 'wire');
}

/**
 * @param {string} label
 */
function setLatencyBadge(label) {
  el.badgeLatency.textContent = `Latency: ${label}`;
}

/**
 * @param {'ok' | 'deny' | 'neutral'} kind
 * @param {string} message
 */
function setOutcomeBanner(kind, message) {
  el.lastOutcome.className = 'outcome-banner';
  if (kind === 'ok') el.lastOutcome.classList.add('is-ok');
  if (kind === 'deny') el.lastOutcome.classList.add('is-deny');
  el.lastOutcome.textContent = message;
}

function updateKeyBadges() {
  el.badgeSession.textContent = `Session: ${state.sessionId}`;
  if (state.keyId) {
    el.badgeKey.textContent = `Key: ${state.keyId} (extractable: false)`;
    el.badgeKey.className = 'badge badge-ok';
  } else {
    el.badgeKey.textContent = 'Key: not minted';
    el.badgeKey.className = 'badge';
  }

  if (state.keyRegistered) {
    el.badgeReg.textContent = 'Edge JWK: registered';
    el.badgeReg.className = 'badge badge-ok';
  } else {
    el.badgeReg.textContent = 'Edge JWK: unregistered';
    el.badgeReg.className = 'badge';
  }

  if (state.prfConfirmation) {
    const prfLabel = state.prfConfirmation.prfEvaluated
      ? `PRF+HKDF/AES-KW (${state.prfConfirmation.wrappedKeyBytes ?? 0}B wrapped, ${state.prfConfirmation.hkdfWrapMs ?? 0}ms)`
      : 'WebAuthn challenge verified (no PRF bytes)';
    el.badgePrf.textContent = `Passkey: ${prfLabel}`;
    el.badgePrf.className = 'badge badge-ok';
  } else if (state.delegationMode === 'webauthn-prf-bound') {
    el.badgePrf.textContent = 'Passkey PRF: server challenge required on mint';
    el.badgePrf.className = 'badge badge-warn';
  } else {
    el.badgePrf.textContent = 'Passkey PRF: optional (session P-256 active)';
    el.badgePrf.className = 'badge';
  }
}

function updateBudgetDisplay() {
  if (!state.activeClaims) {
    el.budgetSummary.textContent = 'No active capability token minted yet.';
    el.budgetRemaining.textContent = '$0.00 remaining';
    el.budgetProgress.max = 100;
    el.budgetProgress.value = 0;
    return;
  }
  const cap = Number(state.activeClaims.maxSpendUsd ?? 0);
  const spent = Math.min(cap, state.spentOnActiveToken);
  const remaining = Math.max(0, cap - spent);
  el.budgetSummary.textContent = `Active token ${state.activeClaims.tokenId}: spent $${spent.toFixed(2)} of $${cap.toFixed(2)} cap`;
  el.budgetRemaining.textContent = `$${remaining.toFixed(2)} remaining`;
  el.budgetProgress.max = cap > 0 ? cap : 1;
  el.budgetProgress.value = cap > 0 ? spent : 0;
}

function updateTtlBadge() {
  if (!state.activeClaims) {
    el.badgeTtl.textContent = 'TTL: none';
    el.badgeTtl.className = 'badge';
    return;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const rem = Number(state.activeClaims.exp) - nowSec;
  if (rem > 0) {
    el.badgeTtl.textContent = `TTL: ${rem}s remaining`;
    el.badgeTtl.className = 'badge badge-ok';
  } else {
    el.badgeTtl.textContent = `TTL: expired (${Math.abs(rem)}s ago)`;
    el.badgeTtl.className = 'badge badge-danger';
  }
}

/**
 * @param {Array<{ name: string, passed: boolean, detail: string }> | undefined} checks
 */
function renderChecks(checks) {
  if (!Array.isArray(checks) || checks.length === 0) {
    const li = document.createElement('li');
    li.className = 'check-item';
    li.textContent = 'No verification checks recorded.';
    el.verificationChecks.replaceChildren(li);
    return;
  }
  const items = checks.map((chk) => {
    const li = document.createElement('li');
    li.className = `check-item ${chk.passed ? 'is-pass' : 'is-fail'}`;

    const nameSpan = document.createElement('span');
    nameSpan.textContent = `${chk.passed ? 'PASS' : 'FAIL'} ${chk.name}`;

    const detailSpan = document.createElement('span');
    detailSpan.textContent = chk.detail;

    li.appendChild(nameSpan);
    li.appendChild(detailSpan);
    return li;
  });
  el.verificationChecks.replaceChildren(...items);
}

/**
 * @param {Array<Record<string, any>> | undefined} ledgerEvents
 */
function renderLedger(ledgerEvents) {
  const count = Array.isArray(ledgerEvents) ? ledgerEvents.length : 0;
  el.badgeLedgerCount.textContent = `${count} event${count === 1 ? '' : 's'}`;

  if (!Array.isArray(ledgerEvents) || ledgerEvents.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.textContent = 'No edge ledger entries recorded for this session yet.';
    tr.appendChild(td);
    el.ledgerTbody.replaceChildren(tr);
    return;
  }

  const rows = ledgerEvents.map((ev) => {
    const tr = document.createElement('tr');

    const timeTd = document.createElement('td');
    timeTd.className = 'mono';
    timeTd.textContent = new Date(ev.ts).toISOString().slice(11, 19);

    const epTd = document.createElement('td');
    epTd.className = 'mono';
    epTd.textContent = String(ev.endpoint);

    const scopeTd = document.createElement('td');
    scopeTd.className = 'mono';
    scopeTd.textContent = String(ev.requiredScope);

    const spendTd = document.createElement('td');
    spendTd.className = 'mono';
    spendTd.textContent = `$${Number(ev.requestedSpendUsd ?? 0).toFixed(2)}`;

    const decTd = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = `badge ${ev.decision === 'allow' ? 'badge-ok' : 'badge-danger'}`;
    badge.textContent = `${ev.status} ${ev.decision}`;
    decTd.appendChild(badge);

    const reasonTd = document.createElement('td');
    reasonTd.className = 'mono';
    reasonTd.textContent = String(ev.reason);

    const remTd = document.createElement('td');
    remTd.className = 'mono';
    remTd.textContent =
      typeof ev.remainingBudgetUsd === 'number' ? `$${ev.remainingBudgetUsd.toFixed(2)}` : '—';

    tr.append(timeTd, epTd, scopeTd, spendTd, decTd, reasonTd, remTd);
    return tr;
  });
  el.ledgerTbody.replaceChildren(...rows);
}

/**
 * @returns {string}
 */
function generateKeyId() {
  const idBytes = new Uint8Array(4);
  crypto.getRandomValues(idBytes);
  const suffix = Array.from(idBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `key_${suffix}`;
}

/**
 * @param {boolean} [forceRotate]
 */
async function ensureKeyPairAndRegister(forceRotate = false) {
  if (!state.keyPair || forceRotate) {
    state.keyPair = await generateSessionKeyPair(false);
    state.publicKeyJwk = await exportPublicJwk(state.keyPair.publicKey);
    state.keyId = generateKeyId();
    state.keyRegistered = false;
    renderJson(el.wireJwkJson, state.publicKeyJwk);
  }

  if (!state.keyRegistered || forceRotate) {
    const modeToRegister =
      state.delegationMode === 'webauthn-prf-bound' && state.prfConfirmation
        ? 'webauthn-prf-bound'
        : 'webcrypto-p256-session';

    const resp = await fetch('/api/delegate/register', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Session-Id': state.sessionId,
      },
      body: JSON.stringify({
        sessionId: state.sessionId,
        keyId: state.keyId,
        publicKeyJwk: state.publicKeyJwk,
        delegationMode: modeToRegister,
        prfCredentialId: state.prfConfirmation?.credentialId ?? null,
        webauthnProof:
          modeToRegister === 'webauthn-prf-bound'
            ? (state.prfConfirmation?.webauthnProof ?? null)
            : null,
      }),
    });
    const data = await readJsonSafe(resp);
    if (!resp.ok || !data.ok) {
      throw new Error(data.message || `Key registration failed (${resp.status})`);
    }
    state.keyRegistered = true;
  }

  updateKeyBadges();
}

async function triggerPasskeyPrfFlow() {
  const t0 = performance.now();
  try {
    setOutcomeBanner(
      'neutral',
      'Fetching server-issued WebAuthn challenge from POST /api/delegate/challenge...'
    );

    const chResp = await fetch('/api/delegate/challenge', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Session-Id': state.sessionId,
      },
      body: JSON.stringify({ sessionId: state.sessionId }),
    });
    const chData = await readJsonSafe(chResp);
    if (!chResp.ok || !chData.ok || typeof chData.challenge !== 'string') {
      throw new Error(chData.message || `Challenge request failed (${chResp.status})`);
    }

    setOutcomeBanner(
      'neutral',
      'Prompting authenticator with server challenge + WebAuthn Level 3 PRF extension...'
    );
    const prfResult = await runWebAuthnPrfConfirmation({
      rpId: window.location.hostname,
      sessionId: state.sessionId,
      challengeId: chData.challengeId,
      serverChallenge: chData.challenge,
      existingCredentialId: state.prfConfirmation?.credentialId ?? null,
    });

    const ceremonyMs = Math.round(performance.now() - t0);

    if (prfResult.prfWrappedKey) {
      state.keyPair = {
        publicKey: prfResult.prfWrappedKey.publicKey,
        privateKey: prfResult.prfWrappedKey.unwrappedPrivateKey,
      };
      state.publicKeyJwk = await exportPublicJwk(state.keyPair.publicKey);
      state.keyId = generateKeyId();
      renderJson(el.wireJwkJson, state.publicKeyJwk);
    }

    state.prfConfirmation = {
      credentialId: prfResult.credentialId,
      prfSaltHex: prfResult.prfSaltHex,
      prfEnabled: prfResult.prfEnabled,
      prfEvaluated: prfResult.prfEvaluated,
      prfOutputFingerprint: prfResult.prfOutputFingerprint,
      wrappedKeyBytes: prfResult.prfWrappedKey?.wrappedKeyBytes ?? null,
      hkdfWrapMs: prfResult.prfWrappedKey?.hkdfWrapMs ?? null,
      webauthnProof: prfResult.webauthnProof,
    };
    state.delegationMode = 'webauthn-prf-bound';

    const prfRadio = document.querySelector(
      'input[name="delegation-mode"][value="webauthn-prf-bound"]'
    );
    if (prfRadio instanceof HTMLInputElement) {
      prfRadio.checked = true;
    }

    state.keyRegistered = false;
    await ensureKeyPairAndRegister(false);

    const wrapSummary = prfResult.prfWrappedKey
      ? ` HKDF+AES-KW wrapped ${prfResult.prfWrappedKey.wrappedKeyBytes}B key in ${prfResult.prfWrappedKey.hkdfWrapMs}ms (unwrapped non-extractable).`
      : ' Authenticator did not return PRF bytes; challenge/origin/rpIdHash/UV verified on Worker.';

    setLatencyBadge(
      prfResult.prfWrappedKey
        ? `passkey ${ceremonyMs}ms · HKDF/AES-KW ${prfResult.prfWrappedKey.hkdfWrapMs}ms`
        : `passkey ${ceremonyMs}ms`
    );
    setOutcomeBanner(
      'ok',
      `Server verified WebAuthn registration in ${ceremonyMs}ms (credential ${prfResult.credentialId.slice(0, 14)}…).${wrapSummary}`
    );
    return true;
  } catch (err) {
    const isNotAllowed = err instanceof DOMException && err.name === 'NotAllowedError';
    const message = err instanceof Error ? err.message : String(err);
    const iframeHint =
      isNotAllowed && isEmbeddedContext
        ? ' Inside a cross-origin iframe, WebAuthn requires host allow="publickey-credentials-create; publickey-credentials-get" — use "Open full screen ↗" above to run live passkey prompts.'
        : '';
    setOutcomeBanner(
      'deny',
      `Passkey / PRF step did not complete (${message}).${iframeHint} Non-extractable WebCrypto P-256 session mode remains active.`
    );
    updateKeyBadges();
    return false;
  }
}

/**
 * @returns {string[]}
 */
function getSelectedScopesFromForm() {
  /** @type {string[]} */
  const scopes = [];
  if (el.scopeCalendar.checked) scopes.push('calendar:read');
  if (el.scopeEmail.checked) scopes.push('email:send');
  if (el.scopePayments.checked) scopes.push('payments:transfer');
  return scopes;
}

/**
 * @param {string[]} scopes
 */
function applyScopesToForm(scopes) {
  el.scopeCalendar.checked = scopes.includes('calendar:read');
  el.scopeEmail.checked = scopes.includes('email:send');
  el.scopePayments.checked = scopes.includes('payments:transfer');
}

/**
 * @param {{
 *   scopes?: string[],
 *   maxSpendUsd?: number,
 *   ttlSeconds?: number,
 *   origin?: string,
 *   iat?: number,
 *   exp?: number,
 *   ephemeral?: boolean,
 *   skipPrfPrompt?: boolean,
 *   delegateKeyJwk?: JsonWebKey,
 * }} [overrides]
 */
async function mintToken(overrides = {}) {
  if (
    state.delegationMode === 'webauthn-prf-bound' &&
    !state.prfConfirmation &&
    !overrides.skipPrfPrompt
  ) {
    const ok = await triggerPasskeyPrfFlow();
    if (!ok) return null;
  }

  await ensureKeyPairAndRegister(false);
  if (!state.keyPair || !state.keyId) {
    throw new Error('Signing keypair unavailable');
  }

  const scopes = overrides.scopes ?? getSelectedScopesFromForm();
  if (scopes.length === 0) {
    setOutcomeBanner('deny', 'Select at least one tool scope before minting a capability token.');
    return null;
  }

  const maxSpendUsd =
    typeof overrides.maxSpendUsd === 'number'
      ? overrides.maxSpendUsd
      : Number(el.inputMaxSpend.value || 0);
  const ttlSeconds =
    typeof overrides.ttlSeconds === 'number'
      ? overrides.ttlSeconds
      : Number(el.inputTtl.value || 60);

  const nowSec = Math.floor(Date.now() / 1000);
  const nonceBytes = new Uint8Array(8);
  crypto.getRandomValues(nonceBytes);
  const nonceHex = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, '0')).join('');

  const claims = {
    tokenId: `cap_${crypto.randomUUID().slice(0, 12)}`,
    keyId: state.keyId,
    issuer: `session:${state.sessionId}`,
    origin: overrides.origin ?? window.location.origin,
    scopes,
    maxSpendUsd,
    spentBefore: 0,
    iat: overrides.iat ?? nowSec,
    exp: overrides.exp ?? nowSec + ttlSeconds,
    nonce: `n_${nonceHex}`,
    delegationMode: state.delegationMode,
    ...(overrides.delegateKeyJwk ? { delegateKeyJwk: overrides.delegateKeyJwk } : {}),
    ...(state.prfConfirmation
      ? {
          prfCredentialId: state.prfConfirmation.credentialId,
          prfSaltHex: state.prfConfirmation.prfSaltHex,
          ...(state.prfConfirmation.wrappedKeyBytes !== null
            ? { prfWrappedKeyBytes: state.prfConfirmation.wrappedKeyBytes }
            : {}),
        }
      : {}),
  };

  const signStart = performance.now();
  const tokenString = await signCapabilityToken(claims, state.keyPair.privateKey);
  const signMs = Number((performance.now() - signStart).toFixed(1));
  setLatencyBadge(`sign ${signMs}ms`);

  if (!overrides.ephemeral) {
    state.activeToken = tokenString;
    state.activeClaims = claims;
    state.spentOnActiveToken = 0;
    renderWireToken(`Authorization: Cap ${tokenString}`);
    renderJson(el.wireClaimsJson, claims);
    updateBudgetDisplay();
    updateTtlBadge();
    setOutcomeBanner(
      'ok',
      `Minted ${claims.tokenId} [${claims.scopes.join(', ')}] in ${signMs}ms with $${claims.maxSpendUsd.toFixed(2)} cap and ${ttlSeconds}s TTL.`
    );
  }

  return { tokenString, claims };
}

/**
 * @param {string} endpoint
 * @param {Record<string, unknown>} [bodyPayload]
 * @param {{
 *   omitAuth?: boolean,
 *   tokenOverride?: string,
 *   requestNonceOverride?: string,
 *   isReplayProbe?: boolean,
 *   suppressOutcome?: boolean,
 *   tamperBodyAfterSign?: Record<string, unknown>,
 * }} [options]
 */
async function callProtectedEndpoint(endpoint, bodyPayload = {}, options = {}) {
  const tokenToSend =
    options.omitAuth === true ? null : (options.tokenOverride ?? state.activeToken);

  if (!tokenToSend && !options.omitAuth) {
    setOutcomeBanner('deny', 'No active capability token. Mint a token first.');
    return null;
  }

  const requestNonce =
    options.omitAuth === true
      ? null
      : (options.requestNonceOverride ?? `req_${crypto.randomUUID().slice(0, 12)}`);

  const signedBodyText = JSON.stringify(bodyPayload);
  const transmittedBodyObj = options.tamperBodyAfterSign ?? bodyPayload;
  const transmittedBodyText = JSON.stringify(transmittedBodyObj);

  /** @type {Record<string, string>} */
  const reqHeaders = {
    'Content-Type': 'application/json',
    'X-Session-Id': state.sessionId,
  };

  /** @type {Record<string, unknown> | null} */
  let proofClaims = null;
  let proofString = null;

  if (tokenToSend) {
    reqHeaders.Authorization = `Cap ${tokenToSend}`;
    if (state.keyPair && requestNonce) {
      const signedProof = await signRequestProof(
        {
          htm: 'POST',
          htu: `${window.location.origin}${endpoint}`,
          bodyText: signedBodyText,
          nonce: requestNonce,
          tokenString: tokenToSend,
        },
        state.keyPair.privateKey
      );
      proofString = signedProof.proofString;
      proofClaims = signedProof.proofClaims;
      reqHeaders['X-Cap-Proof'] = proofString;
    }
  }
  if (requestNonce) {
    reqHeaders['X-Request-Nonce'] = requestNonce;
  }
  if (state.keyId) {
    reqHeaders['X-Hint-Key-Id'] = state.keyId;
  }

  const fetchStart = performance.now();
  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: reqHeaders,
    body: transmittedBodyText,
  });
  const data = await readJsonSafe(resp);
  const edgeRttMs = Math.round(performance.now() - fetchStart);
  setLatencyBadge(`edge verify ${edgeRttMs}ms`);

  if (requestNonce && !options.isReplayProbe && !options.tamperBodyAfterSign) {
    state.lastRequestNonce = requestNonce;
    state.lastEndpoint = endpoint;
    state.lastBody = bodyPayload;
  }

  const decodedSent = tokenToSend ? decodeCapabilityToken(tokenToSend) : null;
  if (options.tokenOverride) {
    renderWireToken(
      `Authorization: Cap ${options.tokenOverride}\nX-Cap-Proof: ${proofString ?? '(none)'}`
    );
    renderJson(el.wireClaimsJson, decodedSent?.claims ?? { error: 'Payload bytes tampered or non-JSON' });
  } else if (options.omitAuth) {
    renderWireToken('(Authorization and X-Cap-Proof headers omitted)');
    renderJson(el.wireClaimsJson, null);
  } else if (tokenToSend) {
    renderWireToken(
      `Authorization: Cap ${tokenToSend}\nX-Cap-Proof: ${proofString ?? '(none)'}`
    );
  }

  const wireTrace = {
    request: {
      method: 'POST',
      path: endpoint,
      headers: {
        ...reqHeaders,
        Authorization: reqHeaders.Authorization
          ? `${reqHeaders.Authorization.slice(0, 44)}...`
          : undefined,
        'X-Cap-Proof': reqHeaders['X-Cap-Proof']
          ? `${reqHeaders['X-Cap-Proof'].slice(0, 44)}...`
          : undefined,
      },
      signedRequestProof: proofClaims,
      transmittedBody: transmittedBodyObj,
    },
    response: {
      status: resp.status,
      edgeRttMs,
      ok: data.ok,
      decision: data.decision,
      reason: data.reason,
      message: data.message,
      remainingBudgetUsd: data.remainingBudgetUsd,
      cumulativeSpentUsd: data.cumulativeSpentUsd,
      effect: data.effect,
    },
  };

  renderJson(el.wireHttpTrace, wireTrace);
  renderChecks(data.checks);

  el.badgeWireStatus.textContent = `HTTP ${resp.status} · ${data.reason || data.decision}`;
  el.badgeWireStatus.className = `badge ${resp.ok ? 'badge-ok' : 'badge-danger'}`;

  if (
    state.activeClaims &&
    data.claimsVerified &&
    data.claimsVerified.tokenId === state.activeClaims.tokenId
  ) {
    state.spentOnActiveToken = Number(data.cumulativeSpentUsd ?? state.spentOnActiveToken);
    updateBudgetDisplay();
  }

  if (Array.isArray(data.ledgerEvents)) {
    renderLedger(data.ledgerEvents);
    renderJson(el.wireLedgerJson, { sessionId: state.sessionId, ledgerEvents: data.ledgerEvents });
  }

  if (!options.suppressOutcome) {
    setOutcomeBanner(
      resp.ok ? 'ok' : 'deny',
      `HTTP ${resp.status} (${data.reason}): ${data.message}`
    );
  }

  return { status: resp.status, data };
}

async function refreshLedger() {
  const resp = await fetch(`/api/ledger/${encodeURIComponent(state.sessionId)}`);
  const data = await readJsonSafe(resp);
  if (data.ledgerEvents) {
    renderLedger(data.ledgerEvents);
  }
  renderJson(el.wireLedgerJson, data);
}

async function runTry1() {
  applyScopesToForm(['calendar:read']);
  el.inputMaxSpend.value = '1.00';
  el.inputTtl.value = '60';
  const minted = await mintToken({
    scopes: ['calendar:read'],
    maxSpendUsd: 1,
    ttlSeconds: 60,
  });
  if (!minted) return;
  const res = await callProtectedEndpoint('/api/protected/read-calendar', {});
  if (res) {
    setOutcomeBanner(
      res.status === 200 ? 'ok' : 'deny',
      `Try 1 complete: POST /api/protected/read-calendar returned HTTP ${res.status} (${res.data.reason}) with signed (htm, htu, bodySha256, nonce) proof.`
    );
  }
}

async function runTry2() {
  const readOnly = await mintToken({
    scopes: ['calendar:read'],
    maxSpendUsd: 1,
    ttlSeconds: 60,
    ephemeral: true,
  });
  if (!readOnly) return;
  const scopeRes = await callProtectedEndpoint(
    '/api/protected/send-email',
    { to: 'audit@example.com', subject: 'Escalation test' },
    { tokenOverride: readOnly.tokenString, suppressOutcome: true }
  );

  applyScopesToForm(['calendar:read', 'payments:transfer']);
  el.inputMaxSpend.value = '5.00';
  el.inputTtl.value = '60';
  el.inputTransferAmount.value = '25.00';
  const spendMinted = await mintToken({
    scopes: ['calendar:read', 'payments:transfer'],
    maxSpendUsd: 5,
    ttlSeconds: 60,
  });
  if (!spendMinted) return;
  const spendRes = await callProtectedEndpoint(
    '/api/protected/transfer-funds',
    { amount: 25 },
    { suppressOutcome: true }
  );

  setOutcomeBanner(
    scopeRes?.status === 403 && spendRes?.status === 403 ? 'ok' : 'deny',
    `Try 2 complete: /send-email returned ${scopeRes?.status} (${scopeRes?.data.reason}); /transfer-funds ($25 vs $5 cap) returned ${spendRes?.status} (${spendRes?.data.reason}).`
  );
}

async function runTry3() {
  const valid = await mintToken({
    scopes: ['calendar:read', 'payments:transfer'],
    maxSpendUsd: 5,
    ttlSeconds: 60,
  });
  if (!valid) return;

  const tamperedToken = tamperPayloadOneByte(valid.tokenString);
  const tamperRes = await callProtectedEndpoint(
    '/api/protected/read-calendar',
    {},
    { tokenOverride: tamperedToken, suppressOutcome: true }
  );

  const bodyTamperRes = await callProtectedEndpoint(
    '/api/protected/transfer-funds',
    { amount: 1 },
    { tamperBodyAfterSign: { amount: 99 }, suppressOutcome: true }
  );

  const expired = await mintToken({
    scopes: ['calendar:read'],
    maxSpendUsd: 1,
    ttlSeconds: -10,
    ephemeral: true,
  });
  const expiredRes = expired
    ? await callProtectedEndpoint(
        '/api/protected/read-calendar',
        {},
        { tokenOverride: expired.tokenString, suppressOutcome: true }
      )
    : null;

  setOutcomeBanner(
    tamperRes?.status === 401 && bodyTamperRes?.status === 401 && expiredRes?.status === 401
      ? 'ok'
      : 'deny',
    `Try 3 complete: token tamper -> ${tamperRes?.status} (${tamperRes?.data.reason}); body tamper -> ${bodyTamperRes?.status} (${bodyTamperRes?.data.reason}); expired TTL -> ${expiredRes?.status} (${expiredRes?.data.reason}).`
  );
}

function bindEvents() {
  document.querySelectorAll('input[name="delegation-mode"]').forEach((radio) => {
    radio.addEventListener('change', (ev) => {
      if (ev.target instanceof HTMLInputElement) {
        state.delegationMode =
          ev.target.value === 'webauthn-prf-bound'
            ? 'webauthn-prf-bound'
            : 'webcrypto-p256-session';
        state.keyRegistered = false;
        updateKeyBadges();
      }
    });
  });

  el.btnPasskeyGate.addEventListener('click', () => {
    void runLocked(async () => {
      await triggerPasskeyPrfFlow();
    });
  });

  el.btnRotateKey.addEventListener('click', () => {
    void runLocked(async () => {
      state.activeToken = null;
      state.activeClaims = null;
      state.spentOnActiveToken = 0;
      await ensureKeyPairAndRegister(true);
      updateBudgetDisplay();
      updateTtlBadge();
      setOutcomeBanner('ok', `Rotated ECDSA P-256 keypair to ${state.keyId} and registered public JWK.`);
    });
  });

  el.btnTry1.addEventListener('click', () => void runLocked(runTry1));
  el.btnTry2.addEventListener('click', () => void runLocked(runTry2));
  el.btnTry3.addEventListener('click', () => void runLocked(runTry3));

  el.mintForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    void runLocked(async () => {
      await mintToken();
    });
  });

  el.btnPresetFull.addEventListener('click', () => {
    void runLocked(async () => {
      applyScopesToForm(['calendar:read', 'email:send', 'payments:transfer']);
      el.inputMaxSpend.value = '5.00';
      el.inputTtl.value = '120';
      await mintToken();
    });
  });

  el.btnPresetReadonly.addEventListener('click', () => {
    void runLocked(async () => {
      applyScopesToForm(['calendar:read']);
      el.inputMaxSpend.value = '1.00';
      el.inputTtl.value = '60';
      await mintToken();
    });
  });

  el.btnCallCalendar.addEventListener('click', () => {
    void runLocked(async () => {
      await callProtectedEndpoint('/api/protected/read-calendar', {});
    });
  });

  el.btnCallEmail.addEventListener('click', () => {
    void runLocked(async () => {
      await callProtectedEndpoint('/api/protected/send-email', {
        to: 'ops@example.com',
        subject: 'Attenuated capability check',
      });
    });
  });

  el.btnCallTransfer.addEventListener('click', () => {
    void runLocked(async () => {
      const amount = Number(el.inputTransferAmount.value || 0);
      await callProtectedEndpoint('/api/protected/transfer-funds', { amount });
    });
  });

  el.btnAttackTamper.addEventListener('click', () => {
    void runLocked(async () => {
      if (!state.activeToken) {
        await mintToken({ scopes: ['calendar:read'], maxSpendUsd: 1, ttlSeconds: 60 });
      }
      if (!state.activeToken) return;
      const tampered = tamperPayloadOneByte(state.activeToken);
      await callProtectedEndpoint('/api/protected/read-calendar', {}, { tokenOverride: tampered });
    });
  });

  el.btnAttackBodyTamper.addEventListener('click', () => {
    void runLocked(async () => {
      if (!state.activeToken) {
        await mintToken({
          scopes: ['calendar:read', 'payments:transfer'],
          maxSpendUsd: 5,
          ttlSeconds: 60,
        });
      }
      if (!state.activeToken) return;
      await callProtectedEndpoint(
        '/api/protected/transfer-funds',
        { amount: 1 },
        { tamperBodyAfterSign: { amount: 99 } }
      );
    });
  });

  el.btnAttackExpired.addEventListener('click', () => {
    void runLocked(async () => {
      const expired = await mintToken({
        scopes: ['calendar:read'],
        maxSpendUsd: 1,
        ttlSeconds: -15,
        ephemeral: true,
        skipPrfPrompt: true,
      });
      if (!expired) return;
      await callProtectedEndpoint(
        '/api/protected/read-calendar',
        {},
        { tokenOverride: expired.tokenString }
      );
    });
  });

  el.btnAttackOrigin.addEventListener('click', () => {
    void runLocked(async () => {
      const wrongOrigin = await mintToken({
        scopes: ['calendar:read'],
        maxSpendUsd: 1,
        ttlSeconds: 60,
        origin: 'https://untrusted.example',
        ephemeral: true,
        skipPrfPrompt: true,
      });
      if (!wrongOrigin) return;
      await callProtectedEndpoint(
        '/api/protected/read-calendar',
        {},
        { tokenOverride: wrongOrigin.tokenString }
      );
    });
  });

  el.btnAttackReplay.addEventListener('click', () => {
    void runLocked(async () => {
      if (!state.activeToken) {
        await mintToken({ scopes: ['calendar:read'], maxSpendUsd: 1, ttlSeconds: 60 });
      }
      if (!state.lastRequestNonce) {
        await callProtectedEndpoint(
          '/api/protected/read-calendar',
          {},
          { suppressOutcome: true }
        );
      }
      if (!state.lastRequestNonce) return;
      await callProtectedEndpoint(state.lastEndpoint, state.lastBody, {
        requestNonceOverride: state.lastRequestNonce,
        isReplayProbe: true,
      });
    });
  });

  el.btnAttackRevoke.addEventListener('click', () => {
    void runLocked(async () => {
      if (!state.activeClaims) {
        await mintToken({ scopes: ['calendar:read'], maxSpendUsd: 1, ttlSeconds: 60 });
      }
      if (!state.activeClaims) return;
      await fetch('/api/delegate/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': state.sessionId },
        body: JSON.stringify({ sessionId: state.sessionId, tokenId: state.activeClaims.tokenId }),
      });
      await callProtectedEndpoint('/api/protected/read-calendar', {});
    });
  });

  el.btnAttackNoauth.addEventListener('click', () => {
    void runLocked(async () => {
      await callProtectedEndpoint('/api/protected/transfer-funds', { amount: 1 }, { omitAuth: true });
    });
  });

  el.btnRefreshLedger.addEventListener('click', () => {
    void runLocked(refreshLedger);
  });

  el.btnResetLedger.addEventListener('click', () => {
    void runLocked(async () => {
      await fetch('/api/delegate/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': state.sessionId },
        body: JSON.stringify({ sessionId: state.sessionId }),
      });
      state.keyRegistered = false;
      state.activeToken = null;
      state.activeClaims = null;
      state.spentOnActiveToken = 0;
      state.lastRequestNonce = null;
      await ensureKeyPairAndRegister(false);
      await refreshLedger();
      updateBudgetDisplay();
      updateTtlBadge();
      setOutcomeBanner('ok', 'Session ledger reset and fresh public JWK registered.');
    });
  });

  el.btnDelegateSandbox.addEventListener('click', () => {
    void runLocked(async () => {
      if (!state.sandboxAgentKeyJwk) {
        setOutcomeBanner('deny', 'Sandboxed agent iframe has not posted its public JWK yet.');
        return;
      }
      const delegated = await mintToken({
        scopes: ['calendar:read'],
        maxSpendUsd: 1,
        ttlSeconds: 120,
        delegateKeyJwk: state.sandboxAgentKeyJwk,
        ephemeral: true,
        skipPrfPrompt: true,
      });
      if (!delegated || !el.agentSandboxFrame.contentWindow) return;
      el.agentSandboxFrame.contentWindow.postMessage(
        {
          type: 'DELEGATE_GRANT',
          tokenString: delegated.tokenString,
          claims: delegated.claims,
          targetOrigin: window.location.origin,
          sessionId: state.sessionId,
        },
        '*'
      );
      setOutcomeBanner(
        'ok',
        `Delegated read-only Cap token (${delegated.claims.tokenId}) bound to opaque sandbox agent JWK. Root private key never left host.`
      );
    });
  });

  window.addEventListener('message', (event) => {
    if (event.source !== el.agentSandboxFrame.contentWindow) return;
    const msg = event.data;
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'AGENT_READY' && msg.agentPublicKeyJwk) {
      state.sandboxAgentKeyJwk = msg.agentPublicKeyJwk;
      return;
    }

    if (
      msg.type === 'AGENT_DISPATCH' &&
      typeof msg.endpoint === 'string' &&
      typeof msg.tokenString === 'string' &&
      typeof msg.requestProof === 'string' &&
      typeof msg.requestNonce === 'string' &&
      typeof msg.bodyText === 'string'
    ) {
      void runLocked(async () => {
        const resp = await fetch(msg.endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Session-Id': state.sessionId,
            Authorization: `Cap ${msg.tokenString}`,
            'X-Cap-Proof': msg.requestProof,
            'X-Request-Nonce': msg.requestNonce,
            ...(state.keyId ? { 'X-Hint-Key-Id': state.keyId } : {}),
          },
          body: msg.bodyText,
        });
        const data = await readJsonSafe(resp);
        renderChecks(data.checks);
        renderJson(el.wireHttpTrace, {
          boundary: 'opaque-sandbox-agent -> edge-worker',
          action: msg.action,
          endpoint: msg.endpoint,
          response: {
            status: resp.status,
            decision: data.decision,
            reason: data.reason,
            message: data.message,
          },
        });
        if (Array.isArray(data.ledgerEvents)) {
          renderLedger(data.ledgerEvents);
        }
        el.badgeWireStatus.textContent = `HTTP ${resp.status} · ${data.reason || data.decision}`;
        el.badgeWireStatus.className = `badge ${resp.ok ? 'badge-ok' : 'badge-danger'}`;
        setOutcomeBanner(
          resp.ok ? 'ok' : 'deny',
          `Sandboxed agent (${msg.action}) -> HTTP ${resp.status} (${data.reason}): ${data.message}`
        );
        el.agentSandboxFrame.contentWindow?.postMessage(
          {
            type: 'AGENT_RESULT',
            status: resp.status,
            reason: data.reason,
            message: data.message,
          },
          '*'
        );
      });
    }
  });
}

async function init() {
  for (const codeEl of document.querySelectorAll('pre.blueprint-code code')) {
    if (codeEl instanceof HTMLElement) {
      highlightElement(codeEl, undefined, 'js');
    }
  }
  renderWireToken(el.wireTokenRaw.textContent || '');
  renderJson(el.wireClaimsJson, {});
  renderJson(el.wireHttpTrace, {});
  renderJson(el.wireJwkJson, {});
  renderJson(el.wireLedgerJson, {});

  bindEvents();
  updateKeyBadges();

  const caps = await probeWebAuthnCapabilities();
  el.probeSecure.textContent = caps.secureContext ? 'Yes (HTTPS / localhost)' : 'No';
  el.probeSubtle.textContent = caps.subtleAvailable ? 'Available (ECDSA P-256)' : 'Unavailable';
  el.probeWebauthn.textContent = caps.hasPublicKeyCredential ? 'Present' : 'Absent';
  el.probePlatform.textContent =
    caps.platformAuthenticator === true
      ? 'Available'
      : caps.platformAuthenticator === false
        ? 'Not detected'
        : 'Unknown';
  el.probePrf.textContent =
    caps.prfCapability === 'supported'
      ? 'Reported supported'
      : caps.prfCapability === 'unsupported'
        ? 'Reported unsupported'
        : 'Probe on credential prompt';

  try {
    await ensureKeyPairAndRegister(false);
    await refreshLedger();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setOutcomeBanner('deny', `Initialization error: ${message}`);
  }

  window.setInterval(updateTtlBadge, 1000);
}

void init();

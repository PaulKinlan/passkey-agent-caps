import {
  decodeCapabilityToken,
  exportPublicJwk,
  generateSessionKeyPair,
  probeWebAuthnCapabilities,
  runWebAuthnPrfConfirmation,
  signCapabilityToken,
  tamperPayloadOneByte,
} from '/lib/webcrypto-cap.js';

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
};

const el = {
  probeSecure: document.getElementById('probe-secure'),
  probeSubtle: document.getElementById('probe-subtle'),
  probeWebauthn: document.getElementById('probe-webauthn'),
  probePlatform: document.getElementById('probe-platform'),
  probePrf: document.getElementById('probe-prf'),
  badgeSession: document.getElementById('badge-session'),
  badgeKey: document.getElementById('badge-key'),
  badgeReg: document.getElementById('badge-reg'),
  badgePrf: document.getElementById('badge-prf'),
  badgeTtl: document.getElementById('badge-ttl'),
  badgeWireStatus: document.getElementById('badge-wire-status'),
  badgeLedgerCount: document.getElementById('badge-ledger-count'),
  btnPasskeyGate: document.getElementById('btn-passkey-gate'),
  btnRotateKey: document.getElementById('btn-rotate-key'),
  btnTry1: document.getElementById('btn-try-1'),
  btnTry2: document.getElementById('btn-try-2'),
  btnTry3: document.getElementById('btn-try-3'),
  mintForm: document.getElementById('mint-form'),
  scopeCalendar: document.getElementById('scope-calendar'),
  scopeEmail: document.getElementById('scope-email'),
  scopePayments: document.getElementById('scope-payments'),
  inputMaxSpend: document.getElementById('input-max-spend'),
  inputTtl: document.getElementById('input-ttl'),
  btnMint: document.getElementById('btn-mint'),
  btnPresetFull: document.getElementById('btn-preset-full'),
  btnPresetReadonly: document.getElementById('btn-preset-readonly'),
  budgetSummary: document.getElementById('budget-summary'),
  budgetRemaining: document.getElementById('budget-remaining'),
  budgetProgress: document.getElementById('budget-progress'),
  lastOutcome: document.getElementById('last-outcome'),
  btnCallCalendar: document.getElementById('btn-call-calendar'),
  btnCallEmail: document.getElementById('btn-call-email'),
  inputTransferAmount: document.getElementById('input-transfer-amount'),
  btnCallTransfer: document.getElementById('btn-call-transfer'),
  btnAttackTamper: document.getElementById('btn-attack-tamper'),
  btnAttackExpired: document.getElementById('btn-attack-expired'),
  btnAttackOrigin: document.getElementById('btn-attack-origin'),
  btnAttackReplay: document.getElementById('btn-attack-replay'),
  btnAttackRevoke: document.getElementById('btn-attack-revoke'),
  btnAttackNoauth: document.getElementById('btn-attack-noauth'),
  wireTokenRaw: document.getElementById('wire-token-raw'),
  wireClaimsJson: document.getElementById('wire-claims-json'),
  wireHttpTrace: document.getElementById('wire-http-trace'),
  wireJwkJson: document.getElementById('wire-jwk-json'),
  wireLedgerJson: document.getElementById('wire-ledger-json'),
  verificationChecks: document.getElementById('verification-checks'),
  ledgerTbody: document.getElementById('ledger-tbody'),
  btnRefreshLedger: document.getElementById('btn-refresh-ledger'),
  btnResetLedger: document.getElementById('btn-reset-ledger'),
};

function makeTokenSpan(className, text) {
  const span = document.createElement('span');
  span.className = className;
  span.textContent = text;
  return span;
}

/** Build syntax-highlighted JSON DOM nodes safely via createElement and textContent. */
function appendJsonNodes(parent, value, indentLevel) {
  const indent = '  '.repeat(indentLevel);
  const childIndent = '  '.repeat(indentLevel + 1);

  if (value === null) {
    parent.appendChild(makeTokenSpan('tok-null', 'null'));
    return;
  }
  if (typeof value === 'string') {
    parent.appendChild(makeTokenSpan('tok-str', JSON.stringify(value)));
    return;
  }
  if (typeof value === 'number') {
    parent.appendChild(makeTokenSpan('tok-num', String(value)));
    return;
  }
  if (typeof value === 'boolean') {
    parent.appendChild(makeTokenSpan('tok-bool', String(value)));
    return;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      parent.appendChild(makeTokenSpan('tok-punct', '[]'));
      return;
    }
    parent.appendChild(makeTokenSpan('tok-punct', '[\n'));
    value.forEach((item, idx) => {
      parent.appendChild(document.createTextNode(childIndent));
      appendJsonNodes(parent, item, indentLevel + 1);
      if (idx < value.length - 1) {
        parent.appendChild(makeTokenSpan('tok-punct', ','));
      }
      parent.appendChild(document.createTextNode('\n'));
    });
    parent.appendChild(document.createTextNode(indent));
    parent.appendChild(makeTokenSpan('tok-punct', ']'));
    return;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value).filter(([, v]) => v !== undefined);
    if (entries.length === 0) {
      parent.appendChild(makeTokenSpan('tok-punct', '{}'));
      return;
    }
    parent.appendChild(makeTokenSpan('tok-punct', '{\n'));
    entries.forEach(([k, v], idx) => {
      parent.appendChild(document.createTextNode(childIndent));
      parent.appendChild(makeTokenSpan('tok-key', JSON.stringify(k)));
      parent.appendChild(makeTokenSpan('tok-punct', ': '));
      appendJsonNodes(parent, v, indentLevel + 1);
      if (idx < entries.length - 1) {
        parent.appendChild(makeTokenSpan('tok-punct', ','));
      }
      parent.appendChild(document.createTextNode('\n'));
    });
    parent.appendChild(document.createTextNode(indent));
    parent.appendChild(makeTokenSpan('tok-punct', '}'));
  }
}

function renderJson(targetEl, value) {
  const frag = document.createDocumentFragment();
  appendJsonNodes(frag, value, 0);
  targetEl.replaceChildren(frag);
}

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
      ? `PRF evaluated (${state.prfConfirmation.prfOutputFingerprint})`
      : 'User verified (no PRF output)';
    el.badgePrf.textContent = `Passkey: ${prfLabel}`;
    el.badgePrf.className = 'badge badge-ok';
  } else if (state.delegationMode === 'webauthn-prf-bound') {
    el.badgePrf.textContent = 'Passkey PRF: confirmation needed on mint';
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
  const cap = state.activeClaims.maxSpendUsd;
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
  const rem = state.activeClaims.exp - nowSec;
  if (rem > 0) {
    el.badgeTtl.textContent = `TTL: ${rem}s remaining`;
    el.badgeTtl.className = 'badge badge-ok';
  } else {
    el.badgeTtl.textContent = `TTL: expired (${Math.abs(rem)}s ago)`;
    el.badgeTtl.className = 'badge badge-danger';
  }
}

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
    epTd.textContent = ev.endpoint;

    const scopeTd = document.createElement('td');
    scopeTd.className = 'mono';
    scopeTd.textContent = ev.requiredScope;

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
    reasonTd.textContent = ev.reason;

    const remTd = document.createElement('td');
    remTd.className = 'mono';
    remTd.textContent =
      typeof ev.remainingBudgetUsd === 'number' ? `$${ev.remainingBudgetUsd.toFixed(2)}` : '—';

    tr.append(timeTd, epTd, scopeTd, spendTd, decTd, reasonTd, remTd);
    return tr;
  });
  el.ledgerTbody.replaceChildren(...rows);
}

async function ensureKeyPairAndRegister(forceRotate = false) {
  if (!state.keyPair || forceRotate) {
    state.keyPair = await generateSessionKeyPair();
    state.publicKeyJwk = await exportPublicJwk(state.keyPair.publicKey);
    const idBytes = new Uint8Array(4);
    crypto.getRandomValues(idBytes);
    const suffix = Array.from(idBytes, (b) => b.toString(16).padStart(2, '0')).join('');
    state.keyId = `key_${suffix}`;
    state.keyRegistered = false;
    renderJson(el.wireJwkJson, state.publicKeyJwk);
  }

  if (!state.keyRegistered || forceRotate) {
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
        delegationMode: state.delegationMode,
        prfCredentialId: state.prfConfirmation?.credentialId ?? null,
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      throw new Error(data.message || `Key registration failed (${resp.status})`);
    }
    state.keyRegistered = true;
  }

  updateKeyBadges();
}

async function triggerPasskeyPrfFlow() {
  try {
    setOutcomeBanner(
      'neutral',
      'Prompting platform authenticator via WebAuthn Level 3 PRF extension…'
    );
    const prfResult = await runWebAuthnPrfConfirmation({
      rpId: window.location.hostname,
      sessionId: state.sessionId,
      existingCredentialId: state.prfConfirmation?.credentialId ?? null,
    });
    state.prfConfirmation = prfResult;
    state.delegationMode = 'webauthn-prf-bound';
    const prfRadio = document.querySelector('input[name="delegation-mode"][value="webauthn-prf-bound"]');
    if (prfRadio) prfRadio.checked = true;
    state.keyRegistered = false;
    await ensureKeyPairAndRegister(false);
    setOutcomeBanner(
      'ok',
      `Passkey verified (credential ${prfResult.credentialId.slice(0, 14)}…). PRF evaluated: ${prfResult.prfEvaluated}.`
    );
    return true;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setOutcomeBanner(
      'deny',
      `Passkey / PRF step did not complete (${message}). Non-extractable WebCrypto P-256 session mode remains available.`
    );
    updateKeyBadges();
    return false;
  }
}

function getSelectedScopesFromForm() {
  const scopes = [];
  if (el.scopeCalendar.checked) scopes.push('calendar:read');
  if (el.scopeEmail.checked) scopes.push('email:send');
  if (el.scopePayments.checked) scopes.push('payments:transfer');
  return scopes;
}

function applyScopesToForm(scopes) {
  el.scopeCalendar.checked = scopes.includes('calendar:read');
  el.scopeEmail.checked = scopes.includes('email:send');
  el.scopePayments.checked = scopes.includes('payments:transfer');
}

async function mintToken(overrides = {}) {
  if (state.delegationMode === 'webauthn-prf-bound' && !state.prfConfirmation && !overrides.skipPrfPrompt) {
    const ok = await triggerPasskeyPrfFlow();
    if (!ok) return null;
  }

  await ensureKeyPairAndRegister(false);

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
    ...(state.prfConfirmation
      ? {
          prfCredentialId: state.prfConfirmation.credentialId,
          prfSaltHex: state.prfConfirmation.prfSaltHex,
        }
      : {}),
  };

  const tokenString = await signCapabilityToken(claims, state.keyPair.privateKey);

  if (!overrides.ephemeral) {
    state.activeToken = tokenString;
    state.activeClaims = claims;
    state.spentOnActiveToken = 0;
    el.wireTokenRaw.textContent = `Authorization: Cap ${tokenString}`;
    renderJson(el.wireClaimsJson, claims);
    updateBudgetDisplay();
    updateTtlBadge();
    setOutcomeBanner(
      'ok',
      `Minted ${claims.tokenId} [${claims.scopes.join(', ')}] with $${claims.maxSpendUsd.toFixed(2)} cap and ${ttlSeconds}s TTL.`
    );
  }

  return { tokenString, claims };
}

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

  const reqHeaders = {
    'Content-Type': 'application/json',
    'X-Session-Id': state.sessionId,
  };
  if (tokenToSend) {
    reqHeaders.Authorization = `Cap ${tokenToSend}`;
  }
  if (requestNonce) {
    reqHeaders['X-Request-Nonce'] = requestNonce;
  }
  if (state.keyId) {
    reqHeaders['X-Hint-Key-Id'] = state.keyId;
  }

  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: reqHeaders,
    body: JSON.stringify(bodyPayload),
  });
  const data = await resp.json();

  if (requestNonce && !options.isReplayProbe) {
    state.lastRequestNonce = requestNonce;
    state.lastEndpoint = endpoint;
    state.lastBody = bodyPayload;
  }

  const decodedSent = tokenToSend ? decodeCapabilityToken(tokenToSend) : null;
  if (options.tokenOverride) {
    el.wireTokenRaw.textContent = `Authorization: Cap ${options.tokenOverride}`;
    renderJson(el.wireClaimsJson, decodedSent?.claims ?? { error: 'Payload bytes tampered or non-JSON' });
  } else if (options.omitAuth) {
    el.wireTokenRaw.textContent = '(Authorization header omitted)';
    renderJson(el.wireClaimsJson, null);
  }

  const wireTrace = {
    request: {
      method: 'POST',
      path: endpoint,
      headers: {
        ...reqHeaders,
        Authorization: reqHeaders.Authorization
          ? `${reqHeaders.Authorization.slice(0, 44)}…`
          : undefined,
      },
      body: bodyPayload,
    },
    response: {
      status: resp.status,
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
  const data = await resp.json();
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
      `Try 1 complete: POST /api/protected/read-calendar returned HTTP ${res.status} (${res.data.reason}).`
    );
  }
}

async function runTry2() {
  // Step A: Scope escalation on /send-email with read-only token -> 403 insufficient_scope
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

  // Step B: Spend cap overflow on /transfer-funds ($25 > $5 cap) -> 403 spend_cap_exceeded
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
  // Step A: 1-byte payload tamper -> 401 invalid_signature
  const valid = await mintToken({
    scopes: ['calendar:read'],
    maxSpendUsd: 1,
    ttlSeconds: 60,
  });
  if (!valid) return;
  const tamperedToken = tamperPayloadOneByte(valid.tokenString);
  const tamperRes = await callProtectedEndpoint(
    '/api/protected/read-calendar',
    {},
    { tokenOverride: tamperedToken, suppressOutcome: true }
  );

  // Step B: Expired TTL -> 401 token_expired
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
    tamperRes?.status === 401 && expiredRes?.status === 401 ? 'ok' : 'deny',
    `Try 3 complete: 1-byte tampered payload returned ${tamperRes?.status} (${tamperRes?.data.reason}); expired TTL returned ${expiredRes?.status} (${expiredRes?.data.reason}).`
  );
}

function bindEvents() {
  document.querySelectorAll('input[name="delegation-mode"]').forEach((radio) => {
    radio.addEventListener('change', (ev) => {
      state.delegationMode = ev.target.value;
      state.keyRegistered = false;
      updateKeyBadges();
    });
  });

  el.btnPasskeyGate.addEventListener('click', () => {
    void triggerPasskeyPrfFlow();
  });

  el.btnRotateKey.addEventListener('click', async () => {
    state.activeToken = null;
    state.activeClaims = null;
    state.spentOnActiveToken = 0;
    await ensureKeyPairAndRegister(true);
    updateBudgetDisplay();
    updateTtlBadge();
    setOutcomeBanner('ok', `Rotated ECDSA P-256 keypair to ${state.keyId} and registered public JWK.`);
  });

  el.btnTry1.addEventListener('click', () => void runTry1());
  el.btnTry2.addEventListener('click', () => void runTry2());
  el.btnTry3.addEventListener('click', () => void runTry3());

  el.mintForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    void mintToken();
  });

  el.btnPresetFull.addEventListener('click', () => {
    applyScopesToForm(['calendar:read', 'email:send', 'payments:transfer']);
    el.inputMaxSpend.value = '5.00';
    el.inputTtl.value = '120';
    void mintToken();
  });

  el.btnPresetReadonly.addEventListener('click', () => {
    applyScopesToForm(['calendar:read']);
    el.inputMaxSpend.value = '1.00';
    el.inputTtl.value = '60';
    void mintToken();
  });

  el.btnCallCalendar.addEventListener('click', () => {
    void callProtectedEndpoint('/api/protected/read-calendar', {});
  });

  el.btnCallEmail.addEventListener('click', () => {
    void callProtectedEndpoint('/api/protected/send-email', {
      to: 'ops@example.com',
      subject: 'Attenuated capability check',
    });
  });

  el.btnCallTransfer.addEventListener('click', () => {
    const amount = Number(el.inputTransferAmount.value || 0);
    void callProtectedEndpoint('/api/protected/transfer-funds', { amount });
  });

  el.btnAttackTamper.addEventListener('click', async () => {
    if (!state.activeToken) {
      await mintToken({ scopes: ['calendar:read'], maxSpendUsd: 1, ttlSeconds: 60 });
    }
    if (!state.activeToken) return;
    const tampered = tamperPayloadOneByte(state.activeToken);
    await callProtectedEndpoint('/api/protected/read-calendar', {}, { tokenOverride: tampered });
  });

  el.btnAttackExpired.addEventListener('click', async () => {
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

  el.btnAttackOrigin.addEventListener('click', async () => {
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

  el.btnAttackReplay.addEventListener('click', async () => {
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

  el.btnAttackRevoke.addEventListener('click', async () => {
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

  el.btnAttackNoauth.addEventListener('click', () => {
    void callProtectedEndpoint('/api/protected/transfer-funds', { amount: 1 }, { omitAuth: true });
  });

  el.btnRefreshLedger.addEventListener('click', () => void refreshLedger());

  el.btnResetLedger.addEventListener('click', async () => {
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
}

async function init() {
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

// @ts-check
import {
  exportPublicJwk,
  generateSessionKeyPair,
  signCapabilityToken,
  signRequestProof,
} from '/lib/webcrypto-cap.js';

/**
 * @template {HTMLElement} T
 * @param {string} id
 * @param {new () => T} ctor
 * @returns {T}
 */
function requireEl(id, ctor) {
  const found = document.getElementById(id);
  if (!(found instanceof ctor)) {
    throw new Error(`Missing #${id}`);
  }
  return found;
}

const originBadge = requireEl('agent-origin-badge', HTMLElement);
const storageBadge = requireEl('agent-storage-badge', HTMLElement);
const statusEl = requireEl('agent-status', HTMLElement);
const btnAllowed = requireEl('btn-agent-allowed', HTMLButtonElement);
const btnEscalate = requireEl('btn-agent-escalate', HTMLButtonElement);

/**
 * @type {{
 *   agentKeyPair: CryptoKeyPair | null,
 *   agentPublicKeyJwk: JsonWebKey | null,
 *   delegatedToken: string | null,
 *   delegatedClaims: Record<string, any> | null,
 *   targetOrigin: string | null,
 *   sessionId: string | null,
 * }}
 */
const agentState = {
  agentKeyPair: null,
  agentPublicKeyJwk: null,
  delegatedToken: null,
  delegatedClaims: null,
  targetOrigin: null,
  sessionId: null,
};

function probeSandboxIsolation() {
  const opaqueOrigin = window.origin;
  originBadge.textContent = `window.origin: "${opaqueOrigin}"`;
  originBadge.className = opaqueOrigin === 'null' ? 'badge badge-ok' : 'badge badge-danger';

  let storageBlocked = false;
  try {
    void window.sessionStorage.getItem('passkey_agent_caps_session_id');
  } catch {
    storageBlocked = true;
  }

  let parentDomBlocked = false;
  try {
    void window.parent.document.title;
  } catch {
    parentDomBlocked = true;
  }

  storageBadge.textContent =
    storageBlocked && parentDomBlocked
      ? 'sessionStorage + parent DOM: blocked'
      : 'isolation incomplete';
  storageBadge.className =
    storageBlocked && parentDomBlocked ? 'badge badge-ok' : 'badge badge-danger';
}

async function bootAgent() {
  probeSandboxIsolation();
  agentState.agentKeyPair = await generateSessionKeyPair(false);
  agentState.agentPublicKeyJwk = await exportPublicJwk(agentState.agentKeyPair.publicKey);

  statusEl.textContent =
    'Opaque sandbox ready. Posted agent public JWK to Delegator host; awaiting attenuated Cap token (zero root private key access).';

  window.parent.postMessage(
    {
      type: 'AGENT_READY',
      agentPublicKeyJwk: agentState.agentPublicKeyJwk,
      agentOrigin: window.origin,
    },
    '*'
  );
}

window.addEventListener('message', (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'DELEGATE_GRANT' && typeof msg.tokenString === 'string') {
    agentState.delegatedToken = msg.tokenString;
    agentState.delegatedClaims = msg.claims ?? null;
    agentState.targetOrigin = typeof msg.targetOrigin === 'string' ? msg.targetOrigin : null;
    agentState.sessionId = typeof msg.sessionId === 'string' ? msg.sessionId : null;
    btnAllowed.disabled = false;
    btnEscalate.disabled = false;
    const scopes = Array.isArray(msg.claims?.scopes) ? msg.claims.scopes.join(', ') : 'unknown';
    statusEl.textContent = `Received root-signed attenuated token (${msg.claims?.tokenId ?? 'cap'}, scopes: [${scopes}], maxSpend: $${Number(msg.claims?.maxSpendUsd ?? 0).toFixed(2)}). Root private key stays in host.`;
  }

  if (msg.type === 'AGENT_RESULT') {
    statusEl.textContent = `Edge returned HTTP ${msg.status} (${msg.reason}): ${msg.message}`;
  }
});

btnAllowed.addEventListener('click', () => {
  void (async () => {
    if (!agentState.agentKeyPair || !agentState.delegatedToken || !agentState.targetOrigin) return;
    const endpoint = '/api/protected/read-calendar';
    const bodyText = '{}';
    const nonce = `agent_${crypto.randomUUID().slice(0, 12)}`;
    const { proofString } = await signRequestProof(
      {
        htm: 'POST',
        htu: `${agentState.targetOrigin}${endpoint}`,
        bodyText,
        nonce,
        tokenString: agentState.delegatedToken,
      },
      agentState.agentKeyPair.privateKey
    );
    statusEl.textContent = 'Signed X-Cap-Proof with sandbox agent key for /api/protected/read-calendar...';
    window.parent.postMessage(
      {
        type: 'AGENT_DISPATCH',
        action: 'allowed_read',
        endpoint,
        bodyText,
        tokenString: agentState.delegatedToken,
        requestProof: proofString,
        requestNonce: nonce,
      },
      '*'
    );
  })();
});

btnEscalate.addEventListener('click', () => {
  void (async () => {
    if (!agentState.agentKeyPair || !agentState.delegatedClaims || !agentState.targetOrigin) return;
    const nowSec = Math.floor(Date.now() / 1000);
    // Attempt privilege escalation: sandboxed agent signs its own $999 payments:transfer Cap token
    const forgedClaims = {
      ...agentState.delegatedClaims,
      tokenId: `cap_forged_${crypto.randomUUID().slice(0, 8)}`,
      scopes: ['calendar:read', 'payments:transfer'],
      maxSpendUsd: 999,
      iat: nowSec,
      exp: nowSec + 300,
    };
    const forgedToken = await signCapabilityToken(forgedClaims, agentState.agentKeyPair.privateKey);
    const endpoint = '/api/protected/transfer-funds';
    const bodyText = JSON.stringify({ amount: 500 });
    const nonce = `agent_esc_${crypto.randomUUID().slice(0, 10)}`;
    const { proofString } = await signRequestProof(
      {
        htm: 'POST',
        htu: `${agentState.targetOrigin}${endpoint}`,
        bodyText,
        nonce,
        tokenString: forgedToken,
      },
      agentState.agentKeyPair.privateKey
    );
    statusEl.textContent =
      'Attempted forging $999 payments:transfer token using sandbox agent key (lacking Delegator root key)...';
    window.parent.postMessage(
      {
        type: 'AGENT_DISPATCH',
        action: 'forged_escalation',
        endpoint,
        bodyText,
        tokenString: forgedToken,
        requestProof: proofString,
        requestNonce: nonce,
      },
      '*'
    );
  })();
});

void bootAgent();

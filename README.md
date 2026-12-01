# passkey-agent-caps

Interactive prototype demonstrating browser-minted, attenuated capability tokens (`ECDSA P-256` non-extractable WebCrypto keys + optional `WebAuthn Level 3 PRF` hardware confirmation) verified by a Cloudflare Worker and SQLite-backed Durable Object ledger (`DelegationLedger`).

## Motivating Essays & Specifications

- [The Browser Is the Sandbox](https://aifoc.us/the-browser-is-the-sandbox/)
- [Shipping a Prompt](https://aifoc.us/shipping-a-prompt/)
- [Building a Claw in the Browser](https://aifoc.us/building-a-claw-in-the-browser/)
- [W3C WebAuthn Level 3 PRF Extension](https://www.w3.org/TR/webauthn-3/#prf-extension)
- [MDN SubtleCrypto API](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)

## Architecture

- [`src/capability.ts`](src/capability.ts): Pure WebCrypto capability signing and verification module shared by Node 25 unit tests and the Cloudflare Worker runtime. Encodes `<base64urlPayload>.<base64urlSignature>` proofs with ECDSA P-256 (`SHA-256`) and verifies signature, `exp`/`iat` TTL window, `origin`, `scopes`, and `maxSpendUsd`.
- [`src/worker.ts`](src/worker.ts): Cloudflare Worker edge verifier + `DelegationLedger` SQLite Durable Object tracking per-session registered public JWKs, cumulative spend per `tokenId`, consumed `X-Request-Nonce` replay tokens, revocations, and audit events.
- [`public/`](public/): Zero-build ES module frontend probing `window.PublicKeyCredential`, platform authenticators, and WebAuthn PRF support while defaulting to non-extractable WebCrypto P-256 session keys (`extractable: false`).

## Development & Verification

```sh
npm install
npm run types
npm run check
```

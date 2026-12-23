# @tactveil/server

Server SDK for Tactveil and the TVA1 authorization-token verifier: hybrid Ed25519 + ML-DSA-65 signatures, both required, with downgrade rejection.

[![CI](https://github.com/tactveil/tactveil-server/actions/workflows/ci.yml/badge.svg)](https://github.com/tactveil/tactveil-server/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-a7b2ff)](LICENSE)

Part of [Tactveil](https://tactveil.com). Developed in the [tactveil/tactveil](https://github.com/tactveil/tactveil) monorepo (`packages/server`); this repository carries that folder's history.

## Install

Until the npm release, use Node.js 26 and pnpm 11 to build a JavaScript package with declarations from the monorepo.

```bash
git clone https://github.com/tactveil/tactveil.git
cd tactveil
pnpm install --frozen-lockfile
cd packages/server
pnpm pack
```

In your application, run `npm install /path/to/tactveil-server-0.2.0.tgz`. Packing rebuilds the generated `dist` directory from source. The tarball exports JavaScript and TypeScript declarations.

## Usage

```ts
import { TactveilServer } from "@tactveil/server";

const server = new TactveilServer({ secretKey: process.env.TACTVEIL_SECRET_KEY });
const { subject, session } = await server.exchangeCode(code);
await server.verifyAuthorization(authorization, { subject, action: "withdraw", payload }); // both signatures, payload, single use
```

For a Solana approval, use the following call **instead of** consuming the same approval with `verifyAuthorization`. Derive the subject from your authenticated session, and the recipient and authority from the intended transaction. Include the destination in the approved payload.

```ts
const attestation = await server.attestSolana(authorization, {
  subject, action: "withdraw", payload, authority, recipient,
});
```

Local verification checks the subject and action. The attestation endpoint consumes the approval once. Pass the result to `buildAttestationInstructions` from `@tactveil/solana`.

Verification uses OpenSSL through `node:crypto` (ML-DSA needs Node.js 24.7 or later). Tests cross-check every signature against the independent `@noble/post-quantum` implementation.

Docs: [tactveil.com/docs](https://tactveil.com/docs). Verify our live signing keys: [tactveil.com/verify](https://tactveil.com/verify).

## Request failures

A timeout can occur after the service accepted a request. The SDK sends each request once. Check the outcome before repeating a one-time operation. Inspect `code` for `timeout`, `network_error` or `invalid_response`. Use `requestId` to correlate logs. If a response body is interrupted after the headers arrive, the SDK keeps the ID from `X-Request-ID` when available. Transport errors have status `0`.

## Development

```bash
npm install
npm run typecheck
npm test
```

## Security

Report vulnerabilities privately: [Security → Report a vulnerability](https://github.com/tactveil/tactveil/security/advisories/new).

## License

[Apache-2.0](LICENSE)

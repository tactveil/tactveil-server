# @tactveil/server

Server SDK for Tactveil and the TVA1 authorization-token verifier: hybrid Ed25519 + ML-DSA-65 signatures, both required, with downgrade rejection.

[![CI](https://github.com/tactveil/tactveil-server/actions/workflows/ci.yml/badge.svg)](https://github.com/tactveil/tactveil-server/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-a7b2ff)](LICENSE)

Part of [Tactveil](https://tactveil.com). Developed in the [tactveil/tactveil](https://github.com/tactveil/tactveil) monorepo (`packages/server`); this repository carries that folder's history.

## Install

Not on npm yet. Install from GitHub:

```bash
npm install github:tactveil/tactveil-server
```

The package ships TypeScript source; Node.js 24.7+ runs it directly, and bundlers compile it.

## Usage

```ts
import { TactveilServer } from "@tactveil/server";

const server = new TactveilServer({ secretKey: process.env.TACTVEIL_SECRET_KEY });
const { subject, session } = await server.exchangeCode(code);
await server.verifyAuthorization(authorization, { action: "withdraw", payload }); // both signatures, payload, single use
```

Verification uses OpenSSL through `node:crypto` (ML-DSA needs Node.js 24.7 or later). Tests cross-check every signature against the independent `@noble/post-quantum` implementation.

Docs: [tactveil.com/docs](https://tactveil.com/docs). Verify our live signing keys: [tactveil.com/verify](https://tactveil.com/verify).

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

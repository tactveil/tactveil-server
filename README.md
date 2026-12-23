# @tactveil/server

Server SDK for Tactveil and the TVA1 authorization-token verifier: hybrid Ed25519 + ML-DSA-65 signatures, both required, with downgrade rejection.

[Documentation](https://tactveil.com/docs) · [Source](https://github.com/tactveil/tactveil-server) · [CI](https://github.com/tactveil/tactveil-server/actions/workflows/ci.yml) · [npm publisher](https://www.npmjs.com/~tactveil)

## Install

```bash
npm install @tactveil/server
```

## Usage

Use Node.js 24.7 or later. Exchange the code from the [browser SDK](https://github.com/tactveil/tactveil-sdk) on your backend. For later approvals, get the subject from the signed-in session and reconstruct the expected payload from your application records.

```ts
import { TactveilServer } from "@tactveil/server";

const server = new TactveilServer({ secretKey: process.env.TACTVEIL_SECRET_KEY! });
const { subject, session } = await server.exchangeCode(code);
await server.verifyAuthorization(authorization, { subject, action: "withdraw", payload }); // both signatures, payload, single use
```

For a Solana approval, use the following call **instead of** consuming the same approval with `verifyAuthorization`. Derive the subject from your authenticated session, and the recipient and authority from the intended transaction. Include the destination in the approved payload.

```ts
const attestation = await server.attestSolana(authorization, {
  subject, action: "withdraw", payload, authority, recipient,
});
```

Local verification checks the subject and action. The attestation endpoint consumes the approval once. Pass the result to `buildAttestationInstructions` from [@tactveil/solana](https://github.com/tactveil/tactveil-solana).

Verification uses OpenSSL through `node:crypto` (ML-DSA needs Node.js 24.7 or later). Tests cross-check every signature against the independent `@noble/post-quantum` implementation.

[Try the playground](https://tactveil.com/playground) · [Verify signing keys](https://tactveil.com/verify) · [API reference](https://tactveil.com/api/openapi)

## Request failures

A timeout can occur after the service accepted a request. The SDK sends each request once. Check the outcome before repeating a one-time operation. Inspect `code` for `timeout`, `network_error` or `invalid_response`. Use `requestId` to correlate logs. If a response body is interrupted after the headers arrive, the SDK keeps the ID from `X-Request-ID` when available. Transport errors have status `0`.

## Development

From a checkout of this package, use Node.js 26 and run the following commands.

```bash
npm install
npm run typecheck
npm test
npm run build
```

## Security

Use the [private reporting instructions](https://github.com/tactveil/tactveil/blob/main/SECURITY.md).

## License

[Apache-2.0](https://github.com/tactveil/tactveil-server/blob/main/LICENSE)

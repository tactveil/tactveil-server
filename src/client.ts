import { actionDigest, type JsonValue } from "./canonical.ts";
import { verifyToken, TokenError, HYBRID_POLICY, type AuthorizationClaims, type PublicKeyEntry, type SignatureAlg } from "./token.ts";

export interface TactveilServerOptions {
  /** sk_test_... or sk_live_... — never ship this to a browser */
  secretKey: string;
  /** Tactveil API origin, e.g. https://tactveil.com or http://localhost:3000 */
  baseUrl?: string;
  timeoutMs?: number;
  /** Algorithms an authorization must carry. Default: Ed25519 + ML-DSA-65 (hybrid). */
  requiredAlgs?: readonly SignatureAlg[];
}

export class TactveilApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;
  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = "TactveilApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

export interface SessionResult {
  subject: string;
  session: { token: string; expiresAt: string };
  credential: { id: string; alg: number; userVerified: boolean };
  device: { risk: "low" | "elevated"; reason: string; confidence: number } | null;
}

export interface PrivateProofInput {
  challengeId: string;
  action: string;
  payload: JsonValue;
  /** Semaphore proof object produced by @tactveil/sdk privateAuthorize() */
  proof: unknown;
}

export interface PrivateVerifyResult {
  valid: true;
  nullifier: string;
  rootVersion: number;
  scope: string;
}

/** JSON returned by POST /solana/attest. Key, signature and message are hex. */
export interface SolanaAttestation {
  programId: string;
  cluster: "localnet" | "devnet" | "mainnet-beta";
  clusterTag: 0 | 1 | 2;
  actionDigest: string;
  nonce: string;
  expiresAt: number;
  issuerPublicKey: string;
  signature: string;
  message: string;
}

const KEY_CACHE_MS = 5 * 60_000;

export class TactveilServer {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly requiredAlgs: readonly SignatureAlg[];
  private keys: { at: number; entries: PublicKeyEntry[] } | null = null;
  private pendingKeys: Promise<PublicKeyEntry[]> | null = null;
  private projectId: Promise<string> | null = null;

  private readonly secretKey: string;

  constructor(opts: TactveilServerOptions) {
    this.secretKey = opts.secretKey;
    if (!/^sk_(test|live)_[A-Za-z0-9_-]{20,}$/.test(opts.secretKey ?? "")) {
      throw new TypeError("TactveilServer: secretKey must be an sk_test_ or sk_live_ key");
    }
    this.baseUrl = (opts.baseUrl ?? "https://tactveil.com").replace(/\/$/, "");
    this.timeoutMs = opts.timeoutMs ?? 10_000;
    this.requiredAlgs = [...(opts.requiredAlgs ?? HYBRID_POLICY)];
  }

  private async call<T>(method: string, path: string, body?: unknown, auth = true): Promise<T> {
    const signal = AbortSignal.timeout(this.timeoutMs);
    const payload = body === undefined ? undefined : JSON.stringify(body);
    let res: Response;
    let headerRequestId: string | undefined;
    let text: string;
    try {
      res = await fetch(this.baseUrl + path, {
        method,
        headers: {
          "content-type": "application/json",
          ...(auth ? { authorization: `Bearer ${this.secretKey}` } : {}),
        },
        body: payload,
        signal,
      });
      headerRequestId = res.headers.get("x-request-id") ?? undefined;
      text = await res.text();
    } catch (error) {
      const timedOut = signal.aborted || (error instanceof Error && error.name === "TimeoutError");
      const code = timedOut ? "timeout" : "network_error";
      const message = timedOut ? "Tactveil request timed out" : "could not reach Tactveil";
      throw new TactveilApiError(0, code, message, headerRequestId);
    }

    let json: { data?: T; error?: { code?: string; message?: string }; requestId?: string } | null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    const requestId = json?.requestId ?? headerRequestId;
    if (!res.ok || json?.error) {
      const code = json?.error?.code ?? "http_error";
      const message = json?.error?.message ?? `HTTP ${res.status}`;
      throw new TactveilApiError(res.status, code, message, requestId);
    }
    if (json?.data == null) {
      throw new TactveilApiError(res.status, "invalid_response", "missing API response data", requestId);
    }
    return json.data;
  }

  /** Exchange the one-time code returned to the browser by signIn()/signUp() for a session. */
  exchangeCode(code: string): Promise<SessionResult> {
    return this.call("POST", "/api/v1/sessions/exchange", { code });
  }

  /** Returns the subject for a live session, or null if expired/revoked/unknown. */
  async verifySession(sessionToken: string): Promise<{ subject: string; expiresAt: string } | null> {
    try {
      return await this.call("POST", "/api/v1/sessions/verify", { token: sessionToken });
    } catch (e) {
      if (e instanceof TactveilApiError && e.status === 401) return null;
      throw e;
    }
  }

  revokeSession(sessionToken: string): Promise<{ revoked: boolean }> {
    return this.call("POST", "/api/v1/sessions/revoke", { token: sessionToken });
  }

  /**
   * One-time token that lets an existing user add a passkey (new device or account recovery).
   * Issue it only after your own recovery checks; it is as powerful as a sign-in.
   */
  createEnrollmentToken(subject: string): Promise<{ token: string; expiresAt: string }> {
    return this.call("POST", "/api/v1/enrollment-tokens", { subject });
  }

  private async loadKeys(): Promise<PublicKeyEntry[]> {
    const { keys } = await this.call<{ keys: PublicKeyEntry[] }>("GET", "/api/v1/keys", undefined, false);
    if (!Array.isArray(keys)) throw new TactveilApiError(200, "invalid_response", "missing issuer keys");
    this.keys = { at: Date.now(), entries: keys };
    return keys;
  }

  /** Concurrent requests share a fetch, but each caller gets its own copy. */
  async publicKeys(): Promise<PublicKeyEntry[]> {
    const cached = this.keys;
    if (cached && Date.now() - cached.at < KEY_CACHE_MS) {
      return cached.entries.map(key => ({ ...key }));
    }
    this.pendingKeys ??= this.loadKeys().finally(() => { this.pendingKeys = null; });
    return (await this.pendingKeys).map(key => ({ ...key }));
  }

  project(): Promise<string> {
    this.projectId ??= this.call<{ id: string }>("GET", "/api/v1/project")
      .then(({ id }) => {
        if (!id || typeof id !== "string") throw new TactveilApiError(200, "invalid_response", "missing project ID");
        return id;
      })
      .catch(error => {
        this.projectId = null;
        throw error;
      });
    return this.projectId;
  }

  /**
   * Verify an action authorization produced by the browser SDK's authorize().
   * 1. Recomputes the action digest from the payload YOUR backend is about to execute.
   * 2. Verifies every mandated signature offline (hybrid by default).
   * 3. Consumes the authorization id server-side so it can never be used twice.
   */
  async verifyAuthorization(
    token: string,
    expected: {
      action: string;
      payload: JsonValue;
      /** The signed-in user's subject. Checked BEFORE consuming, so nobody can burn another user's approval. */
      subject?: string;
      consume?: boolean;
    },
  ): Promise<AuthorizationClaims> {
    const audience = await this.project();
    const digest = actionDigest(audience, expected.action, expected.payload);
    const opts = { requiredAlgs: this.requiredAlgs, audience, action: expected.action, digest };
    let claims: AuthorizationClaims;
    try {
      claims = verifyToken(token, { ...opts, keys: await this.publicKeys() });
    } catch (e) {
      // After a key rotation the cached key set may not know the new kid yet: refetch once.
      if (!(e instanceof TokenError && e.code === "unknown_key")) throw e;
      this.keys = null;
      claims = verifyToken(token, { ...opts, keys: await this.publicKeys() });
    }
    if (expected.subject !== undefined && claims.sub !== expected.subject) {
      throw new TokenError("wrong_subject", "authorization was approved by a different user");
    }
    if (expected.consume !== false) {
      await this.call("POST", "/api/v1/authorizations/consume", { token, action: expected.action, payload: expected.payload });
    }
    return claims;
  }

  /** Verify the approval locally. Only the attestation endpoint consumes it. */
  async attestSolana(
    token: string,
    expected: { subject: string; action: string; payload: JsonValue; authority: string; recipient: string },
  ): Promise<SolanaAttestation> {
    const { subject, action, payload, authority, recipient } = expected;
    if (!subject) throw new TypeError("a signed-in subject is required");
    await this.verifyAuthorization(token, { subject, action, payload, consume: false });
    return this.call("POST", "/api/v1/solana/attest", { token, action, payload, authority, recipient });
  }

  /** Revoke a user's private credentials (all, or one commitment). Publishes a revocation root. */
  revokePrivate(subject: string, commitment?: string): Promise<{ revoked: number; version?: number }> {
    return this.call("POST", "/api/v1/private/revoke", { subject, commitment });
  }

  /** Verify a private (zero-knowledge) authorization and burn its scoped nullifier. */
  verifyPrivateProof(input: PrivateProofInput, expected: { scope?: string } = {}): Promise<PrivateVerifyResult> {
    // scope: the named scope YOUR backend expects (e.g. "proposal-42"); omit for single-use proofs.
    // Never take it from the request: a browser could otherwise pick a fresh scope per vote.
    return this.call("POST", "/api/v1/private/verify", { ...input, expectedScope: expected.scope });
  }
}

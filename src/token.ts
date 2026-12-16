import { createPublicKey, verify as nodeVerify, type KeyObject } from "node:crypto";

/**
 * Tactveil authorization token, format "TVA1" (documented in docs/protocol/authorization-token.md).
 *
 *   token = b64url(header) "." b64url(claims) ("." b64url(signature_i))+
 *   signed message = "tactveil/authz/v1\n" || b64url(header) "." b64url(claims)
 *
 * header.algs lists the signatures in order. Every listed signature must verify, and the
 * verifier's policy decides which algorithms are mandatory. A token that omits a mandatory
 * algorithm is rejected (downgrade protection) even if the remaining signatures are valid.
 */
export const SIGNED_PREFIX = "tactveil/authz/v1\n";
export const TOKEN_TYPE = "tv-authz";

export type SignatureAlg = "Ed25519" | "ML-DSA-65";
export const SUPPORTED_ALGS: readonly SignatureAlg[] = ["Ed25519", "ML-DSA-65"];
export const HYBRID_POLICY: readonly SignatureAlg[] = ["Ed25519", "ML-DSA-65"];

export interface TokenHeader {
  v: 1;
  typ: typeof TOKEN_TYPE;
  kid: string;
  algs: SignatureAlg[];
}

export interface AuthorizationClaims {
  iss: string;
  /** project id the authorization is scoped to */
  aud: string;
  /** application-scoped subject */
  sub: string;
  act: string;
  /** hex SHA-256 action digest, see actionDigest() */
  dig: string;
  /** unique id; consumed once via the consume API */
  jti: string;
  iat: number;
  exp: number;
  /** policy version the authorization was issued under */
  pv: number;
  /** WebAuthn user verification flag observed in the assertion */
  uv: boolean;
  /** COSE algorithm of the passkey that approved it, e.g. -7 (ES256), -8 (EdDSA), -48 (ML-DSA-44) */
  cred_alg: number;
}

export interface PublicKeyEntry {
  kid: string;
  alg: SignatureAlg;
  /** base64url DER SubjectPublicKeyInfo */
  spki: string;
  status: "active" | "retired" | "revoked";
}

export class TokenError extends Error {
  readonly code: TokenErrorCode;
  constructor(code: TokenErrorCode, message: string) {
    super(message);
    this.name = "TokenError";
    this.code = code;
  }
}

export type TokenErrorCode =
      | "malformed"
      | "unsupported_version"
      | "unknown_key"
      | "downgrade"
      | "bad_signature"
      | "expired"
      | "not_yet_valid"
      | "wrong_audience"
      | "wrong_action"
      | "wrong_digest"
      | "wrong_subject";

export const b64url = {
  encode: (buf: Uint8Array | string): string => Buffer.from(buf).toString("base64url"),
  decode: (s: string): Buffer => {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new TokenError("malformed", "invalid base64url");
    return Buffer.from(s, "base64url");
  },
};

export type Signer = (alg: SignatureAlg, message: Buffer) => Promise<Buffer> | Buffer;

export async function signToken(
  claims: AuthorizationClaims,
  kid: string,
  algs: SignatureAlg[],
  signer: Signer,
): Promise<string> {
  const header: TokenHeader = { v: 1, typ: TOKEN_TYPE, kid, algs };
  const signingInput = `${b64url.encode(JSON.stringify(header))}.${b64url.encode(JSON.stringify(claims))}`;
  const message = Buffer.from(SIGNED_PREFIX + signingInput);
  const sigs: string[] = [];
  for (const alg of algs) sigs.push(b64url.encode(await signer(alg, message)));
  return [signingInput, ...sigs].join(".");
}

export interface ParsedToken {
  header: TokenHeader;
  claims: AuthorizationClaims;
  message: Buffer;
  signatures: Buffer[];
}

export function parseToken(token: string): ParsedToken {
  if (typeof token !== "string" || token.length > 16_384) throw new TokenError("malformed", "token too large");
  const parts = token.split(".");
  if (parts.length < 3) throw new TokenError("malformed", "expected header.claims.signature");
  let header: TokenHeader;
  let claims: AuthorizationClaims;
  try {
    header = JSON.parse(b64url.decode(parts[0]).toString("utf8"));
    claims = JSON.parse(b64url.decode(parts[1]).toString("utf8"));
  } catch {
    throw new TokenError("malformed", "header or claims are not valid JSON");
  }
  if (header?.v !== 1 || header.typ !== TOKEN_TYPE) throw new TokenError("unsupported_version", "not a TVA1 token");
  if (!Array.isArray(header.algs) || header.algs.length !== parts.length - 2) {
    throw new TokenError("malformed", "signature count does not match header.algs");
  }
  if (new Set(header.algs).size !== header.algs.length) throw new TokenError("malformed", "duplicate algorithm");
  for (const a of header.algs) {
    if (!SUPPORTED_ALGS.includes(a)) throw new TokenError("malformed", `unsupported algorithm ${String(a)}`);
  }
  return {
    header,
    claims,
    message: Buffer.from(SIGNED_PREFIX + `${parts[0]}.${parts[1]}`),
    signatures: parts.slice(2).map((p) => b64url.decode(p)),
  };
}

const keyCache = new Map<string, KeyObject>();
function toKeyObject(spki: string): KeyObject {
  let k = keyCache.get(spki);
  if (!k) {
    k = createPublicKey({ key: Buffer.from(spki, "base64url"), format: "der", type: "spki" });
    keyCache.set(spki, k);
  }
  return k;
}

const NODE_KEY_TYPE: Record<SignatureAlg, string> = { Ed25519: "ed25519", "ML-DSA-65": "ml-dsa-65" };

export interface VerifyTokenOptions {
  keys: PublicKeyEntry[];
  /** algorithms that must all be present and valid. Defaults to the hybrid policy. */
  requiredAlgs?: readonly SignatureAlg[];
  audience: string;
  action?: string;
  digest?: string;
  now?: number;
  clockSkewSeconds?: number;
}

/** Verifies signatures and claims. Does NOT check single-use: call the consume API for that. */
export function verifyToken(token: string, opts: VerifyTokenOptions): AuthorizationClaims {
  const parsed = parseToken(token);
  const required = opts.requiredAlgs ?? HYBRID_POLICY;
  for (const alg of required) {
    if (!parsed.header.algs.includes(alg)) {
      throw new TokenError("downgrade", `policy requires ${alg} but token does not carry it`);
    }
  }
  parsed.header.algs.forEach((alg, i) => {
    const entry = opts.keys.find((k) => k.kid === parsed.header.kid && k.alg === alg);
    if (!entry || entry.status === "revoked") throw new TokenError("unknown_key", `no usable ${alg} key ${parsed.header.kid}`);
    const key = toKeyObject(entry.spki);
    if (key.asymmetricKeyType !== NODE_KEY_TYPE[alg]) throw new TokenError("unknown_key", "key type mismatch");
    if (!nodeVerify(null, parsed.message, key, parsed.signatures[i])) {
      throw new TokenError("bad_signature", `${alg} signature invalid`);
    }
  });
  const c = parsed.claims;
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 30;
  if (typeof c.exp !== "number" || now > c.exp + skew) throw new TokenError("expired", "authorization expired");
  if (typeof c.iat !== "number" || c.iat > now + skew) throw new TokenError("not_yet_valid", "issued in the future");
  if (c.aud !== opts.audience) throw new TokenError("wrong_audience", "authorization was issued for another project");
  if (opts.action !== undefined && c.act !== opts.action) throw new TokenError("wrong_action", "action mismatch");
  if (opts.digest !== undefined && c.dig !== opts.digest) throw new TokenError("wrong_digest", "payload does not match the approved action");
  return c;
}

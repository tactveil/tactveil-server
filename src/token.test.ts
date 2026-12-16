import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { actionDigest, canonicalJson } from "./canonical.ts";
import { signToken, verifyToken, parseToken, b64url, type AuthorizationClaims, type PublicKeyEntry } from "./token.ts";

const ed = generateKeyPairSync("ed25519");
const pq = generateKeyPairSync("ml-dsa-65");
const spki = (k: typeof ed.publicKey) => k.export({ format: "der", type: "spki" }).toString("base64url");
const keys: PublicKeyEntry[] = [
  { kid: "k1", alg: "Ed25519", spki: spki(ed.publicKey), status: "active" },
  { kid: "k1", alg: "ML-DSA-65", spki: spki(pq.publicKey), status: "active" },
];
const signer = (alg: string, m: Buffer) => sign(null, m, alg === "Ed25519" ? ed.privateKey : pq.privateKey);

const payload = { amountMinor: "250000000", asset: "USDC", destination: "9xQe...abc" };
const now = Math.floor(Date.now() / 1000);
const claims = (over: Partial<AuthorizationClaims> = {}): AuthorizationClaims => ({
  iss: "https://tactveil.test", aud: "prj_a", sub: "usr_1", act: "withdraw",
  dig: actionDigest("prj_a", "withdraw", payload), jti: "az_1", iat: now, exp: now + 120,
  pv: 1, uv: true, cred_alg: -7, ...over,
});
const verifyOpts = { keys, audience: "prj_a", action: "withdraw", digest: actionDigest("prj_a", "withdraw", payload) };

describe("canonical encoding", () => {
  it("is independent of key order", () => {
    expect(canonicalJson({ b: 1, a: [true, null, "x"] })).toBe(canonicalJson({ a: [true, null, "x"], b: 1 }));
  });
  it("rejects floats so digests stay language independent", () => {
    expect(() => canonicalJson({ amount: 2.5 })).toThrow(/safe integers/);
  });
  it("digest changes when any payload field changes", () => {
    expect(actionDigest("prj_a", "withdraw", payload)).not.toBe(actionDigest("prj_a", "withdraw", { ...payload, destination: "attacker" }));
    expect(actionDigest("prj_a", "withdraw", payload)).not.toBe(actionDigest("prj_b", "withdraw", payload));
  });
});

describe("TVA1 hybrid authorization token", () => {
  it("verifies a valid hybrid token", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    expect(verifyToken(t, verifyOpts).sub).toBe("usr_1");
  });

  it("rejects a modified action payload", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    expect(() => verifyToken(t, { ...verifyOpts, digest: actionDigest("prj_a", "withdraw", { ...payload, amountMinor: "999" }) })).toThrow(/does not match/);
  });

  it("rejects tampered claims", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    const [h, , ...sigs] = t.split(".");
    const forged = [h, b64url.encode(JSON.stringify(claims({ sub: "usr_admin" }))), ...sigs].join(".");
    expect(() => verifyToken(forged, verifyOpts)).toThrow(/signature invalid/);
  });

  it("rejects a downgrade that strips the ML-DSA signature", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519"], signer);
    expect(() => verifyToken(t, verifyOpts)).toThrow(/policy requires ML-DSA-65/);
  });

  it("rejects when only one of two mandated signatures is valid", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    const parts = t.split(".");
    const bad = Buffer.from(parts[3], "base64url"); bad[10] ^= 1;
    parts[3] = bad.toString("base64url");
    expect(() => verifyToken(parts.join("."), verifyOpts)).toThrow(/ML-DSA-65 signature invalid/);
  });

  it("rejects cross-tenant use, expiry and wrong action", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    expect(() => verifyToken(t, { ...verifyOpts, audience: "prj_b" })).toThrow(/another project/);
    expect(() => verifyToken(t, { ...verifyOpts, action: "transfer" })).toThrow(/action mismatch/);
    expect(() => verifyToken(t, { ...verifyOpts, now: now + 3600 })).toThrow(/expired/);
  });

  it("rejects revoked keys", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    expect(() => verifyToken(t, { ...verifyOpts, keys: keys.map((k) => ({ ...k, status: "revoked" as const })) })).toThrow(/no usable/);
  });

  it("rejects mismatched signature count", async () => {
    const t = await signToken(claims(), "k1", ["Ed25519", "ML-DSA-65"], signer);
    expect(() => parseToken(t.split(".").slice(0, 3).join("."))).toThrow(/signature count/);
  });
});

describe("ML-DSA-65 cross-implementation (OpenSSL via node:crypto vs @noble/post-quantum)", () => {
  // Two independent implementations must agree; neither is the oracle for the other.
  const raw = (k: typeof pq.publicKey) => k.export({ format: "jwk" }) as { pub: string; priv?: string };

  it("noble verifies an OpenSSL signature, and rejects it after one-bit message change", () => {
    const msg = Buffer.from("tactveil cross-check");
    const sig = sign(null, msg, pq.privateKey);
    const pub = Buffer.from(raw(pq.publicKey).pub, "base64url");
    expect(pub.length).toBe(1952);
    expect(sig.length).toBe(3309);
    expect(ml_dsa65.verify(sig, msg, pub)).toBe(true);
    const tampered = Buffer.from(msg); tampered[0] ^= 1;
    expect(ml_dsa65.verify(sig, tampered, pub)).toBe(false);
  });

  it("OpenSSL verifies a noble signature", async () => {
    const { verify, createPublicKey } = await import("node:crypto");
    const kp = ml_dsa65.keygen();
    const msg = Buffer.from("noble -> openssl");
    const sig = ml_dsa65.sign(msg, kp.secretKey);
    const jwk = { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(kp.publicKey).toString("base64url") };
    const key = createPublicKey({ key: jwk as never, format: "jwk" });
    expect(verify(null, msg, key, Buffer.from(sig))).toBe(true);
  });
});

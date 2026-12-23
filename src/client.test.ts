import { afterEach, expect, it, vi } from "vitest";
import { TactveilServer } from "./client.ts";

afterEach(() => { vi.unstubAllGlobals(); });

it.each([
  [undefined, "https://tactveil.com"],
  ["https://custom.example/", "https://custom.example"],
])("sends session exchanges to the expected origin for baseUrl %s", async (baseUrl, origin) => {
  const request = vi.fn(async () => Response.json({ data: {} }));
  vi.stubGlobal("fetch", request);
  const client = new TactveilServer({ baseUrl, secretKey: "sk_test_" + "x".repeat(24) });
  await client.exchangeCode("code");
  expect(request).toHaveBeenCalledWith(origin + "/api/v1/sessions/exchange", expect.anything());
});

it("rejects empty success envelopes with the request ID", async () => {
  vi.stubGlobal("fetch", async () => Response.json({ requestId: "req_1" }));
  const client = new TactveilServer({ secretKey: "sk_test_" + "x".repeat(24) });
  await expect(client.exchangeCode("code")).rejects.toMatchObject({ code: "invalid_response", requestId: "req_1" });
});

it("requires a session subject before requesting an attestation", async () => {
  const request = vi.fn();
  vi.stubGlobal("fetch", request);
  const client = new TactveilServer({ secretKey: "sk_test_" + "x".repeat(24) });
  await expect(client.attestSolana("token", { subject: "", action: "pay", payload: {}, authority: "", recipient: "" })).rejects.toThrow(/subject/);
  expect(request).not.toHaveBeenCalled();
});

it("shares concurrent key requests without exposing mutable cache entries", async () => {
  const keys = [{ kid: "one", alg: "Ed25519", status: "active", spki: "example" }];
  const request = vi.fn(async () => Response.json({ data: { keys } }));
  vi.stubGlobal("fetch", request);
  const client = new TactveilServer({ secretKey: "sk_test_" + "x".repeat(24) });
  const [first, second] = await Promise.all([client.publicKeys(), client.publicKeys()]);
  first[0].status = "revoked";
  expect(second).toEqual(keys);
  second.pop();
  expect(await client.publicKeys()).toEqual(keys);
  expect(request).toHaveBeenCalledTimes(1);
});

it("retries failed metadata requests and keeps the original project credentials", async () => {
  const request = vi.fn()
    .mockResolvedValueOnce(Response.json({ data: {} }))
    .mockResolvedValueOnce(Response.json({ data: { id: "prj_1" } }))
    .mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValueOnce(Response.json({ data: { keys: [] } }));
  vi.stubGlobal("fetch", request);
  const secretKey = "sk_test_" + "x".repeat(24);
  const options = { secretKey };
  const client = new TactveilServer(options);
  options.secretKey = "changed";
  await expect(client.project()).rejects.toMatchObject({ code: "invalid_response" });
  expect(await Promise.all([client.project(), client.project()])).toEqual(["prj_1", "prj_1"]);
  expect(request.mock.calls[1][1].headers.authorization).toBe("Bearer " + secretKey);
  await expect(client.publicKeys()).rejects.toMatchObject({ code: "network_error", status: 0 });
  expect(await client.publicKeys()).toEqual([]);
  expect(request).toHaveBeenCalledTimes(4);
});

it("refreshes the key cache after five minutes", async () => {
  vi.useFakeTimers();
  try {
    const request = vi.fn(async () => Response.json({ data: { keys: [] } }));
    vi.stubGlobal("fetch", request);
    const client = new TactveilServer({ secretKey: "sk_test_" + "x".repeat(24) });
    await client.publicKeys();
    vi.advanceTimersByTime(300_000);
    await client.publicKeys();
    expect(request).toHaveBeenCalledTimes(2);
  } finally {
    vi.useRealTimers();
  }
});

it.each([
  [200, "invalid_response"],
  [503, "http_error"],
] as const)("preserves the request ID for non-JSON HTTP %i responses", async (status, code) => {
  vi.stubGlobal("fetch", async () => new Response("<html>unexpected</html>", {
    status, headers: { "x-request-id": "req_edge" },
  }));
  await expect(new TactveilServer({ secretKey: "sk_test_" + "x".repeat(24) }).exchangeCode("once")).rejects.toMatchObject({ code, status, requestId: "req_edge" });
});

it.each([
  ["TimeoutError", "timeout"],
  ["TypeError", "network_error"],
])("retains the request ID after a body read fails with %s without retrying", async (name, code) => {
  const request = vi.fn(async () => {
    const response = new Response(null, { headers: { "x-request-id": "req_interrupted" } });
    vi.spyOn(response, "text").mockRejectedValue(new DOMException("interrupted", name));
    return response;
  });
  vi.stubGlobal("fetch", request);
  await expect(new TactveilServer({ secretKey: "sk_test_" + "x".repeat(24) }).exchangeCode("once")).rejects.toMatchObject({ code, requestId: "req_interrupted" });
  expect(request).toHaveBeenCalledTimes(1);
});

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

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

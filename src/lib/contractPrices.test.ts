import { describe, expect, test } from "bun:test";
import { createContractPriceSource } from "./contractPrices";

const address = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const unpriced = "0x1111111111111111111111111111111111111111";
const eth = `0x1:${address}`;
const base = `0x2105:${address}`;

function quotes(prices: Record<string, string>, changes?: Record<string, string>) {
  return Response.json({
    data: { attributes: { token_prices: prices, h24_price_change_percentage: changes } },
  });
}

describe("custom token prices", () => {
  test("prices the same contract separately on each chain and omits missing quotes", async () => {
    const calls: string[] = [];
    const source = createContractPriceSource(async (url) => {
      const path = new URL(url).pathname;
      calls.push(path);
      if (path.includes("/eth/")) return quotes({ [address]: "1.04" }, { [address]: "-0.8" });
      if (path.includes("/base/")) return quotes({ [address]: "0.00001234" });
      throw new Error(`Unexpected request ${path}`);
    });

    expect(await source.read([eth, base, `0x1:${unpriced}`])).toEqual({
      status: "ok",
      prices: {
        [eth]: { usd: 1.04, change24h: -0.8 },
        [base]: { usd: 0.00001234, change24h: null },
      },
    });
    expect(calls.sort()).toEqual([
      `/api/v2/simple/networks/base/token_price/${address}`,
      `/api/v2/simple/networks/eth/token_price/${address},${unpriced}`,
    ]);
  });

  test("discovers a configured chain by EVM ID and shares an in-flight quote", async () => {
    const custom = `0xe814:${address}`;
    let quoteCalls = 0;
    const source = createContractPriceSource(async (url) => {
      const { hostname, pathname, searchParams } = new URL(url);
      if (hostname === "api.coingecko.com") {
        return Response.json([{ id: "linea-sepolia-fixture", chain_identifier: 59412 }]);
      }
      if (pathname === "/api/v2/networks") {
        if (searchParams.get("page") === "1") {
          return Response.json({ data: [], links: { next: "page=2" } });
        }
        return Response.json({
          data: [{ id: "fixture", attributes: { coingecko_asset_platform_id: "linea-sepolia-fixture" } }],
          links: { next: null },
        });
      }
      expect(pathname).toBe(`/api/v2/simple/networks/fixture/token_price/${address}`);
      quoteCalls++;
      return quotes({ [address]: "2.5" }, { [address]: "0" });
    });

    const expected = { status: "ok" as const, prices: { [custom]: { usd: 2.5, change24h: 0 } } };
    expect(await Promise.all([source.read([custom]), source.read([custom])])).toEqual([
      expected,
      expected,
    ]);
    expect(await source.read([custom])).toEqual(expected);
    expect(quoteCalls).toBe(1);
  });

  test("keeps a cached quote on failure and clears it when the source confirms it is gone", async () => {
    let ethPrice: string | undefined = "0.75";
    let ethUnavailable = false;
    const source = createContractPriceSource(async (url) => {
      if (url.includes("/base/")) return quotes({ [address]: "2.4" });
      if (ethUnavailable) return new Response(null, { status: 429 });
      return quotes(ethPrice === undefined ? {} : { [address]: ethPrice });
    });

    await source.read([eth]);
    ethUnavailable = true;
    expect(await source.read([eth, base], true)).toEqual({
      status: "error",
      message: "GeckoTerminal HTTP 429",
      prices: { [eth]: { usd: 0.75, change24h: null }, [base]: { usd: 2.4, change24h: null } },
    });
    ethUnavailable = false;
    ethPrice = undefined;
    expect(await source.read([eth], true)).toEqual({ status: "ok", prices: {} });
  });
});

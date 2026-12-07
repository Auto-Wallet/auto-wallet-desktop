import { useCallback, useEffect, useRef, useState } from "react";
import type { Price, TokenPriceState } from "./prices";

const GECKO_TERMINAL = "https://api.geckoterminal.com/api/v2";
const ASSET_PLATFORMS = "https://api.coingecko.com/api/v3/asset_platforms";
const QUOTE_TTL_MS = 30 * 60_000;
const NETWORK_TTL_MS = 24 * 60 * 60_000;
const BATCH_SIZE = 30;

// Built-in chains can quote without a network directory request.
const BUILTIN_NETWORKS: Readonly<Record<string, string>> = {
  "0x1": "eth",
  "0x2105": "base",
  "0xa": "optimism",
  "0xa4b1": "arbitrum",
  "0x89": "polygon_pos",
  "0x38": "bsc",
  "0xa86a": "avax",
  "0xe708": "linea",
  "0x144": "zksync",
  "0x44d": "polygon-zkevm",
  "0x92": "sonic",
  "0xc4": "x-layer",
  "0x1e0": "world-chain",
  "0x250": "astr",
  "0x378": "wan",
  "0x440": "metis",
  "0xa4ec": "celo",
};

type AssetPlatform = { id: string; chain_identifier: number | null };
type NetworkPage = {
  data: { id: string; attributes: { coingecko_asset_platform_id: string | null } }[];
  links: { next: string | null };
};
type QuoteAttributes = {
  token_prices: Record<string, string | null>;
  h24_price_change_percentage?: Record<string, string | null>;
};
type QuoteResponse = { data: { attributes: QuoteAttributes } };

function decimal(value: string | null | undefined): number | null {
  if (typeof value !== "string" || value.trim() === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

export function createContractPriceSource(
  fetcher: (url: string, init?: RequestInit) => Promise<Response> = fetch,
) {
  const cache = new Map<string, { price: Price | null; expires: number }>();
  const pending = new Map<string, Promise<void>>();
  let networkDirectory: { networks: Map<string, string>; expires: number } | undefined;
  let directoryRequest: Promise<Map<string, string>> | undefined;

  async function json<T>(url: string): Promise<T> {
    const response = await fetcher(url, { signal: AbortSignal.timeout(10_000) });
    const source = url === ASSET_PLATFORMS ? "CoinGecko" : "GeckoTerminal";
    if (!response.ok) throw new Error(`${source} HTTP ${response.status}`);
    return response.json() as Promise<T>;
  }

  async function loadNetworkDirectory(): Promise<Map<string, string>> {
    const platformIds = new Map<string, string>();
    for (const platform of await json<AssetPlatform[]>(ASSET_PLATFORMS)) {
      const id = platform.chain_identifier;
      if (id !== null && Number.isSafeInteger(id) && id > 0) {
        platformIds.set(platform.id, `0x${id.toString(16)}`);
      }
    }

    const networks = new Map<string, string>();
    let page = 1;
    for (;;) {
      const result = await json<NetworkPage>(`${GECKO_TERMINAL}/networks?page=${page}`);
      for (const { id, attributes } of result.data) {
        const platform = attributes.coingecko_asset_platform_id;
        if (platform === null) continue;
        const chainId = platformIds.get(platform);
        if (chainId !== undefined) networks.set(chainId, id);
      }
      if (!result.links.next) return networks;
      page++;
    }
  }

  async function getNetwork(chainId: string): Promise<string | undefined> {
    const builtin = BUILTIN_NETWORKS[chainId];
    if (builtin) return builtin;
    if (networkDirectory && networkDirectory.expires > Date.now()) {
      return networkDirectory.networks.get(chainId);
    }
    directoryRequest ??= loadNetworkDirectory()
      .then((networks) => {
        networkDirectory = { networks, expires: Date.now() + NETWORK_TTL_MS };
        return networks;
      })
      .finally(() => { directoryRequest = undefined; });
    return (await directoryRequest).get(chainId);
  }

  async function readBatch(chainId: string, keys: string[]): Promise<void> {
    const network = await getNetwork(chainId);
    const addresses = keys.map((key) => key.slice(chainId.length + 1));
    const attributes: QuoteAttributes = network === undefined ? { token_prices: {} } : (await json<QuoteResponse>(
      `${GECKO_TERMINAL}/simple/networks/${encodeURIComponent(network)}/token_price/` +
      `${addresses.join(",")}?include_24hr_price_change=true`,
    )).data.attributes;

    const expires = Date.now() + QUOTE_TTL_MS;
    for (const [index, key] of keys.entries()) {
      const address = addresses[index];
      const usd = decimal(attributes.token_prices[address]);
      const price = usd !== null && usd > 0
        ? { usd, change24h: decimal(attributes.h24_price_change_percentage?.[address]) }
        : null;
      cache.set(key, { price, expires });
    }
  }

  function cachedPrices(keys: readonly string[]): Record<string, Price> {
    const prices: Record<string, Price> = {};
    for (const key of keys) {
      const entry = cache.get(key);
      if (entry?.price) prices[key] = entry.price;
    }
    return prices;
  }

  async function read(keys: readonly string[], refresh = false): Promise<TokenPriceState> {
    const byChain = new Map<string, string[]>();
    const requests = new Set<Promise<void>>();
    for (const key of new Set(keys)) {
      if (!/^0x[0-9a-f]+:0x[0-9a-f]{40}$/.test(key)) {
        throw new Error(`Invalid token price key ${key}`);
      }
      const request = pending.get(key);
      const cached = cache.get(key);
      if (request) {
        requests.add(request);
      } else if (refresh || !cached || cached.expires <= Date.now()) {
        const [chainId] = key.split(":");
        const group = byChain.get(chainId);
        if (group) group.push(key);
        else byChain.set(chainId, [key]);
      }
    }

    for (const [chainId, group] of byChain) {
      for (let index = 0; index < group.length; index += BATCH_SIZE) {
        const batch = group.slice(index, index + BATCH_SIZE);
        const request = readBatch(chainId, batch).finally(() => {
          for (const key of batch) pending.delete(key);
        });
        for (const key of batch) pending.set(key, request);
        requests.add(request);
      }
    }

    const results = await Promise.allSettled(requests);
    const prices = cachedPrices(keys);
    const failure = results.find((result) => result.status === "rejected");
    if (failure?.status === "rejected") {
      const error: unknown = failure.reason;
      return { status: "error", prices, message: error instanceof Error ? error.message : String(error) };
    }
    return { status: "ok", prices };
  }

  return { cachedPrices, read };
}

const source = createContractPriceSource();
const emptyState: TokenPriceState = { status: "ok", prices: {} };

export function useContractTokenPrices(keys: readonly string[]) {
  const key = [...new Set(keys)].sort().join(",");
  const [result, setResult] = useState<{ key: string; state: TokenPriceState }>();
  const [refreshCount, setRefreshCount] = useState(0);
  const appliedRefresh = useRef(0);
  const refresh = useCallback(() => setRefreshCount((count) => count + 1), []);

  useEffect(() => {
    if (!key) return;
    let cancelled = false;
    const entries = key.split(",");
    const force = appliedRefresh.current !== refreshCount;
    appliedRefresh.current = refreshCount;
    setResult({ key, state: { status: "loading", prices: source.cachedPrices(entries) } });
    source.read(entries, force).then((state) => {
      if (!cancelled) setResult({ key, state });
    }, (error: unknown) => {
      if (!cancelled) setResult({ key, state: {
        status: "error",
        prices: source.cachedPrices(entries),
        message: error instanceof Error ? error.message : String(error),
      } });
    });
    return () => { cancelled = true; };
  }, [key, refreshCount]);

  const state: TokenPriceState = !key ? emptyState : result?.key === key
    ? result.state
    : { status: "loading", prices: source.cachedPrices(key.split(",")) };
  return { state, refresh };
}

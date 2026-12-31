// dApps store — the app cards behind VISION feature ② (add DeFi apps, each a
// card with logo + name, search + pin). Tiny external store + localStorage, no
// state library. Favicons load via an <img> src (no CORS needed for images);
// names auto-derive from the host and are user-editable.

import { useSyncExternalStore } from "react";

export type Dapp = {
  id: string;
  url: string;
  name: string;
  pinned: boolean;
  iconRefreshAt?: number;
};

const SEED: Dapp[] = [
  { id: "uniswap", url: "https://app.uniswap.org", name: "Uniswap", pinned: true },
  { id: "aave", url: "https://app.aave.com", name: "Aave", pinned: false },
  { id: "lido", url: "https://stake.lido.fi", name: "Lido", pinned: false },
  { id: "curve", url: "https://curve.fi", name: "Curve", pinned: false },
  { id: "1inch", url: "https://app.1inch.io", name: "1inch", pinned: false },
  { id: "opensea", url: "https://opensea.io", name: "OpenSea", pinned: false },
  { id: "xflows", url: "https://xflows.wanchain.org", name: "XFlows", pinned: false },
  { id: "wanchain-bridge", url: "https://bridge.wanchain.org", name: "Wanchain Bridge", pinned: false },
  { id: "relay", url: "https://relay.link", name: "Relay", pinned: false },
  { id: "pendle", url: "https://app.pendle.finance", name: "Pendle", pinned: false },
  { id: "benqi", url: "https://app.benqi.fi", name: "Benqi", pinned: false },
  { id: "bitpont", url: "https://www.bitpont.com/", name: "Bitpont", pinned: false },
];

const ADDED_BUILTIN_HOSTS = new Set([
  "xflows.wanchain.org",
  "bridge.wanchain.org",
  "relay.link",
  "app.pendle.finance",
  "app.benqi.fi",
]);

const KEY = "autodesktop.dapps";

function load(): Dapp[] {
  const raw = localStorage.getItem(KEY);
  if (!raw) return SEED;
  const saved = JSON.parse(raw) as Dapp[];
  return mergeAddedBuiltins(saved);
}

// Loaded on first use, not at import: the icon helpers below are pure, and
// modules that only want those (lib/ui) must not drag localStorage in with them.
let state: Dapp[] | null = null;
const listeners = new Set<() => void>();

function dapps(): Dapp[] {
  if (state === null) state = load();
  return state;
}

function commit(next: Dapp[]) {
  state = next;
  localStorage.setItem(KEY, JSON.stringify(next));
  for (const l of listeners) l();
}

function mergeAddedBuiltins(saved: Dapp[]): Dapp[] {
  const hosts = new Set(saved.map((d) => hostOf(d.url)));
  const missing = SEED.filter((d) => ADDED_BUILTIN_HOSTS.has(hostOf(d.url)) && !hosts.has(hostOf(d.url)));
  return missing.length ? [...saved, ...missing] : saved;
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

export function hostOf(url: string): string {
  return new URL(url).hostname;
}

/**
 * The site's conventional favicon URL. A refresh timestamp bypasses WebKit's
 * cached failure without routing browsing data through a third-party service.
 */
export function faviconOf(url: string, refreshAt?: number): string {
  const favicon = new URL("/favicon.ico", url);
  if (refreshAt !== undefined) {
    favicon.searchParams.set("autodesktop-refresh", String(refreshAt));
  }
  return favicon.toString();
}

/**
 * Bundled icons for the built-in dApps (downloaded once, shipped in
 * public/logos/dapps). Remote favicon services answer 404s with a real image
 * body (a grey placeholder), so <img> onError never fires and cards showed a
 * wall of grey chevrons. Bundled icons + letter avatars keep the grid pretty
 * and fully offline.
 */
const LOCAL_ICONS: Record<string, string> = {
  "app.uniswap.org": "/logos/dapps/uniswap.png",
  "app.aave.com": "/logos/dapps/aave.png",
  "stake.lido.fi": "/logos/dapps/lido.png",
  "curve.fi": "/logos/dapps/curve.png",
  "app.1inch.io": "/logos/dapps/1inch.png",
  "opensea.io": "/logos/dapps/opensea.png",
  "bridge.wanchain.org": "/logos/dapps/wanchain-bridge.png",
  "relay.link": "/logos/dapps/relay.png",
  "app.pendle.finance": "/logos/dapps/pendle.png",
  "app.benqi.fi": "/logos/dapps/benqi.png",
  "www.bitpont.com": "/logos/dapps/bitpont.png",
};

/** Bundled icon path for a known dApp URL, or undefined (use a letter avatar). */
export function dappIconOf(url: string): string | undefined {
  return LOCAL_ICONS[hostOf(url)];
}

/**
 * Every icon worth trying for a dApp, best first — the bundled icon if we ship
 * one, then the site's own favicon. A manual refresh flips the order: that
 * button exists to pull the site's current icon over our stale copy. Callers
 * walk the list on <img> error and land on the letter avatar when it runs out.
 */
export function dappIconSources(url: string, refreshAt?: number): string[] {
  const local = dappIconOf(url);
  const remote = faviconOf(url, refreshAt);
  const ordered =
    refreshAt !== undefined
      ? local ? [remote, local] : [remote]
      : local ? [local, remote] : [remote];
  return ordered.filter((src) => !failedIcons.has(src));
}

/**
 * Icon URLs that already failed this session. WebKit caches the failed load,
 * and a new <img> for the same URL never fires onError again, so a card that
 * mounts later would sit on an empty frame instead of its letter avatar.
 */
const failedIcons = new Set<string>();

export function markDappIconFailed(src: string): void {
  failedIcons.add(src);
}

// "app.uniswap.org" -> "Uniswap": drop common sub-parts and the TLD, capitalize.
function deriveName(url: string): string {
  const host = hostOf(url).replace(/^www\./, "");
  const parts = host.split(".");
  const core = parts.length > 2 && ["app", "stake", "swap"].includes(parts[0])
    ? parts[1]
    : parts[0];
  return core.charAt(0).toUpperCase() + core.slice(1);
}

function isIpHost(hostname: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
}

export function isDappUrlInput(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  try {
    const withScheme = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const u = new URL(withScheme);
    return (
      u.hostname === "localhost" ||
      u.hostname.includes(".") ||
      isIpHost(u.hostname)
    );
  } catch {
    return false;
  }
}

/** Normalize user input to a URL; throws on something that isn't a web address. */
function normalizeUrl(input: string): string {
  const trimmed = input.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const u = new URL(withScheme); // throws on garbage
  if (!isDappUrlInput(input)) throw new Error(`Not a valid URL: ${input}`);
  return u.origin + (u.pathname === "/" ? "" : u.pathname);
}

export function addDapp(input: string, name?: string): Dapp {
  const url = normalizeUrl(input);
  const host = hostOf(url);
  if (dapps().some((d) => hostOf(d.url) === host)) {
    throw new Error(`Already added: ${host}`);
  }
  const dapp: Dapp = {
    id: `${host}-${dapps().length}`,
    url,
    name: name?.trim() || deriveName(url),
    pinned: false,
  };
  commit([...dapps(), dapp]);
  return dapp;
}

export function ensureDapp(input: string, name?: string): Dapp {
  const url = normalizeUrl(input);
  const host = hostOf(url);
  const existing = dapps().find((d) => hostOf(d.url) === host);
  if (existing) return existing;
  const dapp: Dapp = {
    id: `${host}-${dapps().length}`,
    url,
    name: name?.trim() || deriveName(url),
    pinned: false,
  };
  commit([...dapps(), dapp]);
  return dapp;
}

export function removeDapp(id: string) {
  commit(dapps().filter((d) => d.id !== id));
}

export function togglePin(id: string) {
  commit(dapps().map((d) => (d.id === id ? { ...d, pinned: !d.pinned } : d)));
}

export function refreshDappIcon(id: string, refreshAt: number) {
  if (!dapps().some((d) => d.id === id)) {
    throw new Error(`dApp not found: ${id}`);
  }
  commit(
    dapps().map((d) => (d.id === id ? { ...d, iconRefreshAt: refreshAt } : d)),
  );
}

export function renameDapp(id: string, name: string) {
  const clean = name.trim();
  if (!clean) return;
  commit(dapps().map((d) => (d.id === id ? { ...d, name: clean } : d)));
}

export function updateDapp(id: string, input: string, name: string): Dapp {
  const url = normalizeUrl(input);
  const host = hostOf(url);
  if (dapps().some((d) => d.id !== id && hostOf(d.url) === host)) {
    throw new Error(`Already added: ${host}`);
  }
  let updated: Dapp | null = null;
  const cleanName = name.trim();
  commit(
    dapps().map((d) => {
      if (d.id !== id) return d;
      updated = { ...d, url, name: cleanName || deriveName(url) };
      return updated;
    }),
  );
  if (!updated) throw new Error(`dApp not found: ${id}`);
  return updated;
}

export function useDapps(): Dapp[] {
  return useSyncExternalStore(subscribe, dapps);
}


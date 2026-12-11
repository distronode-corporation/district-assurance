// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Hosting the reference server somewhere other than this machine's loopback: the address it binds,
// the public origins the demo UI answers on, and the proxies whose `X-Forwarded-For` it believes.
// Each is opt-in. Without them the server binds 127.0.0.1, the demo UI answers this machine's own
// names only, and the rate limit counts each caller by its socket address.
import { BlockList, isIP, isIPv4, type AddressInfo } from "node:net";

export const DEFAULT_HOST = "127.0.0.1";

/** The most proxies `trustProxy.hops` can name; a longer chain is a misconfiguration. */
export const MAX_PROXY_HOPS = 16;

/**
 * Whose `X-Forwarded-For` to believe, for the rate limit's caller and the log's `address`. Off when
 * absent: any client can send that header, so by default it is never read.
 *
 * - `addresses`: the proxies' own addresses or CIDR ranges (`10.0.0.0/8`, `2001:db8::/32`). The
 *   header is read only on a connection from one of them, and the caller is its last entry that
 *   is not one of them. A client that connects directly is counted by its socket address, whatever
 *   it sends.
 * - `hops`: how many proxies stand in front of the server, each appending one entry; the caller is
 *   that many entries from the end. Only for a server that nothing can reach except through those
 *   proxies, since a direct client could write the entries itself.
 */
export type TrustProxy = { addresses: readonly string[] } | { hops: number };

const MAPPED_IPV4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i;

/** An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`, as a server on `::` sees IPv4) as its IPv4 address. */
function unmapped(address: string): string {
  return MAPPED_IPV4.exec(address)?.[1] ?? address;
}

/**
 * The bind address, from `HOST`. An IP address only, never a name, so what is opened is exactly
 * what was written: `0.0.0.0` (every IPv4 interface, as a container needs), `::`, or one address.
 */
export function bindHost(value: string | undefined): string {
  if (value === undefined || value === "") return DEFAULT_HOST;
  if (isIP(value) === 0) throw new Error("HOST must be an IP address, such as 127.0.0.1 or 0.0.0.0");
  return value;
}

const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");

/** Whether an address is this machine's loopback: 127.0.0.0/8 or ::1. */
export function isLoopback(address: string): boolean {
  const plain = unmapped(address);
  const family = isIP(plain);
  return family !== 0 && LOOPBACK.check(plain, family === 4 ? "ipv4" : "ipv6");
}

/**
 * The base URL this process (and the image's health check) reaches its own server on, from the
 * address it bound. Every interface (`0.0.0.0`, `::`) is reached on 127.0.0.1, which a dual-stack
 * `::` socket takes too; an IPv4-mapped address as its IPv4 address, the Host the server accepts.
 */
export function selfBase(address: Pick<AddressInfo, "address" | "port">): string {
  const host = address.address === "0.0.0.0" || address.address === "::" ? "127.0.0.1" : unmapped(address.address);
  return `http://${isIPv4(host) ? host : `[${host}]`}:${address.port}`;
}

/**
 * Public origins, checked and normalized: each must be exactly `scheme://host[:port]`, `http` or
 * `https`, as a browser writes it in `Origin` (lower case, no default port, no path, no
 * credentials, no query). A wildcard is refused: it would undo the defence against DNS rebinding.
 */
export function publicOrigins(list: readonly string[]): string[] {
  return list.map((given) => {
    let url: URL | null = null;
    try {
      url = new URL(given);
    } catch {
      // Refused below.
    }
    const origin = url === null || (url.protocol !== "http:" && url.protocol !== "https:") ? null : url.origin;
    if (origin === null || origin.includes("*") || given.replace(/\/$/, "") !== origin) {
      throw new Error(`public origin ${JSON.stringify(given)} must be exactly scheme://host[:port] (http or https; lower case, no path, no wildcard)${origin === null || origin.includes("*") ? "" : `, such as ${origin}`}`);
    }
    return origin;
  });
}

/** A `trustProxy` setting, checked, as the server applies it. */
export interface ProxyTrust {
  /** The caller to count for a request: its socket's address, or the entry `X-Forwarded-For` gives. */
  caller(socketAddress: string, forwardedFor: string | undefined): string;
}

/** Checks a `trustProxy` setting once, when the server is created. */
export function proxyTrust(setting: TrustProxy): ProxyTrust {
  if ("hops" in setting) {
    const { hops } = setting;
    if (!Number.isSafeInteger(hops) || hops < 1 || hops > MAX_PROXY_HOPS) throw new RangeError(`trustProxy.hops must be a whole number from 1 to ${MAX_PROXY_HOPS}`);
    return {
      caller(socketAddress, forwardedFor) {
        const entries = forwardedEntries(forwardedFor);
        // Fewer entries than proxies: the request did not come through all of them.
        const entry = entries.length < hops ? undefined : entries[entries.length - hops]!;
        return entry === undefined || isIP(entry) === 0 ? socketAddress : entry;
      },
    };
  }
  const list = new BlockList();
  if (setting.addresses.length === 0) throw new RangeError("trustProxy.addresses must name at least one address or range");
  for (const given of setting.addresses) {
    const [address = "", prefix, extra] = given.split("/");
    const family = isIP(address);
    const bits = family === 4 ? 32 : 128;
    if (family === 0 || extra !== undefined || (prefix !== undefined && !/^\d{1,3}$/.test(prefix)) || Number(prefix ?? 0) > bits) {
      throw new RangeError(`trustProxy.addresses: ${JSON.stringify(given)} is not an IP address or CIDR range`);
    }
    const type = family === 4 ? "ipv4" : "ipv6";
    if (prefix === undefined) list.addAddress(address, type);
    else list.addSubnet(address, Number(prefix), type);
  }
  const trusted = (address: string): boolean => {
    const plain = unmapped(address);
    const family = isIP(plain);
    return family !== 0 && list.check(plain, family === 4 ? "ipv4" : "ipv6");
  };
  return {
    caller(socketAddress, forwardedFor) {
      if (!trusted(socketAddress)) return socketAddress;
      // From the end: each trusted proxy added the entry after the one before it, so the first
      // entry that is not a trusted proxy is the caller one of them saw. Anything further left
      // was written by the client and is never read.
      const entries = forwardedEntries(forwardedFor);
      for (let i = entries.length - 1; i >= 0; i--) {
        const entry = entries[i]!;
        if (isIP(entry) === 0) return socketAddress;
        if (!trusted(entry)) return entry;
      }
      return socketAddress;
    },
  };
}

/** `X-Forwarded-For`'s entries, in order; node:http joins repeated headers with `, `. */
function forwardedEntries(header: string | undefined): string[] {
  return header === undefined ? [] : header.split(",").map((entry) => entry.trim());
}

/** The settings `npm run ui` and `npm run serve` read from their environment. */
export interface Hosting {
  host: string;
  port: number;
  publicOrigins: string[];
  trustProxy?: TrustProxy;
  /**
   * A durable store directory for the ledger, the subjects and the records callers confirmed
   * (`openStoreDirectory`); absent, they live in process memory and a restart loses them.
   */
  storeDir?: string;
  /** What to tell the person starting it before it listens; empty for the defaults. */
  warnings: string[];
}

const list = (value: string | undefined): string[] => (value ?? "").split(",").map((s) => s.trim()).filter((s) => s !== "");

/**
 * The hosting settings from the environment, checked, so a mistake stops the server before it
 * listens:
 *
 *   HOST                    the bind address, default 127.0.0.1 (`0.0.0.0` in a container)
 *   PORT                    default 8787 (0: any free port)
 *   PUBLIC_ORIGINS          comma-separated public origins the demo UI answers on
 *   TRUST_PROXY_ADDRESSES   comma-separated proxy addresses or CIDR ranges whose X-Forwarded-For is read
 *   TRUST_PROXY_HOPS        or: how many proxies stand in front of the server
 *   STORE_DIR               an owner-only directory for the durable SQLite stores; checked when they open
 */
export function hostingFromEnv(env: Readonly<Record<string, string | undefined>>): Hosting {
  const host = bindHost(env.HOST);
  const portText = env.PORT === undefined || env.PORT === "" ? "8787" : env.PORT;
  const port = Number(portText);
  if (!/^\d{1,5}$/.test(portText) || port > 65_535) throw new Error("PORT must be a whole number from 0 to 65535");
  const origins = publicOrigins(list(env.PUBLIC_ORIGINS));
  const addresses = list(env.TRUST_PROXY_ADDRESSES);
  const hopsText = env.TRUST_PROXY_HOPS ?? "";
  if (addresses.length > 0 && hopsText !== "") throw new Error("set TRUST_PROXY_ADDRESSES or TRUST_PROXY_HOPS, not both");
  if (hopsText !== "" && !/^\d{1,2}$/.test(hopsText)) throw new Error(`TRUST_PROXY_HOPS must be a whole number from 1 to ${MAX_PROXY_HOPS}`);
  const trustProxy: TrustProxy | undefined = addresses.length > 0 ? { addresses } : hopsText !== "" ? { hops: Number(hopsText) } : undefined;
  // Checked here too, so the message comes before the server is built.
  if (trustProxy !== undefined) proxyTrust(trustProxy);
  const warnings: string[] = [];
  if (!isLoopback(host)) {
    warnings.push(`HOST=${host}: listening beyond this machine. The reference server is a demo, not hardened for production (ROADMAP.md, M8): put it behind TLS, and give it test-mode Stripe keys only.`);
  }
  for (const origin of origins) {
    if (origin.startsWith("http:")) warnings.push(`PUBLIC_ORIGINS: ${origin} is plain http; serve a public demo over https.`);
  }
  const storeDir = env.STORE_DIR ?? "";
  return { host, port, publicOrigins: origins, ...(trustProxy === undefined ? {} : { trustProxy }), ...(storeDir === "" ? {} : { storeDir }), warnings };
}

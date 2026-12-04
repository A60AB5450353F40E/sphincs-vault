export function formatSatsToBch(sats: number | bigint, ticker = "BCH"): string {
  const n = typeof sats === "bigint" ? sats : BigInt(Math.round(sats));
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const whole = abs / 100_000_000n;
  const frac = (abs % 100_000_000n).toString().padStart(8, "0");
  return `${neg ? "-" : ""}${whole}.${frac} ${ticker}`;
}

/**
 * Exact decimal string -> satoshis (`bigint`) parser with zero floating-point rounding drift.
 * Accepts e.g. "0", "0.00000546", "1.25", "21000000" (up to 8 decimal places).
 */
export function parseBchToSats(input: string): bigint {
  const trimmed = input.trim();
  if (!trimmed) return 0n;
  if (!/^\d+(\.\d{0,8})?$/.test(trimmed)) {
    throw new Error(
      `Invalid BCH amount "${input}" (enter a non-negative decimal with at most 8 decimal places)`
    );
  }
  const [wholeStr, fracStr = ""] = trimmed.split(".");
  const whole = BigInt(wholeStr || "0");
  const frac = BigInt(fracStr.padEnd(8, "0"));
  const total = whole * 100_000_000n + frac;
  if (total > 2_100_000_000_000_000n) {
    throw new Error("BCH amount exceeds 21,000,000 BCH maximum supply");
  }
  return total;
}

export function formatSatsCompact(sats: number | bigint): string {
  const n = typeof sats === "bigint" ? sats : BigInt(Math.round(sats));
  return `${n.toLocaleString("en-US")} sats`;
}

export function truncateMiddle(str: string, head = 12, tail = 8): string {
  if (str.length <= head + tail + 3) return str;
  return `${str.slice(0, head)}…${str.slice(-tail)}`;
}

export function hexToAsciiPreview(hex: string): string | null {
  if (!hex || hex.length % 2 !== 0) return null;
  let out = "";
  for (let i = 0; i < hex.length; i += 2) {
    const code = parseInt(hex.slice(i, i + 2), 16);
    if (code < 0x20 || code > 0x7e) return null;
    out += String.fromCharCode(code);
  }
  return out || null;
}

export function utf8ToHex(str: string): string {
  const bytes = new TextEncoder().encode(str);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

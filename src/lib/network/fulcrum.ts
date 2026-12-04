/**
 * Typed Electrum Cash (Fulcrum 1.5+) WebSocket client via `@rpckit/websocket/electrum-cash`.
 * Explicitly requests `"include_tokens"` on `listunspent` so CashTokens UTXOs are always included.
 */

import { webSocket } from "@rpckit/websocket/electrum-cash";
import type { ElectrumCashSchema } from "@rpckit/core/electrum-cash";
import type { Unsubscribe, WebSocketTransport } from "@rpckit/core";
import { decodeTransactionBch } from "@bitauth/libauth";
import { bytesToHex, hexToBytes, reverseBytes } from "../crypto/bytes";
import { hash256 } from "../bch/cashaddr";

export interface FulcrumTokenData {
  amount: string; // decimal string (0 for NFT-only)
  category: string; // 64-char display-order hex
  nft?: {
    capability: "none" | "minting" | "mutable";
    commitment: string; // hex string
  };
}

export interface FulcrumUtxo {
  height: number;
  tx_hash: string;
  tx_pos: number;
  value: number;
  token_data?: FulcrumTokenData;
}

export interface FulcrumBalance {
  confirmed: number;
  unconfirmed: number;
}

export interface FulcrumHistoryItem {
  height: number;
  tx_hash: string;
}

export interface FulcrumHeaderTip {
  height: number;
  hex: string;
}

export type FulcrumTransport = WebSocketTransport<ElectrumCashSchema>;

let currentUrl = "";
let sharedTransport: FulcrumTransport | null = null;

export function createFulcrumTransport(url: string): FulcrumTransport {
  return webSocket<ElectrumCashSchema>(url, {
    clientName: "sphincsvault",
    protocolVersion: "1.5",
    keepAlive: 30_000,
    timeout: 20_000,
    connectTimeout: 10_000,
    reconnect: {
      delay: 1500,
      attempts: 10,
    },
  });
}

export function getFulcrumTransport(url: string): FulcrumTransport {
  if (sharedTransport && currentUrl === url) {
    return sharedTransport;
  }
  if (sharedTransport) {
    const old = sharedTransport;
    sharedTransport = null;
    void old.close().catch(() => undefined);
  }
  currentUrl = url;
  sharedTransport = createFulcrumTransport(url);
  return sharedTransport;
}

export async function closeFulcrumTransport(): Promise<void> {
  if (sharedTransport) {
    const t = sharedTransport;
    sharedTransport = null;
    currentUrl = "";
    await t.close().catch(() => undefined);
  }
}

export async function fetchBlockTip(transport: FulcrumTransport): Promise<FulcrumHeaderTip> {
  return transport.request("blockchain.headers.get_tip", []);
}

export async function fetchScripthashBalance(
  scripthash: string,
  transport: FulcrumTransport
): Promise<FulcrumBalance> {
  return transport.request("blockchain.scripthash.get_balance", [scripthash]);
}

/**
 * Fetch ALL unspent outputs (plain BCH + CashTokens) for an Electrum scripthash.
 * Passes `"include_tokens"` per Electrum Cash 1.5 CashTokens extension.
 */
export async function fetchScripthashUtxos(
  scripthash: string,
  transport: FulcrumTransport
): Promise<FulcrumUtxo[]> {
  const res = await (transport.request as (m: string, p: unknown[]) => Promise<unknown>)(
    "blockchain.scripthash.listunspent",
    [scripthash, "include_tokens"]
  );
  return Array.isArray(res) ? (res as FulcrumUtxo[]) : [];
}

export async function fetchScripthashHistory(
  scripthash: string,
  transport: FulcrumTransport
): Promise<FulcrumHistoryItem[]> {
  const res = await transport.request("blockchain.scripthash.get_history", [scripthash]);
  return Array.isArray(res) ? (res as FulcrumHistoryItem[]) : [];
}

export async function fetchRawTransaction(
  txid: string,
  transport: FulcrumTransport
): Promise<string> {
  const res = await transport.request("blockchain.transaction.get", [txid, false]);
  if (typeof res !== "string") {
    throw new Error("Unexpected non-hex transaction response");
  }
  return res;
}

/**
 * Fetch a raw transaction from Fulcrum and cryptographically verify
 * `reverse(HASH256(rawTx)) === expectedTxid` so a malicious or buggy server
 * cannot substitute a different transaction.
 */
export async function fetchVerifiedRawTransaction(
  expectedTxid: string,
  transport: FulcrumTransport
): Promise<string> {
  const expected = expectedTxid.trim().toLowerCase();
  const rawHex = await fetchRawTransaction(expected, transport);
  const computed = bytesToHex(reverseBytes(hash256(hexToBytes(rawHex))));
  if (computed !== expected) {
    throw new Error(
      `Fulcrum returned mismatched raw transaction: expected txid ${expected}, computed ${computed}`
    );
  }
  return rawHex;
}

/**
 * Independently verify from raw parent transactions that none of the plain-BCH
 * UTXOs selected for a deposit secretly carry CashTokens (protects against
 * Electrum servers that silently ignore the "include_tokens" parameter).
 */
export async function verifyPlainUtxosHaveNoTokens(
  utxos: FulcrumUtxo[],
  transport: FulcrumTransport
): Promise<void> {
  const plainOnly = utxos.filter((u) => !u.token_data);
  if (plainOnly.length === 0) return;
  const uniqueTxids = Array.from(new Set(plainOnly.map((u) => u.tx_hash)));
  const rawByTxid = new Map<string, ReturnType<typeof decodeTransactionBch>>();
  await Promise.all(
    uniqueTxids.map(async (txid) => {
      const rawHex = await fetchVerifiedRawTransaction(txid, transport);
      rawByTxid.set(txid, decodeTransactionBch(hexToBytes(rawHex)));
    })
  );
  for (const u of plainOnly) {
    const decoded = rawByTxid.get(u.tx_hash);
    if (!decoded || typeof decoded === "string") {
      throw new Error(`Failed to decode parent transaction ${u.tx_hash} during UTXO token check`);
    }
    const out = decoded.outputs[u.tx_pos];
    if (!out) {
      throw new Error(`Parent transaction ${u.tx_hash} missing vout ${u.tx_pos}`);
    }
    if (out.token) {
      throw new Error(
        `Safety abort: UTXO ${u.tx_hash.slice(0, 12)}…:${u.tx_pos} carries CashTokens on-chain, but Fulcrum omitted token_data. Switch to a CashTokens-capable Fulcrum 1.5+ server.`
      );
    }
  }
}

export async function broadcastRawTransaction(
  rawTxHex: string,
  transport: FulcrumTransport
): Promise<string> {
  return transport.request("blockchain.transaction.broadcast", [rawTxHex]);
}

export async function subscribeBlockHeaders(
  onTip: (tip: FulcrumHeaderTip) => void,
  transport: FulcrumTransport
): Promise<Unsubscribe> {
  return transport.subscribe("blockchain.headers.subscribe", [], (data) => {
    const first = Array.isArray(data) ? data[0] : data;
    if (first && typeof first === "object" && "height" in first && "hex" in first) {
      onTip(first as FulcrumHeaderTip);
    }
  });
}

export async function subscribeScripthash(
  scripthash: string,
  onStatusChange: (status: string | null) => void,
  transport: FulcrumTransport
): Promise<Unsubscribe> {
  return transport.subscribe("blockchain.scripthash.subscribe", [scripthash], (data) => {
    const status = Array.isArray(data) ? (data[1] ?? data[0]) : data;
    onStatusChange(typeof status === "string" ? status : null);
  });
}

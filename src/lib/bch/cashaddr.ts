/**
 * Thin Bitcoin Cash CashAddr & Base58 address adapter backed by `@bitauth/libauth`
 * (`encodeCashAddress`, `decodeCashAddress`, `base58ToBin`, `CashAddressNetworkPrefix`,
 * `CashAddressType`) with strict active-network prefix enforcement.
 *
 * Note: Intentionally avoids importing libauth's `base58-address` / `locking-bytecode` modules
 * on the main thread because those files statically import `default-crypto-instances.js`, which
 * eagerly bundles & top-level-awaits all 5 libauth WASM crypto binaries (~166 kB, including
 * `secp256k1.wasm`) into the `/` page bundle. CashAddr & Base58 codecs come directly from
 * `@bitauth/libauth`, while the 4-byte Base58Check checksum uses our existing `@noble/hashes` SHA-256.
 */

import {
  CashAddressNetworkPrefix,
  CashAddressType,
  base58ToBin,
  decodeCashAddress,
  encodeCashAddress,
} from "@bitauth/libauth";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, reverseBytes } from "../crypto/bytes";

const BASE58_VERSION_P2PKH_MAINNET = 0x00;
const BASE58_VERSION_P2SH20_MAINNET = 0x05;
const BASE58_VERSION_P2PKH_TESTNET = 0x6f;
const BASE58_VERSION_P2SH20_TESTNET = 0xc4;

export type CashAddrPrefix =
  | CashAddressNetworkPrefix.mainnet
  | CashAddressNetworkPrefix.testnet
  | CashAddressNetworkPrefix.regtest
  | "bitcoincash"
  | "bchtest"
  | "bchreg";

export type AddressScriptType = "p2pkh" | "p2sh20" | "p2sh32";

export interface DecodedAddress {
  prefix: CashAddrPrefix;
  type: AddressScriptType;
  tokenAware: boolean;
  hash: Uint8Array; // 20 or 32 bytes
  lockingScript: Uint8Array;
  cashAddr: string;
  isTestnet: boolean;
}

export function hash256(data: Uint8Array): Uint8Array {
  return sha256(sha256(data));
}

export function encodeCashAddr(
  prefix: CashAddrPrefix,
  type: "p2pkh" | "p2sh",
  hash: Uint8Array,
  tokenAware = false
): string {
  const cashType =
    type === "p2pkh"
      ? tokenAware
        ? CashAddressType.p2pkhWithTokens
        : CashAddressType.p2pkh
      : tokenAware
        ? CashAddressType.p2shWithTokens
        : CashAddressType.p2sh;

  const encoded = encodeCashAddress({
    prefix: prefix as CashAddressNetworkPrefix,
    type: cashType,
    payload: hash,
    throwErrors: false,
  });
  if (typeof encoded === "string") {
    throw new Error(`CashAddr encoding failed: ${encoded}`);
  }
  return encoded.address;
}

export function buildP2pkhLockingScript(hash20: Uint8Array): Uint8Array {
  if (hash20.length !== 20) throw new Error("P2PKH hash must be 20 bytes");
  return Uint8Array.of(0x76, 0xa9, 0x14, ...hash20, 0x88, 0xac);
}

export function buildP2sh20LockingScript(hash20: Uint8Array): Uint8Array {
  if (hash20.length !== 20) throw new Error("P2SH20 hash must be 20 bytes");
  return Uint8Array.of(0xa9, 0x14, ...hash20, 0x87);
}

export function buildP2sh32LockingScript(hash32: Uint8Array): Uint8Array {
  if (hash32.length !== 32) throw new Error("P2SH32 hash must be 32 bytes");
  return Uint8Array.of(0xaa, 0x20, ...hash32, 0x87);
}

/**
 * Decode any CashAddr (with or without prefix) or Legacy Base58Check address using `@bitauth/libauth`.
 * When `strictPrefix` is true (default), rejects addresses whose network does not match `expectedPrefix`
 * (preventing cross-network Mainnet/Chipnet mistakes).
 */
export function decodeAddress(
  input: string,
  expectedPrefix: CashAddrPrefix = "bchtest",
  strictPrefix = true
): DecodedAddress {
  const trimmed = input.trim();
  if (!trimmed) throw new Error("Address is empty");

  const hasColon = trimmed.includes(":");
  const isAllLower = trimmed === trimmed.toLowerCase();
  const isAllUpper = trimmed === trimmed.toUpperCase();

  if (hasColon || isAllLower || isAllUpper) {
    const candidate = hasColon ? trimmed : `${expectedPrefix}:${trimmed.toLowerCase()}`;
    const decoded = decodeCashAddress(candidate);
    if (typeof decoded !== "string") {
      const cashPrefix = decoded.prefix as CashAddrPrefix;
      if (strictPrefix && cashPrefix !== expectedPrefix) {
        throw new Error(
          `Address network mismatch: received "${cashPrefix}:" address while active network requires "${expectedPrefix}:"`
        );
      }

      const tokenAware =
        decoded.type === CashAddressType.p2pkhWithTokens ||
        decoded.type === CashAddressType.p2shWithTokens;

      let type: AddressScriptType;
      let lockingScript: Uint8Array;
      if (
        (decoded.type === CashAddressType.p2pkh ||
          decoded.type === CashAddressType.p2pkhWithTokens) &&
        decoded.payload.length === 20
      ) {
        type = "p2pkh";
        lockingScript = buildP2pkhLockingScript(decoded.payload);
      } else if (
        (decoded.type === CashAddressType.p2sh ||
          decoded.type === CashAddressType.p2shWithTokens) &&
        decoded.payload.length === 20
      ) {
        type = "p2sh20";
        lockingScript = buildP2sh20LockingScript(decoded.payload);
      } else if (
        (decoded.type === CashAddressType.p2sh ||
          decoded.type === CashAddressType.p2shWithTokens) &&
        decoded.payload.length === 32
      ) {
        type = "p2sh32";
        lockingScript = buildP2sh32LockingScript(decoded.payload);
      } else {
        throw new Error(
          `Unsupported CashAddr type=${decoded.type} payloadLength=${decoded.payload.length}`
        );
      }

      return {
        prefix: cashPrefix,
        type,
        tokenAware,
        hash: decoded.payload,
        lockingScript,
        cashAddr: encodeCashAddr(
          cashPrefix,
          type === "p2pkh" ? "p2pkh" : "p2sh",
          decoded.payload,
          tokenAware
        ),
        isTestnet: cashPrefix !== "bitcoincash",
      };
    }

    if (hasColon) {
      throw new Error(`Invalid CashAddr: ${decoded}`);
    }
  }

  // Fallback: Legacy Base58Check using `@bitauth/libauth`'s `base58ToBin` + double-SHA256 checksum
  const bin = base58ToBin(trimmed);
  if (typeof bin === "string") {
    throw new Error(`Invalid CashAddr or Legacy Base58 address (${bin})`);
  }
  if (bin.length !== 25) {
    throw new Error("Invalid Legacy Base58 address length (expected 25 bytes)");
  }
  const content = bin.subarray(0, 21);
  const checksum = bin.subarray(21, 25);
  const expectedChecksum = hash256(content).subarray(0, 4);
  if (!checksum.every((b, i) => b === expectedChecksum[i])) {
    throw new Error("Invalid Legacy Base58Check checksum");
  }

  const version = content[0];
  const payload = bin.slice(1, 21);

  if (version === BASE58_VERSION_P2PKH_TESTNET) {
    if (strictPrefix && expectedPrefix === "bitcoincash") {
      throw new Error("Legacy testnet address is not valid on Bitcoin Cash Mainnet");
    }
    return {
      prefix: "bchtest",
      type: "p2pkh",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2pkhLockingScript(payload),
      cashAddr: encodeCashAddr("bchtest", "p2pkh", payload),
      isTestnet: true,
    };
  }
  if (version === BASE58_VERSION_P2SH20_TESTNET) {
    if (strictPrefix && expectedPrefix === "bitcoincash") {
      throw new Error("Legacy testnet P2SH address is not valid on Bitcoin Cash Mainnet");
    }
    return {
      prefix: "bchtest",
      type: "p2sh20",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2sh20LockingScript(payload),
      cashAddr: encodeCashAddr("bchtest", "p2sh", payload),
      isTestnet: true,
    };
  }
  if (version === BASE58_VERSION_P2PKH_MAINNET) {
    if (strictPrefix && expectedPrefix !== "bitcoincash") {
      throw new Error(`Legacy mainnet address is not valid on "${expectedPrefix}" network`);
    }
    return {
      prefix: "bitcoincash",
      type: "p2pkh",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2pkhLockingScript(payload),
      cashAddr: encodeCashAddr("bitcoincash", "p2pkh", payload),
      isTestnet: false,
    };
  }
  if (version === BASE58_VERSION_P2SH20_MAINNET) {
    if (strictPrefix && expectedPrefix !== "bitcoincash") {
      throw new Error(`Legacy mainnet P2SH address is not valid on "${expectedPrefix}" network`);
    }
    return {
      prefix: "bitcoincash",
      type: "p2sh20",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2sh20LockingScript(payload),
      cashAddr: encodeCashAddr("bitcoincash", "p2sh", payload),
      isTestnet: false,
    };
  }

  throw new Error(`Unsupported legacy Base58 address version: ${version}`);
}

/**
 * Electrum protocol scripthash: reversed byte order hex of SHA-256(lockingScript).
 */
export function lockingScriptToElectrumScripthash(lockingScript: Uint8Array): string {
  return bytesToHex(reverseBytes(sha256(lockingScript)));
}

/**
 * Decode a standard P2PKH / P2SH20 / P2SH32 locking script back into a CashAddr via `@bitauth/libauth`.
 */
export function lockingScriptToAddress(
  script: Uint8Array,
  prefix: CashAddrPrefix = "bchtest",
  tokenAware = false
): { type: AddressScriptType; cashAddr: string } | null {
  if (
    script.length === 25 &&
    script[0] === 0x76 &&
    script[1] === 0xa9 &&
    script[2] === 0x14 &&
    script[23] === 0x88 &&
    script[24] === 0xac
  ) {
    return {
      type: "p2pkh",
      cashAddr: encodeCashAddr(prefix, "p2pkh", script.slice(3, 23), tokenAware),
    };
  }
  if (script.length === 23 && script[0] === 0xa9 && script[1] === 0x14 && script[22] === 0x87) {
    return {
      type: "p2sh20",
      cashAddr: encodeCashAddr(prefix, "p2sh", script.slice(2, 22), tokenAware),
    };
  }
  if (script.length === 35 && script[0] === 0xaa && script[1] === 0x20 && script[34] === 0x87) {
    return {
      type: "p2sh32",
      cashAddr: encodeCashAddr(prefix, "p2sh", script.slice(2, 34), tokenAware),
    };
  }
  return null;
}

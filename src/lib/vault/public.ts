/**
 * Main-thread-safe public vault types, watch-only / cache helpers, and passphrase entropy estimator.
 * Keeps libauth WASM crypto binaries out of the `/` page bundle.
 */

import { bip39WordListEnglish } from "@bitauth/libauth";
import { hexToBytes } from "../crypto/bytes";
import { parseHybridCompoundPubkey } from "../crypto/secp256k1-check";
import { BCH_NETWORKS, type BchNetworkId } from "../network/config";
import {
  type CompiledVaultContract,
  type VaultScriptVersion,
  compileVaultContract,
} from "./script";

export type VaultSourceMode = "wallet-passphrase" | "pq-mnemonic" | "imported" | "watch-only";

export interface VaultRecord {
  id: string;
  label: string;
  index: number; // >= 0 for deterministic HD vaults, -1 for watch-only/imported
  sourceMode: VaultSourceMode;
  version: VaultScriptVersion;
  network: BchNetworkId;
  quantumSafe: boolean;
  /** True when the dedicated Web Worker currently holds both secp256k1 & SLH-DSA secret keys in memory. */
  hasSecret: boolean;
  /** 66-byte CHIP-2026-06 compound pubkey: secp256k1(33B) || 0x08 || SLH-DSA-128s(32B). */
  compoundPubkey66Hex: string;
  secp256k1Pubkey33Hex: string;
  slhdsaPubkey32Hex: string;
  redeemScriptHex: string;
  redeemScriptBytes: number;
  redeemHash32Hex: string;
  lockingScriptHex: string;
  cashAddr: string;
  /** Token-aware P2SH32 CashAddr (`r...`) for BCH & CashTokens. */
  tokenCashAddr: string;
  electrumScripthash: string;
  sighashType: number;
  expectedScriptSigBytes: number;
}

export interface CachedPublicVault {
  id: string;
  label: string;
  index: number;
  sourceMode: VaultSourceMode;
  version: VaultScriptVersion;
  network: BchNetworkId;
  quantumSafe: boolean;
  compoundPubkey66Hex: string;
  cashAddr: string;
  tokenCashAddr?: string;
  electrumScripthash: string;
}

export interface EncryptedVaultBackupV2 {
  format: "bch-sphincs-vault-encrypted-backup-v2";
  exportedAt: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  label: string;
  index: number;
  compoundPubkey66Hex: string;
  secp256k1Pubkey33Hex: string;
  slhdsaPubkey32Hex: string;
  cashAddr: string;
  tokenCashAddr?: string;
  kdf: { name: "scrypt"; N: 32768; r: 8; p: 1; saltHex: string };
  cipher: { name: "AES-256-GCM"; ivHex: string };
  ciphertextHex: string;
}

export const ANCHOR_DOMAIN_STR = "BCH-SPHINCS-VAULT-ANCHOR-v1";
export const VAULT_DERIVE_DOMAIN_STR = "BCH-SPHINCS-VAULT-DERIVE-v1";
export const MNEMONIC_DOMAIN_STR = "BCH-SPHINCS-VAULT-MNEMONIC-v1";

export const QUANTUM_SAFE_MIN_BITS = 100;

export function buildWalletAnchorMessage(network: BchNetworkId): string {
  return [
    "SPHINCS+ Post-Quantum Vault Discovery Anchor v1",
    `Network: ${network}`,
    "Purpose: Derive private, unlinkable P2SH32 SLH-DSA-SHA2-128s vault addresses.",
    "Security: Combine with your Quantum Passphrase for full post-quantum protection.",
    "This signature stays off-chain and does not spend funds.",
  ].join("\n");
}

export function compiledToRecord(
  compiled: CompiledVaultContract,
  meta: {
    id: string;
    label: string;
    index: number;
    sourceMode: VaultSourceMode;
    network: BchNetworkId;
    quantumSafe: boolean;
    hasSecret: boolean;
  }
): VaultRecord {
  return {
    id: meta.id,
    label: meta.label,
    index: meta.index,
    sourceMode: meta.sourceMode,
    version: compiled.version,
    network: meta.network,
    quantumSafe: meta.quantumSafe,
    hasSecret: meta.hasSecret,
    compoundPubkey66Hex: compiled.compoundPubkey66Hex,
    secp256k1Pubkey33Hex: compiled.secp256k1Pubkey33Hex,
    slhdsaPubkey32Hex: compiled.slhdsaPubkey32Hex,
    redeemScriptHex: compiled.redeemScriptHex,
    redeemScriptBytes: compiled.redeemScript.length,
    redeemHash32Hex: compiled.redeemHash32Hex,
    lockingScriptHex: compiled.lockingScriptHex,
    cashAddr: compiled.cashAddr,
    tokenCashAddr: compiled.tokenCashAddr,
    electrumScripthash: compiled.electrumScripthash,
    sighashType: compiled.sighashType,
    expectedScriptSigBytes: compiled.expectedScriptSigBytes,
  };
}

/** Build a watch-only hybrid P2SH32 vault from a 66-byte CHIP-2026-06 compound pubkey hex. */
export function createWatchOnlyVault(params: {
  compoundPubkey66Hex: string;
  network: BchNetworkId;
  version?: VaultScriptVersion;
  label?: string;
}): VaultRecord {
  const clean = params.compoundPubkey66Hex.trim().replace(/^0x/i, "");
  const pkBytes = hexToBytes(clean);
  parseHybridCompoundPubkey(pkBytes);
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const compiled = compileVaultContract(pkBytes, prefix, "v3-hybrid-cashtokens");
  return compiledToRecord(compiled, {
    id: `${params.network}:v3-hybrid-cashtokens:${compiled.redeemHash32Hex.slice(0, 16)}`,
    label: params.label ?? `Watch Vault ${compiled.slhdsaPubkey32Hex.slice(0, 8)}`,
    index: -1,
    sourceMode: "watch-only",
    network: params.network,
    quantumSafe: true,
    hasSecret: false,
  });
}

export function rehydrateCachedPublicVault(cached: CachedPublicVault): VaultRecord {
  const pk = hexToBytes(cached.compoundPubkey66Hex);
  const prefix = BCH_NETWORKS[cached.network].cashAddrPrefix;
  const compiled = compileVaultContract(pk, prefix, "v3-hybrid-cashtokens");
  return compiledToRecord(compiled, {
    id: cached.id,
    label: cached.label,
    index: cached.index,
    sourceMode: cached.sourceMode,
    network: cached.network,
    quantumSafe: cached.quantumSafe,
    hasSecret: false,
  });
}

export function toCachedPublicVault(v: VaultRecord): CachedPublicVault {
  return {
    id: v.id,
    label: v.label,
    index: v.index,
    sourceMode: v.sourceMode,
    version: v.version,
    network: v.network,
    quantumSafe: v.quantumSafe,
    compoundPubkey66Hex: v.compoundPubkey66Hex,
    cashAddr: v.cashAddr,
    ...(v.tokenCashAddr ? { tokenCashAddr: v.tokenCashAddr } : {}),
    electrumScripthash: v.electrumScripthash,
  };
}

// ─── Conservative Passphrase Entropy Estimator ──────────────────────────────────

const BIP39_WORD_SET = new Set<string>(bip39WordListEnglish);
const VALID_BIP39_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

const COMMON_WEAK_PATTERNS = new Set([
  "password",
  "password1",
  "password123",
  "12345678",
  "123456789",
  "1234567890",
  "qwertyui",
  "qwertyuiop",
  "letmein1",
  "admin123",
  "bitcoincash",
  "sphincsplus",
  "quantum1",
  "changeme",
  "welcome1",
  "passphrase",
]);

export function estimatePassphraseBits(passphrase: string): {
  bits: number;
  tier: "none" | "weak" | "moderate" | "strong" | "quantum-safe";
  label: string;
} {
  const trimmed = passphrase.trim();
  if (!trimmed) {
    return { bits: 0, tier: "none", label: "No passphrase (secp256k1-only!)" };
  }

  const lower = trimmed.toLowerCase();
  if (COMMON_WEAK_PATTERNS.has(lower)) {
    return { bits: 8, tier: "weak", label: "Very weak — common password (~8 bits)" };
  }

  const uniqueChars = new Set(trimmed).size;
  let charset = 0;
  if (/[a-z]/.test(trimmed)) charset += 26;
  if (/[A-Z]/.test(trimmed)) charset += 26;
  if (/[0-9]/.test(trimmed)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(trimmed)) charset += 32;

  const effectiveLen = Math.min(trimmed.length, uniqueChars * 2);
  const rawCharBits = effectiveLen * Math.log2(Math.max(charset, 2));

  const spaceWords = trimmed
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => w.length > 0);
  if (
    VALID_BIP39_WORD_COUNTS.has(spaceWords.length) &&
    spaceWords.every((w) => BIP39_WORD_SET.has(w)) &&
    new Set(spaceWords).size >= Math.ceil(spaceWords.length * 0.75)
  ) {
    const bip39Bits = Math.round((spaceWords.length * 32) / 3);
    return {
      bits: bip39Bits,
      tier: "quantum-safe",
      label: `Quantum-safe (BIP-39 · ${bip39Bits} bits)`,
    };
  }

  const words = trimmed
    .split(/[\s\-_.,/]+/)
    .map((w) => w.toLowerCase())
    .filter((w) => w.length > 0);

  let bits: number;
  if (words.length >= 2) {
    const uniqueWords = new Set(words);
    let wordBits = 0;
    for (const w of uniqueWords) {
      if (BIP39_WORD_SET.has(w)) {
        wordBits += 11;
      } else if (w.length >= 4) {
        wordBits += 10;
      } else {
        wordBits += 5;
      }
    }
    bits = Math.round(Math.min(rawCharBits, wordBits));
  } else {
    if (/^[a-z]+$/i.test(trimmed) && trimmed.length < 16) {
      bits = Math.round(Math.min(rawCharBits * 0.45, trimmed.length * 2.5));
    } else {
      bits = Math.round(rawCharBits * 0.8);
    }
  }

  if (bits < 48) return { bits, tier: "weak", label: `Weak (~${bits} bits — NOT quantum-safe)` };
  if (bits < 75) return { bits, tier: "moderate", label: `Moderate (~${bits} bits — below PQ target)` };
  if (bits < QUANTUM_SAFE_MIN_BITS) {
    return { bits, tier: "strong", label: `Strong (~${bits} bits — aim for ≥${QUANTUM_SAFE_MIN_BITS})` };
  }
  return { bits, tier: "quantum-safe", label: `Quantum-safe (~${bits} bits)` };
}

export function isPassphraseQuantumSafe(passphrase: string): boolean {
  return estimatePassphraseBits(passphrase).bits >= QUANTUM_SAFE_MIN_BITS;
}

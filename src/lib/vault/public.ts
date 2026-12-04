/**
 * Main-thread-safe public vault types, watch-only / cache helpers, and passphrase entropy estimator.
 *
 * Intentionally separated from `derivation.ts` so UI routes (`/`) never pull `@bitauth/libauth`'s
 * eager WASM crypto binaries (`bip39.js` -> `default-crypto-instances.js`) into the main-thread
 * bundle. Only `bip39WordListEnglish` (pure string array, zero WASM) is imported here; all actual
 * BIP-39 generation, checksum validation, and PBKDF2-SHA512 seed derivation execute via
 * `@bitauth/libauth` inside `derivation.ts` and the dedicated Web Worker (`vault.worker.ts`).
 */

import { bip39WordListEnglish } from "@bitauth/libauth";
import { hexToBytes } from "../crypto/bytes";
import { SLHDSA_PUBKEY_SIZE } from "../crypto/slhdsa128s";
import { BCH_NETWORKS, type BchNetworkId } from "../network/config";
import {
  type CompiledVaultContract,
  type VaultScriptVersion,
  compileVaultContract,
} from "./script";

export type VaultSourceMode = "wallet-passphrase" | "pq-mnemonic" | "imported" | "watch-only";

/**
 * Public-only VaultRecord safe to hold in React state and main thread.
 * Secret keys NEVER leave the dedicated Web Worker (`src/workers/vault.worker.ts`).
 */
export interface VaultRecord {
  id: string;
  label: string;
  index: number; // >= 0 for deterministic HD vaults, -1 for watch-only/imported
  sourceMode: VaultSourceMode;
  version: VaultScriptVersion;
  network: BchNetworkId;
  quantumSafe: boolean;
  /** True when the dedicated Web Worker currently holds the SLH-DSA secret key in memory. */
  hasSecret: boolean;
  pubkey32Hex: string;
  redeemScriptHex: string;
  redeemScriptBytes: number;
  redeemHash32Hex: string;
  lockingScriptHex: string;
  cashAddr: string;
  /** Present ONLY for `v2-cashtokens` vaults! Undefined for `v1-bch` so tokens are never sent to v1. */
  tokenCashAddr?: string;
  electrumScripthash: string;
  sighashType: number;
  expectedScriptSigBytes: number;
}

/** Non-secret public cache entry safe to persist in localStorage. */
export interface CachedPublicVault {
  id: string;
  label: string;
  index: number;
  sourceMode: VaultSourceMode;
  version: VaultScriptVersion;
  network: BchNetworkId;
  quantumSafe: boolean;
  pubkey32Hex: string;
  cashAddr: string;
  tokenCashAddr?: string;
  electrumScripthash: string;
}

export interface EncryptedVaultBackupV1 {
  format: "bch-sphincs-vault-encrypted-backup-v1";
  exportedAt: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  label: string;
  index: number;
  pubkey32Hex: string;
  cashAddr: string;
  tokenCashAddr?: string;
  kdf: { name: "scrypt"; N: 32768; r: 8; p: 1; saltHex: string };
  cipher: { name: "AES-256-GCM"; ivHex: string };
  ciphertextHex: string;
}

/** Frozen domain-separation constants — NEVER modify without bumping a versioned migration. */
export const ANCHOR_DOMAIN_STR = "BCH-SPHINCS-VAULT-ANCHOR-v1";
export const VAULT_DERIVE_DOMAIN_STR = "BCH-SPHINCS-VAULT-DERIVE-v1";
export const MNEMONIC_DOMAIN_STR = "BCH-SPHINCS-VAULT-MNEMONIC-v1";

/** Minimum conservative entropy bits required to display the "Quantum-Safe" badge. */
export const QUANTUM_SAFE_MIN_BITS = 100;

/**
 * Exact deterministic message signed by the connected BCH wallet (`bch_signMessage`)
 * to create a private, off-chain, unlinkable anchor for P2SH32 vault discovery.
 */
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
    pubkey32Hex: compiled.pubkey32Hex,
    redeemScriptHex: compiled.redeemScriptHex,
    redeemScriptBytes: compiled.redeemScript.length,
    redeemHash32Hex: compiled.redeemHash32Hex,
    lockingScriptHex: compiled.lockingScriptHex,
    cashAddr: compiled.cashAddr,
    // NEVER expose a token-aware address for v1-bch (sending tokens to v1 permanently locks them!)
    tokenCashAddr: compiled.version === "v2-cashtokens" ? compiled.tokenCashAddr : undefined,
    electrumScripthash: compiled.electrumScripthash,
    sighashType: compiled.sighashType,
    expectedScriptSigBytes: compiled.expectedScriptSigBytes,
  };
}

/** Build a watch-only P2SH32 vault from a 32-byte SLH-DSA public key hex (no secret key). */
export function createWatchOnlyVault(params: {
  pubkey32Hex: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  label?: string;
}): VaultRecord {
  const clean = params.pubkey32Hex.trim().replace(/^0x/i, "");
  let pkBytes = hexToBytes(clean);
  if (pkBytes.length === 33 && pkBytes[0] === 0x08) {
    pkBytes = pkBytes.slice(1);
  }
  if (pkBytes.length !== SLHDSA_PUBKEY_SIZE) {
    throw new Error(`Expected 32-byte SLH-DSA-SHA2-128s public key, got ${pkBytes.length} bytes`);
  }
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const compiled = compileVaultContract(pkBytes, prefix, params.version);
  return compiledToRecord(compiled, {
    id: `${params.network}:${params.version}:${compiled.pubkey32Hex.slice(0, 16)}`,
    label: params.label ?? `Watch Vault ${compiled.pubkey32Hex.slice(0, 8)}`,
    index: -1,
    sourceMode: "watch-only",
    network: params.network,
    quantumSafe: true,
    hasSecret: false,
  });
}

/** Rehydrate a locked watch-only VaultRecord from a public localStorage cache entry. */
export function rehydrateCachedPublicVault(cached: CachedPublicVault): VaultRecord {
  const pk = hexToBytes(cached.pubkey32Hex);
  const prefix = BCH_NETWORKS[cached.network].cashAddrPrefix;
  const compiled = compileVaultContract(pk, prefix, cached.version);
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
    pubkey32Hex: v.pubkey32Hex,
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

/**
 * Conservative entropy estimator that avoids overestimating human/word-based passphrases:
 *  - Common/dictionary short passwords score near 0–24 bits.
 *  - Standard space-separated BIP-39 wordlists (12/15/18/21/24 words from `@bitauth/libauth`'s
 *    `bip39WordListEnglish`) report exact BIP-39 entropy (`128` bits for 12 words, `256` for 24)
 *    as long as words are not heavily repeated.
 *  - Multi-word passphrases (hyphen/space/underscore separated) are capped at `uniqueWords * 11`
 *    bits so 4 words = ~44 bits (NOT 140 bits!), and 10+ unique words >= 110 bits.
 *  - Single-token strings discount repeated characters and require high unique-char entropy.
 *  - Threshold for `"quantum-safe"` is `>= 100` conservative bits.
 */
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

  // Space-separated English BIP-39 phrase detection (12 words = 128 bits, 24 words = 256 bits)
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
        wordBits += 11; // log2(2048) = 11 bits exact
      } else if (w.length >= 4) {
        wordBits += 10; // conservative English/custom word estimate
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

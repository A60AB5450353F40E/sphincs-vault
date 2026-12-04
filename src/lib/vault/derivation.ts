/**
 * Privacy-preserving, post-quantum-safe deterministic P2SH32 SPHINCS+ Vault derivation.
 *
 * All BIP-39 mnemonic generation, validation, and PBKDF2-HMAC-SHA512 seed derivation come
 * directly from Bitcoin Cash-native `@bitauth/libauth` (`generateBip39Mnemonic`,
 * `generateBip39MnemonicNonStandard`, `decodeBip39Mnemonic`, `deriveSeedFromBip39Mnemonic`,
 * `bip39WordListEnglish`).
 *
 * Security & Privacy Properties:
 *   1. Wallet-Anchored + Quantum Passphrase (`wallet-passphrase`):
 *      - Connected BCH wallet signs ONE deterministic off-chain challenge via `bch_signMessage`
 *        (never broadcast!). `walletAnchor = SHA-256("BCH-SPHINCS-VAULT-ANCHOR-v1" || sigBytes)`.
 *      - Stretched with the user's Quantum Passphrase via memory-hard `scrypt(N=32768, r=8, p=1)`:
 *        once the wallet anchor is known (e.g. post-Q-Day secp256k1 break or another site requesting
 *        the same signature), the Quantum Passphrase is the sole post-quantum entropy barrier.
 *      - Deterministically discovers `Vault #0, #1, #2, ...` across devices via Fulcrum
 *        gap-limit scanning.
 *   2. Standalone 12-word BIP-39 Seed (`pq-mnemonic`):
 *      - Standard 12-word (128-bit, space-separated, checksummed) BIP-39 mnemonic via
 *        `@bitauth/libauth` (also accepts 24-word seeds) completely independent of any secp256k1 wallet.
 *   3. Watch-Only / Encrypted AES-256-GCM Backup Import (`watch-only` / `imported`):
 *      - Watch & deposit into any 32-byte SLH-DSA public key, or restore from an AES-256-GCM
 *        encrypted vault backup JSON / validated 48-byte seed / validated 64-byte secret key.
 */

import {
  bip39WordListEnglish,
  decodeBip39Mnemonic,
  deriveSeedFromBip39Mnemonic,
  generateBip39Mnemonic,
  generateBip39MnemonicNonStandard,
} from "@bitauth/libauth";
import { hmac } from "@noble/hashes/hmac.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "../crypto/bytes";
import {
  SLHDSA_SECKEY_SIZE,
  SLHDSA_SEED_SIZE,
  slhdsaKeygenSeeded,
  slhdsaValidateSeckey,
} from "../crypto/slhdsa128s";
import { BCH_NETWORKS, type BchNetworkId } from "../network/config";
import { type VaultScriptVersion, compileVaultContract } from "./script";
import {
  ANCHOR_DOMAIN_STR,
  type CachedPublicVault,
  type EncryptedVaultBackupV1,
  MNEMONIC_DOMAIN_STR,
  QUANTUM_SAFE_MIN_BITS,
  VAULT_DERIVE_DOMAIN_STR,
  type VaultRecord,
  type VaultSourceMode,
  buildWalletAnchorMessage,
  compiledToRecord,
  createWatchOnlyVault,
  estimatePassphraseBits,
  isPassphraseQuantumSafe,
  rehydrateCachedPublicVault,
  toCachedPublicVault,
} from "./public";

export {
  ANCHOR_DOMAIN_STR,
  MNEMONIC_DOMAIN_STR,
  QUANTUM_SAFE_MIN_BITS,
  VAULT_DERIVE_DOMAIN_STR,
  buildWalletAnchorMessage,
  createWatchOnlyVault,
  estimatePassphraseBits,
  isPassphraseQuantumSafe,
  rehydrateCachedPublicVault,
  toCachedPublicVault,
  type CachedPublicVault,
  type EncryptedVaultBackupV1,
  type VaultRecord,
  type VaultSourceMode,
};

/** Worker-internal bundle holding raw `Uint8Array` secret material (zero-wiped on Lock). */
export interface DerivedVaultWithSecret {
  record: VaultRecord;
  secretKey: Uint8Array; // 64 bytes
  seed48?: Uint8Array; // 48 bytes (if derived or imported from seed)
}

const BACKUP_KDF_DOMAIN_STR = "BCH-SPHINCS-VAULT-BACKUP-AESGCM-v1";
const ANCHOR_DOMAIN = utf8ToBytes(ANCHOR_DOMAIN_STR);
const MNEMONIC_DOMAIN = utf8ToBytes(MNEMONIC_DOMAIN_STR);
const BACKUP_KDF_DOMAIN = utf8ToBytes(BACKUP_KDF_DOMAIN_STR);

function base64OrUtf8ToBytes(str: string): Uint8Array {
  const trimmed = str.trim();
  try {
    if (typeof atob === "function") {
      const bin = atob(trimmed);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      if (out.length >= 64) return out;
    } else {
      const buf = Buffer.from(trimmed, "base64");
      if (buf.length >= 64) return new Uint8Array(buf);
    }
  } catch {
    // fallback to raw UTF-8
  }
  return utf8ToBytes(trimmed);
}

/**
 * Compute 32-byte private `walletAnchor` from a deterministic `bch_signMessage` signature.
 */
export function computeWalletAnchor(signatureBase64: string): Uint8Array {
  const sigBytes = base64OrUtf8ToBytes(signatureBase64);
  return sha256(concatBytes(ANCHOR_DOMAIN, sigBytes));
}

/**
 * Derive a 64-byte Master Vault Secret from `(walletAnchor, quantumPassphrase)`
 * using memory-hard `scrypt(N=32768, r=8, p=1)`.
 */
export function deriveMasterSecretFromWallet(
  walletAnchor32: Uint8Array,
  quantumPassphrase: string
): Uint8Array {
  if (walletAnchor32.length !== 32) {
    throw new Error("walletAnchor must be 32 bytes");
  }
  const passBytes = utf8ToBytes(quantumPassphrase.normalize("NFKD"));
  const salt = concatBytes(ANCHOR_DOMAIN, walletAnchor32);
  return scrypt(passBytes.length > 0 ? passBytes : walletAnchor32, salt, {
    N: 32768,
    r: 8,
    p: 1,
    dkLen: 64,
  });
}

/**
 * Generate a fresh 12-word (128-bit, standard Bitcoin/BCH style) BIP-39 Vault Mnemonic
 * using BCH-native `@bitauth/libauth`. Pass `256` if an extended 24-word mnemonic is desired.
 */
export function generatePqVaultMnemonic(strength: 128 | 256 = 128): string {
  if (strength === 128) {
    return generateBip39Mnemonic();
  }
  const res = generateBip39MnemonicNonStandard(bip39WordListEnglish, 32);
  if (typeof res === "string") {
    throw new Error(res);
  }
  return res.phrase;
}

/**
 * Validate a BIP-39 recovery mnemonic (word count, English wordlist, and SHA-256 checksum)
 * using `@bitauth/libauth`'s `decodeBip39Mnemonic`.
 */
export function validatePqMnemonic(mnemonic: string): { valid: true } | { valid: false; error: string } {
  const clean = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  const decoded = decodeBip39Mnemonic(clean);
  if (typeof decoded === "string") {
    return { valid: false, error: decoded };
  }
  return { valid: true };
}

export function isValidPqMnemonic(mnemonic: string): boolean {
  return validatePqMnemonic(mnemonic).valid;
}

/**
 * Derive a 64-byte Master Vault Secret from a standalone 12- or 24-word BIP-39 mnemonic + optional passphrase
 * using `@bitauth/libauth`'s `decodeBip39Mnemonic` + `deriveSeedFromBip39Mnemonic`.
 */
export function deriveMasterSecretFromMnemonic(
  mnemonic: string,
  passphrase = ""
): Uint8Array {
  const clean = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  const decoded = decodeBip39Mnemonic(clean);
  if (typeof decoded === "string") {
    throw new Error(`Invalid BIP-39 recovery mnemonic (${decoded})`);
  }
  const bip39Seed = deriveSeedFromBip39Mnemonic(clean, { passphrase });
  return hmac(sha512, MNEMONIC_DOMAIN, bip39Seed);
}

/**
 * Generate a standard space-separated, checksummed BIP-39 mnemonic (12 words = 128 bits by default)
 * using BCH-native `@bitauth/libauth` (BIP-39 / BIP-32 compatible).
 */
export function generateQuantumPassphrase(wordCount: 12 | 24 = 12): string {
  return generatePqVaultMnemonic(wordCount === 24 ? 256 : 128);
}

/**
 * Derive a 48-byte FIPS 205 SLH-DSA-SHA2-128s seed for vault `index` from a 64-byte master secret.
 */
export function deriveVaultSeed48(
  masterSecret64: Uint8Array,
  network: BchNetworkId,
  version: VaultScriptVersion,
  index: number
): Uint8Array {
  if (masterSecret64.length !== 64) {
    throw new Error("Master vault secret must be 64 bytes");
  }
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error(`Invalid vault index: ${index}`);
  }
  const idxBuf = new Uint8Array(4);
  new DataView(idxBuf.buffer).setUint32(0, index, false);
  const info = concatBytes(
    utf8ToBytes(`${VAULT_DERIVE_DOMAIN_STR}|${network}|${version}|`),
    idxBuf
  );
  return hmac(sha512, masterSecret64, info).slice(0, SLHDSA_SEED_SIZE);
}

/**
 * Derive one deterministic P2SH32 SPHINCS+ vault (`#index`) from a 64-byte master secret.
 * Returns public `record` plus worker-only `secretKey` / `seed48` buffers.
 */
export function deriveDeterministicVault(params: {
  masterSecret64: Uint8Array;
  index: number;
  network: BchNetworkId;
  version: VaultScriptVersion;
  sourceMode: "wallet-passphrase" | "pq-mnemonic";
  quantumSafe: boolean;
  label?: string;
}): DerivedVaultWithSecret {
  const seed48 = deriveVaultSeed48(
    params.masterSecret64,
    params.network,
    params.version,
    params.index
  );
  const kp = slhdsaKeygenSeeded(seed48);
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const compiled = compileVaultContract(kp.publicKey, prefix, params.version);
  const record = compiledToRecord(compiled, {
    id: `${params.network}:${params.version}:${compiled.pubkey32Hex.slice(0, 16)}`,
    label: params.label ?? `PQ Vault #${params.index}`,
    index: params.index,
    sourceMode: params.sourceMode,
    network: params.network,
    quantumSafe: params.quantumSafe,
    hasSecret: true,
  });
  return { record, secretKey: kp.secretKey, seed48 };
}

/**
 * Import a spendable vault directly from a 64-byte SLH-DSA-SHA2-128s secret key hex or 48-byte seed hex.
 * Cryptographically re-derives PK.root for 64-byte secret keys and REJECTS any inconsistent key!
 */
export function importSpendableVault(params: {
  seckeyOrSeedHex: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  label?: string;
}): DerivedVaultWithSecret {
  const raw = hexToBytes(params.seckeyOrSeedHex.trim());
  let secretKey: Uint8Array;
  let publicKey: Uint8Array;
  let seed48: Uint8Array | undefined;

  if (raw.length === SLHDSA_SECKEY_SIZE) {
    publicKey = slhdsaValidateSeckey(raw);
    secretKey = raw.slice();
    seed48 = raw.slice(0, SLHDSA_SEED_SIZE);
  } else if (raw.length === SLHDSA_SEED_SIZE) {
    const kp = slhdsaKeygenSeeded(raw);
    secretKey = kp.secretKey;
    publicKey = kp.publicKey;
    seed48 = raw.slice();
  } else {
    throw new Error(
      `Expected 64-byte SLH-DSA secret key (128 hex) or 48-byte seed (96 hex), got ${raw.length} bytes`
    );
  }

  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const compiled = compileVaultContract(publicKey, prefix, params.version);
  const record = compiledToRecord(compiled, {
    id: `${params.network}:${params.version}:${compiled.pubkey32Hex.slice(0, 16)}`,
    label: params.label ?? `Imported Vault ${compiled.pubkey32Hex.slice(0, 8)}`,
    index: -1,
    sourceMode: "imported",
    network: params.network,
    quantumSafe: true,
    hasSecret: true,
  });
  return { record, secretKey, seed48 };
}

// ─── AES-256-GCM Encrypted Vault Backup (scrypt N=32768 + Web Crypto) ──────────

export interface DecryptedVaultBackupSecret {
  seckeyHex: string;
  seed48Hex?: string;
  label: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  pubkey32Hex: string;
}

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is unavailable in this environment");
  }
  return subtle;
}

export async function encryptVaultBackup(params: {
  record: VaultRecord;
  secretKey: Uint8Array;
  seed48?: Uint8Array;
  backupPassphrase: string;
}): Promise<EncryptedVaultBackupV1> {
  if (params.backupPassphrase.trim().length < 8) {
    throw new Error("Backup encryption passphrase must be at least 8 characters");
  }
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const keyBytes = scrypt(
    utf8ToBytes(params.backupPassphrase.normalize("NFKD")),
    concatBytes(BACKUP_KDF_DOMAIN, salt),
    { N: 32768, r: 8, p: 1, dkLen: 32 }
  );

  const subtle = getSubtleCrypto();
  const aesKey = await subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  keyBytes.fill(0);

  const plaintext = utf8ToBytes(
    JSON.stringify({
      seckeyHex: bytesToHex(params.secretKey),
      ...(params.seed48 ? { seed48Hex: bytesToHex(params.seed48) } : {}),
      pubkey32Hex: params.record.pubkey32Hex,
    })
  );

  const aad = utf8ToBytes(
    `${params.record.network}|${params.record.version}|${params.record.pubkey32Hex}`
  );
  const ctBuf = await subtle.encrypt(
    { name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer>, additionalData: aad as Uint8Array<ArrayBuffer> },
    aesKey,
    plaintext as Uint8Array<ArrayBuffer>
  );
  plaintext.fill(0);

  return {
    format: "bch-sphincs-vault-encrypted-backup-v1",
    exportedAt: new Date().toISOString(),
    network: params.record.network,
    version: params.record.version,
    label: params.record.label,
    index: params.record.index,
    pubkey32Hex: params.record.pubkey32Hex,
    cashAddr: params.record.cashAddr,
    ...(params.record.tokenCashAddr ? { tokenCashAddr: params.record.tokenCashAddr } : {}),
    kdf: { name: "scrypt", N: 32768, r: 8, p: 1, saltHex: bytesToHex(salt) },
    cipher: { name: "AES-256-GCM", ivHex: bytesToHex(iv) },
    ciphertextHex: bytesToHex(new Uint8Array(ctBuf)),
  };
}

export async function decryptVaultBackup(
  backup: EncryptedVaultBackupV1,
  backupPassphrase: string
): Promise<DecryptedVaultBackupSecret> {
  if (backup.format !== "bch-sphincs-vault-encrypted-backup-v1") {
    throw new Error("Unsupported encrypted vault backup format");
  }
  const salt = hexToBytes(backup.kdf.saltHex);
  const iv = hexToBytes(backup.cipher.ivHex);
  const ciphertext = hexToBytes(backup.ciphertextHex);

  const keyBytes = scrypt(
    utf8ToBytes(backupPassphrase.normalize("NFKD")),
    concatBytes(BACKUP_KDF_DOMAIN, salt),
    { N: backup.kdf.N, r: backup.kdf.r, p: backup.kdf.p, dkLen: 32 }
  );

  const subtle = getSubtleCrypto();
  const aesKey = await subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  keyBytes.fill(0);

  const aad = utf8ToBytes(`${backup.network}|${backup.version}|${backup.pubkey32Hex}`);
  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer>, additionalData: aad as Uint8Array<ArrayBuffer> },
      aesKey,
      ciphertext as Uint8Array<ArrayBuffer>
    );
  } catch {
    throw new Error("Wrong backup passphrase or tampered encrypted vault backup");
  }

  const parsed = JSON.parse(new TextDecoder().decode(ptBuf)) as {
    seckeyHex?: string;
    seed48Hex?: string;
    pubkey32Hex?: string;
  };
  if (!parsed.seckeyHex) {
    throw new Error("Decrypted backup is missing seckeyHex");
  }
  if (parsed.pubkey32Hex && parsed.pubkey32Hex !== backup.pubkey32Hex) {
    throw new Error("Backup public key metadata mismatch");
  }

  return {
    seckeyHex: parsed.seckeyHex,
    seed48Hex: parsed.seed48Hex,
    label: backup.label,
    network: backup.network,
    version: backup.version,
    pubkey32Hex: backup.pubkey32Hex,
  };
}

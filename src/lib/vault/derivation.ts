/**
 * Privacy-preserving, post-quantum-safe deterministic Hybrid P2SH32 Vault derivation
 * (secp256k1 Schnorr + FIPS 205 SLH-DSA-SHA2-128s).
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
import { secp256k1DerivePubkey33, secp256k1ValidatePrivkey } from "../crypto/schnorr";
import {
  SECP256K1_PRIVKEY_SIZE,
  buildHybridCompoundPubkey,
} from "../crypto/secp256k1-check";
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
  type EncryptedVaultBackupV2,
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
  type EncryptedVaultBackupV2,
  type VaultRecord,
  type VaultSourceMode,
};

/** Worker-internal bundle holding raw `Uint8Array` secret material (zero-wiped on Lock). */
export interface DerivedVaultWithSecret {
  record: VaultRecord;
  secp256k1PrivKey: Uint8Array; // 32 bytes
  slhdsaSecretKey: Uint8Array; // 64 bytes
  slhdsaSeed48?: Uint8Array; // 48 bytes (if derived or imported from seed)
}

const BACKUP_KDF_DOMAIN_STR = "BCH-SPHINCS-VAULT-BACKUP-AESGCM-v2";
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

export function computeWalletAnchor(signatureBase64: string): Uint8Array {
  const sigBytes = base64OrUtf8ToBytes(signatureBase64);
  return sha256(concatBytes(ANCHOR_DOMAIN, sigBytes));
}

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

export function validatePqMnemonic(
  mnemonic: string
): { valid: true } | { valid: false; error: string } {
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

export function generateQuantumPassphrase(wordCount: 12 | 24 = 12): string {
  return generatePqVaultMnemonic(wordCount === 24 ? 256 : 128);
}

function encodeIndexBe4(index: number): Uint8Array {
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error(`Invalid vault index: ${index}`);
  }
  const idxBuf = new Uint8Array(4);
  new DataView(idxBuf.buffer).setUint32(0, index, false);
  return idxBuf;
}

/** Derive a 48-byte FIPS 205 SLH-DSA-SHA2-128s seed for hybrid vault `index`. */
export function deriveVaultSeed48(
  masterSecret64: Uint8Array,
  network: BchNetworkId,
  version: VaultScriptVersion,
  index: number
): Uint8Array {
  if (masterSecret64.length !== 64) {
    throw new Error("Master vault secret must be 64 bytes");
  }
  const info = concatBytes(
    utf8ToBytes(`${VAULT_DERIVE_DOMAIN_STR}|${network}|${version}|slhdsa|`),
    encodeIndexBe4(index)
  );
  return hmac(sha512, masterSecret64, info).slice(0, SLHDSA_SEED_SIZE);
}

/** Derive a valid 32-byte secp256k1 private key for hybrid vault `index`. */
export function deriveVaultSecp256k1PrivKey32(
  masterSecret64: Uint8Array,
  network: BchNetworkId,
  version: VaultScriptVersion,
  index: number
): Uint8Array {
  if (masterSecret64.length !== 64) {
    throw new Error("Master vault secret must be 64 bytes");
  }
  const idxBuf = encodeIndexBe4(index);
  for (let ctr = 0; ctr < 256; ctr++) {
    const info = concatBytes(
      utf8ToBytes(`${VAULT_DERIVE_DOMAIN_STR}|${network}|${version}|secp256k1|`),
      idxBuf,
      ctr === 0 ? new Uint8Array(0) : Uint8Array.of(ctr)
    );
    const cand = hmac(sha512, masterSecret64, info).slice(0, SECP256K1_PRIVKEY_SIZE);
    if (secp256k1ValidatePrivkey(cand)) {
      return cand;
    }
  }
  throw new Error("Failed to derive valid secp256k1 private key");
}

/**
 * Derive one deterministic Hybrid (secp256k1 Schnorr + SLH-DSA-128s) P2SH32 vault (`#index`).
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
  const secp256k1PrivKey = deriveVaultSecp256k1PrivKey32(
    params.masterSecret64,
    params.network,
    params.version,
    params.index
  );
  const secp256k1Pubkey33 = secp256k1DerivePubkey33(secp256k1PrivKey);

  const slhdsaSeed48 = deriveVaultSeed48(
    params.masterSecret64,
    params.network,
    params.version,
    params.index
  );
  const slhdsaKp = slhdsaKeygenSeeded(slhdsaSeed48);
  const compoundPubkey66 = buildHybridCompoundPubkey(secp256k1Pubkey33, slhdsaKp.publicKey);

  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const compiled = compileVaultContract(compoundPubkey66, prefix, params.version);
  const record = compiledToRecord(compiled, {
    id: `${params.network}:${params.version}:${compiled.redeemHash32Hex.slice(0, 16)}`,
    label: params.label ?? `Hybrid Vault #${params.index}`,
    index: params.index,
    sourceMode: params.sourceMode,
    network: params.network,
    quantumSafe: params.quantumSafe,
    hasSecret: true,
  });
  return {
    record,
    secp256k1PrivKey,
    slhdsaSecretKey: slhdsaKp.secretKey,
    slhdsaSeed48,
  };
}

/**
 * Import a spendable hybrid vault from:
 *   - Combined 96-byte hex (`192 hex`: `32B secp256k1PrivKey || 64B slhdsaSecretKey`), OR
 *   - Combined 80-byte hex (`160 hex`: `32B secp256k1PrivKey || 48B slhdsaSeed48`), OR
 *   - Separate `{ secp256k1PrivKeyHex, slhdsaSeckeyOrSeedHex }`.
 * Cryptographically validates both legs (validates secp256k1 scalar & re-derives PK.root).
 */
export function importSpendableVault(params: {
  combinedSecretHex?: string;
  secp256k1PrivKeyHex?: string;
  slhdsaSeckeyOrSeedHex?: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  label?: string;
}): DerivedVaultWithSecret {
  let secp256k1PrivKey: Uint8Array;
  let slhdsaRaw: Uint8Array;

  if (params.combinedSecretHex) {
    const combined = hexToBytes(params.combinedSecretHex.trim());
    if (
      combined.length !== SECP256K1_PRIVKEY_SIZE + SLHDSA_SECKEY_SIZE &&
      combined.length !== SECP256K1_PRIVKEY_SIZE + SLHDSA_SEED_SIZE
    ) {
      throw new Error(
        `Expected 96-byte (192 hex) or 80-byte (160 hex) hybrid secret key, got ${combined.length} bytes`
      );
    }
    secp256k1PrivKey = combined.slice(0, SECP256K1_PRIVKEY_SIZE);
    slhdsaRaw = combined.slice(SECP256K1_PRIVKEY_SIZE);
  } else if (params.secp256k1PrivKeyHex && params.slhdsaSeckeyOrSeedHex) {
    secp256k1PrivKey = hexToBytes(params.secp256k1PrivKeyHex.trim());
    slhdsaRaw = hexToBytes(params.slhdsaSeckeyOrSeedHex.trim());
  } else {
    throw new Error("Both secp256k1 private key and SLH-DSA secret key/seed are required");
  }

  const secp256k1Pubkey33 = secp256k1DerivePubkey33(secp256k1PrivKey);

  let slhdsaSecretKey: Uint8Array;
  let slhdsaPubkey32: Uint8Array;
  let slhdsaSeed48: Uint8Array | undefined;

  if (slhdsaRaw.length === SLHDSA_SECKEY_SIZE) {
    slhdsaPubkey32 = slhdsaValidateSeckey(slhdsaRaw);
    slhdsaSecretKey = slhdsaRaw.slice();
    slhdsaSeed48 = slhdsaRaw.slice(0, SLHDSA_SEED_SIZE);
  } else if (slhdsaRaw.length === SLHDSA_SEED_SIZE) {
    const kp = slhdsaKeygenSeeded(slhdsaRaw);
    slhdsaSecretKey = kp.secretKey;
    slhdsaPubkey32 = kp.publicKey;
    slhdsaSeed48 = slhdsaRaw.slice();
  } else {
    throw new Error(
      `Expected 64-byte SLH-DSA secret key or 48-byte seed, got ${slhdsaRaw.length} bytes`
    );
  }

  const compoundPubkey66 = buildHybridCompoundPubkey(secp256k1Pubkey33, slhdsaPubkey32);
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const compiled = compileVaultContract(compoundPubkey66, prefix, params.version);
  const record = compiledToRecord(compiled, {
    id: `${params.network}:${params.version}:${compiled.redeemHash32Hex.slice(0, 16)}`,
    label: params.label ?? `Imported Vault ${compiled.slhdsaPubkey32Hex.slice(0, 8)}`,
    index: -1,
    sourceMode: "imported",
    network: params.network,
    quantumSafe: true,
    hasSecret: true,
  });

  return { record, secp256k1PrivKey, slhdsaSecretKey, slhdsaSeed48 };
}

// ─── AES-256-GCM Encrypted Vault Backup (scrypt N=32768 + Web Crypto) ──────────

export interface DecryptedVaultBackupSecret {
  secp256k1PrivKeyHex: string;
  slhdsaSeckeyHex: string;
  slhdsaSeed48Hex?: string;
  label: string;
  network: BchNetworkId;
  version: VaultScriptVersion;
  compoundPubkey66Hex: string;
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
  secp256k1PrivKey: Uint8Array;
  slhdsaSecretKey: Uint8Array;
  slhdsaSeed48?: Uint8Array;
  backupPassphrase: string;
}): Promise<EncryptedVaultBackupV2> {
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
      secp256k1PrivKeyHex: bytesToHex(params.secp256k1PrivKey),
      slhdsaSeckeyHex: bytesToHex(params.slhdsaSecretKey),
      ...(params.slhdsaSeed48 ? { slhdsaSeed48Hex: bytesToHex(params.slhdsaSeed48) } : {}),
      compoundPubkey66Hex: params.record.compoundPubkey66Hex,
    })
  );

  const aad = utf8ToBytes(
    `${params.record.network}|${params.record.version}|${params.record.compoundPubkey66Hex}`
  );
  const ctBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv as Uint8Array<ArrayBuffer>,
      additionalData: aad as Uint8Array<ArrayBuffer>,
    },
    aesKey,
    plaintext as Uint8Array<ArrayBuffer>
  );
  plaintext.fill(0);

  return {
    format: "bch-sphincs-vault-encrypted-backup-v2",
    exportedAt: new Date().toISOString(),
    network: params.record.network,
    version: params.record.version,
    label: params.record.label,
    index: params.record.index,
    compoundPubkey66Hex: params.record.compoundPubkey66Hex,
    secp256k1Pubkey33Hex: params.record.secp256k1Pubkey33Hex,
    slhdsaPubkey32Hex: params.record.slhdsaPubkey32Hex,
    cashAddr: params.record.cashAddr,
    ...(params.record.tokenCashAddr ? { tokenCashAddr: params.record.tokenCashAddr } : {}),
    kdf: { name: "scrypt", N: 32768, r: 8, p: 1, saltHex: bytesToHex(salt) },
    cipher: { name: "AES-256-GCM", ivHex: bytesToHex(iv) },
    ciphertextHex: bytesToHex(new Uint8Array(ctBuf)),
  };
}

export async function decryptVaultBackup(
  backup: EncryptedVaultBackupV2,
  backupPassphrase: string
): Promise<DecryptedVaultBackupSecret> {
  if (backup.format !== "bch-sphincs-vault-encrypted-backup-v2") {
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

  const aad = utf8ToBytes(`${backup.network}|${backup.version}|${backup.compoundPubkey66Hex}`);
  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
      },
      aesKey,
      ciphertext as Uint8Array<ArrayBuffer>
    );
  } catch {
    throw new Error("Wrong backup passphrase or tampered encrypted vault backup");
  }

  const parsed = JSON.parse(new TextDecoder().decode(ptBuf)) as {
    secp256k1PrivKeyHex?: string;
    slhdsaSeckeyHex?: string;
    slhdsaSeed48Hex?: string;
    compoundPubkey66Hex?: string;
  };
  if (!parsed.secp256k1PrivKeyHex || !parsed.slhdsaSeckeyHex) {
    throw new Error("Decrypted backup is missing secp256k1PrivKeyHex or slhdsaSeckeyHex");
  }
  if (parsed.compoundPubkey66Hex && parsed.compoundPubkey66Hex !== backup.compoundPubkey66Hex) {
    throw new Error("Backup compound public key metadata mismatch");
  }

  return {
    secp256k1PrivKeyHex: parsed.secp256k1PrivKeyHex,
    slhdsaSeckeyHex: parsed.slhdsaSeckeyHex,
    slhdsaSeed48Hex: parsed.slhdsaSeed48Hex,
    label: backup.label,
    network: backup.network,
    version: backup.version,
    compoundPubkey66Hex: backup.compoundPubkey66Hex,
  };
}

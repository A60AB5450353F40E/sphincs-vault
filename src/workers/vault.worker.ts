/**
 * Dedicated Web Worker for isolated post-quantum key custody, FIPS 205 SLH-DSA-SHA2-128s
 * signing, AES-256-GCM backup encryption, and official `@bitauth/libauth` BCH_2026_05 VM verification.
 *
 * Security isolation:
 *   - `masterSecret` and all SLH-DSA `secretKey` / `seed48` `Uint8Array` buffers live
 *     strictly inside this worker and NEVER cross back to the main thread / React state.
 *   - `lock_all` explicitly zeroes every `Uint8Array` secret buffer (`.fill(0)`) before clearing.
 */

import { bytesToHex, hexToBytes } from "../lib/crypto/bytes";
import type { CashAddrPrefix } from "../lib/bch/cashaddr";
import type { BchNetworkId } from "../lib/network/config";
import type { FulcrumTokenData, FulcrumUtxo } from "../lib/network/fulcrum";
import {
  type EncryptedVaultBackupV2,
  type VaultRecord,
  computeWalletAnchor,
  decryptVaultBackup,
  deriveDeterministicVault,
  deriveMasterSecretFromMnemonic,
  deriveMasterSecretFromWallet,
  encryptVaultBackup,
  generatePqVaultMnemonic,
  importSpendableVault,
  isPassphraseQuantumSafe,
  validatePqMnemonic,
} from "../lib/vault/derivation";
import type { VaultScriptVersion } from "../lib/vault/script";
import {
  type SignedVaultTransaction,
  type TokenTransferSpec,
  type VaultSpendUtxo,
  buildAndSignVaultSpend,
  fulcrumTokenToLibauth,
} from "../lib/vault/transactions";
import {
  type LibauthTxVerificationResult,
  verifyTransactionWithLibauth,
} from "../lib/vault/vm";

export interface SerializableVaultSpendUtxo {
  vaultId: string;
  txid: string;
  vout: number;
  valueSat: string;
  lockingScriptHex: string;
  redeemScriptHex: string;
  compoundPubkey66Hex: string;
  version: VaultScriptVersion;
  token?: FulcrumTokenData;
}

export interface SerializableTokenTransferSpec {
  category: string;
  ftAmount: string;
  sendNft: boolean;
  nftCapability?: "none" | "mutable" | "minting";
  nftCommitmentHex?: string;
}

export type VaultWorkerRequest =
  | {
      id: number;
      type: "unlock_wallet";
      signatureBase64: string;
      quantumPassphrase: string;
      network: BchNetworkId;
      version: VaultScriptVersion;
      startIndex: number;
      count: number;
    }
  | {
      id: number;
      type: "unlock_mnemonic";
      mnemonic: string;
      passphrase: string;
      network: BchNetworkId;
      version: VaultScriptVersion;
      startIndex: number;
      count: number;
    }
  | {
      id: number;
      type: "derive_batch";
      network: BchNetworkId;
      version: VaultScriptVersion;
      startIndex: number;
      count: number;
    }
  | {
      id: number;
      type: "import_secret";
      combinedSecretHex?: string;
      secp256k1PrivKeyHex?: string;
      slhdsaSeckeyOrSeedHex?: string;
      network: BchNetworkId;
      version: VaultScriptVersion;
      label?: string;
    }
  | {
      id: number;
      type: "import_encrypted_backup";
      backup: EncryptedVaultBackupV2;
      backupPassphrase: string;
      expectedNetwork: BchNetworkId;
      labelOverride?: string;
    }
  | {
      id: number;
      type: "export_encrypted_backup";
      vaultId: string;
      backupPassphrase: string;
    }
  | {
      id: number;
      type: "lock_all";
    }
  | {
      id: number;
      type: "sign_spend";
      utxos: SerializableVaultSpendUtxo[];
      recipientAddress: string;
      bchAmountSat: string;
      sendMaxBch: boolean;
      sendMinimalTokenSats?: boolean;
      changeLockingScriptHex: string;
      feeRateSatPerByte: number;
      tokenTransfer?: SerializableTokenTransferSpec;
      opReturnText?: string;
      prefix: CashAddrPrefix;
      feeSponsor?: {
        walletAddress: string;
        plainUtxos: FulcrumUtxo[];
      };
    }
  | {
      id: number;
      type: "generate_mnemonic";
      wordCount: 12 | 24;
    }
  | {
      id: number;
      type: "validate_mnemonic";
      mnemonic: string;
    }
  | {
      id: number;
      type: "verify_raw_tx";
      rawTxHex: string;
      sourceOutputs: Array<{
        lockingScriptHex: string;
        valueSat: string;
        token?: FulcrumTokenData;
      }>;
    };

export type VaultWorkerResponse =
  | {
      id: number;
      type: "progress";
      stage: string;
      fraction: number;
    }
  | {
      id: number;
      type: "unlock_result";
      quantumSafe: boolean;
      vaults: VaultRecord[];
    }
  | {
      id: number;
      type: "derive_batch_result";
      vaults: VaultRecord[];
    }
  | {
      id: number;
      type: "import_secret_result";
      vault: VaultRecord;
    }
  | {
      id: number;
      type: "export_backup_result";
      backup: EncryptedVaultBackupV2;
    }
  | {
      id: number;
      type: "lock_result";
    }
  | {
      id: number;
      type: "sign_spend_result";
      tx: SignedVaultTransaction;
    }
  | {
      id: number;
      type: "generate_mnemonic_result";
      mnemonic: string;
    }
  | {
      id: number;
      type: "validate_mnemonic_result";
      valid: boolean;
      error?: string;
    }
  | {
      id: number;
      type: "verify_raw_tx_result";
      verification: LibauthTxVerificationResult;
    }
  | {
      id: number;
      type: "error";
      message: string;
    };

// ─── Worker-Isolated In-Memory Secret Store (NEVER sent to main thread) ────────

interface WorkerMasterSession {
  masterSecret: Uint8Array;
  sourceMode: "wallet-passphrase" | "pq-mnemonic";
  quantumSafe: boolean;
  network: BchNetworkId;
  version: VaultScriptVersion;
}

interface WorkerVaultSecret {
  record: VaultRecord;
  secp256k1PrivKey: Uint8Array;
  slhdsaSecretKey: Uint8Array;
  slhdsaSeed48?: Uint8Array;
}

let activeSession: WorkerMasterSession | null = null;
const vaultSecrets = new Map<string, WorkerVaultSecret>();

function clearMasterSession(): void {
  if (activeSession) {
    activeSession.masterSecret.fill(0);
    activeSession = null;
  }
}

function wipeEntry(entry: WorkerVaultSecret): void {
  entry.secp256k1PrivKey.fill(0);
  entry.slhdsaSecretKey.fill(0);
  entry.slhdsaSeed48?.fill(0);
}

function zeroAndClearAllSecrets(): void {
  clearMasterSession();
  for (const entry of vaultSecrets.values()) {
    wipeEntry(entry);
  }
  vaultSecrets.clear();
}

function post(msg: VaultWorkerResponse): void {
  self.postMessage(msg);
}

function deriveAndStoreBatch(
  id: number,
  session: WorkerMasterSession,
  startIndex: number,
  count: number
): VaultRecord[] {
  const vaults: VaultRecord[] = [];
  for (let i = 0; i < count; i++) {
    const idx = startIndex + i;
    post({
      id,
      type: "progress",
      stage: `Deriving Hybrid Vault #${idx} (${i + 1}/${count})`,
      fraction: 0.25 + (i / Math.max(count, 1)) * 0.72,
    });
    const derived = deriveDeterministicVault({
      masterSecret64: session.masterSecret,
      index: idx,
      network: session.network,
      version: session.version,
      sourceMode: session.sourceMode,
      quantumSafe: session.quantumSafe,
    });
    const existing = vaultSecrets.get(derived.record.id);
    if (existing) wipeEntry(existing);
    vaultSecrets.set(derived.record.id, derived);
    vaults.push(derived.record);
  }
  post({ id, type: "progress", stage: "Vault derivation complete", fraction: 1.0 });
  return vaults;
}

self.onmessage = async (event: MessageEvent<VaultWorkerRequest>) => {
  const req = event.data;
  try {
    if (req.type === "lock_all") {
      zeroAndClearAllSecrets();
      post({ id: req.id, type: "lock_result" });
      return;
    }

    if (req.type === "unlock_wallet") {
      post({
        id: req.id,
        type: "progress",
        stage: "Stretching wallet anchor + Quantum Passphrase (scrypt N=32768)…",
        fraction: 0.08,
      });
      zeroAndClearAllSecrets();
      const anchor = computeWalletAnchor(req.signatureBase64);
      const masterSecret = deriveMasterSecretFromWallet(anchor, req.quantumPassphrase);
      anchor.fill(0);
      const quantumSafe = isPassphraseQuantumSafe(req.quantumPassphrase);
      activeSession = {
        masterSecret,
        sourceMode: "wallet-passphrase",
        quantumSafe,
        network: req.network,
        version: req.version,
      };
      const vaults = deriveAndStoreBatch(req.id, activeSession, req.startIndex, req.count);
      post({
        id: req.id,
        type: "unlock_result",
        quantumSafe,
        vaults,
      });
      return;
    }

    if (req.type === "unlock_mnemonic") {
      post({
        id: req.id,
        type: "progress",
        stage: "Deriving post-quantum master seed (libauth BIP-39 PBKDF2-SHA512)…",
        fraction: 0.08,
      });
      zeroAndClearAllSecrets();
      const masterSecret = deriveMasterSecretFromMnemonic(req.mnemonic, req.passphrase);
      activeSession = {
        masterSecret,
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
        network: req.network,
        version: req.version,
      };
      const vaults = deriveAndStoreBatch(req.id, activeSession, req.startIndex, req.count);
      post({
        id: req.id,
        type: "unlock_result",
        quantumSafe: true,
        vaults,
      });
      return;
    }

    if (req.type === "derive_batch") {
      if (!activeSession) {
        throw new Error("Vault session is locked — unlock again to derive additional vaults.");
      }
      if (activeSession.network !== req.network || activeSession.version !== req.version) {
        throw new Error(
          `Session mismatch (${activeSession.network}/${activeSession.version} vs ${req.network}/${req.version}). Re-unlock for the active network and script version.`
        );
      }
      const vaults = deriveAndStoreBatch(req.id, activeSession, req.startIndex, req.count);
      post({ id: req.id, type: "derive_batch_result", vaults });
      return;
    }

    if (req.type === "import_secret") {
      post({
        id: req.id,
        type: "progress",
        stage: "Validating secp256k1 + SLH-DSA-SHA2-128s secret keys…",
        fraction: 0.35,
      });
      const imported = importSpendableVault({
        combinedSecretHex: req.combinedSecretHex,
        secp256k1PrivKeyHex: req.secp256k1PrivKeyHex,
        slhdsaSeckeyOrSeedHex: req.slhdsaSeckeyOrSeedHex,
        network: req.network,
        version: req.version,
        label: req.label,
      });
      const existing = vaultSecrets.get(imported.record.id);
      if (existing) wipeEntry(existing);
      vaultSecrets.set(imported.record.id, imported);
      post({ id: req.id, type: "progress", stage: "Hybrid keys validated & isolated in worker", fraction: 1.0 });
      post({ id: req.id, type: "import_secret_result", vault: imported.record });
      return;
    }

    if (req.type === "import_encrypted_backup") {
      post({
        id: req.id,
        type: "progress",
        stage: "Decrypting AES-256-GCM hybrid vault backup (scrypt N=32768)…",
        fraction: 0.25,
      });
      if (req.backup.version !== "v3-hybrid-cashtokens") {
        throw new Error("Only v3-hybrid-cashtokens vault backups are supported.");
      }
      if (req.backup.network !== req.expectedNetwork) {
        throw new Error(
          `Backup belongs to "${req.backup.network}", but active network is "${req.expectedNetwork}". Switch networks first.`
        );
      }
      const decrypted = await decryptVaultBackup(req.backup, req.backupPassphrase);
      post({
        id: req.id,
        type: "progress",
        stage: "Validating decrypted secp256k1 + SLH-DSA-SHA2-128s keys…",
        fraction: 0.65,
      });
      const imported = importSpendableVault({
        secp256k1PrivKeyHex: decrypted.secp256k1PrivKeyHex,
        slhdsaSeckeyOrSeedHex: decrypted.slhdsaSeckeyHex,
        network: decrypted.network,
        version: decrypted.version,
        label: req.labelOverride || decrypted.label,
      });
      if (imported.record.compoundPubkey66Hex !== decrypted.compoundPubkey66Hex) {
        wipeEntry(imported);
        throw new Error("Decrypted secret keys do not match backup compound public key");
      }
      const existing = vaultSecrets.get(imported.record.id);
      if (existing) wipeEntry(existing);
      vaultSecrets.set(imported.record.id, imported);
      post({ id: req.id, type: "import_secret_result", vault: imported.record });
      return;
    }

    if (req.type === "export_encrypted_backup") {
      const entry = vaultSecrets.get(req.vaultId);
      if (!entry) {
        throw new Error("Vault secret is not unlocked in worker memory");
      }
      post({
        id: req.id,
        type: "progress",
        stage: "Encrypting vault secret with scrypt + AES-256-GCM…",
        fraction: 0.5,
      });
      const backup = await encryptVaultBackup({
        record: entry.record,
        secp256k1PrivKey: entry.secp256k1PrivKey,
        slhdsaSecretKey: entry.slhdsaSecretKey,
        slhdsaSeed48: entry.slhdsaSeed48,
        backupPassphrase: req.backupPassphrase,
      });
      post({ id: req.id, type: "export_backup_result", backup });
      return;
    }

    if (req.type === "sign_spend") {
      const utxos: VaultSpendUtxo[] = req.utxos.map((u) => {
        const entry = vaultSecrets.get(u.vaultId);
        if (!entry) {
          throw new Error(
            `Vault ${u.vaultId} is locked — unlock your session in memory to sign spends.`
          );
        }
        if (
          entry.record.compoundPubkey66Hex !== u.compoundPubkey66Hex ||
          entry.record.version !== u.version
        ) {
          throw new Error("Vault identity mismatch between UI request and worker key store");
        }
        return {
          txid: u.txid,
          vout: u.vout,
          valueSat: BigInt(u.valueSat),
          lockingScriptHex: u.lockingScriptHex,
          redeemScriptHex: u.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(entry.secp256k1PrivKey),
          slhdsaSeckeyHex: bytesToHex(entry.slhdsaSecretKey),
          compoundPubkey66Hex: u.compoundPubkey66Hex,
          version: u.version,
          token: u.token,
        };
      });

      const tokenTransfer: TokenTransferSpec | undefined = req.tokenTransfer
        ? {
            ...req.tokenTransfer,
            ftAmount: BigInt(req.tokenTransfer.ftAmount),
          }
        : undefined;

      const tx = buildAndSignVaultSpend(
        {
          utxos,
          recipientAddress: req.recipientAddress,
          bchAmountSat: BigInt(req.bchAmountSat),
          sendMaxBch: req.sendMaxBch,
          sendMinimalTokenSats: req.sendMinimalTokenSats,
          changeLockingScriptHex: req.changeLockingScriptHex,
          feeRateSatPerByte: req.feeRateSatPerByte,
          tokenTransfer,
          opReturnText: req.opReturnText,
          prefix: req.prefix,
          feeSponsor: req.feeSponsor,
        },
        (stage, fraction) => {
          post({ id: req.id, type: "progress", stage, fraction });
        }
      );

      post({ id: req.id, type: "sign_spend_result", tx });
      return;
    }

    if (req.type === "generate_mnemonic") {
      const mnemonic = generatePqVaultMnemonic(req.wordCount === 24 ? 256 : 128);
      post({ id: req.id, type: "generate_mnemonic_result", mnemonic });
      return;
    }

    if (req.type === "validate_mnemonic") {
      const res = validatePqMnemonic(req.mnemonic);
      post({
        id: req.id,
        type: "validate_mnemonic_result",
        valid: res.valid,
        ...(res.valid ? {} : { error: res.error }),
      });
      return;
    }

    if (req.type === "verify_raw_tx") {
      const sourceOutputs = req.sourceOutputs.map((o) => ({
        lockingBytecode: hexToBytes(o.lockingScriptHex),
        valueSatoshis: BigInt(o.valueSat),
        ...(o.token ? { token: fulcrumTokenToLibauth(o.token) } : {}),
      }));
      const verification = verifyTransactionWithLibauth(req.rawTxHex, sourceOutputs);
      post({ id: req.id, type: "verify_raw_tx_result", verification });
      return;
    }
  } catch (err) {
    post({
      id: req.id,
      type: "error",
      message: err instanceof Error ? err.message : String(err),
    });
  }
};

"use client";

import type {
  SerializableTokenTransferSpec,
  SerializableVaultSpendUtxo,
  VaultWorkerRequest,
  VaultWorkerResponse,
} from "@/workers/vault.worker";
import type { CashAddrPrefix } from "../bch/cashaddr";
import type { BchNetworkId } from "../network/config";
import type { FulcrumTokenData, FulcrumUtxo } from "../network/fulcrum";
import type { EncryptedVaultBackupV2, VaultRecord } from "./public";
import type { VaultScriptVersion } from "./script";
import type { SignedVaultTransaction } from "./transactions";
import type { LibauthTxVerificationResult } from "./vm";

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

export interface VaultCryptoProgress {
  stage: string;
  fraction: number;
}

interface PendingJob {
  resolve: (res: VaultWorkerResponse) => void;
  reject: (err: Error) => void;
  onProgress?: (p: VaultCryptoProgress) => void;
}

class VaultWorkerClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingJob>();

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(new URL("../../workers/vault.worker.ts", import.meta.url), {
        type: "module",
      });
      this.worker.onmessage = (event: MessageEvent<VaultWorkerResponse>) => {
        const msg = event.data;
        const job = this.pending.get(msg.id);
        if (!job) return;
        if (msg.type === "progress") {
          job.onProgress?.({ stage: msg.stage, fraction: msg.fraction });
          return;
        }
        this.pending.delete(msg.id);
        if (msg.type === "error") {
          job.reject(new Error(msg.message));
        } else {
          job.resolve(msg);
        }
      };
      this.worker.onerror = (err) => {
        const error = new Error(err.message || "SPHINCS+ Web Worker crashed");
        for (const [, job] of this.pending) job.reject(error);
        this.pending.clear();
        this.worker?.terminate();
        this.worker = null;
      };
    }
    return this.worker;
  }

  private run(
    req: DistributiveOmit<VaultWorkerRequest, "id">,
    onProgress?: (p: VaultCryptoProgress) => void
  ): Promise<VaultWorkerResponse> {
    const id = this.nextId++;
    const worker = this.ensureWorker();
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, onProgress });
      worker.postMessage({ ...req, id });
    });
  }

  async unlockFromWallet(params: {
    signatureBase64: string;
    quantumPassphrase: string;
    network: BchNetworkId;
    version: VaultScriptVersion;
    startIndex: number;
    count: number;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<{ quantumSafe: boolean; vaults: VaultRecord[] }> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "unlock_wallet", ...rest }, onProgress);
    if (res.type !== "unlock_result") throw new Error(`Unexpected response: ${res.type}`);
    return { quantumSafe: res.quantumSafe, vaults: res.vaults };
  }

  async unlockFromMnemonic(params: {
    mnemonic: string;
    passphrase: string;
    network: BchNetworkId;
    version: VaultScriptVersion;
    startIndex: number;
    count: number;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<{ quantumSafe: boolean; vaults: VaultRecord[] }> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "unlock_mnemonic", ...rest }, onProgress);
    if (res.type !== "unlock_result") throw new Error(`Unexpected response: ${res.type}`);
    return { quantumSafe: res.quantumSafe, vaults: res.vaults };
  }

  async deriveBatch(params: {
    network: BchNetworkId;
    version: VaultScriptVersion;
    startIndex: number;
    count: number;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<VaultRecord[]> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "derive_batch", ...rest }, onProgress);
    if (res.type !== "derive_batch_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.vaults;
  }

  async importSecret(params: {
    combinedSecretHex?: string;
    secp256k1PrivKeyHex?: string;
    slhdsaSeckeyOrSeedHex?: string;
    network: BchNetworkId;
    version: VaultScriptVersion;
    label?: string;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<VaultRecord> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "import_secret", ...rest }, onProgress);
    if (res.type !== "import_secret_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.vault;
  }

  async importEncryptedBackup(params: {
    backup: EncryptedVaultBackupV2;
    backupPassphrase: string;
    expectedNetwork: BchNetworkId;
    labelOverride?: string;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<VaultRecord> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "import_encrypted_backup", ...rest }, onProgress);
    if (res.type !== "import_secret_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.vault;
  }

  async exportEncryptedBackup(params: {
    vaultId: string;
    backupPassphrase: string;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<EncryptedVaultBackupV2> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "export_encrypted_backup", ...rest }, onProgress);
    if (res.type !== "export_backup_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.backup;
  }

  async lockAll(): Promise<void> {
    if (!this.worker) return;
    await this.run({ type: "lock_all" }).catch(() => undefined);
  }

  async signSpend(params: {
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
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<SignedVaultTransaction> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "sign_spend", ...rest }, onProgress);
    if (res.type !== "sign_spend_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.tx;
  }

  async generateMnemonic(wordCount: 12 | 24 = 12): Promise<string> {
    const res = await this.run({ type: "generate_mnemonic", wordCount });
    if (res.type !== "generate_mnemonic_result") {
      throw new Error(`Unexpected response: ${res.type}`);
    }
    return res.mnemonic;
  }

  async validateMnemonic(mnemonic: string): Promise<{ valid: boolean; error?: string }> {
    const res = await this.run({ type: "validate_mnemonic", mnemonic });
    if (res.type !== "validate_mnemonic_result") {
      throw new Error(`Unexpected response: ${res.type}`);
    }
    return { valid: res.valid, error: res.error };
  }

  async verifyRawTx(params: {
    rawTxHex: string;
    sourceOutputs: Array<{
      lockingScriptHex: string;
      valueSat: string;
      token?: FulcrumTokenData;
    }>;
  }): Promise<LibauthTxVerificationResult> {
    const res = await this.run({ type: "verify_raw_tx", ...params });
    if (res.type !== "verify_raw_tx_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.verification;
  }
}

let singleton: VaultWorkerClient | null = null;

export function getVaultWorker(): VaultWorkerClient {
  if (!singleton) singleton = new VaultWorkerClient();
  return singleton;
}

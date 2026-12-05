"use client";

import React, { useState } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Lock,
  ShieldCheck,
  Sparkles,
  Upload,
  Wallet,
  X,
} from "lucide-react";
import { useWallet } from "@/contexts/WalletContext";
import {
  type EncryptedVaultBackupV2,
  QUANTUM_SAFE_MIN_BITS,
  type VaultRecord,
  buildWalletAnchorMessage,
  createWatchOnlyVault,
  estimatePassphraseBits,
} from "@/lib/vault/public";
import { getVaultWorker } from "@/lib/vault/worker-client";

type UnlockTab = "pq-mnemonic" | "wallet-passphrase" | "import";

const HYBRID_TEMPLATE_EXAMPLE_PK66 =
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
  "08" +
  "e76a8e57b1238d95213301c78c089c0e53558c9f0cbb937df0ccfdda6739ef4a";

export function VaultUnlockPanel({
  isBusy,
  progress,
  canClose = false,
  onClose,
  onOpenConnectModal,
  onUnlockWithWallet,
  onUnlockWithMnemonic,
  onAddWatchVault,
  onImportSecret,
  onImportEncryptedBackup,
}: {
  isBusy: boolean;
  progress: { stage: string; fraction: number } | null;
  canClose?: boolean;
  onClose?: () => void;
  onOpenConnectModal: () => void;
  onUnlockWithWallet: (signatureBase64: string, passphrase: string) => Promise<void>;
  onUnlockWithMnemonic: (mnemonic: string, passphrase: string) => Promise<void>;
  onAddWatchVault: (vault: VaultRecord) => void;
  onImportSecret: (params: {
    combinedSecretHex?: string;
    secp256k1PrivKeyHex?: string;
    slhdsaSeckeyOrSeedHex?: string;
    label?: string;
  }) => Promise<void>;
  onImportEncryptedBackup: (params: {
    backup: EncryptedVaultBackupV2;
    backupPassphrase: string;
    labelOverride?: string;
  }) => Promise<void>;
}) {
  const { connected, address, network, signMessage } = useWallet();
  const [tab, setTab] = useState<UnlockTab>("pq-mnemonic");

  // 12-Word Seed
  const [mnemonic, setMnemonic] = useState("");
  const [mnemonicPass, setMnemonicPass] = useState("");
  const [showMnemonicPass, setShowMnemonicPass] = useState(false);
  const [copiedMnemonic, setCopiedMnemonic] = useState(false);
  const [isGeneratingMnemonic, setIsGeneratingMnemonic] = useState(false);

  // Wallet-Anchored + Passphrase
  const [quantumPass, setQuantumPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [skipConfirm, setSkipConfirm] = useState(false);
  const [showPass, setShowPass] = useState(false);
  const [allowWeakPass, setAllowWeakPass] = useState(false);

  // Watch / Import
  const [importInput, setImportInput] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [backupDecryptPass, setBackupDecryptPass] = useState("");
  const [error, setError] = useState<string | null>(null);

  const hasTypedPass = quantumPass.trim().length > 0;
  const passStrength = estimatePassphraseBits(quantumPass);
  const isPassBelowPq = passStrength.bits < QUANTUM_SAFE_MIN_BITS;

  const isEncryptedBackupJson = (() => {
    const t = importInput.trim();
    if (!t.startsWith("{")) return false;
    try {
      const p = JSON.parse(t) as { format?: string };
      return p.format === "bch-sphincs-vault-encrypted-backup-v2";
    } catch {
      return false;
    }
  })();

  const clearSensitiveInputs = () => {
    setQuantumPass("");
    setConfirmPass("");
    setMnemonic("");
    setMnemonicPass("");
    setShowMnemonicPass(false);
    setImportInput("");
    setBackupDecryptPass("");
    setShowPass(false);
    setAllowWeakPass(false);
  };

  const handleMnemonicUnlock = async () => {
    setError(null);
    const trimmed = mnemonic.trim();
    if (!trimmed) {
      setError("Enter or generate a 12-word BIP-39 seed.");
      return;
    }
    try {
      const validation = await getVaultWorker().validateMnemonic(trimmed);
      if (!validation.valid) {
        setError(validation.error || "Enter a valid 12-word (or 24-word) BIP-39 seed.");
        return;
      }
      await onUnlockWithMnemonic(trimmed, mnemonicPass);
      clearSensitiveInputs();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to unlock vault";
      setError(msg);
      toast.error(msg);
    }
  };

  const handleWalletUnlock = async () => {
    setError(null);
    if (!connected) {
      onOpenConnectModal();
      return;
    }
    const trimmedPass = quantumPass.trim();
    if (!trimmedPass) {
      setError("Enter or generate a Quantum Passphrase.");
      return;
    }
    if (isPassBelowPq && !allowWeakPass) {
      setError(
        `Passphrase is ~${passStrength.bits} bits (below ${QUANTUM_SAFE_MIN_BITS}-bit PQ target). Generate 12 words or confirm the testing override.`
      );
      return;
    }
    if (!skipConfirm && trimmedPass !== confirmPass.trim()) {
      setError("Passphrases do not match.");
      return;
    }

    try {
      const msg = buildWalletAnchorMessage(network);
      toast.info("Approve signature 1/2 in your BCH wallet…");
      const sig1 = await signMessage({
        message: msg,
        userPrompt: "Sign private off-chain anchor (1/2) to derive your SphincsVault",
      });
      toast.info("Approve signature 2/2 to confirm determinism…");
      const sig2 = await signMessage({
        message: msg,
        userPrompt: "Confirm deterministic off-chain anchor (2/2)",
      });
      if (sig1.trim() !== sig2.trim()) {
        throw new Error(
          "Your wallet returned non-deterministic signatures. Please use the 12-Word Seed tab instead."
        );
      }

      await onUnlockWithWallet(sig1, trimmedPass);
      clearSensitiveInputs();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to unlock vaults";
      setError(msg);
      toast.error(msg);
    }
  };

  const handleImport = async () => {
    setError(null);
    const trimmed = importInput.trim();
    if (!trimmed) {
      setError(
        "Paste a 66-byte compound pubkey hex (132 hex), 80/96-byte hybrid secret hex, or backup JSON."
      );
      return;
    }
    try {
      if (trimmed.startsWith("{")) {
        const parsed = JSON.parse(trimmed) as Partial<EncryptedVaultBackupV2> & {
          secp256k1PrivKeyHex?: string;
          slhdsaSeckeyHex?: string;
          slhdsaSeed48Hex?: string;
          compoundPubkey66Hex?: string;
          label?: string;
          version?: string;
        };

        if (parsed.version && parsed.version !== "v3-hybrid-cashtokens") {
          throw new Error(
            `Incompatible vault version "${parsed.version}" (expected v3-hybrid-cashtokens).`
          );
        }

        if (parsed.format === "bch-sphincs-vault-encrypted-backup-v2") {
          if (!backupDecryptPass) {
            setError("Enter the backup passphrase to decrypt this file.");
            return;
          }
          await onImportEncryptedBackup({
            backup: parsed as EncryptedVaultBackupV2,
            backupPassphrase: backupDecryptPass,
            labelOverride: importLabel.trim() || undefined,
          });
          clearSensitiveInputs();
          toast.success("Decrypted and unlocked hybrid vault in Web Worker");
          return;
        }

        const slhdsaSecret = parsed.slhdsaSeckeyHex || parsed.slhdsaSeed48Hex;
        if (parsed.secp256k1PrivKeyHex && slhdsaSecret) {
          await onImportSecret({
            secp256k1PrivKeyHex: parsed.secp256k1PrivKeyHex,
            slhdsaSeckeyOrSeedHex: slhdsaSecret,
            label: importLabel.trim() || parsed.label || "Imported Hybrid Vault",
          });
          clearSensitiveInputs();
          toast.success("Imported hybrid vault into isolated Web Worker");
          return;
        }
        if (parsed.compoundPubkey66Hex) {
          const rec = createWatchOnlyVault({
            compoundPubkey66Hex: parsed.compoundPubkey66Hex,
            network,
            label: importLabel.trim() || parsed.label || "Watch Vault",
          });
          onAddWatchVault(rec);
          clearSensitiveInputs();
          toast.success(`Added watch-only vault ${rec.label}`);
          return;
        }
        throw new Error(
          "JSON does not contain an encrypted backup, hybrid secret keys, or 66-byte compound public key."
        );
      }

      const hexClean = trimmed.replace(/^0x/i, "");
      if (hexClean.length === 132) {
        const rec = createWatchOnlyVault({
          compoundPubkey66Hex: hexClean,
          network,
          label: importLabel.trim() || undefined,
        });
        onAddWatchVault(rec);
        clearSensitiveInputs();
        toast.success(`Watching ${rec.label}`);
      } else if (hexClean.length === 160 || hexClean.length === 192) {
        await onImportSecret({
          combinedSecretHex: hexClean,
          label: importLabel.trim() || undefined,
        });
        clearSensitiveInputs();
        toast.success("Imported hybrid vault into isolated Web Worker");
      } else {
        throw new Error(
          "Expected 132 hex (66B compound pubkey), 160 hex (32B secp + 48B SLH-DSA seed), 192 hex (32B secp + 64B SLH-DSA seckey), or backup JSON."
        );
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid import input");
    }
  };

  const loadHybridExample = () => {
    const rec = createWatchOnlyVault({
      compoundPubkey66Hex: HYBRID_TEMPLATE_EXAMPLE_PK66,
      network,
      label: "CHIP-2026-06 Template Example",
    });
    onAddWatchVault(rec);
    toast.success("Loaded watch-only hybrid template vault");
  };

  return (
    <div className="glass-card rounded-2xl p-6 sm:p-7">
      <div className="mb-6 flex items-start justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-white">
            Hybrid Quantum-Safe BCH Vaults
          </h1>
          <p className="mt-1 text-sm text-[#9EB0CE]">
            CHIP-2026-06 Hybrid secp256k1 Schnorr + SLH-DSA-128s for BCH &amp; CashTokens. Secrets
            stay in RAM only.
          </p>
        </div>
        {canClose && onClose && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close unlock panel"
            className="rounded-lg p-1.5 text-[#9EB0CE] hover:bg-white/5 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        )}
      </div>

      {/* 3 Simple Tabs */}
      <div className="mb-6 grid grid-cols-3 gap-1.5 rounded-xl border border-white/10 bg-[#0A101D] p-1">
        <button
          type="button"
          onClick={() => {
            setTab("pq-mnemonic");
            setError(null);
          }}
          className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2.5 text-sm font-semibold transition ${
            tab === "pq-mnemonic"
              ? "bg-[#12C87E]/18 text-[#24DDA2]"
              : "text-[#9EB0CE] hover:text-white"
          }`}
        >
          <ShieldCheck className="h-4 w-4 shrink-0" />
          <span className="truncate">12-Word Seed</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setTab("wallet-passphrase");
            setError(null);
          }}
          className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2.5 text-sm font-semibold transition ${
            tab === "wallet-passphrase"
              ? "bg-[#A794FF]/18 text-[#C4B5FD]"
              : "text-[#9EB0CE] hover:text-white"
          }`}
        >
          <Wallet className="h-4 w-4 shrink-0" />
          <span className="truncate">Wallet</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setTab("import");
            setError(null);
          }}
          className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2.5 text-sm font-semibold transition ${
            tab === "import"
              ? "bg-sky-400/18 text-sky-300"
              : "text-[#9EB0CE] hover:text-white"
          }`}
        >
          <Upload className="h-4 w-4 shrink-0" />
          <span className="truncate">Import</span>
        </button>
      </div>

      {/* Tab 1: 12-Word BIP-39 Seed */}
      {tab === "pq-mnemonic" && (
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-2">
            <label className="text-sm font-medium text-white">Recovery Seed</label>
            <div className="flex items-center gap-3">
              {mnemonic && (
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(mnemonic);
                    setCopiedMnemonic(true);
                    setTimeout(() => setCopiedMnemonic(false), 1500);
                  }}
                  className="inline-flex items-center gap-1.5 text-sm text-[#9EB0CE] hover:text-white"
                >
                  {copiedMnemonic ? (
                    <Check className="h-4 w-4 text-[#24DDA2]" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                  Copy
                </button>
              )}
              <button
                type="button"
                disabled={isGeneratingMnemonic}
                onClick={async () => {
                  setIsGeneratingMnemonic(true);
                  try {
                    const gen = await getVaultWorker().generateMnemonic(12);
                    setMnemonic(gen);
                    toast.info("Generated 12-word BIP-39 seed — save it offline!");
                  } catch (e) {
                    toast.error(e instanceof Error ? e.message : "Failed to generate seed");
                  } finally {
                    setIsGeneratingMnemonic(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-[#24DDA2] hover:underline disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4" />
                Generate 12 words
              </button>
            </div>
          </div>

          <textarea
            rows={3}
            value={mnemonic}
            onChange={(e) => setMnemonic(e.target.value)}
            autoComplete="off"
            placeholder="Enter or generate a 12-word BIP-39 recovery phrase…"
            className="w-full rounded-xl border border-white/15 bg-[#070B14] p-3.5 font-mono text-sm leading-relaxed text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
          />

          {!showMnemonicPass ? (
            <button
              type="button"
              onClick={() => setShowMnemonicPass(true)}
              className="text-xs font-medium text-[#9EB0CE] hover:text-white"
            >
              + Add optional BIP-39 passphrase
            </button>
          ) : (
            <input
              type="password"
              value={mnemonicPass}
              onChange={(e) => setMnemonicPass(e.target.value)}
              autoComplete="off"
              placeholder="Optional BIP-39 passphrase"
              className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
            />
          )}

          <button
            type="button"
            disabled={isBusy}
            onClick={handleMnemonicUnlock}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#12C87E] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#24DDA2] disabled:opacity-60"
          >
            <ShieldCheck className="h-5 w-5" />
            Open Vault
          </button>
        </div>
      )}

      {/* Tab 2: Wallet-Anchored + Quantum Passphrase */}
      {tab === "wallet-passphrase" && (
        <div className="space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <label className="text-sm font-medium text-white">Quantum Passphrase</label>
              <button
                type="button"
                disabled={isGeneratingMnemonic}
                onClick={async () => {
                  setIsGeneratingMnemonic(true);
                  try {
                    const gen = await getVaultWorker().generateMnemonic(12);
                    setQuantumPass(gen);
                    setConfirmPass(gen);
                    setSkipConfirm(false);
                    setShowPass(true);
                    toast.info("Generated 12-word phrase — write it down safely!");
                  } catch (e) {
                    toast.error(e instanceof Error ? e.message : "Failed to generate phrase");
                  } finally {
                    setIsGeneratingMnemonic(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-[#C4B5FD] hover:underline disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4" />
                Generate 12 words
              </button>
            </div>

            <div className="relative">
              <input
                type={showPass ? "text" : "password"}
                value={quantumPass}
                onChange={(e) => setQuantumPass(e.target.value)}
                autoComplete="off"
                placeholder="Enter or generate a 12-word passphrase…"
                className="w-full rounded-xl border border-white/15 bg-[#070B14] py-3 pl-4 pr-20 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:border-[#A794FF] focus:outline-none"
              />
              <div className="absolute right-2.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
                {quantumPass && (
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(quantumPass);
                      toast.success("Passphrase copied");
                    }}
                    className="rounded-lg p-1.5 text-[#9EB0CE] hover:text-white"
                    title="Copy"
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowPass((v) => !v)}
                  className="rounded-lg p-1.5 text-[#9EB0CE] hover:text-white"
                  title={showPass ? "Hide" : "Show"}
                >
                  {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {hasTypedPass && !skipConfirm && (
              <input
                type={showPass ? "text" : "password"}
                value={confirmPass}
                onChange={(e) => setConfirmPass(e.target.value)}
                autoComplete="off"
                placeholder="Confirm passphrase"
                className={`w-full rounded-xl border bg-[#070B14] px-4 py-3 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:outline-none ${
                  confirmPass && confirmPass.trim() !== quantumPass.trim()
                    ? "border-red-500/70"
                    : "border-white/15 focus:border-[#A794FF]"
                }`}
              />
            )}

            {hasTypedPass && (
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span
                  className={
                    passStrength.tier === "quantum-safe"
                      ? "font-medium text-[#24DDA2]"
                      : passStrength.tier === "strong"
                        ? "text-emerald-300"
                        : passStrength.tier === "moderate"
                          ? "text-amber-300"
                          : "text-red-400"
                  }
                >
                  {passStrength.label}
                </span>
                <label className="flex cursor-pointer items-center gap-1.5 text-[#9EB0CE]">
                  <input
                    type="checkbox"
                    checked={skipConfirm}
                    onChange={(e) => setSkipConfirm(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[#A794FF]"
                  />
                  Returning user
                </label>
              </div>
            )}

            {hasTypedPass && isPassBelowPq && (
              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-100">
                <input
                  type="checkbox"
                  checked={allowWeakPass}
                  onChange={(e) => setAllowWeakPass(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 accent-amber-500"
                />
                <span>
                  ~{passStrength.bits} bits is below the {QUANTUM_SAFE_MIN_BITS}-bit PQ target
                  (allow for testing).
                </span>
              </label>
            )}
          </div>

          <button
            type="button"
            disabled={isBusy}
            onClick={handleWalletUnlock}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#A794FF] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#b89dfc] disabled:opacity-60"
          >
            <Lock className="h-5 w-5" />
            {connected
              ? `Unlock with Wallet (${address?.slice(0, 14)}…)`
              : "Connect Wallet to Unlock"}
          </button>
        </div>
      )}

      {/* Tab 3: Watch / Import */}
      {tab === "import" && (
        <div className="space-y-4">
          <textarea
            rows={3}
            value={importInput}
            onChange={(e) => setImportInput(e.target.value)}
            placeholder="Paste 66B compound pubkey (132 hex), 80B/96B hybrid secret hex, or encrypted backup JSON…"
            className="w-full rounded-xl border border-white/15 bg-[#070B14] p-3.5 font-mono text-sm leading-relaxed text-white placeholder-[#9EB0CE]/50 focus:border-sky-400 focus:outline-none"
          />

          {isEncryptedBackupJson && (
            <input
              type="password"
              value={backupDecryptPass}
              onChange={(e) => setBackupDecryptPass(e.target.value)}
              autoComplete="off"
              placeholder="Backup decryption passphrase"
              className="w-full rounded-xl border border-[#24DDA2]/50 bg-[#070B14] px-4 py-3 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
            />
          )}

          <div className="flex flex-col gap-2.5 sm:flex-row">
            <input
              type="text"
              value={importLabel}
              onChange={(e) => setImportLabel(e.target.value)}
              placeholder="Label (optional)"
              className="flex-1 rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 text-sm text-white placeholder-[#9EB0CE]/50 focus:border-sky-400 focus:outline-none"
            />
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleImport()}
              className="rounded-xl bg-sky-400 px-5 py-3 text-sm font-semibold text-[#070B14] transition hover:bg-sky-300 disabled:opacity-60"
            >
              {isEncryptedBackupJson ? "Decrypt & Open" : "Open Vault"}
            </button>
          </div>

          <div className="flex items-center justify-between border-t border-white/10 pt-3.5 text-sm">
            <span className="text-[#9EB0CE]">Want to inspect the hybrid script?</span>
            <button
              type="button"
              disabled={isBusy}
              onClick={loadHybridExample}
              className="font-medium text-[#24DDA2] hover:underline disabled:opacity-50"
            >
              Load Template Vault
            </button>
          </div>
        </div>
      )}

      {/* Progress */}
      {isBusy && progress && (
        <div className="mt-5 rounded-xl border border-[#24DDA2]/35 bg-[#12C87E]/10 p-3.5">
          <div className="mb-1.5 flex justify-between text-xs text-white">
            <span>{progress.stage}</span>
            <span className="font-mono text-[#24DDA2]">{Math.round(progress.fraction * 100)}%</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-[#070B14]">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#12C87E] to-[#A794FF] transition-all duration-150"
              style={{ width: `${Math.max(5, Math.round(progress.fraction * 100))}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          <span>{error}</span>
        </div>
      )}
    </div>
  );
}

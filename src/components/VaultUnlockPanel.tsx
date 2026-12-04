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
} from "lucide-react";
import { useWallet } from "@/contexts/WalletContext";
import {
  type EncryptedVaultBackupV1,
  QUANTUM_SAFE_MIN_BITS,
  type VaultRecord,
  buildWalletAnchorMessage,
  createWatchOnlyVault,
  estimatePassphraseBits,
} from "@/lib/vault/public";
import { getVaultWorker } from "@/lib/vault/worker-client";
import type { VaultScriptVersion } from "@/lib/vault/script";
import { MAINNET_PROOFS } from "@/lib/network/config";

type UnlockTab = "wallet-passphrase" | "pq-mnemonic" | "import";

export function VaultUnlockPanel({
  version,
  onVersionChange,
  isBusy,
  progress,
  onOpenConnectModal,
  onUnlockWithWallet,
  onUnlockWithMnemonic,
  onAddWatchVault,
  onImportSecret,
  onImportEncryptedBackup,
}: {
  version: VaultScriptVersion;
  onVersionChange: (v: VaultScriptVersion) => void;
  isBusy: boolean;
  progress: { stage: string; fraction: number } | null;
  onOpenConnectModal: () => void;
  onUnlockWithWallet: (signatureBase64: string, passphrase: string) => Promise<void>;
  onUnlockWithMnemonic: (mnemonic: string, passphrase: string) => Promise<void>;
  onAddWatchVault: (vault: VaultRecord) => void;
  onImportSecret: (params: {
    seckeyOrSeedHex: string;
    version: VaultScriptVersion;
    label?: string;
  }) => Promise<void>;
  onImportEncryptedBackup: (params: {
    backup: EncryptedVaultBackupV1;
    backupPassphrase: string;
    labelOverride?: string;
  }) => Promise<void>;
}) {
  const { connected, address, network, signMessage } = useWallet();
  const [tab, setTab] = useState<UnlockTab>("wallet-passphrase");

  // Mode 1: Wallet-Anchored + Quantum Passphrase
  const [quantumPass, setQuantumPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [skipConfirm, setSkipConfirm] = useState(false);
  const [showPass, setShowPass] = useState(false);
  const [allowWeakPass, setAllowWeakPass] = useState(false);

  // Mode 2: Standalone 12-word PQ Mnemonic (Bitcoin-style BIP-39; also accepts 24-word seeds)
  const [mnemonic, setMnemonic] = useState("");
  const [mnemonicPass, setMnemonicPass] = useState("");
  const [copiedMnemonic, setCopiedMnemonic] = useState(false);
  const [isGeneratingMnemonic, setIsGeneratingMnemonic] = useState(false);

  // Mode 3: Watch-only / Import Key or Encrypted Backup JSON
  const [importInput, setImportInput] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [backupDecryptPass, setBackupDecryptPass] = useState("");
  const [error, setError] = useState<string | null>(null);

  const passStrength = estimatePassphraseBits(quantumPass);
  const isPassBelowPq = passStrength.bits < QUANTUM_SAFE_MIN_BITS;

  const isEncryptedBackupJson = (() => {
    const t = importInput.trim();
    if (!t.startsWith("{")) return false;
    try {
      const p = JSON.parse(t) as { format?: string };
      return p.format === "bch-sphincs-vault-encrypted-backup-v1";
    } catch {
      return false;
    }
  })();

  const clearAllSensitiveInputs = () => {
    setQuantumPass("");
    setConfirmPass("");
    setMnemonic("");
    setMnemonicPass("");
    setImportInput("");
    setBackupDecryptPass("");
    setShowPass(false);
    setAllowWeakPass(false);
  };

  const handleWalletUnlock = async () => {
    setError(null);
    if (!connected) {
      onOpenConnectModal();
      return;
    }
    const trimmedPass = quantumPass.trim();
    if (isPassBelowPq && !allowWeakPass) {
      setError(
        `Passphrase estimates ~${passStrength.bits} bits (below ${QUANTUM_SAFE_MIN_BITS}-bit quantum-safe target). Generate a 12-word BIP-39 phrase (128 bits) or explicitly check the weak-passphrase override below.`
      );
      return;
    }
    if (!skipConfirm && trimmedPass !== confirmPass.trim()) {
      setError(
        "Passphrase confirmation does not match. A typo derives a completely different vault set — double-check both fields."
      );
      return;
    }

    try {
      const msg = buildWalletAnchorMessage(network);
      toast.info("Approve signature 1/2 in your BCH wallet (verifying deterministic signing)…");
      const sig1 = await signMessage({
        message: msg,
        userPrompt:
          "Sign private off-chain anchor (1/2) to derive your SPHINCS+ P2SH32 vaults",
      });
      toast.info("Approve signature 2/2 to confirm wallet signature determinism…");
      const sig2 = await signMessage({
        message: msg,
        userPrompt:
          "Confirm deterministic off-chain anchor (2/2) — prevents unrecoverable vaults",
      });
      if (sig1.trim() !== sig2.trim()) {
        throw new Error(
          "Your connected wallet produced two DIFFERENT signatures for the same message (non-deterministic signing). Wallet-anchored recovery is unsafe with this wallet — please use the 12-Word Seed tab instead."
        );
      }

      await onUnlockWithWallet(sig1, trimmedPass);
      clearAllSensitiveInputs();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to unlock vaults";
      setError(msg);
      toast.error(msg);
    }
  };

  const handleMnemonicUnlock = async () => {
    setError(null);
    const trimmed = mnemonic.trim();
    if (!trimmed) {
      setError("Enter a valid 12-word (or 24-word) BIP-39 recovery seed.");
      return;
    }
    try {
      const validation = await getVaultWorker().validateMnemonic(trimmed);
      if (!validation.valid) {
        setError(
          validation.error || "Enter a valid 12-word (or 24-word) BIP-39 recovery seed."
        );
        return;
      }
      const p = mnemonicPass;
      await onUnlockWithMnemonic(trimmed, p);
      clearAllSensitiveInputs();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to derive PQ seed vaults";
      setError(msg);
      toast.error(msg);
    }
  };

  const handleImport = async () => {
    setError(null);
    const trimmed = importInput.trim();
    if (!trimmed) {
      setError(
        "Paste a 32-byte SLH-DSA public key hex, 48-byte seed hex, 64-byte secret key hex, or encrypted backup JSON."
      );
      return;
    }
    try {
      // JSON backup?
      if (trimmed.startsWith("{")) {
        const parsed = JSON.parse(trimmed) as Partial<EncryptedVaultBackupV1> & {
          slhdsa?: { seckey_hex?: string; seed_hex?: string; pubkey32_hex?: string };
          seckeyHex?: string;
          seed48Hex?: string;
          pubkey32Hex?: string;
          label?: string;
          version?: VaultScriptVersion;
        };

        // Encrypted AES-256-GCM Backup v1
        if (parsed.format === "bch-sphincs-vault-encrypted-backup-v1") {
          if (!backupDecryptPass) {
            setError("Enter the backup encryption passphrase to decrypt this AES-256-GCM vault backup.");
            return;
          }
          await onImportEncryptedBackup({
            backup: parsed as EncryptedVaultBackupV1,
            backupPassphrase: backupDecryptPass,
            labelOverride: importLabel.trim() || undefined,
          });
          clearAllSensitiveInputs();
          toast.success("Decrypted, verified PK.root, and isolated vault inside Web Worker!");
          return;
        }

        const secret =
          parsed.seckeyHex ||
          parsed.seed48Hex ||
          parsed.slhdsa?.seckey_hex ||
          parsed.slhdsa?.seed_hex;
        const pub = parsed.pubkey32Hex || parsed.slhdsa?.pubkey32_hex;
        const v = parsed.version || version;
        if (secret) {
          await onImportSecret({
            seckeyOrSeedHex: secret,
            version: v,
            label: importLabel.trim() || parsed.label || "Imported JSON Vault",
          });
          clearAllSensitiveInputs();
          toast.success("Validated & isolated imported SLH-DSA vault in Web Worker");
          return;
        }
        if (pub) {
          const rec = createWatchOnlyVault({
            pubkey32Hex: pub,
            network,
            version: v,
            label: importLabel.trim() || parsed.label || "Watch-Only JSON Vault",
          });
          onAddWatchVault(rec);
          clearAllSensitiveInputs();
          toast.success(`Added watch-only vault ${rec.label}`);
          return;
        }
        throw new Error(
          "JSON does not contain an encrypted backup, seckeyHex, seed48Hex, or pubkey32Hex"
        );
      }

      const hexClean = trimmed.replace(/^0x/i, "");
      if (hexClean.length === 64 || hexClean.length === 66) {
        const rec = createWatchOnlyVault({
          pubkey32Hex: hexClean,
          network,
          version,
          label: importLabel.trim() || undefined,
        });
        onAddWatchVault(rec);
        clearAllSensitiveInputs();
        toast.success(`Watching P2SH32 vault ${(rec.tokenCashAddr ?? rec.cashAddr).slice(0, 26)}…`);
      } else if (hexClean.length === 96 || hexClean.length === 128) {
        await onImportSecret({
          seckeyOrSeedHex: hexClean,
          version,
          label: importLabel.trim() || undefined,
        });
        clearAllSensitiveInputs();
        toast.success("Validated PK.root & isolated imported SLH-DSA vault in Web Worker");
      } else {
        throw new Error(
          `Expected 64 hex (32B pubkey), 96 hex (48B seed), 128 hex (64B seckey), or JSON backup — got ${hexClean.length} chars`
        );
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid import input");
    }
  };

  const loadMainnetProof = (kind: "v2CashTokens" | "v1Bch") => {
    const proof = MAINNET_PROOFS[kind];
    const rec = createWatchOnlyVault({
      pubkey32Hex: proof.pubkey32Hex,
      network: "mainnet",
      version: proof.version,
      label: proof.label,
    });
    onAddWatchVault(rec);
    if (network === "mainnet") {
      toast.success(`Loaded live mainnet proof: ${proof.label}`);
    }
  };

  return (
    <div className="glass-card rounded-2xl p-6 sm:p-7">
      <div className="mb-6">
        <h1 className="font-display text-2xl font-bold tracking-tight text-white">
          Post-Quantum BCH Vaults
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-[#9EB0CE]">
          Pure Bitcoin Cash Script <span className="text-[#D3DDF0]">SLH-DSA-128s</span> vaults for
          BCH and CashTokens. Keys stay isolated in your browser.
        </p>
      </div>

      {/* Mode Tabs */}
      <div className="mb-6 grid grid-cols-3 gap-2 rounded-xl border border-white/10 bg-[#0A101D] p-1">
        <button
          type="button"
          onClick={() => {
            setTab("wallet-passphrase");
            setError(null);
          }}
          className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2.5 text-sm font-semibold transition ${
            tab === "wallet-passphrase"
              ? "bg-[#12C87E]/18 text-[#24DDA2]"
              : "text-[#9EB0CE] hover:text-white"
          }`}
        >
          <Wallet className="h-4 w-4 shrink-0" />
          <span className="truncate">Wallet</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setTab("pq-mnemonic");
            setError(null);
          }}
          className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2.5 text-sm font-semibold transition ${
            tab === "pq-mnemonic"
              ? "bg-[#A794FF]/18 text-[#C4B5FD]"
              : "text-[#9EB0CE] hover:text-white"
          }`}
        >
          <ShieldCheck className="h-4 w-4 shrink-0" />
          <span className="truncate">12-Word Seed</span>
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
          <span className="truncate">Watch / Import</span>
        </button>
      </div>

      {version === "v1-bch" && (
        <div className="mb-5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-100">
          <strong className="text-amber-300">v1 BCH-only mode:</strong> Rejects all CashTokens. Use{" "}
          <strong>v2 CashTokens</strong> unless you specifically need v1.
        </div>
      )}

      {/* Mode 1: Wallet-Anchored + Quantum Passphrase */}
      {tab === "wallet-passphrase" && (
        <div className="space-y-4">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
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
                    toast.info(
                      "Generated 12-word BIP-39 phrase (128 bits) — write it down safely!"
                    );
                  } catch (e) {
                    toast.error(
                      e instanceof Error ? e.message : "Failed to generate BIP-39 phrase"
                    );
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
                className="w-full rounded-xl border border-white/15 bg-[#070B14] py-3 pl-4 pr-24 font-mono text-base text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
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
                    title="Copy passphrase"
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

            {!skipConfirm && (
              <input
                type={showPass ? "text" : "password"}
                value={confirmPass}
                onChange={(e) => setConfirmPass(e.target.value)}
                autoComplete="off"
                placeholder="Confirm passphrase"
                className={`w-full rounded-xl border bg-[#070B14] px-4 py-3 font-mono text-base text-white placeholder-[#9EB0CE]/50 focus:outline-none ${
                  confirmPass && confirmPass.trim() !== quantumPass.trim()
                    ? "border-red-500/70"
                    : "border-white/15 focus:border-[#24DDA2]"
                }`}
              />
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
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
              <label className="flex cursor-pointer items-center gap-2 text-[#9EB0CE]">
                <input
                  type="checkbox"
                  checked={skipConfirm}
                  onChange={(e) => setSkipConfirm(e.target.checked)}
                  className="h-4 w-4 accent-[#12C87E]"
                />
                Returning user
              </label>
            </div>

            {isPassBelowPq && (
              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-sm text-amber-100">
                <input
                  type="checkbox"
                  checked={allowWeakPass}
                  onChange={(e) => setAllowWeakPass(e.target.checked)}
                  className="mt-1 h-4 w-4 accent-amber-500"
                />
                <span>
                  I understand ~{passStrength.bits} bits is below {QUANTUM_SAFE_MIN_BITS} bits and{" "}
                  <strong>not quantum-safe</strong> (testing only).
                </span>
              </label>
            )}
          </div>

          <button
            type="button"
            disabled={isBusy}
            onClick={handleWalletUnlock}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#12C87E] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#24DDA2] disabled:opacity-60"
          >
            <Lock className="h-5 w-5" />
            {connected
              ? `Unlock Vaults (${address?.slice(0, 16)}…)`
              : "Connect Wallet to Unlock"}
          </button>

          <details className="rounded-xl border border-white/10 bg-[#0A101D]/70 px-4 py-3 text-sm text-[#9EB0CE]">
            <summary className="cursor-pointer font-medium text-[#D3DDF0] hover:text-white">
              How wallet-anchored derivation works
            </summary>
            <p className="mt-2 leading-relaxed">
              Your wallet signs an off-chain anchor twice via <code>bch_signMessage</code> to verify
              determinism, then <code>scrypt(N=32768)</code> mixes it with your Quantum Passphrase
              inside a Web Worker. Your passphrase (≥{QUANTUM_SAFE_MIN_BITS} bits) is the sole
              post-quantum barrier.
            </p>
          </details>
        </div>
      )}

      {/* Mode 2: Standalone 12-word PQ Mnemonic */}
      {tab === "pq-mnemonic" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="text-sm font-medium text-white">12-Word Recovery Seed</label>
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
                    toast.info("Generated fresh 12-word BIP-39 seed — write it down safely!");
                  } catch (e) {
                    toast.error(
                      e instanceof Error ? e.message : "Failed to generate BIP-39 seed"
                    );
                  } finally {
                    setIsGeneratingMnemonic(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#A794FF]/15 px-3 py-1.5 text-sm font-medium text-[#C4B5FD] hover:bg-[#A794FF]/25 disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4" />
                Generate 12 Words
              </button>
            </div>
          </div>

          <textarea
            rows={3}
            value={mnemonic}
            onChange={(e) => setMnemonic(e.target.value)}
            autoComplete="off"
            placeholder="Enter or generate a 12-word BIP-39 seed…"
            className="w-full rounded-xl border border-white/15 bg-[#070B14] p-3.5 font-mono text-sm leading-relaxed text-white placeholder-[#9EB0CE]/50 focus:border-[#A794FF] focus:outline-none"
          />

          <input
            type="password"
            value={mnemonicPass}
            onChange={(e) => setMnemonicPass(e.target.value)}
            autoComplete="off"
            placeholder="Optional BIP-39 passphrase"
            className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-base text-white placeholder-[#9EB0CE]/50 focus:border-[#A794FF] focus:outline-none"
          />

          <button
            type="button"
            disabled={isBusy}
            onClick={handleMnemonicUnlock}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#A794FF] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#b89dfc] disabled:opacity-60"
          >
            <ShieldCheck className="h-5 w-5" />
            Unlock Standalone PQ Vaults
          </button>
        </div>
      )}

      {/* Mode 3: Watch-Only / Import Key or Encrypted Backup */}
      {tab === "import" && (
        <div className="space-y-4">
          <textarea
            rows={3}
            value={importInput}
            onChange={(e) => setImportInput(e.target.value)}
            placeholder="Paste 32B public key hex, 48B seed / 64B secret key hex, or encrypted backup JSON…"
            className="w-full rounded-xl border border-white/15 bg-[#070B14] p-3.5 font-mono text-sm leading-relaxed text-white placeholder-[#9EB0CE]/50 focus:border-sky-400 focus:outline-none"
          />

          {isEncryptedBackupJson && (
            <input
              type="password"
              value={backupDecryptPass}
              onChange={(e) => setBackupDecryptPass(e.target.value)}
              autoComplete="off"
              placeholder="Backup decryption passphrase"
              className="w-full rounded-xl border border-[#24DDA2]/50 bg-[#070B14] px-4 py-3 font-mono text-base text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
            />
          )}

          <div className="flex flex-col gap-2.5 sm:flex-row">
            <input
              type="text"
              value={importLabel}
              onChange={(e) => setImportLabel(e.target.value)}
              placeholder="Vault label (optional)"
              className="flex-1 rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 text-base text-white placeholder-[#9EB0CE]/50 focus:border-sky-400 focus:outline-none"
            />
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleImport()}
              className="rounded-xl bg-sky-400 px-5 py-3 text-base font-semibold text-[#070B14] transition hover:bg-sky-300 disabled:opacity-60"
            >
              {isEncryptedBackupJson ? "Decrypt & Import" : "Add Vault"}
            </button>
          </div>

          <div className="border-t border-white/10 pt-4">
            <div className="mb-2.5 text-sm font-medium text-[#9EB0CE]">
              Or inspect live confirmed BCH Mainnet proofs:
            </div>
            <div className="flex flex-wrap gap-2.5">
              <button
                type="button"
                disabled={isBusy}
                onClick={() => loadMainnetProof("v2CashTokens")}
                className="rounded-xl border border-[#12C87E]/40 bg-[#12C87E]/12 px-4 py-2 text-sm font-medium text-[#24DDA2] hover:bg-[#12C87E]/20 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Mainnet v2 CashTokens Proof
              </button>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => loadMainnetProof("v1Bch")}
                className="rounded-xl border border-[#A794FF]/40 bg-[#A794FF]/12 px-4 py-2 text-sm font-medium text-[#C4B5FD] hover:bg-[#A794FF]/20 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Mainnet v1 Proof
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Advanced Script Version Disclosure */}
      <details className="mt-5 border-t border-white/10 pt-4 text-sm text-[#9EB0CE]">
        <summary className="cursor-pointer select-none font-medium text-[#9EB0CE] hover:text-white">
          Advanced: Script version ({version === "v2-cashtokens" ? "v2 CashTokens" : "v1 BCH-only"})
        </summary>
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onVersionChange("v2-cashtokens")}
            className={`rounded-xl border px-3.5 py-2 text-sm font-medium transition ${
              version === "v2-cashtokens"
                ? "border-[#24DDA2]/60 bg-[#12C87E]/15 text-[#24DDA2]"
                : "border-white/12 bg-[#0A101D] text-[#9EB0CE] hover:text-white"
            }`}
          >
            v2 CashTokens (Recommended)
          </button>
          <button
            type="button"
            onClick={() => onVersionChange("v1-bch")}
            className={`rounded-xl border px-3.5 py-2 text-sm font-medium transition ${
              version === "v1-bch"
                ? "border-[#A794FF]/60 bg-[#A794FF]/15 text-[#C4B5FD]"
                : "border-white/12 bg-[#0A101D] text-[#9EB0CE] hover:text-white"
            }`}
          >
            v1 BCH-only (Legacy)
          </button>
        </div>
      </details>

      {/* Progress Indicator */}
      {isBusy && progress && (
        <div className="mt-5 rounded-xl border border-[#A794FF]/40 bg-[#A794FF]/10 p-4">
          <div className="mb-2 flex justify-between text-sm text-white">
            <span>{progress.stage}</span>
            <span className="font-mono text-[#C4B5FD]">{Math.round(progress.fraction * 100)}%</span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-[#070B14]">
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

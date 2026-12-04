"use client";

import React, { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowUpFromLine,
  CheckCircle2,
  Copy,
  Cpu,
  ExternalLink,
  Lock,
  Send,
  ShieldCheck,
  Wallet,
} from "lucide-react";
import { type SignTransactionOptions, useWallet } from "@/contexts/WalletContext";
import { BCH_NETWORKS, explorerTxUrl } from "@/lib/network/config";
import type { FulcrumUtxo } from "@/lib/network/fulcrum";
import {
  type BcmrMetadataMap,
  formatTokenAmountForInput,
  formatTokenDisplay,
  parseTokenAmountToRaw,
} from "@/lib/bch/bcmr";
import { TokenIcon } from "./TokenIcon";
import type { VaultRecord } from "@/lib/vault/public";
import type { SignedVaultTransaction } from "@/lib/vault/transactions";
import { type VaultCryptoProgress, getVaultWorker } from "@/lib/vault/worker-client";
import {
  formatSatsToBch,
  hexToAsciiPreview,
  parseBchToSats,
  truncateMiddle,
  utf8ToHex,
} from "@/lib/format";

function MeterBar({
  label,
  value,
  max,
  unit = "",
  color = "emerald",
}: {
  label: string;
  value: number;
  max: number;
  unit?: string;
  color?: "emerald" | "violet" | "sky";
}) {
  const pct = Math.min(100, (value / Math.max(max, 1)) * 100);
  const barCls =
    pct > 95
      ? "bg-amber-400"
      : color === "violet"
        ? "bg-[#a78bfa]"
        : color === "sky"
          ? "bg-sky-400"
          : "bg-[#00d18c]";
  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between text-xs">
        <span className="text-[#9EB0CE]">{label}</span>
        <span className="tabular-nums font-mono text-[#D3DDF0]">
          {value.toLocaleString()} / {max.toLocaleString()}
          {unit} ({pct.toFixed(1)}%)
        </span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-[#070B14]">
        <div className={`h-full rounded-full transition-all ${barCls}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function WithdrawTab({
  vault,
  vaultUtxos,
  walletUtxos,
  bcmrByCategory,
  onBroadcast,
  onCoSignFeeSponsor,
  onOpenConnectModal,
}: {
  vault: VaultRecord;
  vaultUtxos: FulcrumUtxo[];
  walletUtxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  onBroadcast: (rawHex: string) => Promise<string>;
  onCoSignFeeSponsor: (req: SignTransactionOptions) => Promise<string>;
  onOpenConnectModal: () => void;
}) {
  const { connected, address: connectedAddress, network, walletNetworkMismatch } = useWallet();
  const netCfg = BCH_NETWORKS[network];

  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const [recipient, setRecipient] = useState("");
  const [bchAmount, setBchAmount] = useState("");
  const [bchMode, setBchMode] = useState<"minimal" | "custom" | "max">("max");
  const [useFeeSponsor, setUseFeeSponsor] = useState(false);
  const [feeRate, setFeeRate] = useState("1.15");
  const [opReturn, setOpReturn] = useState("");

  // Token transfer state when selected UTXOs contain CashTokens
  const [includeTokens, setIncludeTokens] = useState(true);
  const [ftAmountStr, setFtAmountStr] = useState("");
  const [sendNft, setSendNft] = useState(true);
  const [nftCommitmentText, setNftCommitmentText] = useState("");
  const [commitmentIsHex, setCommitmentIsHex] = useState(false);

  // Signing & Broadcast state
  const [isSigning, setIsSigning] = useState(false);
  const [signProgress, setSignProgress] = useState<VaultCryptoProgress | null>(null);
  const [signedTx, setSignedTx] = useState<SignedVaultTransaction | null>(null);
  const [isBroadcasting, setIsBroadcasting] = useState(false);
  const [broadcastTxid, setBroadcastTxid] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Auto-select all vault UTXOs (up to 10) when switching vaults
  useEffect(() => {
    setSelectedKeys(new Set(vaultUtxos.slice(0, 10).map((u) => `${u.tx_hash}:${u.tx_pos}`)));
    setSignedTx(null);
    setBroadcastTxid(null);
    setError(null);
  }, [vault.id, vaultUtxos]);

  // Clear recipient when switching networks so a mainnet address never lingers on Chipnet (or vice versa)
  useEffect(() => {
    setRecipient("");
    setUseFeeSponsor(false);
    setSignedTx(null);
  }, [network]);

  // Default recipient to connected wallet (only if connected wallet matches active network!)
  useEffect(() => {
    if (!recipient && connectedAddress && !walletNetworkMismatch) {
      setRecipient(connectedAddress);
    }
  }, [connectedAddress, recipient, walletNetworkMismatch]);

  const selectedUtxos = useMemo(
    () => vaultUtxos.filter((u) => selectedKeys.has(`${u.tx_hash}:${u.tx_pos}`)),
    [vaultUtxos, selectedKeys]
  );

  const selectedBchSat = useMemo(
    () => selectedUtxos.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [selectedUtxos]
  );

  const plainWalletUtxos = useMemo(
    () => walletUtxos.filter((u) => !u.token_data),
    [walletUtxos]
  );
  const plainWalletSat = useMemo(
    () => plainWalletUtxos.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [plainWalletUtxos]
  );

  const estimatedMinFeeSat = useMemo(
    () => BigInt(Math.max(1, selectedUtxos.length)) * 11_500n,
    [selectedUtxos.length]
  );
  const needsExternalFee = selectedUtxos.length > 0 && selectedBchSat < estimatedMinFeeSat + 800n;

  // Aggregate first token category present among selected UTXOs
  const primaryToken = useMemo(() => {
    const first = selectedUtxos.find((u) => u.token_data)?.token_data;
    if (!first) return null;
    const cat = first.category;
    let totalFt = 0n;
    let nft: { capability: "none" | "mutable" | "minting"; commitment: string } | undefined;
    for (const u of selectedUtxos) {
      if (u.token_data?.category === cat) {
        totalFt += BigInt(u.token_data.amount || "0");
        if (!nft && u.token_data.nft) nft = u.token_data.nft;
      }
    }
    return { category: cat, totalFt, nft };
  }, [selectedUtxos]);

  // Auto-enable wallet fee sponsorship when spending a minimal-satoshi CashToken UTXO
  useEffect(() => {
    if (needsExternalFee && connected && plainWalletSat >= 13_000n) {
      setUseFeeSponsor(true);
      if (primaryToken && includeTokens) {
        setBchMode("minimal");
      }
    }
  }, [needsExternalFee, connected, plainWalletSat, primaryToken, includeTokens]);

  // Reset minimal token mode when not transferring tokens
  useEffect(() => {
    if ((!primaryToken || !includeTokens) && bchMode === "minimal") {
      setBchMode("max");
    }
  }, [primaryToken, includeTokens, bchMode]);

  const primaryTokenMeta = primaryToken
    ? bcmrByCategory[primaryToken.category.toLowerCase()]
    : undefined;
  const primaryTokenDecimals =
    primaryTokenMeta?.status === "resolved" ? primaryTokenMeta.decimals : 0;

  // Populate default token transfer fields when primaryToken or its BCMR decimals change
  useEffect(() => {
    if (primaryToken) {
      setFtAmountStr(formatTokenAmountForInput(primaryToken.totalFt, primaryTokenDecimals));
      setSendNft(Boolean(primaryToken.nft));
      if (primaryToken.nft) {
        const ascii = hexToAsciiPreview(primaryToken.nft.commitment);
        if (ascii !== null) {
          setCommitmentIsHex(false);
          setNftCommitmentText(ascii);
        } else {
          setCommitmentIsHex(true);
          setNftCommitmentText(primaryToken.nft.commitment);
        }
      }
    } else {
      setFtAmountStr("");
      setNftCommitmentText("");
    }
  }, [primaryToken, primaryTokenDecimals]);

  const toggleUtxo = (key: string) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
    setSignedTx(null);
  };

  const handleSign = async () => {
    setError(null);
    setBroadcastTxid(null);
    if (!vault.hasSecret) {
      setError(
        "This vault is locked / watch-only. Unlock with your Quantum Passphrase or PQ seed to sign inside the isolated Web Worker."
      );
      return;
    }
    if (selectedUtxos.length === 0) {
      setError("Select at least one vault UTXO to spend.");
      return;
    }
    if (!recipient.trim()) {
      setError("Enter a destination Bitcoin Cash address.");
      return;
    }

    try {
      setIsSigning(true);
      setSignProgress({ stage: "Starting FIPS 205 SLH-DSA-128s Web Worker…", fraction: 0.05 });

      const sendMaxBch = bchMode === "max";
      const sendMinimalTokenSats = bchMode === "minimal";
      const bchSat =
        sendMaxBch || sendMinimalTokenSats ? 0n : parseBchToSats(bchAmount || "0");

      let tokenTransfer = undefined;
      if (primaryToken && includeTokens) {
        const ftAmt =
          primaryToken.totalFt > 0n
            ? parseTokenAmountToRaw(ftAmountStr || "0", primaryTokenDecimals)
            : 0n;
        const nftActive = Boolean(primaryToken.nft && sendNft);
        let commHex = primaryToken.nft?.commitment ?? "";
        if (nftActive && primaryToken.nft?.capability !== "none") {
          commHex = commitmentIsHex
            ? nftCommitmentText.trim().replace(/^0x/i, "")
            : utf8ToHex(nftCommitmentText);
        }
        if (ftAmt > 0n || nftActive) {
          tokenTransfer = {
            category: primaryToken.category,
            ftAmount: ftAmt.toString(),
            sendNft: nftActive,
            nftCapability: primaryToken.nft?.capability,
            nftCommitmentHex: commHex,
          };
        }
      }

      const feeSponsor =
        useFeeSponsor &&
        connected &&
        !walletNetworkMismatch &&
        connectedAddress &&
        plainWalletUtxos.length > 0
          ? {
              walletAddress: connectedAddress,
              plainUtxos: plainWalletUtxos,
            }
          : undefined;

      const worker = getVaultWorker();
      const tx = await worker.signSpend({
        utxos: selectedUtxos.map((u) => ({
          vaultId: vault.id,
          txid: u.tx_hash,
          vout: u.tx_pos,
          valueSat: BigInt(u.value).toString(),
          lockingScriptHex: vault.lockingScriptHex,
          redeemScriptHex: vault.redeemScriptHex,
          pubkey32Hex: vault.pubkey32Hex,
          version: vault.version,
          token: u.token_data,
        })),
        recipientAddress: recipient.trim(),
        bchAmountSat: bchSat.toString(),
        sendMaxBch,
        sendMinimalTokenSats,
        changeLockingScriptHex: vault.lockingScriptHex,
        feeRateSatPerByte: Math.max(1.05, parseFloat(feeRate) || 1.15),
        tokenTransfer,
        opReturnText: opReturn.trim() || undefined,
        prefix: netCfg.cashAddrPrefix,
        feeSponsor,
        onProgress: setSignProgress,
      });

      setSignedTx(tx);
      toast.success(
        tx.requiresFeeSponsorSignature
          ? `SPHINCS+ input(s) verified in @bitauth/libauth VM! Co-sign fee input in wallet to broadcast.`
          : `Signed & verified in @bitauth/libauth BCH_2026_05 VM (${tx.sizeBytes.toLocaleString()} B)!`
      );
    } catch (e) {
      const msg = e instanceof Error ? e.message : "SPHINCS+ signing failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setIsSigning(false);
    }
  };

  const handleBroadcastClick = async () => {
    if (!signedTx) return;
    setError(null);
    setIsBroadcasting(true);
    try {
      let txid: string;
      if (signedTx.requiresFeeSponsorSignature && signedTx.feeSponsorWcRequest) {
        toast.info("Approve fee co-signature in your connected BCH wallet…");
        txid = await onCoSignFeeSponsor(signedTx.feeSponsorWcRequest);
        toast.success(`Fee-sponsored SPHINCS+ spend broadcasted! ${txid.slice(0, 14)}…`);
      } else {
        txid = await onBroadcast(signedTx.rawHex);
        toast.success(`Pure-script SPHINCS+ spend broadcasted! ${txid.slice(0, 14)}…`);
      }
      setBroadcastTxid(txid);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Broadcast failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setIsBroadcasting(false);
    }
  };

  if (!vault.hasSecret) {
    return (
      <div className="glass-card rounded-2xl border-amber-500/30 bg-amber-500/8 p-8 text-center">
        <Lock className="mx-auto mb-3 h-9 w-9 text-amber-300" />
        <h3 className="font-display text-lg font-semibold text-white">Watch-Only Vault</h3>
        <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-[#9EB0CE]">
          Unlock this vault above using your Wallet + Passphrase or 12-Word Seed to sign
          post-quantum withdrawals.
        </p>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Left: Spend Form */}
      <div className="glass-card space-y-5 rounded-2xl p-6">
        <h3 className="font-display flex items-center gap-2 text-lg font-semibold text-white">
          <ArrowUpFromLine className="h-5 w-5 text-[#C4B5FD]" />
          Withdraw
        </h3>

        {/* Selectable Vault UTXOs */}
        <div>
          <div className="mb-2 flex items-center justify-between text-sm">
            <span className="font-medium text-white">
              Inputs ({selectedUtxos.length}/{vaultUtxos.length})
            </span>
            <span className="tabular-nums font-mono font-semibold text-[#24DDA2]">
              {formatSatsToBch(selectedBchSat, netCfg.ticker)}
            </span>
          </div>
          {vaultUtxos.length === 0 ? (
            <div className="rounded-xl border border-dashed border-white/15 bg-[#0A101D] p-5 text-center text-sm text-[#9EB0CE]">
              No spendable UTXOs yet. Deposit BCH or CashTokens first.
            </div>
          ) : (
            <div className="max-h-48 space-y-2 overflow-y-auto pr-1">
              {vaultUtxos.map((u) => {
                const key = `${u.tx_hash}:${u.tx_pos}`;
                const checked = selectedKeys.has(key);
                const td = u.token_data;
                const cat = td?.category.toLowerCase();
                const meta = cat ? bcmrByCategory[cat] : undefined;
                const disp = td ? formatTokenDisplay(td.amount || "0", meta) : null;
                const comm = (td?.nft?.commitment || "").toLowerCase();
                const nftMeta = td?.nft ? meta?.nfts[comm] : undefined;
                const ascii = td?.nft?.commitment ? hexToAsciiPreview(td.nft.commitment) : null;
                return (
                  <label
                    key={key}
                    className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl border p-3 text-sm transition ${
                      checked
                        ? "border-[#24DDA2]/60 bg-[#12C87E]/10"
                        : "border-white/10 bg-[#0A101D]"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleUtxo(key)}
                        className="h-4 w-4 accent-[#12C87E]"
                      />
                      {td && cat && (
                        <TokenIcon
                          meta={meta}
                          category={cat}
                          nftCommitment={td.nft ? comm : undefined}
                          size={26}
                        />
                      )}
                      <div className="min-w-0">
                        <div className="truncate font-mono text-sm text-white">
                          {td && meta?.name ? (
                            <span className="font-sans font-semibold text-white">
                              {nftMeta?.name || meta.name}
                            </span>
                          ) : (
                            <span>
                              {truncateMiddle(u.tx_hash, 10, 6)}:{u.tx_pos}
                            </span>
                          )}
                        </div>
                        {td && disp && (
                          <div className="mt-0.5 flex flex-wrap gap-2 text-xs">
                            {BigInt(td.amount || "0") > 0n && (
                              <span className="tabular-nums font-mono text-[#24DDA2]">
                                {disp.formatted} {disp.symbol}
                              </span>
                            )}
                            {td.nft && (
                              <span className="font-mono text-[#C4B5FD]">
                                {td.nft.capability} NFT{ascii ? ` "${ascii}"` : ""}
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                    <span className="tabular-nums shrink-0 font-mono text-xs text-[#D3DDF0]">
                      {u.value.toLocaleString()} sat
                    </span>
                  </label>
                );
              })}
            </div>
          )}
        </div>

        {/* Recipient Address */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <label className="text-sm font-medium text-white">Recipient</label>
            {connectedAddress && (
              <button
                type="button"
                onClick={() => setRecipient(connectedAddress)}
                className="text-sm font-medium text-[#24DDA2] hover:underline"
              >
                Use my wallet
              </button>
            )}
          </div>
          <input
            type="text"
            value={recipient}
            onChange={(e) => {
              setRecipient(e.target.value);
              setSignedTx(null);
            }}
            placeholder={`${netCfg.cashAddrPrefix}:q… or ${netCfg.cashAddrPrefix}:z…`}
            className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
          />
        </div>

        {/* BCH Amount Mode */}
        <div>
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <label className="text-sm font-medium text-white">Amount ({netCfg.ticker})</label>
            <div className="flex rounded-xl border border-white/15 bg-[#0A101D] p-1 text-xs">
              {primaryToken && includeTokens && (
                <button
                  type="button"
                  onClick={() => {
                    setBchMode("minimal");
                    setSignedTx(null);
                  }}
                  className={`rounded-lg px-2.5 py-1 font-medium transition ${
                    bchMode === "minimal"
                      ? "bg-[#A794FF]/25 text-[#C4B5FD]"
                      : "text-[#9EB0CE] hover:text-white"
                  }`}
                >
                  Minimal
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setBchMode("custom");
                  setSignedTx(null);
                }}
                className={`rounded-lg px-2.5 py-1 font-medium transition ${
                  bchMode === "custom"
                    ? "bg-[#12C87E]/20 text-[#24DDA2]"
                    : "text-[#9EB0CE] hover:text-white"
                }`}
              >
                Custom
              </button>
              <button
                type="button"
                onClick={() => {
                  setBchMode("max");
                  setSignedTx(null);
                }}
                className={`rounded-lg px-2.5 py-1 font-medium transition ${
                  bchMode === "max"
                    ? "bg-[#12C87E]/20 text-[#24DDA2]"
                    : "text-[#9EB0CE] hover:text-white"
                }`}
              >
                Max
              </button>
            </div>
          </div>
          <input
            type="number"
            step="any"
            disabled={bchMode !== "custom"}
            value={bchMode === "custom" ? bchAmount : ""}
            onChange={(e) => {
              setBchAmount(e.target.value);
              setSignedTx(null);
            }}
            placeholder={
              bchMode === "minimal"
                ? "Minimal token dust (extra BCH returns to vault)"
                : bchMode === "max"
                  ? "Sending all selected BCH minus fee"
                  : "0.0001"
            }
            className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-base text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none disabled:opacity-60"
          />
        </div>

        {/* External Wallet Fee Sponsorship */}
        <div
          className={`rounded-xl border p-3.5 text-sm ${
            needsExternalFee
              ? "border-amber-500/45 bg-amber-500/10"
              : "border-white/10 bg-[#0A101D]"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="flex cursor-pointer items-center gap-2.5 font-medium text-white">
              <input
                type="checkbox"
                checked={useFeeSponsor && !walletNetworkMismatch}
                disabled={!connected || walletNetworkMismatch || plainWalletSat < 12_000n}
                onChange={(e) => {
                  setUseFeeSponsor(e.target.checked);
                  setSignedTx(null);
                }}
                className="h-4 w-4 accent-[#12C87E]"
              />
              <span>Pay miner fee from connected wallet</span>
            </label>
            {connected ? (
              <span className="font-mono text-xs text-[#24DDA2]">
                {formatSatsToBch(plainWalletSat, netCfg.ticker)}
              </span>
            ) : (
              <button
                type="button"
                onClick={onOpenConnectModal}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#12C87E]/15 px-2.5 py-1 text-xs font-semibold text-[#24DDA2] hover:bg-[#12C87E]/25"
              >
                <Wallet className="h-3.5 w-3.5" /> Connect
              </button>
            )}
          </div>
          {needsExternalFee && (
            <p className="mt-1.5 text-xs text-amber-200">
              Selected UTXOs hold {selectedBchSat.toLocaleString()} sat (under ~
              {estimatedMinFeeSat.toLocaleString()} sat fee). Enable wallet fee sponsorship or add a
              BCH input.
            </p>
          )}
        </div>

        {/* CashTokens Transfer Controls */}
        {primaryToken && (() => {
          const cat = primaryToken.category.toLowerCase();
          const meta = primaryTokenMeta;
          const maxDisp = formatTokenDisplay(primaryToken.totalFt, meta);
          const comm = (primaryToken.nft?.commitment || "").toLowerCase();
          const nftMeta = primaryToken.nft ? meta?.nfts[comm] : undefined;
          let parsedRawPreview: bigint | null = null;
          if (primaryToken.totalFt > 0n && primaryTokenDecimals > 0) {
            try {
              parsedRawPreview = parseTokenAmountToRaw(ftAmountStr || "0", primaryTokenDecimals);
            } catch {
              parsedRawPreview = null;
            }
          }
          return (
            <div className="space-y-3 rounded-xl border border-[#A794FF]/40 bg-[#A794FF]/10 p-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2.5">
                  <TokenIcon
                    meta={meta}
                    category={cat}
                    nftCommitment={primaryToken.nft ? comm : undefined}
                    size={28}
                  />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-white">
                      <span className="truncate">{meta?.name || "CashToken"}</span>
                      {meta?.symbol && (
                        <span className="rounded bg-[#12C87E]/20 px-1.5 py-0.5 font-mono text-xs text-[#24DDA2]">
                          {meta.symbol}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <label className="flex shrink-0 cursor-pointer items-center gap-2 text-sm text-white">
                  <input
                    type="checkbox"
                    checked={includeTokens}
                    onChange={(e) => {
                      setIncludeTokens(e.target.checked);
                      setSignedTx(null);
                    }}
                    className="h-4 w-4 accent-[#A794FF]"
                  />
                  Send
                </label>
              </div>

              {includeTokens ? (
                <div className="space-y-3">
                  {primaryToken.totalFt > 0n && (
                    <div>
                      <div className="mb-1.5 flex items-center justify-between text-xs text-[#D3DDF0]">
                        <span>
                          Amount (max {maxDisp.formatted} {maxDisp.symbol})
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            setFtAmountStr(
                              formatTokenAmountForInput(primaryToken.totalFt, primaryTokenDecimals)
                            );
                            setSignedTx(null);
                          }}
                          className="font-mono font-semibold text-[#24DDA2] hover:underline"
                        >
                          Max
                        </button>
                      </div>
                      <input
                        type="text"
                        inputMode={primaryTokenDecimals > 0 ? "decimal" : "numeric"}
                        value={ftAmountStr}
                        onChange={(e) => {
                          const cleaned =
                            primaryTokenDecimals > 0
                              ? e.target.value.replace(/[^0-9.]/g, "")
                              : e.target.value.replace(/[^0-9]/g, "");
                          setFtAmountStr(cleaned);
                          setSignedTx(null);
                        }}
                        placeholder={primaryTokenDecimals > 0 ? "e.g. 10.5" : "Base units"}
                        className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2.5 font-mono text-sm text-white"
                      />
                      {primaryTokenDecimals > 0 && parsedRawPreview !== null && (
                        <div className="mt-1 font-mono text-xs text-[#9EB0CE]">
                          = {parsedRawPreview.toLocaleString()} base units
                        </div>
                      )}
                    </div>
                  )}
                  {primaryToken.nft && (
                    <div className="space-y-2">
                      <label className="flex cursor-pointer items-center gap-2 text-sm text-white">
                        <input
                          type="checkbox"
                          checked={sendNft}
                          onChange={(e) => {
                            setSendNft(e.target.checked);
                            setSignedTx(null);
                          }}
                          className="h-4 w-4 accent-[#A794FF]"
                        />
                        <span>
                          Transfer {primaryToken.nft.capability} NFT
                          {nftMeta?.name ? ` (${nftMeta.name})` : ""}
                        </span>
                      </label>
                      {sendNft && primaryToken.nft.capability !== "none" && (
                        <div>
                          <div className="mb-1 flex items-center justify-between text-xs text-[#9EB0CE]">
                            <span>NFT Commitment</span>
                            <button
                              type="button"
                              onClick={() => setCommitmentIsHex((v) => !v)}
                              className="text-[#C4B5FD] hover:underline"
                            >
                              {commitmentIsHex ? "Use Text" : "Use Hex"}
                            </button>
                          </div>
                          <input
                            type="text"
                            value={nftCommitmentText}
                            onChange={(e) => {
                              setNftCommitmentText(e.target.value);
                              setSignedTx(null);
                            }}
                            className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2.5 font-mono text-sm text-white"
                          />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <div className="text-xs text-[#9EB0CE]">
                  Tokens stay safely in your vault change output.
                </div>
              )}
            </div>
          );
        })()}

        {/* Advanced Options (Fee Rate & OP_RETURN) */}
        <details className="rounded-xl border border-white/10 bg-[#0A101D] px-4 py-3 text-sm text-[#9EB0CE]">
          <summary className="cursor-pointer select-none font-medium text-[#D3DDF0] hover:text-white">
            Advanced options (fee rate: {feeRate} sat/B{opReturn ? " · memo" : ""})
          </summary>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-[#9EB0CE]">Fee (sat/B)</label>
              <input
                type="number"
                step="0.05"
                min="1.05"
                value={feeRate}
                onChange={(e) => {
                  setFeeRate(e.target.value);
                  setSignedTx(null);
                }}
                className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2.5 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-[#9EB0CE]">OP_RETURN Memo</label>
              <input
                type="text"
                value={opReturn}
                onChange={(e) => {
                  setOpReturn(e.target.value);
                  setSignedTx(null);
                }}
                placeholder="Optional memo (<= 220 bytes)"
                className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2.5 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
              />
            </div>
          </div>
        </details>

        <button
          type="button"
          disabled={isSigning || selectedUtxos.length === 0}
          onClick={handleSign}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#A794FF] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#b89dfc] disabled:opacity-50"
        >
          <Cpu className="h-5 w-5" />
          {isSigning ? "Signing & Verifying…" : "Sign & Verify Transaction"}
        </button>

        {isSigning && signProgress && (
          <div className="rounded-xl border border-[#A794FF]/40 bg-[#A794FF]/10 p-3.5">
            <div className="mb-1.5 flex justify-between text-sm">
              <span className="text-white">{signProgress.stage}</span>
              <span className="font-mono text-[#C4B5FD]">
                {Math.round(signProgress.fraction * 100)}%
              </span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-[#070B14]">
              <div
                className="h-full rounded-full bg-gradient-to-r from-[#A794FF] to-[#24DDA2] transition-all duration-150"
                style={{ width: `${Math.max(5, Math.round(signProgress.fraction * 100))}%` }}
              />
            </div>
          </div>
        )}

        {error && (
          <div className="flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-sm text-red-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Right: VM Verification & Broadcast */}
      <div className="glass-card space-y-5 rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display flex items-center gap-2 text-lg font-semibold text-white">
            <ShieldCheck className="h-5 w-5 text-[#24DDA2]" />
            VM Verification
          </h3>
          {signedTx && (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-[#12C87E]/15 px-3 py-1 text-xs font-semibold text-[#24DDA2]">
              <CheckCircle2 className="h-4 w-4" />
              VM PASS
            </span>
          )}
        </div>

        {!signedTx ? (
          <div className="flex min-h-[260px] flex-col items-center justify-center rounded-xl border border-dashed border-white/15 bg-[#0A101D] p-7 text-center text-sm text-[#9EB0CE]">
            <Cpu className="mb-3 h-9 w-9 text-[#A794FF]/70" />
            <p className="max-w-sm leading-relaxed">
              Signed transactions are verified locally in the{" "}
              <code className="text-white">@bitauth/libauth</code> May 2026 standard VM before
              broadcast.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {/* Summary Strip */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-xl border border-white/10 bg-[#0A101D] p-3">
                <div className="text-xs text-[#9EB0CE]">Size</div>
                <div className="tabular-nums font-mono text-base font-semibold text-white">
                  {signedTx.sizeBytes.toLocaleString()} B
                </div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#0A101D] p-3">
                <div className="text-xs text-[#9EB0CE]">Fee</div>
                <div className="tabular-nums font-mono text-base font-semibold text-[#24DDA2]">
                  {BigInt(signedTx.feeSat).toLocaleString()} sat
                </div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#0A101D] p-3">
                <div className="text-xs text-[#9EB0CE]">SigChecks</div>
                <div className="tabular-nums font-mono text-base font-semibold text-[#C4B5FD]">
                  {signedTx.inputs.reduce((s, i) => s + i.vmMetrics.signatureCheckCount, 0)}
                </div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#0A101D] p-3">
                <div className="text-xs text-[#9EB0CE]">VM Time</div>
                <div className="tabular-nums font-mono text-base font-semibold text-white">
                  {signedTx.libauthVerification.totalDurationMs} ms
                </div>
              </div>
            </div>

            {/* Per-input May 2026 VM Budget Bars */}
            {signedTx.inputs.map((inp) => {
              const m = inp.vmMetrics;
              return (
                <div
                  key={inp.index}
                  className="space-y-3 rounded-xl border border-white/10 bg-[#0A101D] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                    <span className="font-semibold text-white">
                      Input #{inp.index} ({inp.signMs} ms)
                    </span>
                    <span className="font-mono text-xs text-[#9EB0CE]">
                      {m.evaluatedInstructionCount.toLocaleString()} ops
                    </span>
                  </div>
                  <MeterBar
                    label="scriptSig Size"
                    value={m.scriptSigBytes}
                    max={10000}
                    unit=" B"
                    color="sky"
                  />
                  <MeterBar
                    label="Hash Iterations (Standard)"
                    value={m.hashDigestIterations}
                    max={m.standardMaxHashDigestIterations}
                    color="emerald"
                  />
                  <MeterBar
                    label="Operation Cost (Standard)"
                    value={m.standardOperationCost}
                    max={m.maximumOperationCost}
                    color="violet"
                  />
                </div>
              );
            })}

            {/* TXID & Raw Hex */}
            <div className="rounded-xl border border-white/10 bg-[#0A101D] p-3.5">
              <div className="mb-1.5 flex items-center justify-between text-xs text-[#9EB0CE]">
                <span>Transaction ID</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(signedTx.rawHex);
                    toast.success("Raw transaction hex copied");
                  }}
                  className="inline-flex items-center gap-1 font-medium text-[#24DDA2] hover:underline"
                >
                  <Copy className="h-3.5 w-3.5" /> Copy Raw Hex
                </button>
              </div>
              <div className="break-all font-mono text-xs text-white">{signedTx.txid}</div>
            </div>

            {/* Broadcast / Co-Sign CTA */}
            {!broadcastTxid ? (
              <div className="space-y-3">
                {signedTx.requiresFeeSponsorSignature && (
                  <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-sm text-amber-100">
                    Your vault input is signed and verified. Approve in your wallet to co-sign the
                    fee input and broadcast.
                  </div>
                )}
                <button
                  type="button"
                  disabled={isBroadcasting}
                  onClick={handleBroadcastClick}
                  className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#12C87E] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#24DDA2] disabled:opacity-60"
                >
                  <Send className="h-5 w-5" />
                  {isBroadcasting
                    ? "Broadcasting…"
                    : signedTx.requiresFeeSponsorSignature
                      ? "Co-Sign Fee & Broadcast"
                      : `Broadcast to ${netCfg.shortName}`}
                </button>
              </div>
            ) : (
              <div className="rounded-xl border border-[#24DDA2]/50 bg-[#12C87E]/10 p-4 text-sm">
                <div className="font-semibold text-[#24DDA2]">
                  Broadcasted to {netCfg.name}
                </div>
                <a
                  href={explorerTxUrl(network, broadcastTxid)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mt-1.5 inline-flex items-center gap-1.5 break-all font-mono text-xs text-white hover:underline"
                >
                  {broadcastTxid}
                  <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                </a>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

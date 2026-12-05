"use client";

import React, { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Cpu,
  ExternalLink,
  Lock,
  Send,
  Unlock,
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
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="text-[#9EB0CE]">{label}</span>
        <span className="tabular-nums font-mono text-[#D3DDF0]">
          {value.toLocaleString()} / {max.toLocaleString()}
          {unit} ({pct.toFixed(1)}%)
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-[#070B14]">
        <div className={`h-full rounded-full ${barCls}`} style={{ width: `${pct}%` }} />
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
  onRequestUnlock,
}: {
  vault: VaultRecord;
  vaultUtxos: FulcrumUtxo[];
  walletUtxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  onBroadcast: (rawHex: string) => Promise<string>;
  onCoSignFeeSponsor: (req: SignTransactionOptions) => Promise<string>;
  onOpenConnectModal: () => void;
  onRequestUnlock: () => void;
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

  // CashTokens transfer fields
  const [includeTokens, setIncludeTokens] = useState(true);
  const [ftAmountStr, setFtAmountStr] = useState("");
  const [sendNft, setSendNft] = useState(true);
  const [nftCommitmentText, setNftCommitmentText] = useState("");
  const [commitmentIsHex, setCommitmentIsHex] = useState(false);

  // Signing & broadcast state
  const [isSigning, setIsSigning] = useState(false);
  const [signProgress, setSignProgress] = useState<VaultCryptoProgress | null>(null);
  const [signedTx, setSignedTx] = useState<SignedVaultTransaction | null>(null);
  const [isBroadcasting, setIsBroadcasting] = useState(false);
  const [broadcastTxid, setBroadcastTxid] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setSelectedKeys(new Set(vaultUtxos.slice(0, 10).map((u) => `${u.tx_hash}:${u.tx_pos}`)));
    setSignedTx(null);
    setBroadcastTxid(null);
    setError(null);
  }, [vault.id, vaultUtxos]);

  useEffect(() => {
    setRecipient("");
    setUseFeeSponsor(false);
    setSignedTx(null);
  }, [network]);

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
    () => BigInt(Math.max(1, selectedUtxos.length)) * 12_000n,
    [selectedUtxos.length]
  );
  const needsExternalFee = selectedUtxos.length > 0 && selectedBchSat < estimatedMinFeeSat + 800n;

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

  useEffect(() => {
    if (needsExternalFee && connected && plainWalletSat >= 13_000n) {
      setUseFeeSponsor(true);
      if (primaryToken && includeTokens) {
        setBchMode("minimal");
      }
    }
  }, [needsExternalFee, connected, plainWalletSat, primaryToken, includeTokens]);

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
      setError("Unlock this vault first to sign withdrawals.");
      return;
    }
    if (selectedUtxos.length === 0) {
      setError("Select at least one UTXO to spend.");
      return;
    }
    if (!recipient.trim()) {
      setError("Enter a recipient address.");
      return;
    }

    try {
      setIsSigning(true);
      setSignProgress({ stage: "Signing in Web Worker…", fraction: 0.05 });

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

      const tx = await getVaultWorker().signSpend({
        utxos: selectedUtxos.map((u) => ({
          vaultId: vault.id,
          txid: u.tx_hash,
          vout: u.tx_pos,
          valueSat: BigInt(u.value).toString(),
          lockingScriptHex: vault.lockingScriptHex,
          redeemScriptHex: vault.redeemScriptHex,
          compoundPubkey66Hex: vault.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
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
      toast.success("Signed and verified in @bitauth/libauth VM");
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Signing failed";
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
        toast.info("Approve fee co-signature in your BCH wallet…");
        txid = await onCoSignFeeSponsor(signedTx.feeSponsorWcRequest);
        toast.success("Fee-sponsored spend broadcasted");
      } else {
        txid = await onBroadcast(signedTx.rawHex);
        toast.success("Transaction broadcasted");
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
      <div className="glass-card rounded-2xl p-8 text-center">
        <Lock className="mx-auto mb-3 h-8 w-8 text-[#9EB0CE]" />
        <h3 className="font-display text-lg font-semibold text-white">Vault Locked (Watch-Only)</h3>
        <p className="mx-auto mt-1.5 max-w-sm text-sm text-[#9EB0CE]">
          Unlock with your 12-word seed or wallet passphrase to sign withdrawals.
        </p>
        <button
          type="button"
          onClick={onRequestUnlock}
          className="mt-5 inline-flex items-center gap-2 rounded-xl bg-[#12C87E] px-5 py-2.5 text-sm font-semibold text-[#070B14] hover:bg-[#24DDA2]"
        >
          <Unlock className="h-4 w-4" />
          Unlock Vault
        </button>
      </div>
    );
  }

  if (vaultUtxos.length === 0) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center text-sm text-[#9EB0CE]">
        No funds in this vault yet. Switch to <strong className="text-white">Deposit</strong> to
        fund it first.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="glass-card space-y-5 rounded-2xl p-6">
        {/* Recipient */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <label className="text-sm font-medium text-white">Recipient</label>
            {connectedAddress && !walletNetworkMismatch && (
              <button
                type="button"
                onClick={() => {
                  setRecipient(connectedAddress);
                  setSignedTx(null);
                }}
                className="text-xs font-medium text-[#24DDA2] hover:underline"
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

        {/* Amount */}
        <div>
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <label className="text-sm font-medium text-white">Amount ({netCfg.ticker})</label>
            <div className="inline-flex rounded-xl border border-white/12 bg-[#0A101D] p-1 text-xs">
              {primaryToken && includeTokens && (
                <button
                  type="button"
                  onClick={() => {
                    setBchMode("minimal");
                    setSignedTx(null);
                  }}
                  className={`rounded-lg px-2.5 py-1 font-medium ${
                    bchMode === "minimal"
                      ? "bg-[#A794FF]/20 text-[#C4B5FD]"
                      : "text-[#9EB0CE] hover:text-white"
                  }`}
                >
                  Min Dust
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setBchMode("custom");
                  setSignedTx(null);
                }}
                className={`rounded-lg px-2.5 py-1 font-medium ${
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
                className={`rounded-lg px-2.5 py-1 font-medium ${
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
                  ? `Max (${formatSatsToBch(selectedBchSat, netCfg.ticker)} minus fee)`
                  : "0.0001"
            }
            className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-base text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none disabled:opacity-65"
          />
        </div>

        {/* CashTokens Controls (only when tokens exist in selected inputs) */}
        {primaryToken && (() => {
          const cat = primaryToken.category.toLowerCase();
          const meta = primaryTokenMeta;
          const maxDisp = formatTokenDisplay(primaryToken.totalFt, meta);
          const comm = (primaryToken.nft?.commitment || "").toLowerCase();
          const nftMeta = primaryToken.nft ? meta?.nfts[comm] : undefined;
          return (
            <div className="space-y-3 rounded-xl border border-[#A794FF]/35 bg-[#A794FF]/8 p-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2.5">
                  <TokenIcon
                    meta={meta}
                    category={cat}
                    nftCommitment={primaryToken.nft ? comm : undefined}
                    size={26}
                  />
                  <span className="truncate text-sm font-semibold text-white">
                    {meta?.name || "CashToken"}
                  </span>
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
                      <div className="mb-1 flex items-center justify-between text-xs text-[#9EB0CE]">
                        <span>
                          Token amount (max {maxDisp.formatted} {maxDisp.symbol})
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
                        className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2.5 font-mono text-sm text-white"
                      />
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
                              {commitmentIsHex ? "Text" : "Hex"}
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
                <p className="text-xs text-[#9EB0CE]">Tokens remain in vault change.</p>
              )}
            </div>
          );
        })()}

        {/* Fee Sponsorship Alert (only shown prominently when vault lacks BCH for fee) */}
        {needsExternalFee && (
          <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex cursor-pointer items-center gap-2 font-medium text-amber-100">
                <input
                  type="checkbox"
                  checked={useFeeSponsor && !walletNetworkMismatch}
                  disabled={!connected || walletNetworkMismatch || plainWalletSat < 12_000n}
                  onChange={(e) => {
                    setUseFeeSponsor(e.target.checked);
                    setSignedTx(null);
                  }}
                  className="h-4 w-4 accent-amber-400"
                />
                <span>Pay miner fee from connected wallet</span>
              </label>
              {!connected && (
                <button
                  type="button"
                  onClick={onOpenConnectModal}
                  className="inline-flex items-center gap-1 rounded-lg bg-amber-400/20 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-400/30"
                >
                  <Wallet className="h-3.5 w-3.5" /> Connect
                </button>
              )}
            </div>
            <p className="mt-1 text-xs text-amber-200/90">
              Selected inputs have {selectedBchSat.toLocaleString()} sat (under ~
              {estimatedMinFeeSat.toLocaleString()} sat fee).
            </p>
          </div>
        )}

        {/* Collapsible Coin Control & Advanced Options */}
        <details className="rounded-xl border border-white/10 bg-[#0A101D] px-4 py-3 text-sm text-[#9EB0CE]">
          <summary className="cursor-pointer select-none font-medium text-[#D3DDF0] hover:text-white">
            Advanced ({selectedUtxos.length}/{vaultUtxos.length} inputs · {feeRate} sat/B
            {opReturn ? " · memo" : ""})
          </summary>

          <div className="mt-4 space-y-4">
            {/* UTXO Coin Control */}
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-[#9EB0CE]">Select UTXOs</div>
              <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1">
                {vaultUtxos.map((u) => {
                  const key = `${u.tx_hash}:${u.tx_pos}`;
                  const checked = selectedKeys.has(key);
                  const td = u.token_data;
                  const meta = td ? bcmrByCategory[td.category.toLowerCase()] : undefined;
                  return (
                    <label
                      key={key}
                      className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border border-white/10 bg-[#070B14] px-3 py-2 text-xs"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleUtxo(key)}
                          className="h-3.5 w-3.5 accent-[#12C87E]"
                        />
                        <span className="truncate font-mono text-white">
                          {meta?.name || `${truncateMiddle(u.tx_hash, 10, 6)}:${u.tx_pos}`}
                        </span>
                      </span>
                      <span className="tabular-nums shrink-0 font-mono text-[#24DDA2]">
                        {u.value.toLocaleString()} sat
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            {!needsExternalFee && connected && !walletNetworkMismatch && plainWalletSat >= 12_000n && (
              <label className="flex cursor-pointer items-center gap-2 text-xs text-[#D3DDF0]">
                <input
                  type="checkbox"
                  checked={useFeeSponsor}
                  onChange={(e) => {
                    setUseFeeSponsor(e.target.checked);
                    setSignedTx(null);
                  }}
                  className="h-3.5 w-3.5 accent-[#12C87E]"
                />
                Pay miner fee from connected wallet ({formatSatsToBch(plainWalletSat, netCfg.ticker)})
              </label>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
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
                  className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3 py-2 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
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
                  className="w-full rounded-xl border border-white/15 bg-[#070B14] px-3 py-2 font-mono text-sm text-white placeholder-[#9EB0CE]/50 focus:border-[#24DDA2] focus:outline-none"
                />
              </div>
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
          {isSigning ? "Signing & Verifying…" : "Sign & Verify"}
        </button>

        {isSigning && signProgress && (
          <div className="rounded-xl border border-[#A794FF]/40 bg-[#A794FF]/10 p-3.5">
            <div className="mb-1.5 flex justify-between text-xs">
              <span className="text-white">{signProgress.stage}</span>
              <span className="font-mono text-[#C4B5FD]">
                {Math.round(signProgress.fraction * 100)}%
              </span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-[#070B14]">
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

      {/* Signed Transaction Review & Broadcast (only appears after signing!) */}
      {signedTx && (
        <div className="glass-card space-y-4 rounded-2xl border-[#24DDA2]/35 p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            {(() => {
              const totalSigChecks = signedTx.inputs.reduce(
                (s, inp) => s + inp.vmMetrics.signatureCheckCount,
                0
              );
              return (
                <div className="flex items-center gap-2 text-sm font-semibold text-[#24DDA2]">
                  <CheckCircle2 className="h-5 w-5" />
                  Verified in @bitauth/libauth VM ({totalSigChecks} SigCheck
                  {totalSigChecks === 1 ? "" : "s"} · Hybrid CS+CDS)
                </div>
              );
            })()}
            <div className="tabular-nums font-mono text-xs text-[#9EB0CE]">
              {signedTx.sizeBytes.toLocaleString()} B · {BigInt(signedTx.feeSat).toLocaleString()} sat
              fee
            </div>
          </div>

          {!broadcastTxid ? (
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
          ) : (
            <div className="flex items-center justify-between gap-3 rounded-xl border border-[#24DDA2]/50 bg-[#12C87E]/10 px-4 py-3 text-sm">
              <span className="font-semibold text-[#24DDA2]">Broadcasted</span>
              <a
                href={explorerTxUrl(network, broadcastTxid)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-mono text-xs text-white hover:underline"
              >
                {truncateMiddle(broadcastTxid, 14, 10)}
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          )}

          {/* Collapsible VM Metrics & Raw Hex */}
          <details className="rounded-xl border border-white/10 bg-[#0A101D] px-4 py-3 text-xs text-[#9EB0CE]">
            <summary className="cursor-pointer select-none font-medium text-[#D3DDF0] hover:text-white">
              VM metrics &amp; raw hex ({signedTx.libauthVerification.totalDurationMs} ms)
            </summary>
            <div className="mt-3 space-y-3">
              {signedTx.inputs.map((inp) => {
                const m = inp.vmMetrics;
                return (
                  <div key={inp.index} className="space-y-2 rounded-lg border border-white/10 p-3">
                    <div className="flex justify-between text-white">
                      <span className="font-semibold">
                        Input #{inp.index} ({inp.signMs} ms)
                      </span>
                      <span className="font-mono text-[#9EB0CE]">
                        {m.evaluatedInstructionCount.toLocaleString()} ops
                      </span>
                    </div>
                    <MeterBar label="scriptSig" value={m.scriptSigBytes} max={10000} unit=" B" color="sky" />
                    <MeterBar
                      label="Hash iterations"
                      value={m.hashDigestIterations}
                      max={m.standardMaxHashDigestIterations}
                      color="emerald"
                    />
                    <MeterBar
                      label="Op cost"
                      value={m.standardOperationCost}
                      max={m.maximumOperationCost}
                      color="violet"
                    />
                  </div>
                );
              })}

              <div className="flex items-center justify-between gap-2 rounded-lg border border-white/10 p-3">
                <span className="truncate font-mono text-white">TXID: {signedTx.txid}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(signedTx.rawHex);
                    toast.success("Raw transaction hex copied");
                  }}
                  className="inline-flex shrink-0 items-center gap-1 font-medium text-[#24DDA2] hover:underline"
                >
                  <Copy className="h-3.5 w-3.5" /> Copy Hex
                </button>
              </div>
            </div>
          </details>
        </div>
      )}
    </div>
  );
}

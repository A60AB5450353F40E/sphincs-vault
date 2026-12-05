"use client";

import React, { useEffect, useState } from "react";
import QRCode from "qrcode";
import { toast } from "sonner";
import {
  ArrowDownToLine,
  Check,
  Coins,
  Copy,
  ExternalLink,
  QrCode,
  RefreshCw,
  Wallet,
} from "lucide-react";
import { useWallet } from "@/contexts/WalletContext";
import { BCH_NETWORKS, explorerTxUrl } from "@/lib/network/config";
import {
  type FulcrumTransport,
  type FulcrumUtxo,
  verifyPlainUtxosHaveNoTokens,
} from "@/lib/network/fulcrum";
import type { VaultRecord } from "@/lib/vault/public";
import {
  buildDepositWcRequest,
  fulcrumTokenToLibauth,
  getMinTokenOutputSat,
} from "@/lib/vault/transactions";
import { type BcmrMetadataMap, formatTokenDisplay } from "@/lib/bch/bcmr";
import { TokenIcon } from "./TokenIcon";
import { hexToBytes } from "@/lib/crypto/bytes";
import {
  formatSatsToBch,
  hexToAsciiPreview,
  parseBchToSats,
  truncateMiddle,
} from "@/lib/format";

export function DepositTab({
  vault,
  walletUtxos,
  bcmrByCategory,
  isLoadingWalletUtxos,
  getTransport,
  onRefreshWallet,
  onOpenConnectModal,
  onDepositSuccess,
}: {
  vault: VaultRecord;
  walletUtxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  isLoadingWalletUtxos: boolean;
  getTransport: () => FulcrumTransport;
  onRefreshWallet: () => void;
  onOpenConnectModal: () => void;
  onDepositSuccess: (txid: string) => void;
}) {
  const { connected, address, network, walletNetworkMismatch, signTransaction } = useWallet();
  const netCfg = BCH_NETWORKS[network];

  const [mode, setMode] = useState<"qr" | "wallet">(connected ? "wallet" : "qr");
  const [useTokenAddr, setUseTokenAddr] = useState(true);
  const [qrUrl, setQrUrl] = useState("");
  const [copiedAddr, setCopiedAddr] = useState(false);
  const [bchInput, setBchInput] = useState("0.00025");
  const [selectedTokenKeys, setSelectedTokenKeys] = useState<Set<string>>(new Set());
  const [depositing, setDepositing] = useState(false);
  const [lastTxid, setLastTxid] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const displayAddr = useTokenAddr ? vault.tokenCashAddr : vault.cashAddr;

  useEffect(() => {
    QRCode.toDataURL(displayAddr, {
      margin: 1,
      width: 210,
      color: { dark: "#0b101b", light: "#ffffff" },
    })
      .then(setQrUrl)
      .catch(() => setQrUrl(""));
  }, [displayAddr]);

  const plainWalletSats = walletUtxos
    .filter((u) => !u.token_data)
    .reduce((acc, u) => acc + BigInt(u.value), 0n);
  const walletTokenUtxos = walletUtxos.filter((u) => u.token_data);
  const selectedTokenUtxos = walletTokenUtxos.filter((u) =>
    selectedTokenKeys.has(`${u.tx_hash}:${u.tx_pos}`)
  );
  const hasSelectedTokens = selectedTokenUtxos.length > 0;
  const vaultLockBytes = hexToBytes(vault.lockingScriptHex);
  const selectedTokensMinSatTotal = selectedTokenUtxos.reduce(
    (sum, u) =>
      sum +
      getMinTokenOutputSat({
        lockingBytecode: vaultLockBytes,
        valueSatoshis: 0n,
        token: fulcrumTokenToLibauth(u.token_data),
      }),
    0n
  );

  const toggleTokenKey = (key: string) => {
    setSelectedTokenKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const handleCopy = async () => {
    await navigator.clipboard.writeText(displayAddr);
    setCopiedAddr(true);
    toast.success("Vault address copied");
    setTimeout(() => setCopiedAddr(false), 1600);
  };

  const handleWalletDeposit = async () => {
    setError(null);
    if (!connected || !address) {
      onOpenConnectModal();
      return;
    }

    try {
      setDepositing(true);
      const bchSat = parseBchToSats(bchInput || "0");

      const built = buildDepositWcRequest({
        walletAddress: address,
        walletUtxos,
        vaultLockingScriptHex: vault.lockingScriptHex,
        vaultLabel: vault.label,
        bchDepositSat: bchSat,
        selectedTokenUtxoKeys: Array.from(selectedTokenKeys),
        prefix: netCfg.cashAddrPrefix,
      });

      const usedInputKeys = new Set(
        built.wcRequest.sourceOutputs.map(
          (so) =>
            `${Array.from(so.outpointTransactionHash, (b) => b.toString(16).padStart(2, "0")).join("")}:${so.outpointIndex}`
        )
      );
      const usedPlainUtxos = walletUtxos.filter(
        (u) => !u.token_data && usedInputKeys.has(`${u.tx_hash}:${u.tx_pos}`)
      );
      await verifyPlainUtxosHaveNoTokens(usedPlainUtxos, getTransport());

      toast.info("Approve the deposit in your BCH wallet…");
      const res = await signTransaction(built.wcRequest);
      setLastTxid(res.signedTransactionHash);
      setSelectedTokenKeys(new Set());
      toast.success(`Deposited into ${vault.label}`);
      onDepositSuccess(res.signedTransactionHash);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Deposit failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setDepositing(false);
    }
  };

  return (
    <div className="glass-card rounded-2xl p-6">
      {/* Focused Mode Toggle */}
      <div className="mb-6 flex items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-white/12 bg-[#0A101D] p-1 text-sm">
          <button
            type="button"
            onClick={() => setMode("qr")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-medium transition ${
              mode === "qr" ? "bg-[#12C87E]/18 text-[#24DDA2]" : "text-[#9EB0CE] hover:text-white"
            }`}
          >
            <QrCode className="h-4 w-4" />
            Receive Address
          </button>
          <button
            type="button"
            onClick={() => setMode("wallet")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-medium transition ${
              mode === "wallet"
                ? "bg-[#12C87E]/18 text-[#24DDA2]"
                : "text-[#9EB0CE] hover:text-white"
            }`}
          >
            <Wallet className="h-4 w-4" />
            From Wallet
          </button>
        </div>

        {mode === "qr" ? (
          <div className="inline-flex rounded-xl border border-white/12 bg-[#0A101D] p-1 text-xs">
            <button
              type="button"
              onClick={() => setUseTokenAddr(true)}
              className={`rounded-lg px-2.5 py-1 font-medium ${
                useTokenAddr ? "bg-[#A794FF]/20 text-[#C4B5FD]" : "text-[#9EB0CE]"
              }`}
            >
              Token (r…)
            </button>
            <button
              type="button"
              onClick={() => setUseTokenAddr(false)}
              className={`rounded-lg px-2.5 py-1 font-medium ${
                !useTokenAddr ? "bg-[#12C87E]/20 text-[#24DDA2]" : "text-[#9EB0CE]"
              }`}
            >
              Plain (p…)
            </button>
          </div>
        ) : (
          connected && (
            <button
              type="button"
              onClick={onRefreshWallet}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/12 px-3 py-1.5 text-xs text-[#9EB0CE] hover:text-white"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isLoadingWalletUtxos ? "animate-spin" : ""}`} />
              Refresh
            </button>
          )
        )}
      </div>

      {mode === "qr" ? (
        <div className="mx-auto max-w-md space-y-5 text-center">
          <div className="flex justify-center">
            <div className="rounded-2xl bg-white p-3.5 shadow-lg">
              {qrUrl ? (
                <img src={qrUrl} alt="Vault QR" className="h-48 w-48" />
              ) : (
                <div className="h-48 w-48 bg-slate-100" />
              )}
            </div>
          </div>

          <div className="rounded-xl border border-white/12 bg-[#0A101D] p-4 text-left">
            <div className="break-all font-mono text-sm leading-relaxed text-white">
              {displayAddr}
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="mt-3 flex w-full items-center justify-center gap-2 rounded-xl bg-[#12C87E] py-2.5 text-sm font-semibold text-[#070B14] transition hover:bg-[#24DDA2]"
            >
              {copiedAddr ? (
                <>
                  <Check className="h-4 w-4" /> Copied Address
                </>
              ) : (
                <>
                  <Copy className="h-4 w-4" /> Copy Address
                </>
              )}
            </button>
          </div>

          <p className="text-xs text-[#9EB0CE]">
            Deposit ≥20,000 sat (0.0002 {netCfg.ticker}) so the vault can self-fund the ~11.5k sat
            post-quantum withdrawal fee.
          </p>

          {network === "chipnet" && netCfg.faucetUrl && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-amber-400/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-100">
              <span>Need Chipnet tBCH?</span>
              <a
                href={netCfg.faucetUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-semibold text-amber-300 hover:underline"
              >
                tbch.googol.cash <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          )}
        </div>
      ) : !connected ? (
        <div className="rounded-xl border border-dashed border-white/15 bg-[#0A101D] p-8 text-center">
          <Wallet className="mx-auto mb-3 h-8 w-8 text-[#9EB0CE]" />
          <p className="mx-auto mb-4 max-w-sm text-sm text-[#9EB0CE]">
            Connect Cashonize or WalletConnect v2 to send BCH and CashTokens directly into this
            vault.
          </p>
          <button
            type="button"
            onClick={onOpenConnectModal}
            className="rounded-xl bg-[#12C87E] px-5 py-2.5 text-sm font-semibold text-[#070B14] hover:bg-[#24DDA2]"
          >
            Connect Wallet
          </button>
        </div>
      ) : (
        <div className="space-y-5">
          <div className="flex items-center justify-between rounded-xl border border-white/10 bg-[#0A101D] px-4 py-3 text-sm">
            <span className="text-[#9EB0CE]">Wallet Balance</span>
            <span className="tabular-nums font-mono font-semibold text-[#24DDA2]">
              {formatSatsToBch(plainWalletSats, netCfg.ticker)}
            </span>
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between gap-2">
              <label className="text-sm font-medium text-white">
                {hasSelectedTokens
                  ? `Extra ${netCfg.ticker} on Token Output`
                  : `Amount (${netCfg.ticker})`}
              </label>
              {hasSelectedTokens && (
                <span className="font-mono text-xs text-[#C4B5FD]">
                  +{selectedTokensMinSatTotal.toLocaleString()} sat dust
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="number"
                step="any"
                min="0"
                value={bchInput}
                onChange={(e) => setBchInput(e.target.value)}
                className="min-w-[140px] flex-1 rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-base text-white focus:border-[#24DDA2] focus:outline-none"
              />
              {hasSelectedTokens && (
                <button
                  type="button"
                  onClick={() => setBchInput("0")}
                  className={`rounded-xl border px-3 py-2.5 text-sm ${
                    bchInput === "0"
                      ? "border-[#A794FF]/70 bg-[#A794FF]/20 font-semibold text-[#C4B5FD]"
                      : "border-white/15 bg-[#0C1220] text-[#9EB0CE] hover:text-white"
                  }`}
                >
                  Min
                </button>
              )}
              <button
                type="button"
                onClick={() => setBchInput("0.00025")}
                className={`rounded-xl border px-3 py-2.5 text-sm ${
                  bchInput === "0.00025"
                    ? "border-[#24DDA2]/70 bg-[#12C87E]/15 font-semibold text-[#24DDA2]"
                    : "border-white/15 bg-[#0C1220] text-[#9EB0CE] hover:text-white"
                }`}
              >
                25k sat
              </button>
              <button
                type="button"
                onClick={() => setBchInput("0.001")}
                className={`rounded-xl border px-3 py-2.5 text-sm ${
                  bchInput === "0.001"
                    ? "border-[#24DDA2]/70 bg-[#12C87E]/15 font-semibold text-[#24DDA2]"
                    : "border-white/15 bg-[#0C1220] text-[#9EB0CE] hover:text-white"
                }`}
              >
                0.001
              </button>
            </div>
          </div>

          {walletTokenUtxos.length > 0 && (
            <div>
              <div className="mb-2 flex items-center gap-2 text-sm font-medium text-white">
                <Coins className="h-4 w-4 text-[#C4B5FD]" />
                Include CashTokens
              </div>
              <div className="max-h-52 space-y-2 overflow-y-auto pr-1">
                {walletTokenUtxos.map((u) => {
                  const key = `${u.tx_hash}:${u.tx_pos}`;
                  const td = u.token_data!;
                  const cat = td.category.toLowerCase();
                  const meta = bcmrByCategory[cat];
                  const disp = formatTokenDisplay(td.amount || "0", meta);
                  const comm = (td.nft?.commitment || "").toLowerCase();
                  const nftMeta = td.nft ? meta?.nfts[comm] : undefined;
                  const checked = selectedTokenKeys.has(key);
                  const ascii = td.nft?.commitment ? hexToAsciiPreview(td.nft.commitment) : null;
                  return (
                    <label
                      key={key}
                      className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl border p-3 text-sm transition ${
                        checked
                          ? "border-[#A794FF]/70 bg-[#A794FF]/15"
                          : "border-white/10 bg-[#0A101D] hover:border-white/25"
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleTokenKey(key)}
                          className="h-4 w-4 accent-[#A794FF]"
                        />
                        <TokenIcon
                          meta={meta}
                          category={cat}
                          nftCommitment={td.nft ? comm : undefined}
                          size={26}
                        />
                        <div className="min-w-0">
                          <div className="truncate font-semibold text-white">
                            {nftMeta?.name || meta?.name || truncateMiddle(td.category, 10, 8)}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-[#9EB0CE]">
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
                        </div>
                      </div>
                      <span className="tabular-nums shrink-0 font-mono text-xs text-[#9EB0CE]">
                        {u.value.toLocaleString()} sat
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          <button
            type="button"
            disabled={depositing || walletNetworkMismatch}
            onClick={handleWalletDeposit}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#12C87E] px-5 py-3.5 text-base font-semibold text-[#070B14] transition hover:bg-[#24DDA2] disabled:opacity-60"
          >
            <ArrowDownToLine className="h-5 w-5" />
            {walletNetworkMismatch
              ? `Reconnect Wallet on ${netCfg.shortName}`
              : depositing
                ? "Approve in Wallet…"
                : "Deposit"}
          </button>

          {lastTxid && (
            <div className="flex items-center justify-between rounded-xl border border-[#24DDA2]/40 bg-[#12C87E]/10 px-4 py-3 text-sm">
              <span className="font-medium text-[#24DDA2]">Deposit broadcasted</span>
              <a
                href={explorerTxUrl(network, lastTxid)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-mono text-xs text-white hover:underline"
              >
                {truncateMiddle(lastTxid, 12, 8)}
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-sm text-red-200">
              {error}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

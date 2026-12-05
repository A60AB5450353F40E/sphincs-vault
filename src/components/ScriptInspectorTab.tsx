"use client";

import React, { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { CheckCircle2, Code2, Copy, ExternalLink, Play, Shield } from "lucide-react";
import { decodeTransactionBch } from "@bitauth/libauth";
import { bytesToHex, hexToBytes } from "@/lib/crypto/bytes";
import {
  BCH_NETWORKS,
  type BchNetworkId,
  MAINNET_PROOFS,
  explorerTxUrl,
} from "@/lib/network/config";
import {
  type FulcrumTransport,
  fetchVerifiedRawTransaction,
} from "@/lib/network/fulcrum";
import type { VaultRecord } from "@/lib/vault/public";
import {
  buildVaultBitauthTemplate,
  encodeBitauthIdeImportUrl,
} from "@/lib/vault/bitauth-template";
import { compileVaultContract } from "@/lib/vault/script";
import type { LibauthTxVerificationResult } from "@/lib/vault/vm";
import { getVaultWorker } from "@/lib/vault/worker-client";
import { libauthTokenToFulcrum } from "@/lib/vault/transactions";

export function ScriptInspectorTab({
  vault,
  network,
  getTransport,
}: {
  vault: VaultRecord;
  network: BchNetworkId;
  getTransport: () => FulcrumTransport;
}) {
  const [viewMode, setViewMode] = useState<"asm" | "hex">("asm");
  const [verifyTxid, setVerifyTxid] = useState<string>(
    network === "mainnet" ? MAINNET_PROOFS.v2CashTokens.spendTxid : ""
  );
  const [verifying, setVerifying] = useState(false);
  const [liveResult, setLiveResult] = useState<{
    txid: string;
    verification: LibauthTxVerificationResult;
  } | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  useEffect(() => {
    setVerifyTxid(network === "mainnet" ? MAINNET_PROOFS.v2CashTokens.spendTxid : "");
    setLiveResult(null);
    setVerifyError(null);
  }, [network]);

  const compiled = useMemo(
    () =>
      compileVaultContract(
        hexToBytes(vault.compoundPubkey66Hex),
        BCH_NETWORKS[network].cashAddrPrefix
      ),
    [vault.compoundPubkey66Hex, network]
  );

  const handleOpenBitauthIde = async () => {
    try {
      const tpl = buildVaultBitauthTemplate({
        compoundPubkey66Hex: vault.compoundPubkey66Hex,
        label: vault.label,
      });
      const url = await encodeBitauthIdeImportUrl(tpl);
      const win = window.open(url, "_blank", "noopener,noreferrer");
      if (!win) {
        await navigator.clipboard.writeText(url);
        toast.info("Popup blocked — copied Bitauth IDE URL");
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to build Bitauth IDE link");
    }
  };

  const handleVerifyLiveOnChainTx = async (targetTxid: string) => {
    setVerifyError(null);
    setLiveResult(null);
    const clean = targetTxid.trim();
    if (clean.length !== 64) {
      setVerifyError("Enter a 64-character Bitcoin Cash TXID");
      return;
    }
    setVerifying(true);
    try {
      const transport = getTransport();
      const rawTxHex = await fetchVerifiedRawTransaction(clean, transport);
      const decoded = decodeTransactionBch(hexToBytes(rawTxHex));
      if (typeof decoded === "string") throw new Error(decoded);

      const sourceOutputs = await Promise.all(
        decoded.inputs.map(async (inp) => {
          const prevTxid = bytesToHex(inp.outpointTransactionHash);
          const prevHex = await fetchVerifiedRawTransaction(prevTxid, transport);
          const prevDecoded = decodeTransactionBch(hexToBytes(prevHex));
          if (typeof prevDecoded === "string") throw new Error(prevDecoded);
          const prevOut = prevDecoded.outputs[inp.outpointIndex];
          if (!prevOut) throw new Error(`Missing output ${prevTxid}:${inp.outpointIndex}`);
          return {
            lockingScriptHex: bytesToHex(prevOut.lockingBytecode),
            valueSat: prevOut.valueSatoshis.toString(),
            token: libauthTokenToFulcrum(prevOut.token),
          };
        })
      );

      const verification = await getVaultWorker().verifyRawTx({ rawTxHex, sourceOutputs });
      setLiveResult({ txid: clean, verification });
      if (verification.standardValid) {
        toast.success("Verified live transaction in @bitauth/libauth VM");
      } else {
        toast.error(`VM returned: ${verification.standardError}`);
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to verify transaction";
      setVerifyError(msg);
      toast.error(msg);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Live On-Chain Verifier */}
      <div className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display flex items-center gap-2 text-base font-semibold text-white">
            <Shield className="h-4 w-4 text-[#24DDA2]" />
            Verify On-Chain Transaction
          </h3>
          {network === "mainnet" && (
            <button
              type="button"
              disabled={verifying}
              onClick={() => {
                setVerifyTxid(MAINNET_PROOFS.v2CashTokens.spendTxid);
                void handleVerifyLiveOnChainTx(MAINNET_PROOFS.v2CashTokens.spendTxid);
              }}
              className="text-xs font-medium text-[#24DDA2] hover:underline disabled:opacity-50"
            >
              Verify Mainnet Proof
            </button>
          )}
        </div>

        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            type="text"
            value={verifyTxid}
            onChange={(e) => setVerifyTxid(e.target.value)}
            placeholder={`64-char ${BCH_NETWORKS[network].name} TXID…`}
            className="flex-1 rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2.5 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
          />
          <button
            type="button"
            disabled={verifying}
            onClick={() => handleVerifyLiveOnChainTx(verifyTxid)}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-[#12C87E] px-4 py-2.5 text-sm font-semibold text-[#070B14] hover:bg-[#24DDA2] disabled:opacity-60"
          >
            <Play className="h-4 w-4" />
            {verifying ? "Verifying…" : "Verify"}
          </button>
        </div>

        {verifyError && (
          <div className="mt-3 rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200">
            {verifyError}
          </div>
        )}

        {liveResult && (
          <div className="mt-4 rounded-xl border border-[#24DDA2]/35 bg-[#0A101D] p-4 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 font-semibold text-white">
                <CheckCircle2
                  className={`h-4 w-4 ${liveResult.verification.standardValid ? "text-[#24DDA2]" : "text-red-400"}`}
                />
                {liveResult.verification.standardValid
                  ? "PASS — Valid May 2026 Standard TX"
                  : `FAIL — ${liveResult.verification.standardError}`}
              </span>
              <a
                href={explorerTxUrl(network, liveResult.txid)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-mono text-xs text-[#24DDA2] hover:underline"
              >
                Explorer <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
            {liveResult.verification.inputs.map((inp) => (
              <div
                key={inp.inputIndex}
                className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[#9EB0CE]"
              >
                <span>scriptSig {inp.scriptSigBytes.toLocaleString()} B</span>
                <span>
                  hashes{" "}
                  <strong className="text-[#24DDA2]">
                    {inp.hashDigestIterations}/{inp.standardMaxHashDigestIterations}
                  </strong>
                </span>
                <span>
                  cost{" "}
                  <strong className="text-[#C4B5FD]">
                    {(inp.standardOperationCost / 1e6).toFixed(2)}M/
                    {(inp.maximumOperationCost / 1e6).toFixed(2)}M
                  </strong>
                </span>
                <span>
                  sigChecks <strong className="text-[#24DDA2]">{inp.signatureCheckCount}</strong>
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Vault RedeemScript */}
      <div className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display flex items-center gap-2 text-base font-semibold text-white">
              <Code2 className="h-4 w-4 text-[#C4B5FD]" />
              RedeemScript ({compiled.redeemScript.length.toLocaleString()} B)
            </h3>
            <p className="mt-0.5 font-mono text-xs text-[#9EB0CE]">
              secp256k1: {vault.secp256k1Pubkey33Hex.slice(0, 14)}… · SLH-DSA:{" "}
              {vault.slhdsaPubkey32Hex.slice(0, 14)}… · sighash 0x61
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-xl border border-white/12 bg-[#0A101D] p-1 text-xs">
              <button
                type="button"
                onClick={() => setViewMode("asm")}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  viewMode === "asm" ? "bg-[#A794FF]/20 text-[#C4B5FD]" : "text-[#9EB0CE]"
                }`}
              >
                ASM
              </button>
              <button
                type="button"
                onClick={() => setViewMode("hex")}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  viewMode === "hex" ? "bg-[#12C87E]/20 text-[#24DDA2]" : "text-[#9EB0CE]"
                }`}
              >
                Hex
              </button>
            </div>
            <button
              type="button"
              onClick={() => void handleOpenBitauthIde()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#24DDA2]/35 bg-[#12C87E]/12 px-3 py-1.5 text-xs font-medium text-[#24DDA2] hover:bg-[#12C87E]/20"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              Bitauth IDE
            </button>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(
                  viewMode === "hex" ? compiled.redeemScriptHex : compiled.redeemScriptAsm
                );
                toast.success(`Copied ${viewMode.toUpperCase()}`);
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/12 bg-[#0C1220] px-3 py-1.5 text-xs text-[#D3DDF0] hover:text-white"
            >
              <Copy className="h-3.5 w-3.5" />
              Copy
            </button>
          </div>
        </div>

        <pre className="max-h-80 overflow-auto rounded-xl border border-white/10 bg-[#070B14] p-4 font-mono text-xs leading-relaxed text-[#D3DDF0] whitespace-pre-wrap break-all">
          {viewMode === "hex" ? compiled.redeemScriptHex : compiled.redeemScriptAsm}
        </pre>
      </div>
    </div>
  );
}

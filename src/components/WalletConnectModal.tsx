"use client";

import React, { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { toast } from "sonner";
import {
  Check,
  Copy,
  ExternalLink,
  Plug,
  QrCode,
  Shield,
  Smartphone,
  X,
} from "lucide-react";
import { type DiscoveredInjectedWallet, useWallet } from "@/contexts/WalletContext";
import { BCH_NETWORKS } from "@/lib/network/config";

type WcTargetKey = "cashonize" | "paytaca" | "other";

const WC_TARGETS: Array<{
  key: WcTargetKey;
  label: string;
  subtitle: string;
  deepLinkBase?: string;
  deepLinkLabel?: string;
}> = [
  {
    key: "cashonize",
    label: "Cashonize Web / Mobile",
    subtitle: "WalletConnect v2",
    deepLinkBase: "https://cashonize.com/",
    deepLinkLabel: "Open in Cashonize Webwallet",
  },
  {
    key: "paytaca",
    label: "Paytaca Wallet",
    subtitle: "WalletConnect v2",
    deepLinkBase:
      "chrome-extension://pakphhpnneopheifihmjcjnbdbhaaiaa/www/index.html#/apps/wallet-connect",
    deepLinkLabel: "Open in Paytaca Extension",
  },
  {
    key: "other",
    label: "Other WC2 BCH Wallet",
    subtitle: "Selene, Zapit, etc.",
  },
];

function buildDeepLink(base: string, wcUri: string): string {
  const sep = base.includes("?") ? "&" : "?";
  return `${base}${sep}uri=${encodeURIComponent(wcUri)}`;
}

export function WalletConnectModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const {
    network,
    setNetwork,
    discoveredProviders,
    connectInjected,
    connectWalletConnect,
    connecting,
  } = useWallet();

  const [mode, setMode] = useState<"choose" | "wc2">("choose");
  const [wcTarget, setWcTarget] = useState<WcTargetKey>("cashonize");
  const [wcUri, setWcUri] = useState("");
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const wcStartedRef = useRef(false);

  useEffect(() => {
    if (!open) {
      setMode("choose");
      setWcUri("");
      setQrDataUrl("");
      setError(null);
      wcStartedRef.current = false;
    }
  }, [open]);

  useEffect(() => {
    if (!open || mode !== "wc2" || wcStartedRef.current) return;
    wcStartedRef.current = true;
    setError(null);
    void (async () => {
      try {
        const addr = await connectWalletConnect((uri) => setWcUri(uri));
        toast.success(`Connected via WalletConnect v2 (${addr.slice(0, 22)}…)`);
        onClose();
      } catch (e) {
        const msg = e instanceof Error ? e.message : "WalletConnect handshake failed";
        setError(msg);
        wcStartedRef.current = false;
      }
    })();
  }, [open, mode, network, connectWalletConnect, onClose]);

  const handleModalNetworkSwitch = (nextNet: "mainnet" | "chipnet") => {
    if (nextNet === network) return;
    setNetwork(nextNet);
    setWcUri("");
    setQrDataUrl("");
    setError(null);
    wcStartedRef.current = false;
  };

  useEffect(() => {
    if (!wcUri) {
      setQrDataUrl("");
      return;
    }
    QRCode.toDataURL(wcUri, {
      margin: 1,
      width: 280,
      color: { dark: "#0b101b", light: "#ffffff" },
    })
      .then(setQrDataUrl)
      .catch(() => setQrDataUrl(""));
  }, [wcUri]);

  if (!open) return null;

  const handleInjected = async (wallet: DiscoveredInjectedWallet) => {
    setError(null);
    try {
      const addr = await connectInjected(wallet);
      toast.success(`Connected ${wallet.info.name} (${addr.slice(0, 22)}…)`);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : `Failed to connect ${wallet.info.name}`);
    }
  };

  const handleCopyUri = async () => {
    if (!wcUri) return;
    try {
      await navigator.clipboard.writeText(wcUri);
      setCopied(true);
      toast.success("WalletConnect URI copied");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("Copy failed");
    }
  };

  const selectedTarget = WC_TARGETS.find((t) => t.key === wcTarget)!;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-white/15 bg-[#11192B] p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-5 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#12C87E]/15 text-[#24DDA2]">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-white">Connect Wallet</h2>
              <p className="text-sm text-[#9EB0CE]">{BCH_NETWORKS[network].name}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <div className="flex rounded-xl border border-white/15 bg-[#0A101D] p-1 text-xs">
              {(["mainnet", "chipnet"] as const).map((net) => (
                <button
                  key={net}
                  type="button"
                  onClick={() => handleModalNetworkSwitch(net)}
                  className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                    network === net
                      ? net === "mainnet"
                        ? "bg-[#12C87E]/20 text-[#24DDA2]"
                        : "bg-amber-400/20 text-amber-300"
                      : "text-[#9EB0CE] hover:text-white"
                  }`}
                >
                  {net === "mainnet" ? "Mainnet" : "Chipnet"}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={onClose}
              className="flex h-9 w-9 items-center justify-center rounded-xl text-[#9EB0CE] transition hover:bg-white/10 hover:text-white"
              aria-label="Close"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        {/* Browser Injected Providers */}
        <div className="mb-5">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-[#9EB0CE]">
              Browser Extensions
            </span>
            {discoveredProviders.length > 0 && (
              <span className="rounded-full bg-[#12C87E]/15 px-2.5 py-0.5 text-xs font-medium text-[#24DDA2]">
                {discoveredProviders.length} detected
              </span>
            )}
          </div>

          {discoveredProviders.length > 0 ? (
            <div className="space-y-2">
              {discoveredProviders.map((w) => (
                <button
                  key={w.id}
                  type="button"
                  disabled={connecting}
                  onClick={() => handleInjected(w)}
                  className="flex w-full items-center justify-between rounded-xl border border-white/12 bg-[#0A101D] px-4 py-3 text-left transition hover:border-[#24DDA2]/60 disabled:opacity-60"
                >
                  <div className="flex items-center gap-3">
                    {w.info.icon ? (
                      <img
                        src={w.info.icon}
                        alt={w.info.name}
                        className="h-9 w-9 rounded-full bg-[#131b2e] object-contain"
                      />
                    ) : (
                      <div className="flex h-9 w-9 items-center justify-center rounded-full bg-[#12C87E]/15 text-[#24DDA2]">
                        <Plug className="h-4 w-4" />
                      </div>
                    )}
                    <div className="text-base font-medium text-white">{w.info.name}</div>
                  </div>
                  <span className="rounded-xl bg-[#12C87E]/15 px-3 py-1.5 text-sm font-semibold text-[#24DDA2]">
                    Connect
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <div className="rounded-xl border border-dashed border-white/12 bg-[#0A101D] px-4 py-3.5 text-sm text-[#9EB0CE]">
              No browser extension detected. Use WalletConnect v2 below.
            </div>
          )}
        </div>

        {/* WalletConnect v2 Section */}
        <div className="border-t border-white/10 pt-5">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-[#9EB0CE]">
              WalletConnect v2
            </span>
            {mode === "choose" && (
              <button
                type="button"
                onClick={() => setMode("wc2")}
                className="flex items-center gap-1.5 rounded-xl bg-[#A794FF]/15 px-3.5 py-1.5 text-sm font-medium text-[#C4B5FD] transition hover:bg-[#A794FF]/25"
              >
                <QrCode className="h-4 w-4" />
                Show QR
              </button>
            )}
          </div>

          {mode === "choose" ? (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {WC_TARGETS.map((t) => (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => {
                    setWcTarget(t.key);
                    setMode("wc2");
                  }}
                  className="flex flex-col items-start rounded-xl border border-white/12 bg-[#0A101D] p-3.5 text-left transition hover:border-[#A794FF]/60"
                >
                  <div className="mb-1 flex items-center gap-2 text-sm font-semibold text-white">
                    <Smartphone className="h-4 w-4 text-[#C4B5FD]" />
                    {t.label}
                  </div>
                  <div className="text-xs text-[#9EB0CE]">{t.subtitle}</div>
                </button>
              ))}
            </div>
          ) : (
            <div className="flex flex-col gap-4 sm:flex-row">
              <div className="flex flex-col gap-2 sm:w-48">
                {WC_TARGETS.map((t) => (
                  <button
                    key={t.key}
                    type="button"
                    onClick={() => setWcTarget(t.key)}
                    className={`rounded-xl px-3.5 py-2.5 text-left text-sm font-medium transition ${
                      wcTarget === t.key
                        ? "border border-[#A794FF]/50 bg-[#A794FF]/15 text-white"
                        : "border border-transparent bg-[#0A101D] text-[#9EB0CE] hover:text-white"
                    }`}
                  >
                    <div>{t.label}</div>
                    <div className="text-xs opacity-75">{t.subtitle}</div>
                  </button>
                ))}
              </div>

              <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-white/12 bg-[#0A101D] p-4">
                {selectedTarget.deepLinkBase && wcUri && (
                  <a
                    href={buildDeepLink(selectedTarget.deepLinkBase, wcUri)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="mb-3 inline-flex items-center gap-1.5 rounded-xl bg-[#12C87E]/15 px-3.5 py-2 text-sm font-medium text-[#24DDA2] transition hover:bg-[#12C87E]/25"
                  >
                    <ExternalLink className="h-4 w-4" />
                    {selectedTarget.deepLinkLabel}
                  </a>
                )}

                <button
                  type="button"
                  onClick={handleCopyUri}
                  title="Click to copy WalletConnect URI"
                  className="rounded-xl bg-white p-3 shadow-lg transition hover:opacity-95"
                >
                  {qrDataUrl ? (
                    <img src={qrDataUrl} alt="WalletConnect QR" className="h-52 w-52" />
                  ) : (
                    <div className="flex h-52 w-52 items-center justify-center text-sm text-slate-600">
                      Generating QR…
                    </div>
                  )}
                </button>

                <button
                  type="button"
                  disabled={!wcUri}
                  onClick={handleCopyUri}
                  className="mt-3 inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-[#121B2E] px-4 py-2 text-sm text-[#D3DDF0] transition hover:text-white disabled:opacity-50"
                >
                  {copied ? (
                    <>
                      <Check className="h-4 w-4 text-[#24DDA2]" /> Copied URI
                    </>
                  ) : (
                    <>
                      <Copy className="h-4 w-4" /> Copy Pairing URI
                    </>
                  )}
                </button>
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="mt-4 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200">
            {error}
          </div>
        )}
      </div>
    </div>
  );
}

"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import Client from "@walletconnect/sign-client";
import type { SessionTypes } from "@walletconnect/types";
import { getSdkError } from "@walletconnect/utils";
import { type Input, type Output, stringify } from "@bitauth/libauth";
import type {
  BchAnnouncedProviderDetail,
  BchInjectedProvider,
  BchInjectedProviderInfo,
} from "@/types/bch-providers";
import {
  BCH_NETWORKS,
  type BchNetworkId,
  WC_PROJECT_ID,
  WC_RELAY_URL,
} from "@/lib/network/config";
import { decodeAddress } from "@/lib/bch/cashaddr";

export interface SignTransactionOptions {
  transaction: string;
  sourceOutputs: Array<Input & Output>;
  broadcast?: boolean;
  userPrompt?: string;
}

export interface SignTransactionResult {
  signedTransaction: string;
  signedTransactionHash: string;
}

export interface SignMessageOptions {
  message: string;
  userPrompt?: string;
}

export type ActiveConnectorKind = "injected" | "wc2" | null;

export interface DiscoveredInjectedWallet {
  id: string;
  info: BchInjectedProviderInfo;
  provider: BchInjectedProvider;
}

export interface WalletContextValue {
  network: BchNetworkId;
  setNetwork: (net: BchNetworkId) => void;
  connected: boolean;
  connecting: boolean;
  address: string | null;
  /** True when the connected wallet address/session belongs to a different network than `network`. */
  walletNetworkMismatch: boolean;
  connectorKind: ActiveConnectorKind;
  walletName: string | null;
  walletIcon: string | null;
  discoveredProviders: DiscoveredInjectedWallet[];
  connectInjected: (wallet: DiscoveredInjectedWallet) => Promise<string>;
  connectWalletConnect: (onUri: (uri: string) => void) => Promise<string>;
  disconnect: () => Promise<void>;
  signTransaction: (opts: SignTransactionOptions) => Promise<SignTransactionResult>;
  signMessage: (opts: SignMessageOptions) => Promise<string>;
}

const WalletContext = createContext<WalletContextValue | null>(null);

const DAPP_METADATA = {
  name: "SphincsVault",
  description:
    "Pure Bitcoin Cash Script Post-Quantum P2SH32 Vaults (FIPS 205 SLH-DSA-SHA2-128s + CashTokens)",
  url: typeof window !== "undefined" ? window.location.origin : "https://sphincsvault.cash",
  icons: [
    typeof window !== "undefined"
      ? `${window.location.origin}/brand/sphincsvault-mark.svg`
      : "https://sphincsvault.cash/brand/sphincsvault-mark.svg",
  ],
};

const STORAGE_CONNECTOR_KEY = "sphincs_vault_connector_v1";

function normalizeAddress(addr: string | undefined | null): string | null {
  if (!addr || typeof addr !== "string") return null;
  const trimmed = addr.trim();
  if (!trimmed) return null;
  // Strip CAIP-10 prefix "bch:" if present (e.g. "bch:bitcoincash:q...")
  if (trimmed.startsWith("bch:")) return trimmed.slice(4);
  return trimmed;
}

let wcClientPromise: Promise<Client> | null = null;
function getWcClient(): Promise<Client> {
  if (!WC_PROJECT_ID) {
    return Promise.reject(
      new Error("WalletConnect v2 requires NEXT_PUBLIC_WC_PROJECT_ID to be configured.")
    );
  }
  if (!wcClientPromise) {
    wcClientPromise = Client.init({
      projectId: WC_PROJECT_ID,
      relayUrl: WC_RELAY_URL,
      metadata: {
        name: DAPP_METADATA.name,
        description: DAPP_METADATA.description,
        url: typeof window !== "undefined" ? window.location.origin : "https://sphincsvault.cash",
        icons: ["https://sphincsvault.cash/brand/sphincsvault-mark.svg"],
      },
    }).catch((err) => {
      wcClientPromise = null;
      throw err;
    });
  }
  return wcClientPromise;
}

export function WalletProvider({
  children,
  network,
  setNetwork,
}: {
  children: React.ReactNode;
  network: BchNetworkId;
  setNetwork: (net: BchNetworkId) => void;
}) {
  const [discoveredProviders, setDiscoveredProviders] = useState<DiscoveredInjectedWallet[]>([]);
  const [connected, setConnected] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [address, setAddress] = useState<string | null>(null);
  const [connectorKind, setConnectorKind] = useState<ActiveConnectorKind>(null);
  const [walletName, setWalletName] = useState<string | null>(null);
  const [walletIcon, setWalletIcon] = useState<string | null>(null);

  const injectedRef = useRef<BchInjectedProvider | null>(null);
  const wcClientRef = useRef<Client | null>(null);
  const wcSessionRef = useRef<SessionTypes.Struct | null>(null);
  const networkRef = useRef<BchNetworkId>(network);
  networkRef.current = network;

  const chainId = BCH_NETWORKS[network].wcChainId;
  const expectedPrefix = BCH_NETWORKS[network].cashAddrPrefix;

  // Detect if the connected wallet address (CashAddr OR Legacy Base58) or active WC2 session
  // does not match the active network.
  const walletNetworkMismatch = useMemo(() => {
    if (!connected || !address) return false;
    try {
      decodeAddress(address, expectedPrefix, true);
    } catch {
      return true;
    }
    if (connectorKind === "wc2" && wcSessionRef.current) {
      const chains = wcSessionRef.current.namespaces?.bch?.chains ?? [];
      if (chains.length > 0 && !chains.includes(chainId)) {
        return true;
      }
    }
    return false;
  }, [connected, address, expectedPrefix, connectorKind, chainId]);

  // ─── Discover browser injected BCH providers (EIP-6963 + Cashonize + Paytaca) ───
  useEffect(() => {
    if (typeof window === "undefined") return;
    const seenByRdns = new Map<string, DiscoveredInjectedWallet>();

    const register = (detail: BchAnnouncedProviderDetail) => {
      if (!detail?.provider || !detail?.info?.rdns) return;
      seenByRdns.set(detail.info.rdns, {
        id: detail.info.rdns,
        info: detail.info,
        provider: detail.provider,
      });
      setDiscoveredProviders(Array.from(seenByRdns.values()));
    };

    const onAnnounce = (ev: Event) => {
      const custom = ev as CustomEvent<BchAnnouncedProviderDetail>;
      if (custom.detail) register(custom.detail);
    };

    window.addEventListener("bitcoincash:announceProvider", onAnnounce);
    // Ask all installed BCH extensions (including Cashonize BEX) to announce themselves
    window.dispatchEvent(new Event("bitcoincash:requestProvider"));

    // Fallback check for direct globals (window.cashonize, window.bitcoincash, window.paytaca)
    const probeGlobals = () => {
      if (window.cashonize && !seenByRdns.has("com.cashonize.wallet")) {
        register({
          info: {
            uuid: "global-cashonize",
            name: "Cashonize",
            rdns: "com.cashonize.wallet",
          },
          provider: window.cashonize,
        });
      }
      if (
        window.bitcoincash &&
        window.bitcoincash !== window.cashonize &&
        !Array.from(seenByRdns.values()).some((d) => d.provider === window.bitcoincash)
      ) {
        register({
          info: {
            uuid: "global-bitcoincash",
            name: window.bitcoincash.isCashonize ? "Cashonize" : "Injected BCH Wallet",
            rdns: window.bitcoincash.isCashonize ? "com.cashonize.wallet" : "org.bitcoincash.injected",
          },
          provider: window.bitcoincash,
        });
      }
      if (
        window.paytaca &&
        !Array.from(seenByRdns.values()).some((d) => d.provider === window.paytaca)
      ) {
        register({
          info: {
            uuid: "global-paytaca",
            name: "Paytaca Extension",
            rdns: "com.paytaca.wallet",
          },
          provider: window.paytaca,
        });
      }
    };

    probeGlobals();
    const t = setTimeout(probeGlobals, 400);

    return () => {
      clearTimeout(t);
      window.removeEventListener("bitcoincash:announceProvider", onAnnounce);
    };
  }, []);

  const clearState = useCallback(() => {
    injectedRef.current = null;
    wcSessionRef.current = null;
    setConnected(false);
    setAddress(null);
    setConnectorKind(null);
    setWalletName(null);
    setWalletIcon(null);
    try {
      localStorage.removeItem(STORAGE_CONNECTOR_KEY);
    } catch {
      // ignore
    }
  }, []);

  // ─── Connect Cashonize / EIP-6963 / Paytaca injected provider ───
  const connectInjected = useCallback(
    async (wallet: DiscoveredInjectedWallet): Promise<string> => {
      setConnecting(true);
      try {
        const provider = wallet.provider;
        const targetChainId = BCH_NETWORKS[networkRef.current].wcChainId;
        let addr: string | null = null;

        if (typeof provider.request === "function") {
          const accounts = await provider.request({
            method: "bch_requestAccounts",
            params: { chainId: targetChainId, dappMetadata: DAPP_METADATA },
          });
          if (Array.isArray(accounts) && typeof accounts[0] === "string") {
            addr = normalizeAddress(accounts[0]);
          }
        } else if (typeof provider.connect === "function") {
          await provider.connect({ chainId: targetChainId, dappMetadata: DAPP_METADATA });
        }

        if (!addr && typeof provider.address === "function") {
          addr = normalizeAddress(await provider.address());
        }
        if (!addr) {
          throw new Error(`${wallet.info.name} did not return a Bitcoin Cash address`);
        }

        injectedRef.current = provider;
        wcSessionRef.current = null;
        setConnected(true);
        setAddress(addr);
        setConnectorKind("injected");
        setWalletName(wallet.info.name);
        setWalletIcon(wallet.info.icon ?? null);

        try {
          localStorage.setItem(
            STORAGE_CONNECTOR_KEY,
            JSON.stringify({ kind: "injected", rdns: wallet.info.rdns })
          );
        } catch {
          // ignore
        }

        // Subscribe to account/chain/disconnect updates
        provider.on?.("accountsChanged", (next: unknown) => {
          const list = Array.isArray(next) ? next : [];
          const first = normalizeAddress(typeof list[0] === "string" ? list[0] : null);
          if (first) setAddress(first);
          else clearState();
        });
        provider.on?.("addressChanged", (next: unknown) => {
          const parsed = normalizeAddress(typeof next === "string" ? next : null);
          if (parsed) setAddress(parsed);
        });
        provider.on?.("chainChanged", (nextChain: unknown) => {
          if (nextChain === "bch:bchtest") setNetwork("chipnet");
          else if (nextChain === "bch:bitcoincash") setNetwork("mainnet");
        });
        provider.on?.("disconnect", () => {
          clearState();
        });

        return addr;
      } finally {
        setConnecting(false);
      }
    },
    [clearState, setNetwork]
  );

  // ─── Connect WalletConnect v2 ───
  const adoptWcSession = useCallback(
    async (client: Client, session: SessionTypes.Struct): Promise<string> => {
      wcClientRef.current = client;
      wcSessionRef.current = session;
      injectedRef.current = null;

      let addr = normalizeAddress(session.namespaces?.bch?.accounts?.[0]);
      const sessionChain =
        session.namespaces?.bch?.chains?.[0] || BCH_NETWORKS[networkRef.current].wcChainId;

      if (!addr) {
        const res = await client.request<string[]>({
          chainId: sessionChain,
          topic: session.topic,
          request: { method: "bch_getAddresses", params: {} },
        });
        addr = normalizeAddress(res?.[0]);
      }
      if (!addr) throw new Error("WalletConnect session did not provide a BCH address");

      setConnected(true);
      setAddress(addr);
      setConnectorKind("wc2");
      setWalletName(session.peer?.metadata?.name || "WalletConnect v2");
      setWalletIcon(session.peer?.metadata?.icons?.[0] ?? null);

      try {
        localStorage.setItem(STORAGE_CONNECTOR_KEY, JSON.stringify({ kind: "wc2" }));
      } catch {
        // ignore
      }

      client.on("session_delete", () => clearState());
      client.on("session_update", ({ topic, params }) => {
        if (wcSessionRef.current?.topic !== topic) return;
        const updated = { ...wcSessionRef.current, namespaces: params.namespaces };
        wcSessionRef.current = updated;
        const nextAddr = normalizeAddress(updated.namespaces?.bch?.accounts?.[0]);
        if (nextAddr) setAddress(nextAddr);
      });
      client.on("session_event", ({ params }) => {
        if (params.event.name === "addressesChanged") {
          const data = params.event.data;
          const next = Array.isArray(data) ? data[0] : data;
          const parsed = normalizeAddress(typeof next === "string" ? next : null);
          if (parsed) setAddress(parsed);
        }
      });

      return addr;
    },
    [clearState]
  );

  const connectWalletConnect = useCallback(
    async (onUri: (uri: string) => void): Promise<string> => {
      setConnecting(true);
      try {
        const client = await getWcClient();
        const targetChain = BCH_NETWORKS[networkRef.current].wcChainId;

        // Reuse existing session if matching chainId
        if (client.session.length > 0) {
          const sessions = client.session.getAll();
          const match = sessions.find((s) =>
            s.namespaces?.bch?.chains?.includes(targetChain) ||
            s.namespaces?.bch?.accounts?.some((a) => a.startsWith(`${targetChain}:`))
          );
          if (match) {
            return await adoptWcSession(client, match);
          }
        }

        const { uri, approval } = await client.connect({
          requiredNamespaces: {
            bch: {
              methods: ["bch_getAddresses", "bch_signTransaction", "bch_signMessage"],
              chains: [targetChain],
              events: ["addressesChanged"],
            },
          },
        });

        if (uri) onUri(uri);
        const session = await approval();
        return await adoptWcSession(client, session);
      } finally {
        setConnecting(false);
      }
    },
    [adoptWcSession]
  );

  // ─── Auto-restore persisted session on page load ───
  useEffect(() => {
    if (typeof window === "undefined") return;
    let raw: string | null = null;
    try {
      raw = localStorage.getItem(STORAGE_CONNECTOR_KEY);
    } catch {
      return;
    }
    if (!raw) return;

    try {
      const saved = JSON.parse(raw) as { kind: "injected" | "wc2"; rdns?: string };
        const targetChain = BCH_NETWORKS[networkRef.current].wcChainId;
        if (saved.kind === "wc2") {
          void getWcClient()
            .then(async (client) => {
              if (client.session.length > 0) {
                const sessions = client.session.getAll();
                const match = sessions.find(
                  (s) =>
                    s.namespaces?.bch?.chains?.includes(targetChain) ||
                    s.namespaces?.bch?.accounts?.some((a) => a.startsWith(`${targetChain}:`))
                );
                if (match) {
                  await adoptWcSession(client, match);
                }
              }
            })
            .catch(() => undefined);
        } else if (saved.kind === "injected" && saved.rdns && discoveredProviders.length > 0) {
        const match = discoveredProviders.find((d) => d.info.rdns === saved.rdns);
        if (match && !connected) {
          // Silent check: only auto-connect if already authorized
          void (async () => {
            const existing = await match.provider.address?.().catch(() => undefined);
            if (existing) {
              await connectInjected(match).catch(() => undefined);
            }
          })();
        }
      }
    } catch {
      // ignore corrupted entry
    }
  }, [discoveredProviders, connected, adoptWcSession, connectInjected]);

  // ─── When switching Mainnet <-> Chipnet while connected via WC2, auto-adopt matching session if available ───
  useEffect(() => {
    if (!connected || connectorKind !== "wc2" || !wcClientRef.current) return;
    const targetChain = BCH_NETWORKS[network].wcChainId;
    const currentChains = wcSessionRef.current?.namespaces?.bch?.chains ?? [];
    if (currentChains.includes(targetChain)) return;

    const sessions = wcClientRef.current.session.getAll();
    const match = sessions.find(
      (s) =>
        s.namespaces?.bch?.chains?.includes(targetChain) ||
        s.namespaces?.bch?.accounts?.some((a) => a.startsWith(`${targetChain}:`))
    );
    if (match) {
      void adoptWcSession(wcClientRef.current, match).catch(() => undefined);
    }
  }, [network, connected, connectorKind, adoptWcSession]);

  // ─── Disconnect ───
  const disconnect = useCallback(async () => {
    try {
      if (connectorKind === "injected" && injectedRef.current?.disconnect) {
        await injectedRef.current.disconnect().catch(() => undefined);
      } else if (connectorKind === "wc2" && wcClientRef.current && wcSessionRef.current) {
        await wcClientRef.current
          .disconnect({
            topic: wcSessionRef.current.topic,
            reason: getSdkError("USER_DISCONNECTED"),
          })
          .catch(() => undefined);
      }
    } finally {
      clearState();
    }
  }, [connectorKind, clearState]);

  // ─── Sign Transaction (BCH + CashTokens deposit / fee-sponsor via Cashonize BEX or WC2) ───
  const signTransaction = useCallback(
    async (opts: SignTransactionOptions): Promise<SignTransactionResult> => {
      if (!connected) throw new Error("Connect a Bitcoin Cash wallet first");
      if (walletNetworkMismatch) {
        throw new Error(
          `Connected wallet network does not match ${BCH_NETWORKS[network].name} (${chainId}). Switch your wallet to ${BCH_NETWORKS[network].name} or reconnect.`
        );
      }

      if (connectorKind === "injected" && injectedRef.current) {
        const prov = injectedRef.current;
        if (typeof prov.request === "function") {
          const res = (await prov.request({
            method: "bch_signTransaction",
            params: opts,
          })) as SignTransactionResult | undefined;
          if (!res?.signedTransaction) throw new Error("Transaction signing cancelled or rejected");
          return res;
        }
        if (typeof prov.signTransaction === "function") {
          const res = await prov.signTransaction(opts);
          if (!res?.signedTransaction) throw new Error("Transaction signing cancelled or rejected");
          return res;
        }
        throw new Error("Injected provider does not support bch_signTransaction");
      }

      if (connectorKind === "wc2" && wcClientRef.current && wcSessionRef.current) {
        const sessionChains = wcSessionRef.current.namespaces?.bch?.chains ?? [];
        const sessionChain = sessionChains[0];
        if (!sessionChain || !sessionChains.includes(chainId)) {
          throw new Error(
            `WalletConnect session chain (${sessionChain || "unknown"}) does not match active network (${chainId}). Switch network or reconnect WalletConnect.`
          );
        }
        const res = await wcClientRef.current.request<SignTransactionResult>({
          chainId,
          topic: wcSessionRef.current.topic,
          request: {
            method: "bch_signTransaction",
            params: JSON.parse(stringify(opts)),
          },
        });
        if (!res?.signedTransaction) throw new Error("WalletConnect transaction signing rejected");
        return res;
      }

      throw new Error("No active wallet connector");
    },
    [connected, walletNetworkMismatch, network, connectorKind, chainId]
  );

  // ─── Sign Message (for private off-chain walletAnchor derivation) ───
  const signMessage = useCallback(
    async (opts: SignMessageOptions): Promise<string> => {
      if (!connected) throw new Error("Connect a Bitcoin Cash wallet first");
      if (walletNetworkMismatch) {
        throw new Error(
          `Connected wallet network does not match ${BCH_NETWORKS[network].name} (${chainId}). Switch your wallet to ${BCH_NETWORKS[network].name} or reconnect.`
        );
      }

      if (connectorKind === "injected" && injectedRef.current) {
        const prov = injectedRef.current;
        if (typeof prov.request === "function") {
          const sig = (await prov.request({
            method: "bch_signMessage",
            params: opts,
          })) as string | undefined;
          if (!sig) throw new Error("Message signing cancelled or rejected");
          return sig;
        }
        if (typeof prov.signMessage === "function") {
          const sig = await prov.signMessage(opts);
          if (!sig) throw new Error("Message signing cancelled or rejected");
          return sig;
        }
        throw new Error("Injected provider does not support bch_signMessage");
      }

      if (connectorKind === "wc2" && wcClientRef.current && wcSessionRef.current) {
        const sessionChains = wcSessionRef.current.namespaces?.bch?.chains ?? [];
        const sessionChain = sessionChains[0];
        if (!sessionChain || !sessionChains.includes(chainId)) {
          throw new Error(
            `WalletConnect session chain (${sessionChain || "unknown"}) does not match active network (${chainId}). Switch network or reconnect WalletConnect.`
          );
        }
        const sig = await wcClientRef.current.request<string>({
          chainId,
          topic: wcSessionRef.current.topic,
          request: {
            method: "bch_signMessage",
            params: opts,
          },
        });
        if (!sig) throw new Error("WalletConnect message signing rejected");
        return sig;
      }

      throw new Error("No active wallet connector");
    },
    [connected, walletNetworkMismatch, network, connectorKind, chainId]
  );

  const value = useMemo<WalletContextValue>(
    () => ({
      network,
      setNetwork,
      connected,
      connecting,
      address,
      walletNetworkMismatch,
      connectorKind,
      walletName,
      walletIcon,
      discoveredProviders,
      connectInjected,
      connectWalletConnect,
      disconnect,
      signTransaction,
      signMessage,
    }),
    [
      network,
      setNetwork,
      connected,
      connecting,
      address,
      walletNetworkMismatch,
      connectorKind,
      walletName,
      walletIcon,
      discoveredProviders,
      connectInjected,
      connectWalletConnect,
      disconnect,
      signTransaction,
      signMessage,
    ]
  );

  return <WalletContext.Provider value={value}>{children}</WalletContext.Provider>;
}

export function useWallet(): WalletContextValue {
  const ctx = useContext(WalletContext);
  if (!ctx) throw new Error("useWallet must be used inside <WalletProvider>");
  return ctx;
}

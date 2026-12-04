"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import type { Unsubscribe } from "@rpckit/core";
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Code2,
  Download,
  ExternalLink,
  History,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Wallet,
  X,
} from "lucide-react";
import { AmbientVaultBackdrop, BrandMark } from "./BrandMark";
import { TokenIcon } from "./TokenIcon";
import { type SignTransactionOptions, useWallet } from "@/contexts/WalletContext";
import {
  BCH_NETWORKS,
  type BchNetworkId,
  explorerAddressUrl,
  explorerTxUrl,
} from "@/lib/network/config";
import {
  type FulcrumHistoryItem,
  type FulcrumUtxo,
  broadcastRawTransaction,
  fetchBlockTip,
  fetchScripthashHistory,
  fetchScripthashUtxos,
  getFulcrumTransport,
  subscribeBlockHeaders,
} from "@/lib/network/fulcrum";
import { decodeAddress, lockingScriptToElectrumScripthash } from "@/lib/bch/cashaddr";
import {
  type BcmrMetadataMap,
  formatTokenDisplay,
  mergeBcmrMaps,
  resolveBcmrForUtxos,
} from "@/lib/bch/bcmr";
import {
  type CachedPublicVault,
  type EncryptedVaultBackupV1,
  type VaultRecord,
  rehydrateCachedPublicVault,
  toCachedPublicVault,
} from "@/lib/vault/public";
import type { VaultScriptVersion } from "@/lib/vault/script";
import { type VaultCryptoProgress, getVaultWorker } from "@/lib/vault/worker-client";
import { formatSatsToBch, hexToAsciiPreview, truncateMiddle } from "@/lib/format";
import { WalletConnectModal } from "./WalletConnectModal";
import { VaultUnlockPanel } from "./VaultUnlockPanel";
import { DepositTab } from "./DepositTab";
import { WithdrawTab } from "./WithdrawTab";
import { ScriptInspectorTab } from "./ScriptInspectorTab";

type VaultWorkspaceTab = "deposit" | "withdraw" | "utxos" | "script";

const PUBLIC_CACHE_KEY = "sphincs_vault_public_cache_v1";
const BCMR_PREFS_KEY = "sphincsvault_bcmr_prefs_v1";
const DISCOVERY_GAP_LIMIT = 3;
const MAX_DISCOVERY_INDEX = 256;

interface BcmrPrefs {
  enabled: boolean;
  customUrls?: Partial<Record<BchNetworkId, string>>;
}

function loadBcmrPrefs(): BcmrPrefs {
  if (typeof window === "undefined") return { enabled: true };
  try {
    const raw = localStorage.getItem(BCMR_PREFS_KEY);
    if (!raw) return { enabled: true };
    const parsed = JSON.parse(raw) as Partial<BcmrPrefs>;
    return {
      enabled: typeof parsed.enabled === "boolean" ? parsed.enabled : true,
      customUrls:
        parsed.customUrls && typeof parsed.customUrls === "object"
          ? parsed.customUrls
          : undefined,
    };
  } catch {
    return { enabled: true };
  }
}

function saveBcmrPrefs(prefs: BcmrPrefs): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(BCMR_PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore quota errors
  }
}

/** Non-secret UI metadata only — masterSecret & seckeys live strictly inside vault.worker.ts! */
interface ActiveSessionMeta {
  sourceMode: "wallet-passphrase" | "pq-mnemonic";
  quantumSafe: boolean;
  network: BchNetworkId;
  version: VaultScriptVersion;
}

export function SphincsVaultApp() {
  const {
    network,
    setNetwork,
    connected,
    address: walletAddress,
    walletNetworkMismatch,
    walletName,
    connectorKind,
    disconnect,
    signTransaction,
  } = useWallet();

  const netCfg = BCH_NETWORKS[network];
  const [fulcrumUrl, setFulcrumUrl] = useState(netCfg.fulcrumServers[0].url);
  const [bcmrPrefsNetwork, setBcmrPrefsNetwork] = useState<BchNetworkId | null>(null);
  const [bcmrEnabled, setBcmrEnabled] = useState(true);
  const [bcmrIndexerUrl, setBcmrIndexerUrl] = useState(netCfg.bcmrIndexerUrl);
  const [pendingWatchVault, setPendingWatchVault] = useState<VaultRecord | null>(null);
  const [customServerOpen, setCustomServerOpen] = useState(false);
  const [customServerInput, setCustomServerInput] = useState("");
  const [customBcmrInput, setCustomBcmrInput] = useState(netCfg.bcmrIndexerUrl);
  const [wsStatus, setWsStatus] = useState<"connecting" | "connected" | "error">("connecting");
  const [blockHeight, setBlockHeight] = useState<number | null>(null);
  const [connectModalOpen, setConnectModalOpen] = useState(false);

  // Encrypted backup export modal state
  const [backupModalOpen, setBackupModalOpen] = useState(false);
  const [backupPass, setBackupPass] = useState("");
  const [backupConfirmPass, setBackupConfirmPass] = useState("");
  const [exportingBackup, setExportingBackup] = useState(false);

  // Vault discovery & state (strictly public metadata on main thread!)
  const [scriptVersion, setScriptVersion] = useState<VaultScriptVersion>("v2-cashtokens");
  const [masterSession, setMasterSession] = useState<ActiveSessionMeta | null>(null);
  const [vaults, setVaults] = useState<VaultRecord[]>([]);
  const [activeVaultId, setActiveVaultId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<VaultWorkspaceTab>("deposit");
  const [showUnlockPanel, setShowUnlockPanel] = useState(true);
  const [isDeriving, setIsDeriving] = useState(false);
  const [deriveProgress, setDeriveProgress] = useState<VaultCryptoProgress | null>(null);

  // Chain data for discovered vaults & connected wallet
  const [vaultUtxosById, setVaultUtxosById] = useState<Record<string, FulcrumUtxo[]>>({});
  const [vaultHistoryById, setVaultHistoryById] = useState<Record<string, FulcrumHistoryItem[]>>(
    {}
  );
  const [walletUtxos, setWalletUtxos] = useState<FulcrumUtxo[]>([]);
  const [bcmrByCategory, setBcmrByCategory] = useState<BcmrMetadataMap>({});
  const [isSyncingVaults, setIsSyncingVaults] = useState(false);
  const [isLoadingWalletUtxos, setIsLoadingWalletUtxos] = useState(false);

  const vaultsRef = useRef<VaultRecord[]>([]);
  vaultsRef.current = vaults;
  const fulcrumUrlRef = useRef(fulcrumUrl);
  fulcrumUrlRef.current = fulcrumUrl;
  const bcmrRef = useRef<BcmrMetadataMap>({});
  bcmrRef.current = bcmrByCategory;

  // Monotonic generation counter invalidated on every network switch, script-version switch,
  // or worker lock so stale in-flight unlock/derive/import promises can NEVER commit cross-network
  // or stale session state.
  const sessionGenRef = useRef(0);
  const lastNetworkRef = useRef<BchNetworkId>(network);
  if (lastNetworkRef.current !== network) {
    lastNetworkRef.current = network;
    sessionGenRef.current += 1;
  }

  // Reset Fulcrum server, restore persisted BCMR prefs, clear stale caches & WIPE worker secrets on network change
  useEffect(() => {
    const prefs = loadBcmrPrefs();
    const savedCustomUrl = prefs.customUrls?.[network];
    const effectiveBcmrUrl =
      typeof savedCustomUrl === "string" && savedCustomUrl.startsWith("https://")
        ? savedCustomUrl
        : BCH_NETWORKS[network].bcmrIndexerUrl;

    setFulcrumUrl(BCH_NETWORKS[network].fulcrumServers[0].url);
    setBcmrEnabled(prefs.enabled);
    setBcmrIndexerUrl(effectiveBcmrUrl);
    setCustomBcmrInput(effectiveBcmrUrl);
    setBcmrPrefsNetwork(network);
    setMasterSession(null);
    setIsDeriving(false);
    setDeriveProgress(null);
    setBcmrByCategory({});
    setVaultUtxosById({});
    setVaultHistoryById({});
    setWalletUtxos([]);
    void getVaultWorker().lockAll();
  }, [network]);

  // Automatically resolve BCMR token & NFT metadata for all vault + connected wallet CashTokens.
  // Gated by `bcmrPrefsNetwork === network` so a network switch NEVER fires a stale request
  // against the previous network's BCMR indexer URL!
  useEffect(() => {
    if (bcmrPrefsNetwork !== network || !bcmrEnabled) return;
    const allTokenUtxos: FulcrumUtxo[] = [];
    for (const u of walletUtxos) {
      if (u.token_data) allTokenUtxos.push(u);
    }
    for (const list of Object.values(vaultUtxosById)) {
      for (const u of list) {
        if (u.token_data) allTokenUtxos.push(u);
      }
    }
    if (allTokenUtxos.length === 0) return;

    let cancelled = false;
    void resolveBcmrForUtxos(allTokenUtxos, network, bcmrRef.current, {
      indexerUrl: bcmrIndexerUrl,
    }).then((updates) => {
      if (!cancelled && Object.keys(updates).length > 0) {
        setBcmrByCategory((prev) => mergeBcmrMaps(prev, updates));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [vaultUtxosById, walletUtxos, network, bcmrPrefsNetwork, bcmrEnabled, bcmrIndexerUrl]);

  // Clear active master session & abort in-flight derivations when switching script version
  const handleScriptVersionChange = (nextVersion: VaultScriptVersion) => {
    if (nextVersion === scriptVersion) return;
    sessionGenRef.current += 1;
    setScriptVersion(nextVersion);
    setIsDeriving(false);
    setDeriveProgress(null);
    if (masterSession && masterSession.version !== nextVersion) {
      setMasterSession(null);
      setVaults((prev) => prev.map((v) => ({ ...v, hasSecret: false })));
      void getVaultWorker().lockAll();
      toast.info(`Switched to ${nextVersion} — worker secrets cleared; re-unlock to derive.`);
    } else if (isDeriving) {
      void getVaultWorker().lockAll();
    }
  };

  // Load non-secret public vault cache for the active network on mount / network switch
  useEffect(() => {
    try {
      const raw = localStorage.getItem(PUBLIC_CACHE_KEY);
      if (!raw) {
        setVaults([]);
        setActiveVaultId(null);
        setShowUnlockPanel(true);
        return;
      }
      const all = JSON.parse(raw) as CachedPublicVault[];
      const forNet = all
        .filter((v) => v.network === network)
        .map((c) => rehydrateCachedPublicVault(c));
      setVaults(forNet);
      setActiveVaultId((prev) =>
        prev && forNet.some((v) => v.id === prev) ? prev : (forNet[0]?.id ?? null)
      );
      if (forNet.length > 0) setShowUnlockPanel(false);
    } catch {
      // ignore corrupted cache
    }
  }, [network]);

  const persistPublicVaults = useCallback((nextVaults: VaultRecord[], net: BchNetworkId) => {
    try {
      const raw = localStorage.getItem(PUBLIC_CACHE_KEY);
      const existing: CachedPublicVault[] = raw ? JSON.parse(raw) : [];
      const others = existing.filter((v) => v.network !== net);
      const merged = [...others, ...nextVaults.map(toCachedPublicVault)];
      localStorage.setItem(PUBLIC_CACHE_KEY, JSON.stringify(merged));
    } catch {
      // ignore quota errors
    }
  }, []);

  const getTransport = useCallback(() => getFulcrumTransport(fulcrumUrlRef.current), []);

  // Sync all vaults' UTXOs (including CashTokens!) & history from Fulcrum
  const syncVaultsChainData = useCallback(
    async (targetVaults?: VaultRecord[]) => {
      const list = targetVaults ?? vaultsRef.current;
      if (list.length === 0) return;
      const reqNet = lastNetworkRef.current;
      const reqFulcrum = fulcrumUrlRef.current;
      setIsSyncingVaults(true);
      try {
        const transport = getFulcrumTransport(reqFulcrum);
        const results = await Promise.all(
          list.map(async (v) => {
            const [utxos, hist] = await Promise.all([
              fetchScripthashUtxos(v.electrumScripthash, transport),
              fetchScripthashHistory(v.electrumScripthash, transport),
            ]);
            return { id: v.id, utxos, hist };
          })
        );
        if (lastNetworkRef.current !== reqNet || fulcrumUrlRef.current !== reqFulcrum) {
          return;
        }
        const nextUtxos: Record<string, FulcrumUtxo[]> = {};
        const nextHist: Record<string, FulcrumHistoryItem[]> = {};
        for (const r of results) {
          nextUtxos[r.id] = r.utxos;
          nextHist[r.id] = r.hist.sort((a, b) => {
            if (a.height <= 0 && b.height > 0) return -1;
            if (b.height <= 0 && a.height > 0) return 1;
            return b.height - a.height;
          });
        }
        setVaultUtxosById((prev) => ({ ...prev, ...nextUtxos }));
        setVaultHistoryById((prev) => ({ ...prev, ...nextHist }));
        setWsStatus("connected");
      } catch {
        if (lastNetworkRef.current === reqNet && fulcrumUrlRef.current === reqFulcrum) {
          setWsStatus("error");
        }
      } finally {
        if (lastNetworkRef.current === reqNet && fulcrumUrlRef.current === reqFulcrum) {
          setIsSyncingVaults(false);
        }
      }
    },
    []
  );

  // Sync connected wallet's UTXOs (plain BCH + CashTokens) for 1-click Deposit / Fee Sponsorship
  const syncWalletUtxos = useCallback(async () => {
    if (!walletAddress) {
      setWalletUtxos([]);
      return;
    }
    const reqNet = network;
    const reqFulcrum = fulcrumUrlRef.current;
    setIsLoadingWalletUtxos(true);
    try {
      const decoded = decodeAddress(walletAddress, BCH_NETWORKS[reqNet].cashAddrPrefix, true);
      const sh = lockingScriptToElectrumScripthash(decoded.lockingScript);
      const utxos = await fetchScripthashUtxos(sh, getFulcrumTransport(reqFulcrum));
      if (lastNetworkRef.current !== reqNet || fulcrumUrlRef.current !== reqFulcrum) {
        return;
      }
      setWalletUtxos(utxos);
    } catch {
      if (lastNetworkRef.current === reqNet) {
        setWalletUtxos([]);
      }
    } finally {
      if (lastNetworkRef.current === reqNet) {
        setIsLoadingWalletUtxos(false);
      }
    }
  }, [walletAddress, network]);

  // Connect Fulcrum WSS & subscribe to new blocks
  useEffect(() => {
    let active = true;
    let unsub: Unsubscribe | null = null;
    setWsStatus("connecting");

    void (async () => {
      try {
        const transport = getFulcrumTransport(fulcrumUrl);
        const tip = await fetchBlockTip(transport);
        if (!active) return;
        setBlockHeight(tip.height);
        setWsStatus("connected");
        void syncVaultsChainData();
        void syncWalletUtxos();
        unsub = await subscribeBlockHeaders((hdr) => {
          setBlockHeight(hdr.height);
          void syncVaultsChainData();
          void syncWalletUtxos();
        }, transport);
      } catch {
        if (active) setWsStatus("error");
      }
    })();

    return () => {
      active = false;
      void unsub?.();
    };
  }, [fulcrumUrl, syncVaultsChainData, syncWalletUtxos]);

  // Merge newly derived/unlocked vaults into state (upgrading watch-only cached entries to unlocked!)
  const mergeVaults = useCallback(
    (incoming: VaultRecord[], selectFirst = false) => {
      const matching = incoming.filter((v) => v.network === network);
      if (matching.length === 0) return;
      setVaults((prev) => {
        const map = new Map<string, VaultRecord>();
        for (const v of prev) {
          if (v.network === network) map.set(v.id, v);
        }
        for (const v of matching) {
          const existing = map.get(v.id);
          map.set(v.id, {
            ...v,
            label: existing?.label && v.index < 0 ? existing.label : v.label,
          });
        }
        const sorted = Array.from(map.values()).sort((a, b) => {
          if (a.index >= 0 && b.index >= 0) return a.index - b.index;
          if (a.index >= 0) return -1;
          if (b.index >= 0) return 1;
          return a.label.localeCompare(b.label);
        });
        persistPublicVaults(sorted, network);
        return sorted;
      });
      if (selectFirst && matching.length > 0) {
        setActiveVaultId(matching[0].id);
      }
    },
    [network, persistPublicVaults]
  );

  /**
   * Deterministic BIP-44-style gap-limit discovery via Fulcrum (up to index 256):
   * Scans derived P2SH32 vaults #0, #1, ... until DISCOVERY_GAP_LIMIT consecutive empty
   * vaults are observed, keeping every used vault plus 1 fresh unused vault ready for deposit.
   * Aborts cleanly if `sessionGenRef.current !== gen` (network/version switch or worker lock).
   */
  const runGapLimitDiscovery = useCallback(
    async (session: ActiveSessionMeta, initialBatch: VaultRecord[], gen: number) => {
      const transport = getTransport();
      const discovered: VaultRecord[] = [];
      let batch = initialBatch;
      let nextStart = initialBatch.length;
      let consecutiveUnused = 0;
      const utxoMap: Record<string, FulcrumUtxo[]> = {};
      const histMap: Record<string, FulcrumHistoryItem[]> = {};

      while (true) {
        if (sessionGenRef.current !== gen) {
          void getVaultWorker().lockAll();
          return null;
        }
        setDeriveProgress({
          stage: `Scanning Fulcrum for vaults #${batch[0].index}–#${batch[batch.length - 1].index}…`,
          fraction: 0.85,
        });

        const checks = await Promise.all(
          batch.map(async (v) => {
            try {
              const [utxos, hist] = await Promise.all([
                fetchScripthashUtxos(v.electrumScripthash, transport),
                fetchScripthashHistory(v.electrumScripthash, transport),
              ]);
              return { v, utxos, hist };
            } catch {
              return { v, utxos: [] as FulcrumUtxo[], hist: [] as FulcrumHistoryItem[] };
            }
          })
        );

        if (sessionGenRef.current !== gen) {
          void getVaultWorker().lockAll();
          return null;
        }

        for (const { v, utxos, hist } of checks) {
          utxoMap[v.id] = utxos;
          histMap[v.id] = hist;
          const used = utxos.length > 0 || hist.length > 0;
          discovered.push(v);
          if (used) consecutiveUnused = 0;
          else consecutiveUnused++;
        }

        if (consecutiveUnused >= DISCOVERY_GAP_LIMIT || nextStart >= MAX_DISCOVERY_INDEX) {
          break;
        }

        batch = await getVaultWorker().deriveBatch({
          network: session.network,
          version: session.version,
          startIndex: nextStart,
          count: DISCOVERY_GAP_LIMIT,
          onProgress: (p) => {
            if (sessionGenRef.current === gen) setDeriveProgress(p);
          },
        });
        if (sessionGenRef.current !== gen) {
          void getVaultWorker().lockAll();
          return null;
        }
        nextStart += batch.length;
      }

      let lastUsedIdx = -1;
      for (let i = 0; i < discovered.length; i++) {
        const v = discovered[i];
        if ((utxoMap[v.id]?.length ?? 0) > 0 || (histMap[v.id]?.length ?? 0) > 0) {
          lastUsedIdx = i;
        }
      }
      const keepCount = Math.max(1, lastUsedIdx + 2);
      const kept = discovered.slice(0, keepCount);

      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return null;
      }

      setVaultUtxosById((prev) => ({ ...prev, ...utxoMap }));
      setVaultHistoryById((prev) => ({ ...prev, ...histMap }));
      mergeVaults(kept, true);
      return { kept, usedCount: lastUsedIdx + 1 };
    },
    [getTransport, mergeVaults]
  );

  const handleUnlockWithWallet = async (signatureBase64: string, passphrase: string) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    const targetVer = scriptVersion;
    setIsDeriving(true);
    try {
      const res = await getVaultWorker().unlockFromWallet({
        signatureBase64,
        quantumPassphrase: passphrase,
        network: targetNet,
        version: targetVer,
        startIndex: 0,
        count: DISCOVERY_GAP_LIMIT,
        onProgress: (p) => {
          if (sessionGenRef.current === gen) setDeriveProgress(p);
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      const session: ActiveSessionMeta = {
        sourceMode: "wallet-passphrase",
        quantumSafe: res.quantumSafe,
        network: targetNet,
        version: targetVer,
      };
      setMasterSession(session);
      const disc = await runGapLimitDiscovery(session, res.vaults, gen);
      if (!disc || sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      setShowUnlockPanel(false);
      toast.success(
        `Unlocked ${disc.kept.length} P2SH32 SPHINCS+ vault(s) in isolated worker (${disc.usedCount} with on-chain history)!`
      );
    } finally {
      if (sessionGenRef.current === gen) {
        setIsDeriving(false);
        setDeriveProgress(null);
      }
    }
  };

  const handleUnlockWithMnemonic = async (mnemonic: string, passphrase: string) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    const targetVer = scriptVersion;
    setIsDeriving(true);
    try {
      const res = await getVaultWorker().unlockFromMnemonic({
        mnemonic,
        passphrase,
        network: targetNet,
        version: targetVer,
        startIndex: 0,
        count: DISCOVERY_GAP_LIMIT,
        onProgress: (p) => {
          if (sessionGenRef.current === gen) setDeriveProgress(p);
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      const session: ActiveSessionMeta = {
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
        network: targetNet,
        version: targetVer,
      };
      setMasterSession(session);
      const disc = await runGapLimitDiscovery(session, res.vaults, gen);
      if (!disc || sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      setShowUnlockPanel(false);
      toast.success(
        `Unlocked ${disc.kept.length} standalone PQ vault(s) in isolated worker (${disc.usedCount} with on-chain history)!`
      );
    } finally {
      if (sessionGenRef.current === gen) {
        setIsDeriving(false);
        setDeriveProgress(null);
      }
    }
  };

  const handleDeriveNextVault = async () => {
    if (!masterSession || masterSession.network !== network || masterSession.version !== scriptVersion) {
      setShowUnlockPanel(true);
      toast.info("Unlock your vault session for the active network/version first to derive a new vault.");
      return;
    }
    const gen = sessionGenRef.current;
    setIsDeriving(true);
    try {
      const maxIndex = vaults.reduce(
        (m, v) => (v.version === masterSession.version && v.index > m ? v.index : m),
        -1
      );
      const nextIdx = maxIndex + 1;
      const derived = await getVaultWorker().deriveBatch({
        network: masterSession.network,
        version: masterSession.version,
        startIndex: nextIdx,
        count: 1,
        onProgress: (p) => {
          if (sessionGenRef.current === gen) setDeriveProgress(p);
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      mergeVaults(derived, true);
      await syncVaultsChainData(derived);
      if (sessionGenRef.current !== gen) return;
      toast.success(`Derived fresh PQ Vault #${nextIdx}`);
    } finally {
      if (sessionGenRef.current === gen) {
        setIsDeriving(false);
        setDeriveProgress(null);
      }
    }
  };

  const handleAddWatchVault = (rec: VaultRecord) => {
    if (rec.network !== network) {
      // Cross-network watch vault (e.g., clicking a Mainnet proof while on Chipnet):
      // queue it and switch networks first so it merges & syncs on the target network!
      setPendingWatchVault(rec);
      setNetwork(rec.network);
      return;
    }
    mergeVaults([rec], true);
    setShowUnlockPanel(false);
    void syncVaultsChainData([rec]);
  };

  // Commit a queued cross-network watch vault ONLY after the target network & its Fulcrum URL commit
  useEffect(() => {
    if (!pendingWatchVault || pendingWatchVault.network !== network) return;
    if (!BCH_NETWORKS[network].fulcrumServers.some((s) => s.url === fulcrumUrl)) return;
    const target = pendingWatchVault;
    setPendingWatchVault(null);
    mergeVaults([target], true);
    setShowUnlockPanel(false);
    void syncVaultsChainData([target]);
    toast.success(`Switched to ${BCH_NETWORKS[network].name} & loaded ${target.label}`);
  }, [pendingWatchVault, network, fulcrumUrl, mergeVaults, syncVaultsChainData]);

  const handleImportSecret = async (params: {
    seckeyOrSeedHex: string;
    version: VaultScriptVersion;
    label?: string;
  }) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    setIsDeriving(true);
    try {
      const rec = await getVaultWorker().importSecret({
        seckeyOrSeedHex: params.seckeyOrSeedHex,
        network: targetNet,
        version: params.version,
        label: params.label,
        onProgress: (p) => {
          if (sessionGenRef.current === gen) setDeriveProgress(p);
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      mergeVaults([rec], true);
      setShowUnlockPanel(false);
      void syncVaultsChainData([rec]);
    } finally {
      if (sessionGenRef.current === gen) {
        setIsDeriving(false);
        setDeriveProgress(null);
      }
    }
  };

  const handleImportEncryptedBackup = async (params: {
    backup: EncryptedVaultBackupV1;
    backupPassphrase: string;
    labelOverride?: string;
  }) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    setIsDeriving(true);
    try {
      const rec = await getVaultWorker().importEncryptedBackup({
        backup: params.backup,
        backupPassphrase: params.backupPassphrase,
        expectedNetwork: targetNet,
        labelOverride: params.labelOverride,
        onProgress: (p) => {
          if (sessionGenRef.current === gen) setDeriveProgress(p);
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      mergeVaults([rec], true);
      setShowUnlockPanel(false);
      void syncVaultsChainData([rec]);
    } finally {
      if (sessionGenRef.current === gen) {
        setIsDeriving(false);
        setDeriveProgress(null);
      }
    }
  };

  const handleLockSecrets = async () => {
    sessionGenRef.current += 1;
    setIsDeriving(false);
    setDeriveProgress(null);
    await getVaultWorker().lockAll();
    setMasterSession(null);
    setVaults((prev) => prev.map((v) => ({ ...v, hasSecret: false })));
    toast.info("Zeroed and cleared all SLH-DSA secret buffers inside the Web Worker.");
  };

  const downloadJson = (filename: string, obj: unknown) => {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleClickExportBackup = () => {
    const active = vaults.find((v) => v.id === activeVaultId) ?? vaults[0];
    if (!active) return;
    if (active.hasSecret) {
      setBackupPass("");
      setBackupConfirmPass("");
      setBackupModalOpen(true);
    } else {
      downloadJson(`sphincs-vault-watch-${active.pubkey32Hex.slice(0, 10)}.json`, {
        format: "bch-sphincs-vault-watch-v1",
        exportedAt: new Date().toISOString(),
        network: active.network,
        version: active.version,
        label: active.label,
        index: active.index,
        pubkey32Hex: active.pubkey32Hex,
        cashAddr: active.cashAddr,
        ...(active.tokenCashAddr ? { tokenCashAddr: active.tokenCashAddr } : {}),
        redeemScriptHex: active.redeemScriptHex,
      });
      toast.success("Exported watch-only public vault JSON (contains no secret key)");
    }
  };

  const handleExportEncryptedBackup = async () => {
    const active = vaults.find((v) => v.id === activeVaultId) ?? vaults[0];
    if (!active) return;
    if (backupPass.trim().length < 8) {
      toast.error("Backup encryption passphrase must be at least 8 characters");
      return;
    }
    if (backupPass !== backupConfirmPass) {
      toast.error("Backup passphrases do not match");
      return;
    }
    try {
      setExportingBackup(true);
      const encrypted = await getVaultWorker().exportEncryptedBackup({
        vaultId: active.id,
        backupPassphrase: backupPass,
      });
      downloadJson(`sphincs-vault-encrypted-${active.pubkey32Hex.slice(0, 10)}.json`, encrypted);
      setBackupPass("");
      setBackupConfirmPass("");
      setBackupModalOpen(false);
      toast.success("Exported AES-256-GCM encrypted vault backup JSON!");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to encrypt vault backup");
    } finally {
      setExportingBackup(false);
    }
  };

  const handleBroadcastVaultSpend = async (rawHex: string): Promise<string> => {
    const txid = await broadcastRawTransaction(rawHex, getTransport());
    setTimeout(() => {
      void syncVaultsChainData();
      void syncWalletUtxos();
    }, 1500);
    return txid;
  };

  const handleCoSignFeeSponsor = async (req: SignTransactionOptions): Promise<string> => {
    const res = await signTransaction(req);
    setTimeout(() => {
      void syncVaultsChainData();
      void syncWalletUtxos();
    }, 1500);
    return res.signedTransactionHash;
  };

  const handleApplyCustomServer = () => {
    const trimmed = customServerInput.trim();
    if (!trimmed.startsWith("wss://") && !trimmed.startsWith("ws://")) {
      toast.error("Enter a valid ws:// or wss:// Fulcrum Electrum WebSocket URL");
      return;
    }
    const trimmedBcmr = customBcmrInput.trim();
    if (bcmrEnabled && trimmedBcmr && !trimmedBcmr.startsWith("https://")) {
      toast.error("BCMR indexer URL must use https://");
      return;
    }
    setFulcrumUrl(trimmed);
    const nextBcmrUrl = trimmedBcmr || netCfg.bcmrIndexerUrl;
    if (nextBcmrUrl !== bcmrIndexerUrl) {
      setBcmrIndexerUrl(nextBcmrUrl);
      setBcmrByCategory({});
    }
    const existingPrefs = loadBcmrPrefs();
    const nextCustomUrls = { ...(existingPrefs.customUrls ?? {}) };
    if (nextBcmrUrl === netCfg.bcmrIndexerUrl) {
      delete nextCustomUrls[network];
    } else {
      nextCustomUrls[network] = nextBcmrUrl;
    }
    saveBcmrPrefs({
      enabled: bcmrEnabled,
      customUrls: Object.keys(nextCustomUrls).length > 0 ? nextCustomUrls : undefined,
    });
    setCustomServerOpen(false);
    toast.success(`Updated endpoints (Fulcrum: ${trimmed})`);
  };

  const activeVault = useMemo(
    () => vaults.find((v) => v.id === activeVaultId) ?? vaults[0] ?? null,
    [vaults, activeVaultId]
  );

  const activeUtxos = activeVault ? (vaultUtxosById[activeVault.id] ?? []) : [];
  const activeHistory = activeVault ? (vaultHistoryById[activeVault.id] ?? []) : [];
  const activeBchSat = activeUtxos.reduce((s, u) => s + BigInt(u.value), 0n);

  // Aggregated CashToken holdings for the active vault (formatted with BCMR name, symbol & decimals)
  const activeTokenHoldings = useMemo(() => {
    const map = new Map<
      string,
      { category: string; totalFt: bigint; nftCount: number; firstCommitment?: string }
    >();
    for (const u of activeUtxos) {
      const td = u.token_data;
      if (!td) continue;
      const cat = td.category.toLowerCase();
      const cur = map.get(cat) ?? { category: cat, totalFt: 0n, nftCount: 0 };
      cur.totalFt += BigInt(td.amount || "0");
      if (td.nft) {
        cur.nftCount += 1;
        if (cur.firstCommitment === undefined) {
          cur.firstCommitment = (td.nft.commitment || "").toLowerCase();
        }
      }
      map.set(cat, cur);
    }
    return Array.from(map.values());
  }, [activeUtxos]);

  const totalVaultsBchSat = useMemo(() => {
    let sum = 0n;
    for (const v of vaults) {
      for (const u of vaultUtxosById[v.id] ?? []) sum += BigInt(u.value);
    }
    return sum;
  }, [vaults, vaultUtxosById]);

  const isCustomFulcrum = !netCfg.fulcrumServers.some((s) => s.url === fulcrumUrl);

  return (
    <div className="relative flex min-h-screen flex-col bg-[#070B14] text-[#D3DDF0]">
      <AmbientVaultBackdrop />

      {/* Clean, Minimal Top Navigation Bar */}
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#070B14]/88 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <BrandMark size={40} variant="full" animated className="shrink-0" />
            <div className="flex items-center gap-2.5">
              <span className="font-display text-xl font-bold tracking-tight text-white">
                SphincsVault
              </span>
              {network === "chipnet" && (
                <span className="rounded-full border border-amber-400/40 bg-amber-400/15 px-2.5 py-0.5 text-xs font-semibold text-amber-300">
                  Chipnet
                </span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Mainnet / Chipnet Network Switcher */}
            <div
              role="group"
              aria-label="Bitcoin Cash network switcher"
              className="flex rounded-xl border border-white/15 bg-[#0C1220] p-1 text-sm"
            >
              {(["mainnet", "chipnet"] as const).map((net) => (
                <button
                  key={net}
                  type="button"
                  disabled={isDeriving}
                  onClick={() => {
                    setPendingWatchVault(null);
                    setNetwork(net);
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1 font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${
                    network === net
                      ? net === "mainnet"
                        ? "bg-[#12C87E]/20 text-[#24DDA2]"
                        : "bg-amber-400/20 text-amber-300"
                      : "text-[#9EB0CE] hover:text-white"
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      net === "mainnet"
                        ? network === "mainnet"
                          ? "bg-[#24DDA2]"
                          : "bg-[#9EB0CE]/40"
                        : network === "chipnet"
                          ? "bg-amber-400"
                          : "bg-[#9EB0CE]/40"
                    }`}
                  />
                  {net === "mainnet" ? "Mainnet" : "Chipnet"}
                </button>
              ))}
            </div>

            {/* Compact Node & Privacy Settings Trigger */}
            <button
              type="button"
              onClick={() => {
                setCustomServerInput(fulcrumUrl);
                setCustomBcmrInput(bcmrIndexerUrl);
                setCustomServerOpen((v) => !v);
              }}
              title="Fulcrum node & BCMR privacy settings"
              className={`inline-flex items-center gap-2 rounded-xl border px-3 py-2 text-sm transition ${
                customServerOpen
                  ? "border-[#24DDA2]/60 bg-[#12C87E]/10 text-white"
                  : "border-white/12 bg-[#0C1220] text-[#D3DDF0] hover:border-white/25"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  wsStatus === "connected"
                    ? "bg-[#1BE38E]"
                    : wsStatus === "connecting"
                      ? "animate-pulse bg-amber-400"
                      : "bg-red-500"
                }`}
              />
              {blockHeight !== null ? (
                <span className="tabular-nums font-mono text-xs text-[#9EB0CE]">
                  #{blockHeight.toLocaleString()}
                </span>
              ) : (
                <span className="text-xs text-[#9EB0CE]">Node</span>
              )}
              <Server className="h-4 w-4 text-[#9EB0CE]" />
            </button>

            {/* Connect / Connected Wallet Button */}
            {connected && walletAddress ? (
              <div className="flex items-center gap-2 rounded-xl border border-[#12C87E]/40 bg-[#12C87E]/10 px-3.5 py-2 text-sm">
                <span className="font-medium text-[#24DDA2]">
                  {walletName || (connectorKind === "injected" ? "Extension" : "WC2")}
                </span>
                <span className="hidden font-mono text-xs text-white sm:inline">
                  {truncateMiddle(walletAddress, 10, 6)}
                </span>
                <button
                  type="button"
                  onClick={() => void disconnect()}
                  title="Disconnect wallet"
                  className="rounded p-1 text-[#9EB0CE] hover:text-white"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConnectModalOpen(true)}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#15C981] to-[#26DDA3] px-4 py-2 text-sm font-semibold text-[#070B14] shadow-lg shadow-[#12C87E]/20 transition hover:brightness-110"
              >
                <Wallet className="h-4 w-4" />
                Connect Wallet
              </button>
            )}
          </div>
        </div>

        {/* Node & Privacy Settings Drawer */}
        {customServerOpen && (
          <div className="border-t border-white/10 bg-[#0A101D]/98 px-5 py-4">
            <div className="mx-auto max-w-6xl space-y-3 text-sm">
              <div className="flex flex-wrap items-center gap-3">
                <span className="w-36 shrink-0 font-medium text-[#9EB0CE]">Fulcrum Server</span>
                <select
                  value={isCustomFulcrum ? "__custom__" : fulcrumUrl}
                  onChange={(e) => {
                    if (e.target.value !== "__custom__") {
                      setFulcrumUrl(e.target.value);
                      setCustomServerInput(e.target.value);
                    }
                  }}
                  aria-label="Fulcrum preset server"
                  className="rounded-xl border border-white/15 bg-[#070B14] px-3 py-2 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
                >
                  {netCfg.fulcrumServers.map((s) => (
                    <option key={s.url} value={s.url} className="bg-[#0C1220] text-white">
                      {s.label}
                    </option>
                  ))}
                  {isCustomFulcrum && (
                    <option value="__custom__" className="bg-[#0C1220] text-[#24DDA2]">
                      Custom URL
                    </option>
                  )}
                </select>
                <input
                  type="text"
                  value={customServerInput}
                  onChange={(e) => setCustomServerInput(e.target.value)}
                  placeholder="wss://your-private-fulcrum:50004"
                  className="min-w-[260px] flex-1 rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
                />
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex w-36 shrink-0 cursor-pointer items-center gap-2 font-medium text-[#9EB0CE]">
                  <input
                    type="checkbox"
                    checked={bcmrEnabled}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setBcmrEnabled(next);
                      if (!next) setBcmrByCategory({});
                      const prefs = loadBcmrPrefs();
                      saveBcmrPrefs({ ...prefs, enabled: next });
                    }}
                    className="h-4 w-4 accent-[#12C87E]"
                  />
                  <span>BCMR Metadata</span>
                </label>
                <input
                  type="text"
                  disabled={!bcmrEnabled}
                  value={customBcmrInput}
                  onChange={(e) => setCustomBcmrInput(e.target.value)}
                  placeholder="https://bcmr.paytaca.com/api"
                  className="min-w-[260px] flex-1 rounded-xl border border-white/15 bg-[#070B14] px-3.5 py-2 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none disabled:opacity-45"
                />
                <button
                  type="button"
                  onClick={handleApplyCustomServer}
                  className="rounded-xl bg-[#12C87E] px-4 py-2 font-semibold text-[#070B14] hover:bg-[#24DDA2]"
                >
                  Apply
                </button>
                <button
                  type="button"
                  onClick={() => setCustomServerOpen(false)}
                  className="rounded-xl border border-white/15 px-3.5 py-2 text-[#9EB0CE] hover:text-white"
                >
                  Close
                </button>
              </div>
              <p className="text-xs text-[#9EB0CE]">
                Privacy: Fulcrum observes queried scripthashes and BCMR observes queried token
                categories alongside your IP. Point to your own nodes or disable BCMR above.
              </p>
            </div>
          </div>
        )}
      </header>

      <main className="relative z-10 mx-auto w-full max-w-6xl flex-1 space-y-6 px-5 py-7">
        {/* Chipnet Testnet Banner */}
        {network === "chipnet" && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-400/35 bg-amber-500/10 px-5 py-3.5 text-sm text-amber-100 backdrop-blur-md">
            <div>
              <strong className="text-amber-300">Chipnet Testnet:</strong> Using{" "}
              <code className="text-amber-200">bchtest:</code> addresses — isolated from Mainnet.
            </div>
            <div className="flex items-center gap-2.5">
              {netCfg.faucetUrl && (
                <a
                  href={netCfg.faucetUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-amber-400/40 bg-amber-400/15 px-3.5 py-1.5 text-sm font-medium text-amber-200 hover:bg-amber-400/25"
                >
                  Free tBCH Faucet
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
              <button
                type="button"
                disabled={isDeriving}
                onClick={() => setNetwork("mainnet")}
                className="rounded-xl border border-white/15 px-3.5 py-1.5 text-sm text-[#D3DDF0] hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
              >
                Switch to Mainnet
              </button>
            </div>
          </div>
        )}

        {/* Connected Wallet Network Mismatch Banner */}
        {connected && walletNetworkMismatch && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-red-500/45 bg-red-500/10 px-5 py-3.5 text-sm text-red-100 backdrop-blur-md">
            <div>
              <strong className="text-red-300">Wrong Wallet Network:</strong> Connected wallet does
              not match <strong>{netCfg.name}</strong>. Switch network in your wallet or reconnect.
            </div>
            <button
              type="button"
              onClick={async () => {
                await disconnect();
                setConnectModalOpen(true);
              }}
              className="rounded-xl bg-red-500/25 px-4 py-1.5 text-sm font-semibold text-red-100 hover:bg-red-500/35"
            >
              Reconnect for {netCfg.shortName}
            </button>
          </div>
        )}

        {/* Unlock / Discovery Panel (focused centered card when active) */}
        {showUnlockPanel || vaults.length === 0 ? (
          <div className="mx-auto max-w-2xl py-2 sm:py-4">
            <VaultUnlockPanel
              version={scriptVersion}
              onVersionChange={handleScriptVersionChange}
              isBusy={isDeriving}
              progress={deriveProgress}
              onOpenConnectModal={() => setConnectModalOpen(true)}
              onUnlockWithWallet={handleUnlockWithWallet}
              onUnlockWithMnemonic={handleUnlockWithMnemonic}
              onAddWatchVault={handleAddWatchVault}
              onImportSecret={handleImportSecret}
              onImportEncryptedBackup={handleImportEncryptedBackup}
            />
          </div>
        ) : (
          <div className="glass-card flex flex-wrap items-center justify-between gap-4 rounded-2xl px-6 py-4">
            <div className="flex flex-wrap items-center gap-4 text-sm">
              <div className="flex items-baseline gap-2">
                <span className="text-[#9EB0CE]">Total Balance</span>
                <span className="tabular-nums text-pq-gradient font-mono text-lg font-bold">
                  {formatSatsToBch(totalVaultsBchSat, netCfg.ticker)}
                </span>
              </div>
              <span className="hidden text-white/15 sm:inline">|</span>
              {masterSession ? (
                masterSession.quantumSafe ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-[#12C87E]/15 px-3 py-1 text-sm font-medium text-[#24DDA2]">
                    <ShieldCheck className="h-4 w-4" />
                    Unlocked (Quantum-Safe)
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-3 py-1 text-sm font-medium text-amber-300">
                    <ShieldAlert className="h-4 w-4" />
                    Weak Passphrase
                  </span>
                )
              ) : vaults.some((v) => v.hasSecret) ? (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-sky-500/15 px-3 py-1 text-sm font-medium text-sky-300">
                  <ShieldCheck className="h-4 w-4" />
                  Imported Key Active
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-white/8 px-3 py-1 text-sm text-[#9EB0CE]">
                  <Lock className="h-4 w-4" />
                  Watch-Only
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={() => setShowUnlockPanel(true)}
                className="inline-flex items-center gap-2 rounded-xl border border-[#A794FF]/40 bg-[#A794FF]/12 px-4 py-2 text-sm font-medium text-[#C4B5FD] hover:bg-[#A794FF]/20"
              >
                <Unlock className="h-4 w-4" />
                {masterSession ? "Switch / Import" : "Unlock Vault"}
              </button>
              {(masterSession || vaults.some((v) => v.hasSecret)) && (
                <button
                  type="button"
                  onClick={() => void handleLockSecrets()}
                  className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-[#0C1220] px-4 py-2 text-sm font-medium text-[#9EB0CE] hover:text-white"
                >
                  <Lock className="h-4 w-4" />
                  Lock
                </button>
              )}
            </div>
          </div>
        )}

        {/* Main Workspace: Sidebar of Vaults + Active Vault Detail */}
        {vaults.length > 0 && activeVault && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Sidebar: Discovered Vaults */}
            <aside className="space-y-4 lg:col-span-4 xl:col-span-3">
              <div className="glass-card rounded-2xl p-5">
                <div className="mb-4 flex items-center justify-between">
                  <h2 className="font-display text-base font-semibold text-white">
                    Vaults ({vaults.length})
                  </h2>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void syncVaultsChainData()}
                      title="Refresh balances"
                      className="rounded-xl border border-white/12 p-2 text-[#9EB0CE] hover:text-white"
                    >
                      <RefreshCw
                        className={`h-4 w-4 ${isSyncingVaults ? "animate-spin" : ""}`}
                      />
                    </button>
                    <button
                      type="button"
                      disabled={isDeriving}
                      onClick={() => void handleDeriveNextVault()}
                      title="Derive next vault"
                      className="inline-flex items-center gap-1 rounded-xl bg-[#12C87E]/15 px-3 py-1.5 text-sm font-medium text-[#24DDA2] hover:bg-[#12C87E]/25 disabled:opacity-50"
                    >
                      <Plus className="h-4 w-4" />
                      New
                    </button>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {vaults.map((v) => {
                    const uList = vaultUtxosById[v.id] ?? [];
                    const sats = uList.reduce((acc, u) => acc + BigInt(u.value), 0n);
                    const tokUtxos = uList.filter((u) => u.token_data);
                    const tokCnt = tokUtxos.length;
                    const resolvedSymbols = Array.from(
                      new Set(
                        tokUtxos
                          .map((u) => bcmrByCategory[u.token_data!.category.toLowerCase()]?.symbol)
                          .filter((s): s is string => Boolean(s))
                      )
                    );
                    const isSelected = v.id === activeVault.id;
                    return (
                      <button
                        key={v.id}
                        type="button"
                        onClick={() => setActiveVaultId(v.id)}
                        className={`w-full rounded-xl border p-3.5 text-left transition ${
                          isSelected
                            ? "border-[#24DDA2]/70 bg-[#12C87E]/8 ring-1 ring-[#24DDA2]/25"
                            : "border-white/10 bg-[#0B101B]/70 hover:border-white/25"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-sm font-semibold text-white">
                            {v.label}
                          </span>
                          <span
                            className={`shrink-0 rounded-full px-2 py-0.5 text-xs font-medium ${
                              v.hasSecret
                                ? "bg-[#12C87E]/15 text-[#24DDA2]"
                                : "bg-white/8 text-[#9EB0CE]"
                            }`}
                          >
                            {v.hasSecret ? "Spendable" : "Watch"}
                          </span>
                        </div>
                        <div className="mt-2 flex items-center justify-between gap-2 text-sm">
                          <span className="tabular-nums font-mono font-semibold text-[#D3DDF0]">
                            {formatSatsToBch(sats, netCfg.ticker)}
                          </span>
                          {tokCnt > 0 && (
                            <span className="max-w-[110px] truncate rounded-md bg-[#A794FF]/20 px-2 py-0.5 font-mono text-xs text-[#C4B5FD]">
                              {resolvedSymbols.length > 0
                                ? resolvedSymbols.slice(0, 2).join(", ")
                                : `${tokCnt} tok`}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            </aside>

            {/* Main Vault Workspace */}
            <section className="space-y-5 lg:col-span-8 xl:col-span-9">
              {/* Active Vault Summary Card */}
              <div className="glass-card rounded-2xl p-6">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <h2 className="font-display text-2xl font-bold text-white">
                        {activeVault.label}
                      </h2>
                      {activeVault.version === "v1-bch" && (
                        <span className="rounded-full bg-amber-500/15 px-3 py-0.5 text-xs font-semibold text-amber-300">
                          BCH Only (v1)
                        </span>
                      )}
                    </div>
                    <a
                      href={explorerAddressUrl(network, activeVault.cashAddr)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 font-mono text-sm text-[#9EB0CE] hover:text-[#24DDA2]"
                    >
                      {truncateMiddle(
                        activeVault.version === "v2-cashtokens" && activeVault.tokenCashAddr
                          ? activeVault.tokenCashAddr
                          : activeVault.cashAddr,
                        20,
                        10
                      )}
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  </div>

                  <div className="flex items-center gap-4">
                    <div className="text-right">
                      <div className="text-xs font-medium uppercase tracking-wider text-[#9EB0CE]">
                        Balance
                      </div>
                      <div className="tabular-nums font-mono text-2xl font-bold text-[#24DDA2]">
                        {formatSatsToBch(activeBchSat, netCfg.ticker)}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={handleClickExportBackup}
                      title={
                        activeVault.hasSecret
                          ? "Export AES-256-GCM encrypted backup"
                          : "Export watch-only vault JSON"
                      }
                      className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-[#0C1220] px-3.5 py-2.5 text-sm font-medium text-[#D3DDF0] transition hover:border-[#24DDA2]/60 hover:text-white"
                    >
                      <Download className="h-4 w-4" />
                      <span className="hidden sm:inline">Backup</span>
                    </button>
                  </div>
                </div>

                {/* Resolved BCMR CashToken Holdings Strip */}
                {activeTokenHoldings.length > 0 && (
                  <div className="mt-5 flex flex-wrap gap-2.5 border-t border-white/10 pt-4">
                    {activeTokenHoldings.map((h) => {
                      const meta = bcmrByCategory[h.category];
                      const disp = formatTokenDisplay(h.totalFt, meta);
                      const nftMeta =
                        h.firstCommitment !== undefined
                          ? meta?.nfts[h.firstCommitment]
                          : undefined;
                      return (
                        <div
                          key={h.category}
                          title={`Category: ${h.category}${meta?.status === "resolved" ? ` (BCMR · ${meta.decimals} decimals)` : " (Unregistered)"}${meta?.description ? `\n${meta.description}` : ""}`}
                          className="flex items-center gap-2.5 rounded-xl border border-white/10 bg-[#070B14]/80 px-3.5 py-2 text-sm"
                        >
                          <TokenIcon
                            meta={meta}
                            category={h.category}
                            nftCommitment={h.firstCommitment}
                            size={26}
                          />
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-semibold text-white">
                                {meta?.name || truncateMiddle(h.category, 8, 6)}
                              </span>
                              {meta?.symbol && (
                                <span className="rounded bg-[#12C87E]/15 px-1.5 py-0.5 font-mono text-xs font-semibold text-[#24DDA2]">
                                  {meta.symbol}
                                </span>
                              )}
                            </div>
                            <div className="tabular-nums flex flex-wrap items-center gap-2 font-mono text-xs text-[#D3DDF0]">
                              {h.totalFt > 0n && (
                                <span className="text-[#24DDA2]">
                                  {disp.formatted} {disp.symbol}
                                </span>
                              )}
                              {h.nftCount > 0 && (
                                <span className="text-[#C4B5FD]">
                                  {h.nftCount} NFT{h.nftCount === 1 ? "" : "s"}
                                  {nftMeta?.name ? ` · ${nftMeta.name}` : ""}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {/* Workspace Tabs */}
                <div className="mt-5 flex flex-wrap gap-2 border-t border-white/10 pt-4">
                  {(
                    [
                      { id: "deposit", label: "Deposit", icon: ArrowDownToLine },
                      { id: "withdraw", label: "Withdraw", icon: ArrowUpFromLine },
                      {
                        id: "utxos",
                        label: `Activity (${activeUtxos.length})`,
                        icon: History,
                      },
                      { id: "script", label: "Script & Proofs", icon: Code2 },
                    ] as const
                  ).map((t) => {
                    const Icon = t.icon;
                    return (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => setActiveTab(t.id)}
                        className={`inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold transition ${
                          activeTab === t.id
                            ? "bg-[#12C87E]/18 text-[#24DDA2] ring-1 ring-[#24DDA2]/40"
                            : "bg-[#0C1220] text-[#9EB0CE] hover:text-white"
                        }`}
                      >
                        <Icon className="h-4 w-4" />
                        {t.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Tab Content */}
              {activeTab === "deposit" && (
                <DepositTab
                  vault={activeVault}
                  walletUtxos={walletUtxos}
                  bcmrByCategory={bcmrByCategory}
                  isLoadingWalletUtxos={isLoadingWalletUtxos}
                  getTransport={getTransport}
                  onRefreshWallet={() => void syncWalletUtxos()}
                  onOpenConnectModal={() => setConnectModalOpen(true)}
                  onDepositSuccess={() => {
                    setTimeout(() => {
                      void syncVaultsChainData();
                      void syncWalletUtxos();
                    }, 1500);
                  }}
                />
              )}

              {activeTab === "withdraw" && (
                <WithdrawTab
                  vault={activeVault}
                  vaultUtxos={activeUtxos}
                  walletUtxos={walletUtxos}
                  bcmrByCategory={bcmrByCategory}
                  onBroadcast={handleBroadcastVaultSpend}
                  onCoSignFeeSponsor={handleCoSignFeeSponsor}
                  onOpenConnectModal={() => setConnectModalOpen(true)}
                />
              )}

              {activeTab === "utxos" && (
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                  <div className="glass-card rounded-2xl p-6">
                    <h3 className="font-display mb-4 text-lg font-semibold text-white">
                      Unspent Outputs ({activeUtxos.length})
                    </h3>
                    {activeUtxos.length === 0 ? (
                      <p className="text-sm text-[#9EB0CE]">No unspent outputs in this vault.</p>
                    ) : (
                      <div className="space-y-3">
                        {activeUtxos.map((u) => {
                          const td = u.token_data;
                          const ascii = td?.nft?.commitment
                            ? hexToAsciiPreview(td.nft.commitment)
                            : null;
                          return (
                            <div
                              key={`${u.tx_hash}:${u.tx_pos}`}
                              className="rounded-xl border border-white/10 bg-[#0B101B] p-4 text-sm"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <a
                                  href={explorerTxUrl(network, u.tx_hash)}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1.5 font-mono text-sm text-[#D3DDF0] hover:text-[#24DDA2]"
                                >
                                  {truncateMiddle(u.tx_hash, 12, 8)}:{u.tx_pos}
                                  <ExternalLink className="h-3.5 w-3.5" />
                                </a>
                                <span className="tabular-nums font-mono font-semibold text-[#24DDA2]">
                                  {u.value.toLocaleString()} sats
                                </span>
                              </div>
                              <div className="mt-1 text-xs text-[#9EB0CE]">
                                {u.height > 0
                                  ? `Block #${u.height.toLocaleString()}`
                                  : "Mempool (unconfirmed)"}
                              </div>
                              {td && (() => {
                                const cat = td.category.toLowerCase();
                                const meta = bcmrByCategory[cat];
                                const disp = formatTokenDisplay(td.amount || "0", meta);
                                const comm = (td.nft?.commitment || "").toLowerCase();
                                const nftMeta = td.nft ? meta?.nfts[comm] : undefined;
                                return (
                                  <div className="mt-3 rounded-xl border border-[#A794FF]/30 bg-[#A794FF]/10 p-3 text-sm">
                                    <div className="flex items-center gap-2.5">
                                      <TokenIcon
                                        meta={meta}
                                        category={cat}
                                        nftCommitment={td.nft ? comm : undefined}
                                        size={26}
                                      />
                                      <div className="min-w-0 flex-1">
                                        <div className="flex flex-wrap items-center gap-2">
                                          <span className="font-semibold text-white">
                                            {meta?.name || "Unregistered Token"}
                                          </span>
                                          {meta?.symbol && (
                                            <span className="rounded bg-[#12C87E]/15 px-1.5 py-0.5 font-mono text-xs text-[#24DDA2]">
                                              {meta.symbol}
                                            </span>
                                          )}
                                        </div>
                                        <div className="font-mono text-xs text-[#9EB0CE]">
                                          {truncateMiddle(td.category, 12, 8)}
                                        </div>
                                      </div>
                                    </div>
                                    {BigInt(td.amount || "0") > 0n && (
                                      <div className="tabular-nums mt-2 font-mono text-sm text-[#24DDA2]">
                                        {disp.formatted} {disp.symbol}
                                      </div>
                                    )}
                                    {td.nft && (
                                      <div className="mt-1.5 font-mono text-xs text-[#C4B5FD]">
                                        {nftMeta?.name ? (
                                          <span className="mr-1.5 font-sans font-semibold text-white">
                                            {nftMeta.name}
                                          </span>
                                        ) : null}
                                        NFT ({td.nft.capability}):{" "}
                                        {ascii ? `"${ascii}"` : td.nft.commitment || "(empty)"}
                                      </div>
                                    )}
                                  </div>
                                );
                              })()}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <div className="glass-card rounded-2xl p-6">
                    <h3 className="font-display mb-4 text-lg font-semibold text-white">
                      Transactions ({activeHistory.length})
                    </h3>
                    {activeHistory.length === 0 ? (
                      <p className="text-sm text-[#9EB0CE]">No transactions recorded yet.</p>
                    ) : (
                      <div className="space-y-2.5">
                        {activeHistory.map((h) => (
                          <div
                            key={`${h.tx_hash}:${h.height}`}
                            className="flex items-center justify-between rounded-xl border border-white/10 bg-[#0B101B] px-4 py-3 text-sm"
                          >
                            <a
                              href={explorerTxUrl(network, h.tx_hash)}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 font-mono text-sm text-[#D3DDF0] hover:text-[#24DDA2]"
                            >
                              {truncateMiddle(h.tx_hash, 14, 10)}
                              <ExternalLink className="h-3.5 w-3.5" />
                            </a>
                            <span
                              className={`tabular-nums font-mono text-xs ${
                                h.height > 0 ? "text-[#24DDA2]" : "text-amber-300"
                              }`}
                            >
                              {h.height > 0 ? `#${h.height.toLocaleString()}` : "Mempool"}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeTab === "script" && (
                <ScriptInspectorTab
                  vault={activeVault}
                  network={network}
                  getTransport={getTransport}
                />
              )}
            </section>
          </div>
        )}
      </main>

      {/* Minimal Footer */}
      <footer className="relative z-10 mt-10 border-t border-white/10 bg-[#070B14]/80">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-5 py-4 text-sm text-[#9EB0CE]">
          <div className="flex items-center gap-2">
            <span className="font-display font-semibold text-white">SphincsVault</span>
            <span className="text-white/20">·</span>
            <span>FIPS 205 SLH-DSA-128s</span>
            <span className="text-white/20">·</span>
            <span className="text-[#24DDA2]">Zero secp256k1</span>
          </div>
          <span className="font-mono text-xs text-[#9EB0CE]">sphincsvault.cash</span>
        </div>
      </footer>

      {/* AES-256-GCM Encrypted Backup Modal */}
      {backupModalOpen && activeVault && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-white/15 bg-[#11192B] p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="font-display flex items-center gap-2 text-lg font-semibold text-white">
                <Lock className="h-5 w-5 text-[#24DDA2]" />
                Encrypted Vault Backup
              </h3>
              <button
                type="button"
                onClick={() => {
                  setBackupPass("");
                  setBackupConfirmPass("");
                  setBackupModalOpen(false);
                }}
                className="rounded-lg p-1.5 text-[#9EB0CE] hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <p className="mb-4 text-sm text-[#9EB0CE]">
              Encrypts <strong className="text-white">{activeVault.label}</strong>&apos;s secret key
              locally with AES-256-GCM before downloading. Plaintext keys never leave the worker.
            </p>
            <div className="space-y-3">
              <input
                type="password"
                value={backupPass}
                onChange={(e) => setBackupPass(e.target.value)}
                autoComplete="off"
                placeholder="Backup passphrase (min 8 characters)"
                className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
              />
              <input
                type="password"
                value={backupConfirmPass}
                onChange={(e) => setBackupConfirmPass(e.target.value)}
                autoComplete="off"
                placeholder="Confirm backup passphrase"
                className="w-full rounded-xl border border-white/15 bg-[#070B14] px-4 py-3 font-mono text-sm text-white focus:border-[#24DDA2] focus:outline-none"
              />
              <button
                type="button"
                disabled={exportingBackup}
                onClick={() => void handleExportEncryptedBackup()}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#12C87E] px-4 py-3 text-base font-semibold text-[#070B14] hover:bg-[#24DDA2] disabled:opacity-60"
              >
                <Download className="h-4 w-4" />
                {exportingBackup ? "Encrypting…" : "Download Encrypted Backup"}
              </button>
            </div>
          </div>
        </div>
      )}

      <WalletConnectModal
        open={connectModalOpen}
        onClose={() => setConnectModalOpen(false)}
      />
    </div>
  );
}

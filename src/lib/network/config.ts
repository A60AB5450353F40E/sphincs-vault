/**
 * Bitcoin Cash network definitions (Mainnet & Chipnet), Fulcrum WSS endpoints,
 * WalletConnect v2 chain IDs, and verified live mainnet proof references.
 */

import type { CashAddrPrefix } from "../bch/cashaddr";

export type BchNetworkId = "mainnet" | "chipnet";

export interface FulcrumServerOption {
  label: string;
  url: string;
}

export interface BchNetworkConfig {
  id: BchNetworkId;
  name: string;
  shortName: string;
  isTestnet: boolean;
  ticker: string;
  cashAddrPrefix: CashAddrPrefix;
  wcChainId: string;
  explorerTxBase: string;
  explorerAddressBase: string;
  bcmrIndexerUrl: string;
  ipfsGateway: string;
  faucetUrl?: string;
  fulcrumServers: FulcrumServerOption[];
}

export const BCH_NETWORKS: Record<BchNetworkId, BchNetworkConfig> = {
  mainnet: {
    id: "mainnet",
    name: "BCH Mainnet",
    shortName: "Mainnet",
    isTestnet: false,
    ticker: "BCH",
    cashAddrPrefix: "bitcoincash",
    wcChainId: "bch:bitcoincash",
    explorerTxBase: "https://blockchair.com/bitcoin-cash/transaction/",
    explorerAddressBase: "https://blockchair.com/bitcoin-cash/address/",
    bcmrIndexerUrl: "https://bcmr.paytaca.com/api",
    ipfsGateway: "https://dweb.link/ipfs/",
    fulcrumServers: [
      { label: "bch.imaginary.cash", url: "wss://bch.imaginary.cash:50004" },
      { label: "electrum.imaginary.cash", url: "wss://electrum.imaginary.cash:50004" },
      { label: "fulcrum.greyh.at", url: "wss://fulcrum.greyh.at:50004" },
      { label: "bch.loping.net", url: "wss://bch.loping.net:50004" },
      { label: "blackie.c3-soft.com", url: "wss://blackie.c3-soft.com:50004" },
      { label: "fulcrum.jettscythe.xyz", url: "wss://fulcrum.jettscythe.xyz:50004" },
    ],
  },
  chipnet: {
    id: "chipnet",
    name: "BCH Chipnet",
    shortName: "Chipnet",
    isTestnet: true,
    ticker: "tBCH",
    cashAddrPrefix: "bchtest",
    wcChainId: "bch:bchtest",
    explorerTxBase: "https://chipnet.chaingraph.cash/tx/",
    explorerAddressBase: "https://chipnet.chaingraph.cash/address/",
    bcmrIndexerUrl: "https://bcmr-chipnet.paytaca.com/api",
    ipfsGateway: "https://dweb.link/ipfs/",
    faucetUrl: "https://tbch.googol.cash/",
    fulcrumServers: [
      { label: "chipnet.imaginary.cash", url: "wss://chipnet.imaginary.cash:50004" },
      { label: "chipnet.bch.ninja", url: "wss://chipnet.bch.ninja:50004" },
    ],
  },
};

export const WC_PROJECT_ID = process.env.NEXT_PUBLIC_WC_PROJECT_ID || "";

export const WC_RELAY_URL =
  process.env.NEXT_PUBLIC_WC_RELAY_URL || "wss://relay.walletconnect.com";

export const DEFAULT_NETWORK: BchNetworkId =
  process.env.NEXT_PUBLIC_DEFAULT_NETWORK === "chipnet" ? "chipnet" : "mainnet";

export function explorerTxUrl(network: BchNetworkId, txid: string): string {
  return `${BCH_NETWORKS[network].explorerTxBase}${txid}`;
}

export function explorerAddressUrl(network: BchNetworkId, address: string): string {
  return `${BCH_NETWORKS[network].explorerAddressBase}${address}`;
}

/** Real BCH Mainnet pure-BCH-Script SPHINCS+ proofs already broadcast & confirmed. */
export const MAINNET_PROOFS = {
  v1Bch: {
    label: "v1 Plain BCH Spend (Block #980,254)",
    pubkey32Hex: "607fee33b3ba6e8bf1076078431ddeb1c6b14b98e72d8e22670ce516cdfe4640",
    p2sh32Addr: "bitcoincash:p0df6q3q2jvd4ye97fz234enm3004zrjvldvjffdjjtwgk37pmusufhw4dt5l",
    fundingTxid: "f91e6259ef1855ec6e66a9a17edae9931a759b4fe4d9e0db9095459a44603064",
    spendTxid: "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5",
    version: "v1-bch" as const,
  },
  v2CashTokens: {
    label: "v2 CashTokens + SIGHASH_UTXOS Spend",
    pubkey32Hex: "e76a8e57b1238d95213301c78c089c0e53558c9f0cbb937df0ccfdda6739ef4a",
    p2sh32TokenAddr: "bitcoincash:rdv2knkkr23unt3gp0eefr55rtwceeuyd0x0le0yuk987v0j94kwu2h85wsxs",
    fundingTxid: "b55a54690eb22a0d7190ea1fb56209175a56db37b6d9e266729b4093e59fa39b",
    spendTxid: "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86",
    category: "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5",
    version: "v2-cashtokens" as const,
  },
} as const;

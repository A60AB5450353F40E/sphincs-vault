/**
 * Pure-TypeScript Bitcoin Cash transaction builders for SPHINCS+ Vault:
 *   1. `buildAndSignVaultSpend`: Pure BCH Script SLH-DSA-SHA2-128s spend supporting ALL THREE
 *      v2-cashtokens modes:
 *        (a) Plain BCH (no tokens)
 *        (b) CashTokens with minimal satoshi amounts (exact dynamic BCHN dust threshold
 *            `3 * (encodedOutputBytes + 148)` — down to ~675–800 sats for FT/short NFT,
 *            and up to 1,092 sats for 128-byte May 2026 NFT commitments on P2SH32!) —
 *            spendable via EITHER multi-input pure SPHINCS+ OR connected-wallet P2PKH fee sponsor!
 *        (c) CashTokens with above-minimal satoshi amounts (self-funding single-input spend)
 *      Verified by `@bitauth/libauth`'s official `createVirtualMachineBch2026(true)` with
 *      automatic CSPRNG `addrnd` retry until every SPHINCS+ input passes May 2026 standard limits.
 *   2. `buildDepositWcRequest`: Builds a WC2-BCH / Cashonize `bch_signTransaction` request
 *      supporting plain BCH, CashTokens with minimal satoshis, and CashTokens with above-minimal satoshis.
 */

import {
  type Input,
  type Output,
  type TransactionBch,
  encodeTransactionBch,
  encodeTransactionOutput,
  generateSigningSerializationBch,
  stringify,
} from "@bitauth/libauth";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  randomBytes,
  reverseBytes,
  utf8ToBytes,
} from "../crypto/bytes";
import {
  bchSchnorrSign,
  bchSchnorrVerify,
  encodeHybridSchnorrCompoundSig,
} from "../crypto/schnorr";
import {
  HYBRID_COMPOUND_SIG_SIZE,
  SCHNORR_SIG_SIZE,
  parseHybridCompoundPubkey,
} from "../crypto/secp256k1-check";
import {
  SLHDSA_N,
  type SlhDsaProgressCallback,
  slhdsaSign,
  slhdsaVerify,
} from "../crypto/slhdsa128s";
import { type CashAddrPrefix, decodeAddress, hash256 } from "../bch/cashaddr";
import type { FulcrumTokenData, FulcrumUtxo } from "../network/fulcrum";
import {
  type VaultScriptVersion,
  buildVaultScriptSig,
  encodeMinimalPush,
} from "./script";
import {
  type LibauthInputVmMetrics,
  type LibauthTxVerificationResult,
  evaluateInputWithLibauth,
  verifyTransactionWithLibauth,
} from "./vm";

export const DUST_LIMIT_PLAIN_SAT = 546n;
export const DEFAULT_MIN_TOKEN_SAT = 800n;
export const MAX_STANDARD_TX_SIZE = 100_000;
export const DEFAULT_SEQUENCE = 0xffffffff;
export const MAX_ADDRND_ATTEMPTS = 12;

export type LibauthToken = NonNullable<Output["token"]>;

/**
 * Exact Bitcoin Cash relay dust threshold matching BCHN `GetDustThreshold`:
 *   `3 * (serializeSize(CTxOut) + 148)` satoshis (0 for OP_RETURN).
 * Correctly handles plain P2PKH (546), P2SH32 (576), pure FT (~675), and
 * 128-byte May 2026 NFT commitments on P2SH32 (1,092 sats).
 */
export function getOutputDustThreshold(output: Output): bigint {
  if (output.lockingBytecode.length > 0 && output.lockingBytecode[0] === 0x6a) {
    return 0n;
  }
  const serializedBytes = encodeTransactionOutput({ ...output, valueSatoshis: 0n }).length;
  return BigInt(3 * (serializedBytes + 148));
}

/** Recommended safe minimal satoshi floor for a token output (at least 800 sats AND >= exact BCHN dust). */
export function getMinTokenOutputSat(output: Output): bigint {
  const exact = getOutputDustThreshold(output);
  return exact > DEFAULT_MIN_TOKEN_SAT ? exact : DEFAULT_MIN_TOKEN_SAT;
}

export interface VaultSpendUtxo {
  txid: string;
  vout: number;
  valueSat: bigint;
  lockingScriptHex: string;
  redeemScriptHex: string;
  secp256k1PrivKeyHex: string;
  slhdsaSeckeyHex: string;
  compoundPubkey66Hex: string;
  version: VaultScriptVersion;
  token?: FulcrumTokenData;
}

export interface TokenTransferSpec {
  category: string; // 64-char display-order hex
  ftAmount: bigint; // amount to send to recipient (0n if none)
  sendNft: boolean;
  nftCapability?: "none" | "mutable" | "minting";
  nftCommitmentHex?: string;
}

/**
 * Optional external P2PKH fee-funding wallet (Cashonize / WC2) for spending
 * minimal-satoshi CashToken UTXOs when the vault itself holds insufficient BCH for the miner fee.
 */
export interface ExternalFeeSponsor {
  walletAddress: string;
  plainUtxos: FulcrumUtxo[];
}

export interface VaultSpendRequest {
  utxos: VaultSpendUtxo[];
  recipientAddress: string;
  bchAmountSat: bigint;
  sendMaxBch: boolean;
  /** If true (for token transfers), send recipient exact minimal satoshis for the token output. */
  sendMinimalTokenSats?: boolean;
  changeLockingScriptHex: string;
  feeRateSatPerByte: number;
  tokenTransfer?: TokenTransferSpec;
  opReturnText?: string;
  prefix: CashAddrPrefix;
  /** Optional connected wallet plain BCH UTXOs to co-fund miner fees on minimal-satoshi vault spends. */
  feeSponsor?: ExternalFeeSponsor;
}

export interface SignedVaultInputDetail {
  index: number;
  txid: string;
  vout: number;
  valueSat: string;
  sighashHex: string;
  sighashType: number;
  addrndHex: string;
  attempts: number;
  signMs: number;
  schnorrSelfVerified: boolean;
  slhdsaSelfVerified: boolean;
  vmMetrics: LibauthInputVmMetrics;
}

export interface SignedVaultTransaction {
  txid: string;
  rawHex: string;
  sizeBytes: number;
  totalInputSat: string;
  recipientAddress: string;
  recipientSat: string;
  changeSat: string;
  feeSat: string;
  effectiveFeeRate: number;
  opReturnText?: string;
  /** True if a connected wallet P2PKH input was appended to co-fund fees (requires WC2/Cashonize sign). */
  requiresFeeSponsorSignature: boolean;
  /** Ready for Cashonize / WC2 `bch_signTransaction` when `requiresFeeSponsorSignature === true`. */
  feeSponsorWcRequest?: {
    transaction: string;
    sourceOutputs: Array<Input & Output>;
    broadcast: boolean;
    userPrompt: string;
  };
  inputs: SignedVaultInputDetail[];
  outputs: Array<{
    index: number;
    valueSat: string;
    lockingScriptHex: string;
    token?: FulcrumTokenData;
    isChange: boolean;
    isOpReturn: boolean;
  }>;
  libauthVerification: LibauthTxVerificationResult;
}

/** Convert Fulcrum `token_data` to libauth `Output['token']` (display-order category). */
export function fulcrumTokenToLibauth(td?: FulcrumTokenData): LibauthToken | undefined {
  if (!td) return undefined;
  const amount = BigInt(td.amount || "0");
  const category = hexToBytes(td.category);
  if (td.nft) {
    return {
      amount,
      category,
      nft: {
        capability: td.nft.capability,
        commitment: hexToBytes(td.nft.commitment || ""),
      },
    };
  }
  return { amount, category };
}

export function libauthTokenToFulcrum(tok?: LibauthToken): FulcrumTokenData | undefined {
  if (!tok) return undefined;
  return {
    amount: tok.amount.toString(),
    category: bytesToHex(tok.category),
    ...(tok.nft
      ? {
          nft: {
            capability: tok.nft.capability,
            commitment: bytesToHex(tok.nft.commitment),
          },
        }
      : {}),
  };
}

export function buildOpReturnScript(text: string): Uint8Array {
  const data = utf8ToBytes(text);
  if (data.length > 220) {
    throw new Error(`OP_RETURN message too long (${data.length} B > 220 B max)`);
  }
  return concatBytes(Uint8Array.of(0x6a), encodeMinimalPush(data));
}

function computeTxidFromRaw(rawTx: Uint8Array): string {
  return bytesToHex(reverseBytes(hash256(rawTx)));
}

export function estimateVaultSpendSize(
  utxos: VaultSpendUtxo[],
  outputCount: number,
  hasTokenOut: boolean,
  opReturnBytes = 0,
  externalP2pkhInputs = 0
): number {
  let size = 10;
  for (const u of utxos) {
    const redeemLen = u.redeemScriptHex.length / 2;
    const ssigLen = 3 + HYBRID_COMPOUND_SIG_SIZE + 3 + redeemLen;
    size += 32 + 4 + 3 + ssigLen + 4;
  }
  size += externalP2pkhInputs * 148;
  size += outputCount * 45 + (hasTokenOut ? 110 : 0) + (opReturnBytes > 0 ? 12 + opReturnBytes : 0);
  return size;
}

/**
 * Build, sign all SPHINCS+ vault inputs with FIPS 205 SLH-DSA-SHA2-128s, and verify EVERY
 * vault input inside `@bitauth/libauth`'s official `BCH_2026_05` standard VM (automatically
 * retrying CSPRNG `addrnd` if an outlier hits the May 2026 standard hash-iteration cap).
 */
export function buildAndSignVaultSpend(
  req: VaultSpendRequest,
  onProgress?: SlhDsaProgressCallback
): SignedVaultTransaction {
  if (req.utxos.length === 0) {
    throw new Error("Select at least one vault UTXO to spend");
  }
  if (req.utxos.length > 10) {
    throw new Error("Maximum 10 SPHINCS+ inputs per standard 100 KB transaction");
  }

  const recipient = decodeAddress(req.recipientAddress, req.prefix);
  const changeLockingScript = hexToBytes(req.changeLockingScriptHex);
  const feeRate = Math.max(1.05, req.feeRateSatPerByte);

  const inputTokenUtxos = req.utxos.filter((u) => u.token);

  // Recipient token(s) (if transferring CashTokens).
  // Security: NEVER combine fungible tokens (amount > 0) with an empty-commitment immutable NFT
  // (capability="none", commitment="") on a single output, because CHIP-2022-02 native introspection
  // cannot distinguish bitfield 0x30 from pure FT 0x10 (which would allow third-party NFT burn/move).
  // Instead, automatically split such a transfer into two unambiguous recipient outputs!
  let recipientToken: LibauthToken | undefined;
  let recipientSplitNftToken: LibauthToken | undefined;
  if (req.tokenTransfer) {
    const t = req.tokenTransfer;
    const cat = hexToBytes(t.category);
    const comm = hexToBytes(t.nftCommitmentHex ?? "");
    const cap = t.nftCapability ?? "none";
    const isAmbiguousOutputCombo =
      t.sendNft && t.ftAmount > 0n && cap === "none" && comm.length === 0;
    if (isAmbiguousOutputCombo) {
      recipientToken = { amount: t.ftAmount, category: cat };
      recipientSplitNftToken = {
        amount: 0n,
        category: cat,
        nft: { capability: "none", commitment: comm },
      };
    } else if (t.sendNft) {
      recipientToken = {
        amount: t.ftAmount,
        category: cat,
        nft: { capability: cap, commitment: comm },
      };
    } else if (t.ftAmount > 0n) {
      recipientToken = { amount: t.ftAmount, category: cat };
    }
  }

  // Preserve all remaining tokens back in vault change outputs (zero accidental token burn!)
  const remainingTokens: LibauthToken[] = [];
  if (inputTokenUtxos.length > 0) {
    const ftByCat = new Map<string, bigint>();
    const nftsByCat = new Map<
      string,
      Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>
    >();
    for (const u of inputTokenUtxos) {
      const td = u.token!;
      const amt = BigInt(td.amount || "0");
      if (amt > 0n) ftByCat.set(td.category, (ftByCat.get(td.category) ?? 0n) + amt);
      if (td.nft) {
        const list = nftsByCat.get(td.category) ?? [];
        list.push({ capability: td.nft.capability, commitment: td.nft.commitment });
        nftsByCat.set(td.category, list);
      }
    }

    if (req.tokenTransfer) {
      const cat = req.tokenTransfer.category;
      const availFt = ftByCat.get(cat) ?? 0n;
      if (req.tokenTransfer.ftAmount > availFt) {
        throw new Error(
          `Insufficient fungible token balance (${availFt} < ${req.tokenTransfer.ftAmount})`
        );
      }
      if (req.tokenTransfer.ftAmount > 0n) {
        const left = availFt - req.tokenTransfer.ftAmount;
        if (left > 0n) ftByCat.set(cat, left);
        else ftByCat.delete(cat);
      }
      if (req.tokenTransfer.sendNft) {
        const list = nftsByCat.get(cat) ?? [];
        if (list.length === 0) {
          throw new Error("No NFT of selected category present in selected vault UTXOs");
        }
        list.shift();
        if (list.length === 0) nftsByCat.delete(cat);
      }
    }

    for (const [cat, nfts] of nftsByCat.entries()) {
      for (let i = 0; i < nfts.length; i++) {
        const isAmbiguousImmutableEmptyNft =
          nfts[i].capability === "none" && nfts[i].commitment.length === 0;
        // Never merge fungible tokens onto an empty-commitment immutable NFT on the same output
        // (avoids CHIP-2022-02 OP_*TOKENCATEGORY ambiguity between bitfield 0x10 and 0x30).
        const ftAmt = !isAmbiguousImmutableEmptyNft ? (ftByCat.get(cat) ?? 0n) : 0n;
        if (ftAmt > 0n) ftByCat.delete(cat);
        remainingTokens.push({
          amount: ftAmt,
          category: hexToBytes(cat),
          nft: {
            capability: nfts[i].capability,
            commitment: hexToBytes(nfts[i].commitment),
          },
        });
      }
    }
    for (const [cat, amt] of ftByCat.entries()) {
      if (amt > 0n) {
        remainingTokens.push({ amount: amt, category: hexToBytes(cat) });
      }
    }
  }

  const opReturnScript =
    req.opReturnText && req.opReturnText.trim().length > 0
      ? buildOpReturnScript(req.opReturnText.trim())
      : undefined;

  // Dynamic exact BCHN dust thresholds for recipient and every token change output
  const recipientTemplate: Output = {
    lockingBytecode: recipient.lockingScript,
    valueSatoshis: 0n,
    ...(recipientToken ? { token: recipientToken } : {}),
  };
  const recipientDust = getOutputDustThreshold(recipientTemplate);
  const recipientMinimalSat = recipientToken
    ? getMinTokenOutputSat(recipientTemplate)
    : recipientDust;
  const recipientSplitNftSat = recipientSplitNftToken
    ? getMinTokenOutputSat({
        lockingBytecode: recipient.lockingScript,
        valueSatoshis: 0n,
        token: recipientSplitNftToken,
      })
    : 0n;
  const tokenChangeDusts = remainingTokens.map((tok) =>
    getMinTokenOutputSat({
      lockingBytecode: changeLockingScript,
      valueSatoshis: 0n,
      token: tok,
    })
  );
  const tokenChangeMinTotal =
    tokenChangeDusts.reduce((a, b) => a + b, 0n) + recipientSplitNftSat;
  const plainChangeDust = getOutputDustThreshold({
    lockingBytecode: changeLockingScript,
    valueSatoshis: 0n,
  });

  const vaultInputSat = req.utxos.reduce((acc, u) => acc + u.valueSat, 0n);

  // Determine whether we need external wallet fee-sponsor inputs (for minimal-satoshi token UTXOs!)
  const estOutCountBase =
    1 +
    (recipientSplitNftToken ? 1 : 0) +
    Math.max(remainingTokens.length, req.sendMaxBch ? 0 : 1) +
    (opReturnScript ? 1 : 0);
  const baseFeeEst = BigInt(
    Math.ceil(
      estimateVaultSpendSize(
        req.utxos,
        estOutCountBase,
        Boolean(recipientToken || remainingTokens.length > 0),
        opReturnScript?.length ?? 0,
        0
      ) * feeRate
    )
  );

  const desiredRecipientFloor = req.sendMinimalTokenSats
    ? recipientMinimalSat
    : req.sendMaxBch
      ? recipientDust
      : req.bchAmountSat > recipientDust
        ? req.bchAmountSat
        : recipientDust;

  let sponsorUtxos: FulcrumUtxo[] = [];
  let sponsorLockingScript: Uint8Array | null = null;
  let sponsorChangeDust = DUST_LIMIT_PLAIN_SAT;

  if (vaultInputSat < desiredRecipientFloor + tokenChangeMinTotal + baseFeeEst && req.feeSponsor) {
    const sponsorDec = decodeAddress(req.feeSponsor.walletAddress, req.prefix);
    sponsorLockingScript = sponsorDec.lockingScript;
    sponsorChangeDust = getOutputDustThreshold({
      lockingBytecode: sponsorLockingScript,
      valueSatoshis: 0n,
    });
    const candidates = req.feeSponsor.plainUtxos
      .filter((u) => !u.token_data)
      .sort((a, b) => b.value - a.value);

    let sponsorSat = 0n;
    for (const u of candidates) {
      sponsorUtxos.push(u);
      sponsorSat += BigInt(u.value);
      const feeWithSponsor = BigInt(
        Math.ceil(
          estimateVaultSpendSize(
            req.utxos,
            estOutCountBase + 1,
            Boolean(recipientToken || remainingTokens.length > 0),
            opReturnScript?.length ?? 0,
            sponsorUtxos.length
          ) * feeRate
        )
      );
      if (
        vaultInputSat + sponsorSat >=
        desiredRecipientFloor + tokenChangeMinTotal + feeWithSponsor + 500n
      ) {
        break;
      }
    }
  }

  const sponsorTotalSat = sponsorUtxos.reduce((s, u) => s + BigInt(u.value), 0n);
  const totalInputSat = vaultInputSat + sponsorTotalSat;

  const buildOutputs = (
    feeSat: bigint
  ): { outputs: Output[]; recipientSat: bigint; changeSat: bigint } => {
    let recipientSat: bigint;
    let vaultBchChangeSat = 0n;
    let sponsorBchChangeSat = 0n;

    if (sponsorUtxos.length > 0 && sponsorLockingScript) {
      // External wallet sponsors miner fee (and optionally tops up recipient dust if needed);
      // all leftover sponsor BCH returns to the sponsor wallet!
      if (req.sendMinimalTokenSats) {
        recipientSat = recipientMinimalSat;
      } else if (req.sendMaxBch) {
        recipientSat =
          vaultInputSat > recipientDust ? vaultInputSat - tokenChangeMinTotal : recipientMinimalSat;
        if (recipientSat < recipientDust) recipientSat = recipientDust;
      } else {
        recipientSat = req.bchAmountSat;
        if (recipientSat < recipientDust) {
          throw new Error(
            `Recipient amount (${recipientSat} sats) is below exact dust limit (${recipientDust} sats)`
          );
        }
      }
      const leftover = totalInputSat - recipientSat - tokenChangeMinTotal - feeSat;
      if (leftover < 0n) {
        throw new Error(
          `Insufficient BCH even with fee sponsor: need ${recipientSat + tokenChangeMinTotal + feeSat} sats, have ${totalInputSat} sats`
        );
      }
      sponsorBchChangeSat = leftover >= sponsorChangeDust ? leftover : 0n;
    } else {
      // 100% pure vault-funded spend
      if (req.sendMinimalTokenSats) {
        recipientSat = recipientMinimalSat;
        const leftover = totalInputSat - recipientSat - feeSat - tokenChangeMinTotal;
        if (leftover < 0n) {
          throw new Error(
            `Insufficient vault BCH (${totalInputSat} sats) for fee (${feeSat} sats) + dust (${recipientSat + tokenChangeMinTotal} sats). Deposit BCH or enable wallet fee sponsorship.`
          );
        }
        vaultBchChangeSat = leftover >= plainChangeDust ? leftover : 0n;
      } else if (req.sendMaxBch) {
        recipientSat = totalInputSat - feeSat - tokenChangeMinTotal;
        if (recipientSat < recipientDust) {
          throw new Error(
            `Insufficient vault BCH (${totalInputSat} sats) to cover fee (${feeSat} sats) and dust floor (${recipientDust + tokenChangeMinTotal} sats). Deposit BCH or enable wallet fee sponsorship.`
          );
        }
        vaultBchChangeSat = 0n;
      } else {
        recipientSat = req.bchAmountSat;
        if (recipientSat < recipientDust) {
          throw new Error(
            `Recipient amount (${recipientSat} sats) is below exact BCH dust threshold (${recipientDust} sats)`
          );
        }
        const leftover = totalInputSat - recipientSat - feeSat - tokenChangeMinTotal;
        if (leftover < 0n) {
          throw new Error(
            `Insufficient vault BCH: need ${recipientSat + feeSat + tokenChangeMinTotal} sats, have ${totalInputSat} sats`
          );
        }
        vaultBchChangeSat = leftover >= plainChangeDust ? leftover : 0n;
      }
    }

    const outputs: Output[] = [
      {
        lockingBytecode: recipient.lockingScript,
        valueSatoshis: recipientSat,
        ...(recipientToken ? { token: recipientToken } : {}),
      },
    ];

    if (recipientSplitNftToken) {
      outputs.push({
        lockingBytecode: recipient.lockingScript,
        valueSatoshis: recipientSplitNftSat,
        token: recipientSplitNftToken,
      });
    }

    for (let i = 0; i < remainingTokens.length; i++) {
      const extraBch = i === 0 ? vaultBchChangeSat : 0n;
      outputs.push({
        lockingBytecode: changeLockingScript,
        valueSatoshis: tokenChangeDusts[i] + extraBch,
        token: remainingTokens[i],
      });
    }

    if (remainingTokens.length === 0 && vaultBchChangeSat >= plainChangeDust) {
      outputs.push({
        lockingBytecode: changeLockingScript,
        valueSatoshis: vaultBchChangeSat,
      });
    }

    if (sponsorLockingScript && sponsorBchChangeSat >= sponsorChangeDust) {
      outputs.push({
        lockingBytecode: sponsorLockingScript,
        valueSatoshis: sponsorBchChangeSat,
      });
    }

    if (opReturnScript) {
      outputs.push({
        lockingBytecode: opReturnScript,
        valueSatoshis: 0n,
      });
    }

    return {
      outputs,
      recipientSat: recipientSat + recipientSplitNftSat,
      changeSat: vaultBchChangeSat + sponsorBchChangeSat + (tokenChangeMinTotal - recipientSplitNftSat),
    };
  };

  // Refine exact serialized size with dummy 7856B sigs + dummy 107B P2PKH sigs
  let feeSat = BigInt(
    Math.ceil(
      estimateVaultSpendSize(
        req.utxos,
        estOutCountBase + (sponsorUtxos.length > 0 ? 1 : 0),
        Boolean(recipientToken || remainingTokens.length > 0),
        opReturnScript?.length ?? 0,
        sponsorUtxos.length
      ) * feeRate
    )
  );

  let built = buildOutputs(feeSat);
  const dummySig = new Uint8Array(HYBRID_COMPOUND_SIG_SIZE);
  dummySig[0] = SCHNORR_SIG_SIZE;
  dummySig[HYBRID_COMPOUND_SIG_SIZE - 1] = 0x61;
  const dummyP2pkhScriptSig = new Uint8Array(107);
  const dummyInputs: Input[] = [
    ...req.utxos.map((u) => ({
      outpointIndex: u.vout,
      outpointTransactionHash: hexToBytes(u.txid),
      sequenceNumber: DEFAULT_SEQUENCE,
      unlockingBytecode: buildVaultScriptSig(dummySig, hexToBytes(u.redeemScriptHex)),
    })),
    ...sponsorUtxos.map((u) => ({
      outpointIndex: u.tx_pos,
      outpointTransactionHash: hexToBytes(u.tx_hash),
      sequenceNumber: DEFAULT_SEQUENCE,
      unlockingBytecode: dummyP2pkhScriptSig,
    })),
  ];

  const exactSize = encodeTransactionBch({
    version: 2,
    inputs: dummyInputs,
    outputs: built.outputs,
    locktime: 0,
  }).length;
  if (exactSize > MAX_STANDARD_TX_SIZE) {
    throw new Error(`Transaction size (${exactSize} B) exceeds 100,000 B standard limit`);
  }
  feeSat = BigInt(Math.ceil(exactSize * feeRate));
  built = buildOutputs(feeSat);

  const sourceOutputs: Output[] = [
    ...req.utxos.map((u) => ({
      lockingBytecode: hexToBytes(u.lockingScriptHex),
      valueSatoshis: u.valueSat,
      ...(u.token ? { token: fulcrumTokenToLibauth(u.token) } : {}),
    })),
    ...sponsorUtxos.map((u) => ({
      lockingBytecode: sponsorLockingScript!,
      valueSatoshis: BigInt(u.value),
    })),
  ];

  const tx: TransactionBch = {
    version: 2,
    inputs: [
      ...req.utxos.map((u) => ({
        outpointIndex: u.vout,
        outpointTransactionHash: hexToBytes(u.txid),
        sequenceNumber: DEFAULT_SEQUENCE,
        unlockingBytecode: new Uint8Array(0),
      })),
      ...sponsorUtxos.map((u) => ({
        outpointIndex: u.tx_pos,
        outpointTransactionHash: hexToBytes(u.tx_hash),
        sequenceNumber: DEFAULT_SEQUENCE,
        unlockingBytecode: new Uint8Array(0),
      })),
    ],
    outputs: built.outputs,
    locktime: 0,
  };

  const inputDetails: SignedVaultInputDetail[] = [];

  // Defense-in-depth: NEVER allow creating an output combining FT > 0 with an empty-commitment
  // immutable NFT (which is malleable under CHIP-2022-02 OP_OUTPUTTOKENCATEGORY introspection).
  for (const [idx, o] of tx.outputs.entries()) {
    if (
      o.token &&
      o.token.amount > 0n &&
      o.token.nft &&
      o.token.nft.capability === "none" &&
      o.token.nft.commitment.length === 0
    ) {
      throw new Error(
        `Refusing to sign ambiguous output #${idx} (FT + empty-commitment immutable NFT); split into separate outputs.`
      );
    }
  }

  // Input-ONLY normalization for recovery of externally-deposited UTXOs that combine
  // FT > 0 with an empty-commitment immutable NFT (bitfield 0x30 appears as 0x10 to
  // OP_UTXOTOKENCATEGORY). Outputs are NEVER normalized!
  const normalizeInputForSighash = (o: Output): Output => {
    if (
      o.token &&
      o.token.amount > 0n &&
      o.token.nft &&
      o.token.nft.capability === "none" &&
      o.token.nft.commitment.length === 0
    ) {
      return {
        lockingBytecode: o.lockingBytecode,
        valueSatoshis: o.valueSatoshis,
        token: { amount: o.token.amount, category: o.token.category },
      };
    }
    return o;
  };
  const sighashSourceOutputs = sourceOutputs.map(normalizeInputForSighash);

  for (let i = 0; i < req.utxos.length; i++) {
    const u = req.utxos[i];
    const redeemScript = hexToBytes(u.redeemScriptHex);
    const secp256k1PrivKey = hexToBytes(u.secp256k1PrivKeyHex);
    const slhdsaSeckey = hexToBytes(u.slhdsaSeckeyHex);
    const { secp256k1Pubkey33, slhdsaPubkey32 } = parseHybridCompoundPubkey(
      hexToBytes(u.compoundPubkey66Hex)
    );
    const sighashType = 0x61;

    // OP_CHECKSIGVERIFY uses consensus sourceOutputs; SLH-DSA introspection uses sighashSourceOutputs
    const realPreimage = generateSigningSerializationBch(
      {
        inputIndex: i,
        sourceOutputs,
        transaction: tx,
      },
      {
        coveredBytecode: redeemScript,
        signingSerializationType: Uint8Array.of(sighashType),
      }
    );
    const realSighash = hash256(realPreimage);

    const slhdsaPreimage = generateSigningSerializationBch(
      {
        inputIndex: i,
        sourceOutputs: sighashSourceOutputs,
        transaction: tx,
      },
      {
        coveredBytecode: redeemScript,
        signingSerializationType: Uint8Array.of(sighashType),
      }
    );
    const slhdsaSighash = hash256(slhdsaPreimage);

    // 1. Deterministic BCH Schnorr leg (64 bytes, signed once per input)
    const schnorrSig64 = bchSchnorrSign(secp256k1PrivKey, realSighash);
    const schnorrSelfVerified = bchSchnorrVerify(secp256k1Pubkey33, schnorrSig64, realSighash);
    if (!schnorrSelfVerified) {
      throw new Error(`Internal BCH Schnorr verification failed on input #${i}`);
    }

    // 2. FIPS 205 SLH-DSA-SHA2-128s leg + @bitauth/libauth BCH_2026_05 VM verification
    let chosenSlhdsaSig: Uint8Array | null = null;
    let chosenAddrnd: Uint8Array | null = null;
    let chosenMetrics: LibauthInputVmMetrics | null = null;
    let attempts = 0;
    const tSignStart = performance.now();

    for (let attempt = 1; attempt <= MAX_ADDRND_ATTEMPTS; attempt++) {
      attempts = attempt;
      const addrnd = randomBytes(SLHDSA_N);
      const baseFrac = i / req.utxos.length;
      const spanFrac = 1 / req.utxos.length;
      onProgress?.(
        `Signing hybrid vault input ${i + 1}/${req.utxos.length} (Schnorr + SLH-DSA-128s)${attempt > 1 ? ` (VM limit retry #${attempt})` : ""}`,
        baseFrac + spanFrac * 0.1
      );

      const slhdsaSig = slhdsaSign(slhdsaSeckey, slhdsaSighash, {
        addrnd,
        onProgress: (stage, frac) => {
          onProgress?.(
            `Input ${i + 1}/${req.utxos.length}: ${stage}${attempt > 1 ? ` [retry #${attempt}]` : ""}`,
            baseFrac + spanFrac * (0.1 + frac * 0.75)
          );
        },
      });

      const compoundSig = encodeHybridSchnorrCompoundSig(schnorrSig64, slhdsaSig, sighashType);
      tx.inputs[i].unlockingBytecode = buildVaultScriptSig(compoundSig, redeemScript);

      onProgress?.(
        `Verifying input ${i + 1}/${req.utxos.length} in @bitauth/libauth BCH_2026_05 VM`,
        baseFrac + spanFrac * 0.9
      );
      const vmMetrics = evaluateInputWithLibauth(tx, sourceOutputs, i);

      if (vmMetrics.standardValid) {
        chosenSlhdsaSig = slhdsaSig;
        chosenAddrnd = addrnd;
        chosenMetrics = vmMetrics;
        break;
      }

      if (!vmMetrics.consensusValid) {
        throw new Error(
          `libauth BCH_2026_05 consensus verification failed on input #${i}: ${vmMetrics.consensusError}`
        );
      }
    }

    if (!chosenSlhdsaSig || !chosenAddrnd || !chosenMetrics) {
      throw new Error(
        `Could not find a standard-limit hybrid signature after ${MAX_ADDRND_ATTEMPTS} attempts`
      );
    }

    const signMs = Math.round(performance.now() - tSignStart);
    const slhdsaSelfVerified = slhdsaVerify(slhdsaPubkey32, chosenSlhdsaSig, slhdsaSighash);
    if (!slhdsaSelfVerified) {
      throw new Error(`Internal SLH-DSA verification failed on input #${i}`);
    }

    inputDetails.push({
      index: i,
      txid: u.txid,
      vout: u.vout,
      valueSat: u.valueSat.toString(),
      sighashHex: bytesToHex(realSighash),
      sighashType,
      addrndHex: bytesToHex(chosenAddrnd),
      attempts,
      signMs,
      schnorrSelfVerified,
      slhdsaSelfVerified,
      vmMetrics: chosenMetrics,
    });
  }

  // If 100% vault-funded, verify the entire tx via libauth vm.verify;
  // if fee-sponsored, every SPHINCS+ input was already individually verified by libauth evaluateInputWithLibauth!
  let libauthVerification: LibauthTxVerificationResult;
  if (sponsorUtxos.length === 0) {
    onProgress?.("Running full @bitauth/libauth transaction verification", 0.96);
    libauthVerification = verifyTransactionWithLibauth(tx, sourceOutputs);
    if (!libauthVerification.standardValid) {
      throw new Error(
        `libauth BCH_2026_05 full transaction verification failed: ${libauthVerification.standardError}`
      );
    }
  } else {
    libauthVerification = {
      standardValid: inputDetails.every((d) => d.vmMetrics.standardValid),
      consensusValid: inputDetails.every((d) => d.vmMetrics.consensusValid),
      inputs: inputDetails.map((d) => d.vmMetrics),
      totalDurationMs: Math.round(
        inputDetails.reduce((s, d) => s + d.vmMetrics.durationMs, 0) * 10
      ) / 10,
    };
  }

  const rawBytes = encodeTransactionBch(tx);
  const rawHex = bytesToHex(rawBytes);
  const txid = computeTxidFromRaw(rawBytes);
  const totalOutSat = tx.outputs.reduce((acc, o) => acc + o.valueSatoshis, 0n);
  const actualFee = totalInputSat - totalOutSat;

  const feeSponsorWcRequest =
    sponsorUtxos.length > 0
      ? {
          transaction: rawHex,
          sourceOutputs: tx.inputs.map((inp, idx) => ({
            ...inp,
            ...sourceOutputs[idx],
          })),
          broadcast: true,
          userPrompt: `Co-fund ${(Number(actualFee) / 1e8).toFixed(8)} BCH miner fee for SPHINCS+ CashTokens withdrawal`,
        }
      : undefined;

  onProgress?.("SPHINCS+ transaction signed & verified", 1.0);

  return {
    txid,
    rawHex,
    sizeBytes: sponsorUtxos.length > 0 ? exactSize : rawBytes.length,
    totalInputSat: totalInputSat.toString(),
    recipientAddress: recipient.cashAddr,
    recipientSat: built.recipientSat.toString(),
    changeSat: built.changeSat.toString(),
    feeSat: actualFee.toString(),
    effectiveFeeRate: Number(actualFee) / (sponsorUtxos.length > 0 ? exactSize : rawBytes.length),
    opReturnText: req.opReturnText?.trim() || undefined,
    requiresFeeSponsorSignature: sponsorUtxos.length > 0,
    feeSponsorWcRequest,
    inputs: inputDetails,
    outputs: tx.outputs.map((o, idx) => ({
      index: idx,
      valueSat: o.valueSatoshis.toString(),
      lockingScriptHex: bytesToHex(o.lockingBytecode),
      token: libauthTokenToFulcrum(o.token),
      isChange:
        idx >= (recipientSplitNftToken ? 2 : 1) &&
        !(opReturnScript && idx === tx.outputs.length - 1),
      isOpReturn: Boolean(opReturnScript && idx === tx.outputs.length - 1),
    })),
    libauthVerification,
  };
}

/**
 * Deposit transaction builder for WC2-BCH / Cashonize browser injected provider (`bch_signTransaction`).
 * Explicitly supports all 3 modes:
 *   1. Plain BCH (`selectedTokenUtxoKeys` empty, `bchDepositSat >= dust`)
 *   2. CashTokens with minimal satoshis (`selectedTokenUtxoKeys` non-empty, `bchDepositSat == 0n`,
 *      sets each token output to exact `getMinTokenOutputSat` = `max(800n, exactBchnDust)`)
 *   3. CashTokens with above-minimal satoshis (`selectedTokenUtxoKeys` non-empty, `bchDepositSat > 0n`,
 *      locks `bchDepositSat` extra satoshis on the token vault output so it is self-funding!)
 */
export interface DepositParams {
  walletAddress: string;
  walletUtxos: FulcrumUtxo[];
  vaultLockingScriptHex: string;
  vaultLabel: string;
  bchDepositSat: bigint;
  selectedTokenUtxoKeys?: string[];
  prefix: CashAddrPrefix;
  feeRateSatPerByte?: number;
}

export interface DepositWcPayload {
  wcRequest: {
    transaction: string;
    sourceOutputs: Array<Input & Output>;
    broadcast: boolean;
    userPrompt: string;
  };
  wireParams: unknown;
  estimatedFeeSat: bigint;
  totalDepositedBchSat: bigint;
  depositedTokens: FulcrumTokenData[];
}

export function buildDepositWcRequest(params: DepositParams): DepositWcPayload {
  const walletDecoded = decodeAddress(params.walletAddress, params.prefix);
  const walletLocking = walletDecoded.lockingScript;
  const vaultLocking = hexToBytes(params.vaultLockingScriptHex);
  const feeRate = params.feeRateSatPerByte ?? 1.2;

  const selectedTokSet = new Set(params.selectedTokenUtxoKeys ?? []);
  const chosenTokenUtxos = params.walletUtxos.filter(
    (u) => u.token_data && selectedTokSet.has(`${u.tx_hash}:${u.tx_pos}`)
  );
  const plainUtxos = params.walletUtxos
    .filter((u) => !u.token_data)
    .sort((a, b) => b.value - a.value);

  const selected: FulcrumUtxo[] = [...chosenTokenUtxos];
  let totalInSat = selected.reduce((s, u) => s + BigInt(u.value), 0n);

  const tokenOutputs: Output[] = chosenTokenUtxos.map((u) => {
    const tok = fulcrumTokenToLibauth(u.token_data);
    const minSat = getMinTokenOutputSat({
      lockingBytecode: vaultLocking,
      valueSatoshis: 0n,
      token: tok,
    });
    return {
      lockingBytecode: vaultLocking,
      valueSatoshis: minSat,
      token: tok,
    };
  });

  const plainVaultDust = getOutputDustThreshold({
    lockingBytecode: vaultLocking,
    valueSatoshis: 0n,
  });

  const extraPlainDeposit = params.bchDepositSat > 0n ? params.bchDepositSat : 0n;

  if (tokenOutputs.length === 0 && extraPlainDeposit < plainVaultDust) {
    throw new Error(`Plain BCH deposit to P2SH32 must be at least ${plainVaultDust} sats`);
  }

  const vaultOutputs: Output[] = [];
  if (tokenOutputs.length > 0) {
    tokenOutputs[0].valueSatoshis += extraPlainDeposit;
    vaultOutputs.push(...tokenOutputs);
  } else {
    vaultOutputs.push({
      lockingBytecode: vaultLocking,
      valueSatoshis: extraPlainDeposit,
    });
  }

  const targetOutSat = vaultOutputs.reduce((s, o) => s + o.valueSatoshis, 0n);

  const estimateFee = (inCount: number, outCount: number) =>
    BigInt(Math.ceil((10 + inCount * 148 + outCount * 60 + tokenOutputs.length * 100) * feeRate));

  let feeSat = estimateFee(Math.max(selected.length, 1), vaultOutputs.length + 1);
  for (const u of plainUtxos) {
    if (totalInSat >= targetOutSat + feeSat) break;
    selected.push(u);
    totalInSat += BigInt(u.value);
    feeSat = estimateFee(selected.length, vaultOutputs.length + 1);
  }

  if (selected.length === 0 || totalInSat < targetOutSat + feeSat) {
    throw new Error(
      `Insufficient wallet BCH balance: need ${targetOutSat + feeSat} sats (including ~${feeSat} sat fee), available ${totalInSat} sats`
    );
  }

  const walletChangeDust = getOutputDustThreshold({
    lockingBytecode: walletLocking,
    valueSatoshis: 0n,
  });
  const changeSat = totalInSat - targetOutSat - feeSat;
  const outputs: Output[] = [...vaultOutputs];
  if (changeSat >= walletChangeDust) {
    outputs.push({
      lockingBytecode: walletLocking,
      valueSatoshis: changeSat,
    });
  }

  const inputs: Input[] = selected.map((u) => ({
    outpointIndex: u.tx_pos,
    outpointTransactionHash: hexToBytes(u.tx_hash),
    sequenceNumber: DEFAULT_SEQUENCE,
    unlockingBytecode: new Uint8Array(0),
  }));

  const sourceOutputs: Array<Input & Output> = selected.map((u, i) => ({
    ...inputs[i],
    lockingBytecode: walletLocking,
    valueSatoshis: BigInt(u.value),
    ...(u.token_data ? { token: fulcrumTokenToLibauth(u.token_data) } : {}),
  }));

  const tx: TransactionBch = {
    version: 2,
    inputs,
    outputs,
    locktime: 0,
  };

  const txHex = bytesToHex(encodeTransactionBch(tx));
  const totalDepositedBchSat = vaultOutputs.reduce((s, o) => s + o.valueSatoshis, 0n);
  const depositedTokens = chosenTokenUtxos.map((u) => u.token_data!);
  const tokenSummary =
    depositedTokens.length > 0 ? ` + ${depositedTokens.length} CashToken UTXO(s)` : "";

  const wcRequest = {
    transaction: txHex,
    sourceOutputs,
    broadcast: true,
    userPrompt: `Deposit ${(Number(totalDepositedBchSat) / 1e8).toFixed(8)} BCH${tokenSummary} into ${params.vaultLabel} (P2SH32 SPHINCS+)`,
  };

  const wireParams = JSON.parse(stringify(wcRequest));

  return {
    wcRequest,
    wireParams,
    estimatedFeeSat: totalInSat - outputs.reduce((s, o) => s + o.valueSatoshis, 0n),
    totalDepositedBchSat,
    depositedTokens,
  };
}

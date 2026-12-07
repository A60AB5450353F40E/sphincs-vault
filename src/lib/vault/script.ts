/**
 * Pure Bitcoin Cash Script (May 2026 Upgrade 12 VM) compiler for:
 *   - CHIP-2026-06 Hybrid Schnorr-secp256k1 + FIPS 205 SLH-DSA-SHA2-128s
 *     P2SH32 redeemScript (CS+CDS, strict NULLFAIL, init flag, P2SH32 self-pinning,
 *     non-malleable 1,024B input filler, modular 'SLH'-namespaced verifier bodies)
 *   - Standalone SLH-DSA-SHA2-128s CHECKDATASIG verifier
 */

import { bytesToHex, concatBytes } from "../crypto/bytes";
import {
  HYBRID_COMPOUND_SIG_SIZE,
  SCHNORR_SIG_SIZE,
  parseHybridCompoundPubkey,
} from "../crypto/secp256k1-check";
import {
  type CashAddrPrefix,
  buildP2sh32LockingScript,
  encodeCashAddr,
  hash256,
  lockingScriptToElectrumScripthash,
} from "../bch/cashaddr";

export type VaultScriptVersion = "v3-hybrid-cashtokens";

export const OP_0 = 0x00;
export const OP_PUSHDATA1 = 0x4c;
export const OP_PUSHDATA2 = 0x4d;
export const OP_1NEGATE = 0x4f;
export const OP_1 = 0x51;
export const OP_2 = 0x52;
export const OP_3 = 0x53;
export const OP_4 = 0x54;
export const OP_5 = 0x55;
export const OP_6 = 0x56;
export const OP_7 = 0x57;
export const OP_8 = 0x58;
export const OP_9 = 0x59;
export const OP_10 = 0x5a;
export const OP_11 = 0x5b;
export const OP_12 = 0x5c;
export const OP_13 = 0x5d;
export const OP_14 = 0x5e;
export const OP_15 = 0x5f;
export const OP_16 = 0x60;

export const OP_IF = 0x63;
export const OP_NOTIF = 0x64;
export const OP_BEGIN = 0x65;
export const OP_UNTIL = 0x66;
export const OP_ELSE = 0x67;
export const OP_ENDIF = 0x68;
export const OP_VERIFY = 0x69;

export const OP_TOALTSTACK = 0x6b;
export const OP_FROMALTSTACK = 0x6c;
export const OP_2DROP = 0x6d;
export const OP_2DUP = 0x6e;
export const OP_3DUP = 0x6f;
export const OP_2OVER = 0x70;
export const OP_2ROT = 0x71;
export const OP_2SWAP = 0x72;
export const OP_IFDUP = 0x73;
export const OP_DROP = 0x75;
export const OP_DUP = 0x76;
export const OP_NIP = 0x77;
export const OP_OVER = 0x78;
export const OP_PICK = 0x79;
export const OP_ROLL = 0x7a;
export const OP_ROT = 0x7b;
export const OP_SWAP = 0x7c;
export const OP_TUCK = 0x7d;

export const OP_CAT = 0x7e;
export const OP_SPLIT = 0x7f;
export const OP_NUM2BIN = 0x80;
export const OP_BIN2NUM = 0x81;
export const OP_SIZE = 0x82;

export const OP_INVERT = 0x83;
export const OP_AND = 0x84;
export const OP_OR = 0x85;
export const OP_XOR = 0x86;
export const OP_EQUAL = 0x87;
export const OP_EQUALVERIFY = 0x88;

export const OP_DEFINE = 0x89;
export const OP_INVOKE = 0x8a;

export const OP_1ADD = 0x8b;
export const OP_1SUB = 0x8c;
export const OP_LSHIFTNUM = 0x8d;
export const OP_RSHIFTNUM = 0x8e;
export const OP_NEGATE = 0x8f;
export const OP_NOT = 0x91;
export const OP_0NOTEQUAL = 0x92;
export const OP_ADD = 0x93;
export const OP_SUB = 0x94;
export const OP_RSHIFTBIN = 0x99;
export const OP_NUMEQUAL = 0x9c;
export const OP_NUMEQUALVERIFY = 0x9d;
export const OP_NUMNOTEQUAL = 0x9e;
export const OP_LESSTHAN = 0x9f;
export const OP_GREATERTHAN = 0xa0;
export const OP_WITHIN = 0xa5;

export const OP_SHA256 = 0xa8;
export const OP_HASH256 = 0xaa;
export const OP_CHECKSIGVERIFY = 0xad;
export const OP_CHECKDATASIGVERIFY = 0xbb;
export const OP_REVERSEBYTES = 0xbc;

// Native Introspection (P2SH32 self-pinning preamble)
export const OP_INPUTINDEX = 0xc0;
export const OP_ACTIVEBYTECODE = 0xc1;
export const OP_UTXOBYTECODE = 0xc7;

const OP_NAMES: Record<number, string> = {
  [OP_0]: "OP_0",
  [OP_1NEGATE]: "OP_1NEGATE",
  [OP_1]: "OP_1",
  [OP_2]: "OP_2",
  [OP_3]: "OP_3",
  [OP_4]: "OP_4",
  [OP_5]: "OP_5",
  [OP_6]: "OP_6",
  [OP_7]: "OP_7",
  [OP_8]: "OP_8",
  [OP_9]: "OP_9",
  [OP_10]: "OP_10",
  [OP_11]: "OP_11",
  [OP_12]: "OP_12",
  [OP_13]: "OP_13",
  [OP_14]: "OP_14",
  [OP_15]: "OP_15",
  [OP_16]: "OP_16",
  [OP_IF]: "OP_IF",
  [OP_NOTIF]: "OP_NOTIF",
  [OP_BEGIN]: "OP_BEGIN",
  [OP_UNTIL]: "OP_UNTIL",
  [OP_ELSE]: "OP_ELSE",
  [OP_ENDIF]: "OP_ENDIF",
  [OP_VERIFY]: "OP_VERIFY",
  [OP_TOALTSTACK]: "OP_TOALTSTACK",
  [OP_FROMALTSTACK]: "OP_FROMALTSTACK",
  [OP_2DROP]: "OP_2DROP",
  [OP_2DUP]: "OP_2DUP",
  [OP_3DUP]: "OP_3DUP",
  [OP_2OVER]: "OP_2OVER",
  [OP_2ROT]: "OP_2ROT",
  [OP_2SWAP]: "OP_2SWAP",
  [OP_IFDUP]: "OP_IFDUP",
  [OP_DROP]: "OP_DROP",
  [OP_DUP]: "OP_DUP",
  [OP_NIP]: "OP_NIP",
  [OP_OVER]: "OP_OVER",
  [OP_PICK]: "OP_PICK",
  [OP_ROLL]: "OP_ROLL",
  [OP_ROT]: "OP_ROT",
  [OP_SWAP]: "OP_SWAP",
  [OP_TUCK]: "OP_TUCK",
  [OP_CAT]: "OP_CAT",
  [OP_SPLIT]: "OP_SPLIT",
  [OP_NUM2BIN]: "OP_NUM2BIN",
  [OP_BIN2NUM]: "OP_BIN2NUM",
  [OP_SIZE]: "OP_SIZE",
  [OP_INVERT]: "OP_INVERT",
  [OP_AND]: "OP_AND",
  [OP_OR]: "OP_OR",
  [OP_XOR]: "OP_XOR",
  [OP_EQUAL]: "OP_EQUAL",
  [OP_EQUALVERIFY]: "OP_EQUALVERIFY",
  [OP_DEFINE]: "OP_DEFINE",
  [OP_INVOKE]: "OP_INVOKE",
  [OP_1ADD]: "OP_1ADD",
  [OP_1SUB]: "OP_1SUB",
  [OP_LSHIFTNUM]: "OP_LSHIFTNUM",
  [OP_RSHIFTNUM]: "OP_RSHIFTNUM",
  [OP_NEGATE]: "OP_NEGATE",
  [OP_NOT]: "OP_NOT",
  [OP_0NOTEQUAL]: "OP_0NOTEQUAL",
  [OP_ADD]: "OP_ADD",
  [OP_SUB]: "OP_SUB",
  [OP_RSHIFTBIN]: "OP_RSHIFTBIN",
  [OP_NUMEQUAL]: "OP_NUMEQUAL",
  [OP_NUMEQUALVERIFY]: "OP_NUMEQUALVERIFY",
  [OP_NUMNOTEQUAL]: "OP_NUMNOTEQUAL",
  [OP_LESSTHAN]: "OP_LESSTHAN",
  [OP_GREATERTHAN]: "OP_GREATERTHAN",
  [OP_WITHIN]: "OP_WITHIN",
  [OP_SHA256]: "OP_SHA256",
  [OP_HASH256]: "OP_HASH256",
  [OP_CHECKSIGVERIFY]: "OP_CHECKSIGVERIFY",
  [OP_CHECKDATASIGVERIFY]: "OP_CHECKDATASIGVERIFY",
  [OP_REVERSEBYTES]: "OP_REVERSEBYTES",
  [OP_INPUTINDEX]: "OP_INPUTINDEX",
  [OP_ACTIVEBYTECODE]: "OP_ACTIVEBYTECODE",
  [OP_UTXOBYTECODE]: "OP_UTXOBYTECODE",
};

export function encodeScriptNum(n: number | bigint): Uint8Array {
  let v = typeof n === "bigint" ? n : BigInt(n);
  if (v === 0n) return new Uint8Array(0);
  const neg = v < 0n;
  let absn = neg ? -v : v;
  const out: number[] = [];
  while (absn > 0n) {
    out.push(Number(absn & 0xffn));
    absn >>= 8n;
  }
  if ((out[out.length - 1] & 0x80) !== 0) {
    out.push(neg ? 0x80 : 0x00);
  } else if (neg) {
    out[out.length - 1] |= 0x80;
  }
  return Uint8Array.from(out);
}

export function encodeMinimalPush(data: Uint8Array): Uint8Array {
  const l = data.length;
  if (l === 0) return Uint8Array.of(OP_0);
  if (l === 1 && data[0] >= 1 && data[0] <= 16) return Uint8Array.of(OP_1 - 1 + data[0]);
  if (l === 1 && data[0] === 0x81) return Uint8Array.of(OP_1NEGATE);
  if (l < OP_PUSHDATA1) return concatBytes(Uint8Array.of(l), data);
  if (l <= 0xff) return concatBytes(Uint8Array.of(OP_PUSHDATA1, l), data);
  return concatBytes(Uint8Array.of(OP_PUSHDATA2, l & 0xff, (l >> 8) & 0xff), data);
}

export class ScriptBuilder {
  private readonly chunks: Uint8Array[] = [];
  private readonly asmLines: string[] = [];

  op(...ops: number[]): this {
    this.chunks.push(Uint8Array.from(ops));
    for (const o of ops) {
      this.asmLines.push(OP_NAMES[o] ?? `0x${o.toString(16).padStart(2, "0")}`);
    }
    return this;
  }

  num(n: number | bigint): this {
    if (n === 0 || n === 0n) return this.op(OP_0);
    if (typeof n === "number" && n >= 1 && n <= 16) return this.op(OP_1 - 1 + n);
    if (typeof n === "bigint" && n >= 1n && n <= 16n) return this.op(OP_1 - 1 + Number(n));
    if (n === -1 || n === -1n) return this.op(OP_1NEGATE);
    const raw = encodeScriptNum(n);
    this.chunks.push(encodeMinimalPush(raw));
    this.asmLines.push(n.toString());
    return this;
  }

  data(b: Uint8Array, label?: string): this {
    this.chunks.push(encodeMinimalPush(b));
    if (label) {
      this.asmLines.push(`<${label}:${b.length}B>`);
    } else if (b.length <= 16) {
      this.asmLines.push(`0x${bytesToHex(b)}`);
    } else {
      this.asmLines.push(`<${b.length}B:0x${bytesToHex(b.subarray(0, 6))}..>`);
    }
    return this;
  }

  comment(text: string): this {
    this.asmLines.push(`# ${text}`);
    return this;
  }

  raw(other: ScriptBuilder): this {
    this.chunks.push(other.toBytes());
    this.asmLines.push(...other.asmLines);
    return this;
  }

  defineFn(fnId: Uint8Array, body: ScriptBuilder, name: string): this {
    const bodyBytes = body.toBytes();
    this.data(bodyBytes, `FN_${name}`);
    this.data(fnId, `ID_${name}`);
    this.op(OP_DEFINE);
    return this;
  }

  invoke(fnId: Uint8Array, name?: string): this {
    this.data(fnId);
    this.op(OP_INVOKE);
    if (name) {
      this.asmLines[this.asmLines.length - 1] = `OP_INVOKE(${name})`;
    }
    return this;
  }

  toBytes(): Uint8Array {
    return concatBytes(...this.chunks);
  }

  toAsm(): string {
    return this.asmLines.join("\n");
  }
}

// 'SLH'-namespaced Function IDs: 0x534c4800..0x534c480f (WOTS+ chains), 0x534c4810 (Merkle), 0x534c4811 (WOTS)
const SLH_FN_PREFIX = Uint8Array.of(0x53, 0x4c, 0x48);
const FN_MERKLE = Uint8Array.of(0x53, 0x4c, 0x48, 0x10);
const FN_WOTS = Uint8Array.of(0x53, 0x4c, 0x48, 0x11);

const ZEROS_3 = new Uint8Array(3);
const ZEROS_512 = new Uint8Array(512);
const ZEROS_1024 = new Uint8Array(1024);

// Shared 7-byte suffix for dynamically generated WOTS+ chain functions:
// OP_CAT OP_SWAP OP_CAT OP_SHA256 <16> OP_SPLIT OP_DROP
const WOTS_STEP_SUFFIX = new ScriptBuilder()
  .op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256)
  .num(16)
  .op(OP_SPLIT, OP_DROP)
  .toBytes();

function buildFnMerkle(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.num(3).op(OP_ROLL);
  s.op(OP_SWAP);
  s.num(3).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(1);

  s.op(OP_BEGIN);
  s.op(OP_SWAP).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL);
  s.op(OP_DUP, OP_1, OP_RSHIFTNUM, OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_SWAP, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL, OP_ROT, OP_ROT);
  s.op(OP_IF, OP_SWAP, OP_ENDIF, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(4).op(OP_PICK);
  s.num(3).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_ROT, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  s.op(OP_FROMALTSTACK);
  s.num(3).op(OP_ROLL, OP_1ADD);
  s.op(OP_DUP).num(5).op(OP_PICK, OP_GREATERTHAN);
  s.op(OP_UNTIL);

  s.op(OP_2DROP);
  s.op(OP_NIP, OP_NIP, OP_NIP);
  return s;
}

function buildFnWots(): ScriptBuilder {
  const s = new ScriptBuilder();
  // 1. Compute WOTS+ checksum backward: csum = 480 - sum(32 nibbles of msg_16B)
  s.op(OP_DUP).num(-480).op(OP_TOALTSTACK).num(16);
  s.op(OP_BEGIN);
  s.op(OP_1SUB, OP_TUCK, OP_SPLIT, OP_DUP);
  s.num(4).op(OP_RSHIFTBIN, OP_BIN2NUM);
  s.op(OP_SWAP).data(Uint8Array.of(0x0f)).op(OP_AND, OP_BIN2NUM);
  s.op(OP_ADD, OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK);
  s.op(OP_SWAP, OP_IFDUP, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_FROMALTSTACK, OP_NEGATE);

  // 2. Pack msg (16B) || (csum << 4) (2B BE) into a 144-bit BigInt
  s.op(OP_4, OP_LSHIFTNUM, OP_2, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  // 3. Stash WOTS_PK (type = 1) prefix on altstack, prepare WOTS_HASH (type = 0, + 0x000000) prefix
  s.num(3).op(OP_PICK).data(Uint8Array.of(0x01)).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT).num(0).num(8).op(OP_NUM2BIN, OP_CAT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.data(ZEROS_3).op(OP_CAT);

  // 4. Loop over all 35 chains (32 msg + 3 checksum), extracting 4-bit nibbles
  s.data(new Uint8Array(0)).op(OP_2SWAP).num(0).num(140);
  s.op(OP_BEGIN);
  s.num(2).op(OP_PICK, OP_OVER, OP_RSHIFTNUM);
  s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_ROT);
  s.num(4).op(OP_ROLL).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(6).op(OP_PICK);
  s.num(5).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.data(ZEROS_3).op(OP_CAT);
  s.op(OP_SWAP, OP_ROT);
  s.data(SLH_FN_PREFIX).op(OP_SWAP, OP_1, OP_NUM2BIN, OP_CAT);
  s.op(OP_INVOKE);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(3).op(OP_ROLL);
  s.num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL, OP_4, OP_SUB);
  s.op(OP_OVER).num(35).op(OP_NUMEQUAL);
  s.op(OP_UNTIL);

  // 5. Compress all 35 endpoints under WOTS_PK -> 16-byte wots_pk
  s.op(OP_2DROP, OP_2DROP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  return s;
}

/**
 * CHIP-2026-06 Hybrid Schnorr + CDS Prefix.
 * Entry stack: [compound_sig, mid, compound_pk, init]
 * Exit stack:  [slhdsa_sig, M, slhdsa_pk, init] (or ['', mid, compound_pk, init] if empty sig)
 */
export function buildHybridPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== CHIP-2026-06 Hybrid Schnorr + CDS Prefix ===");
  s.op(OP_TOALTSTACK);
  s.op(OP_ROT, OP_SIZE, OP_IF);

  // Parse compound_sig: 0x40 || secp_sig (64B) || slhdsa_sig (7,856B) || ht (1B)
  s.num(1).op(OP_SPLIT);
  s.op(OP_SWAP).data(Uint8Array.of(0x40)).op(OP_EQUALVERIFY);
  s.num(64).op(OP_SPLIT);
  s.op(OP_SIZE).num(7857).op(OP_NUMEQUALVERIFY);
  s.num(7856).op(OP_SPLIT);
  s.op(OP_SWAP, OP_TOALTSTACK);

  // Parse 66B compound_pk: secp_pk (33B) || 0x08 || slhdsa_pk (32B)
  s.num(2).op(OP_ROLL);
  s.op(OP_SIZE).num(66).op(OP_NUMEQUALVERIFY);
  s.num(33).op(OP_SPLIT);
  s.num(1).op(OP_SPLIT);
  s.op(OP_SWAP).data(Uint8Array.of(0x08)).op(OP_EQUALVERIFY);
  s.op(OP_TOALTSTACK);

  // Verify secp_sig || ht against TX sighash via OP_CHECKSIGVERIFY
  s.num(2).op(OP_PICK).num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_OVER, OP_CHECKSIGVERIFY);

  // Enforce canonical 32B mid and verify the SAME 64B Schnorr sig via OP_CHECKDATASIGVERIFY
  s.num(2).op(OP_PICK, OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
  s.op(OP_SWAP, OP_CHECKDATASIGVERIFY);

  // Compute M = SHA256(mid) = HASH256(preimage) -> [M, slhdsa_pk, slhdsa_sig]
  s.op(OP_SHA256, OP_FROMALTSTACK, OP_FROMALTSTACK);

  s.op(OP_ENDIF);
  s.op(OP_ROT, OP_ROT, OP_FROMALTSTACK);
  return s;
}

/**
 * FIPS 205 Pure SLH-DSA-SHA2-128s CheckDataSig Body.
 * Entry stack: [slhdsa_sig (7,856B or ''), msg (<= 9,950B), slhdsa_pk (32B), init (bool)]
 * Exit stack:  [valid (bool)] (strict NULLFAIL: empty sig -> 0, valid -> 1, invalid non-empty -> abort)
 */
export function buildSlhDsaCdsBody(): ScriptBuilder {
  const s = new ScriptBuilder();

  // 1. Optional One-Time Table & Helper Registration (Fns 'SLH' || 0x00..0x11)
  s.comment("=== 1. Optional One-Time Table & Helper Registration (Fns 'SLH' || 0x00..0x11) ===");
  s.op(OP_IF);
  s.data(Uint8Array.of(OP_NIP)).data(Uint8Array.of(0x53, 0x4c, 0x48, 0x0f)).op(OP_DEFINE);
  s.data(WOTS_STEP_SUFFIX, "WOTS_STEP_SUFFIX");
  s.data(Uint8Array.of(OP_SWAP, OP_14)).op(OP_OVER, OP_CAT);
  s.op(OP_DUP).data(Uint8Array.of(0x53, 0x4c, 0x48, 0x0e)).op(OP_DEFINE);
  s.num(13).op(OP_BEGIN);
  s.data(Uint8Array.of(OP_OVER));
  s.op(OP_OVER).num(80).op(OP_ADD, OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT);
  s.op(OP_ROT, OP_CAT);
  s.op(OP_TUCK, OP_OVER);
  s.data(SLH_FN_PREFIX).op(OP_SWAP, OP_CAT, OP_DEFINE);
  s.op(OP_1SUB, OP_IFDUP, OP_NOT, OP_UNTIL);
  s.op(OP_SWAP);
  s.data(Uint8Array.of(OP_OVER, 0x01, 0x00));
  s.op(OP_SWAP, OP_CAT, OP_SWAP, OP_CAT);
  s.data(Uint8Array.of(0x53, 0x4c, 0x48, 0x00)).op(OP_DEFINE);

  s.defineFn(FN_MERKLE, buildFnMerkle(), "MERKLE");
  s.defineFn(FN_WOTS, buildFnWots(), "WOTS");
  s.op(OP_ENDIF);

  // 2. Strict NULLFAIL Empty-Signature Check & SLH-DSA Verification
  s.comment("=== 2. Strict NULLFAIL Empty-Signature Check & SLH-DSA Verification ===");
  s.op(OP_ROT, OP_SIZE, OP_DUP, OP_IF);
  s.num(7856).op(OP_NUMEQUALVERIFY);
  s.op(OP_SWAP, OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);

  s.num(16).op(OP_SPLIT);
  s.op(OP_DUP, OP_TOALTSTACK);

  s.num(2).op(OP_ROLL);
  s.num(16).op(OP_SPLIT).num(2912).op(OP_SPLIT);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK);

  s.comment("H_msg");
  s.num(2).op(OP_PICK, OP_CAT);
  s.op(OP_DUP, OP_ROT, OP_CAT);
  s.data(Uint8Array.of(0x00, 0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.op(OP_SHA256);
  s.op(OP_CAT).num(0).num(4).op(OP_NUM2BIN, OP_CAT, OP_SHA256);
  s.num(30).op(OP_SPLIT, OP_DROP);

  s.op(OP_SWAP).num(0).num(48).op(OP_NUM2BIN, OP_CAT, OP_SWAP);

  s.comment("split_digest");
  s.num(21).op(OP_SPLIT).num(7).op(OP_SPLIT);
  s.data(Uint8Array.of(0x01, 0xff))
    .op(OP_AND, OP_REVERSEBYTES)
    .data(Uint8Array.of(0x00))
    .op(OP_CAT, OP_BIN2NUM);
  s.op(OP_SWAP)
    .data(Uint8Array.of(0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))
    .op(OP_AND, OP_REVERSEBYTES)
    .data(Uint8Array.of(0x00))
    .op(OP_CAT, OP_BIN2NUM);
  s.op(OP_ROT, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  // 3. FORS Verification (k = 14 trees, height a = 12)
  s.comment("FORS pkFromSig (k=14, a=12)");
  s.num(3).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.op(OP_2DUP)
    .data(Uint8Array.of(0x04))
    .op(OP_SWAP, OP_CAT, OP_CAT)
    .num(0)
    .num(8)
    .op(OP_NUM2BIN, OP_CAT);
  s.op(OP_ROT).data(Uint8Array.of(0x03)).op(OP_CAT, OP_ROT, OP_CAT).data(ZEROS_3).op(OP_CAT);
  s.op(OP_FROMALTSTACK, OP_ROT, OP_TOALTSTACK);

  s.data(new Uint8Array(0)).op(OP_SWAP);
  s.num(0);
  s.num(4).op(OP_ROLL).num(156);

  s.op(OP_BEGIN);
  s.op(OP_2DUP, OP_RSHIFTNUM);
  s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_ROT);
  s.num(3).op(OP_PICK).num(12).op(OP_LSHIFTNUM, OP_ADD);

  s.num(4).op(OP_ROLL).num(208).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(16).op(OP_SPLIT);

  s.num(7).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);

  s.num(7).op(OP_PICK);
  s.num(2).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(12);
  s.invoke(FN_MERKLE, "MERKLE");

  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL);
  s.num(4).op(OP_ROLL).num(12).op(OP_SUB);
  s.num(2).op(OP_PICK).num(14).op(OP_NUMEQUAL);
  s.op(OP_UNTIL);

  s.op(OP_2DROP, OP_2DROP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);

  // 4. XMSS Hypertree Verification (d = 7 layers, subtree height h' = 9)
  s.comment("Hypertree verify (d=7, hp=9)");
  s.num(0);
  s.op(OP_BEGIN);
  s.op(OP_FROMALTSTACK).num(704).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(560).op(OP_SPLIT, OP_TOALTSTACK);

  s.num(5).op(OP_PICK);
  s.num(2).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.num(4).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_DUP, OP_TOALTSTACK);
  s.num(5).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.num(2).op(OP_ROLL);
  s.num(4).op(OP_ROLL);
  s.invoke(FN_WOTS, "WOTS");

  s.op(OP_FROMALTSTACK).num(2).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(5).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(9);
  s.invoke(FN_MERKLE, "MERKLE");

  s.op(OP_SWAP, OP_1ADD);
  s.num(2).op(OP_ROLL);
  s.op(OP_DUP, OP_9, OP_RSHIFTNUM);
  s.op(OP_TUCK, OP_9, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_SWAP);
  s.op(OP_2SWAP);
  s.op(OP_DUP, OP_7, OP_NUMEQUAL);
  s.op(OP_UNTIL);

  // 5. Final Cleanup & Strict Root Verification
  s.op(OP_DROP, OP_NIP, OP_NIP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_DROP);
  s.op(OP_FROMALTSTACK);
  s.op(OP_EQUALVERIFY).num(1);
  s.op(OP_ELSE);
  s.op(OP_2DROP, OP_2DROP).num(0);
  s.op(OP_ENDIF);
  return s;
}

/**
 * Standalone pure-BCH-Script SLH-DSA-SHA2-128s CHECKDATASIG.
 * Entry stack: [sig (7,856B), pk (32B), msg (32B)] -> [bool]
 */
export function buildSlhDsaCheckDataSigScript(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.data(ZEROS_512, "VM_BUDGET_PAD").op(OP_DROP);
  s.op(OP_SWAP).num(1); // [sig, msg, pk, init=1]
  s.raw(buildSlhDsaCdsBody());
  return s;
}

/**
 * Static, auditable hybrid verifier body (`hybrid_prefix || slhdsa_cds_body`).
 * Entry stack: [compound_sig, mid (32B = SHA256(preimage)), compound_pk (66B), init (bool)]
 */
export function buildHybridVerifierBody(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.raw(buildHybridPrefix());
  s.raw(buildSlhDsaCdsBody());
  return s;
}

/**
 * Compile the CHIP-2026-06 Hybrid Schnorr-secp256k1 + SLH-DSA-SHA2-128s P2SH32 redeemScript:
 *   P2SH32 self-pinning preamble (12B) + 1,024B input filler check (6B)
 *   + compound_pk (67B) + init flag <1> (1B) + static verifier_body.
 * Entry stack: [compound_sig (7922B), mid (32B = SHA256(preimage)), filler (1024 zero bytes)]
 * Matches `buildVaultBitauthTemplate()` byte-for-byte.
 */
export function buildVaultRedeemScript(
  compoundPubkey66: Uint8Array,
  _version: VaultScriptVersion = "v3-hybrid-cashtokens"
): ScriptBuilder {
  parseHybridCompoundPubkey(compoundPubkey66);

  const s = new ScriptBuilder();
  // [0] P2SH32 self-pinning preamble (12B) for DSProof support
  s.comment("=== [0] P2SH32 Self-Pinning Preamble ===");
  s.data(Uint8Array.of(0xaa, 0x20))
    .op(OP_ACTIVEBYTECODE, OP_HASH256)
    .data(Uint8Array.of(0x87))
    .op(OP_CAT, OP_CAT, OP_INPUTINDEX, OP_UTXOBYTECODE, OP_EQUALVERIFY);

  // [1] Non-malleable VM budget padding check (6B): verifies 1,024 zero-byte filler pushed by input_0
  s.num(0).num(1024).op(OP_NUM2BIN, OP_EQUALVERIFY);

  // [2] Per-UTXO compound public key (66B) and table init flag (<1>)
  s.data(compoundPubkey66, "HYBRID_PK66");
  s.num(1);

  // [3] Static, auditable verifier body (hybrid_prefix || slhdsa_cds_body)
  s.raw(buildHybridVerifierBody());
  return s;
}

export interface CompiledVaultContract {
  version: VaultScriptVersion;
  compoundPubkey66: Uint8Array;
  compoundPubkey66Hex: string;
  secp256k1Pubkey33: Uint8Array;
  secp256k1Pubkey33Hex: string;
  slhdsaPubkey32: Uint8Array;
  slhdsaPubkey32Hex: string;
  redeemScript: Uint8Array;
  redeemScriptHex: string;
  redeemScriptAsm: string;
  redeemHash32: Uint8Array;
  redeemHash32Hex: string;
  lockingScript: Uint8Array;
  lockingScriptHex: string;
  cashAddr: string;
  tokenCashAddr: string;
  electrumScripthash: string;
  sighashType: number;
  expectedScriptSigBytes: number;
}

export function compileVaultContract(
  compoundPubkey66: Uint8Array,
  prefix: CashAddrPrefix = "bitcoincash",
  version: VaultScriptVersion = "v3-hybrid-cashtokens"
): CompiledVaultContract {
  const { secp256k1Pubkey33, slhdsaPubkey32 } = parseHybridCompoundPubkey(compoundPubkey66);
  const builder = buildVaultRedeemScript(compoundPubkey66, version);
  const redeemScript = builder.toBytes();
  const redeemHash32 = hash256(redeemScript);
  const lockingScript = buildP2sh32LockingScript(redeemHash32);
  const cashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, false);
  const tokenCashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, true);
  const electrumScripthash = lockingScriptToElectrumScripthash(lockingScript);
  // scriptSig = <7922B compoundSig> <32B mid> <1024B filler> <redeemScript>
  const expectedScriptSigBytes =
    3 +
    HYBRID_COMPOUND_SIG_SIZE +
    (1 + 32) +
    (3 + ZEROS_1024.length) +
    encodeMinimalPush(redeemScript).length;
  return {
    version,
    compoundPubkey66: compoundPubkey66.slice(),
    compoundPubkey66Hex: bytesToHex(compoundPubkey66),
    secp256k1Pubkey33,
    secp256k1Pubkey33Hex: bytesToHex(secp256k1Pubkey33),
    slhdsaPubkey32,
    slhdsaPubkey32Hex: bytesToHex(slhdsaPubkey32),
    redeemScript,
    redeemScriptHex: bytesToHex(redeemScript),
    redeemScriptAsm: builder.toAsm(),
    redeemHash32,
    redeemHash32Hex: bytesToHex(redeemHash32),
    lockingScript,
    lockingScriptHex: bytesToHex(lockingScript),
    cashAddr,
    tokenCashAddr,
    electrumScripthash,
    sighashType: 0x61,
    expectedScriptSigBytes,
  };
}

/**
 * Build minimal push-only P2SH32 scriptSig for CS+CDS hybrid spends:
 *   <7,922B compound sig> <32B mid = SHA256(preimage)> <1,024B filler> <redeemScript>
 */
export function buildVaultScriptSig(
  compoundSig7922: Uint8Array,
  sighashMid32: Uint8Array,
  redeemScript: Uint8Array
): Uint8Array {
  if (compoundSig7922.length !== HYBRID_COMPOUND_SIG_SIZE) {
    throw new Error(
      `Expected ${HYBRID_COMPOUND_SIG_SIZE}-byte Schnorr+SLH-DSA compound signature, got ${compoundSig7922.length}`
    );
  }
  if (compoundSig7922[0] !== SCHNORR_SIG_SIZE) {
    throw new Error("Invalid Schnorr-only CHIP-2026-06 compound signature framing (expected 0x40)");
  }
  if (sighashMid32.length !== 32) {
    throw new Error(`Expected 32-byte mid-hash, got ${sighashMid32.length}`);
  }
  return concatBytes(
    encodeMinimalPush(compoundSig7922),
    encodeMinimalPush(sighashMid32),
    encodeMinimalPush(ZEROS_1024),
    encodeMinimalPush(redeemScript)
  );
}

/**
 * Pure Bitcoin Cash Script (May 2026 Upgrade 12 VM) compiler for:
 *   - FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+) signature verification
 *   - v2-cashtokens: Full CashTokens + BIP-143 SIGHASH_ALL|SIGHASH_UTXOS|SIGHASH_FORKID (0x61)
 *     P2SH32 redeemScript (1,412 B; 9,274 B scriptSig; zero secp256k1!)
 *   - v1-bch: Non-token BIP-143 SIGHASH_ALL|SIGHASH_FORKID (0x41)
 *     P2SH32 redeemScript (1,243 B; 9,105 B scriptSig; zero secp256k1!)
 *   - Standalone SLH-DSA-SHA2-128s CHECKDATASIG verifier (1,052 B)
 *
 * Byte-for-byte identical to the scripts proven on BCH Mainnet blocks #980,254+:
 *   - v1 BCH spend:        a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5
 *   - v2 CashTokens spend: 6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86
 */

import { bytesToHex, concatBytes } from "../crypto/bytes";
import {
  type CashAddrPrefix,
  buildP2sh32LockingScript,
  encodeCashAddr,
  hash256,
  lockingScriptToElectrumScripthash,
} from "../bch/cashaddr";

export type VaultScriptVersion = "v2-cashtokens" | "v1-bch";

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
export const OP_NOT = 0x91;
export const OP_0NOTEQUAL = 0x92;
export const OP_ADD = 0x93;
export const OP_SUB = 0x94;
export const OP_NUMEQUAL = 0x9c;
export const OP_NUMEQUALVERIFY = 0x9d;
export const OP_NUMNOTEQUAL = 0x9e;
export const OP_LESSTHAN = 0x9f;
export const OP_GREATERTHAN = 0xa0;

export const OP_SHA256 = 0xa8;
export const OP_HASH256 = 0xaa;
export const OP_REVERSEBYTES = 0xbc;

// Native Introspection
export const OP_INPUTINDEX = 0xc0;
export const OP_ACTIVEBYTECODE = 0xc1;
export const OP_TXVERSION = 0xc2;
export const OP_TXINPUTCOUNT = 0xc3;
export const OP_TXOUTPUTCOUNT = 0xc4;
export const OP_TXLOCKTIME = 0xc5;
export const OP_UTXOVALUE = 0xc6;
export const OP_UTXOBYTECODE = 0xc7;
export const OP_OUTPOINTTXHASH = 0xc8;
export const OP_OUTPOINTINDEX = 0xc9;
export const OP_INPUTSEQUENCENUMBER = 0xcb;
export const OP_OUTPUTVALUE = 0xcc;
export const OP_OUTPUTBYTECODE = 0xcd;
export const OP_UTXOTOKENCATEGORY = 0xce;
export const OP_UTXOTOKENCOMMITMENT = 0xcf;
export const OP_UTXOTOKENAMOUNT = 0xd0;
export const OP_OUTPUTTOKENCATEGORY = 0xd1;
export const OP_OUTPUTTOKENCOMMITMENT = 0xd2;
export const OP_OUTPUTTOKENAMOUNT = 0xd3;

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
  [OP_NOT]: "OP_NOT",
  [OP_0NOTEQUAL]: "OP_0NOTEQUAL",
  [OP_ADD]: "OP_ADD",
  [OP_SUB]: "OP_SUB",
  [OP_NUMEQUAL]: "OP_NUMEQUAL",
  [OP_NUMEQUALVERIFY]: "OP_NUMEQUALVERIFY",
  [OP_NUMNOTEQUAL]: "OP_NUMNOTEQUAL",
  [OP_LESSTHAN]: "OP_LESSTHAN",
  [OP_GREATERTHAN]: "OP_GREATERTHAN",
  [OP_SHA256]: "OP_SHA256",
  [OP_HASH256]: "OP_HASH256",
  [OP_REVERSEBYTES]: "OP_REVERSEBYTES",
  [OP_INPUTINDEX]: "OP_INPUTINDEX",
  [OP_ACTIVEBYTECODE]: "OP_ACTIVEBYTECODE",
  [OP_TXVERSION]: "OP_TXVERSION",
  [OP_TXINPUTCOUNT]: "OP_TXINPUTCOUNT",
  [OP_TXOUTPUTCOUNT]: "OP_TXOUTPUTCOUNT",
  [OP_TXLOCKTIME]: "OP_TXLOCKTIME",
  [OP_UTXOVALUE]: "OP_UTXOVALUE",
  [OP_UTXOBYTECODE]: "OP_UTXOBYTECODE",
  [OP_OUTPOINTTXHASH]: "OP_OUTPOINTTXHASH",
  [OP_OUTPOINTINDEX]: "OP_OUTPOINTINDEX",
  [OP_INPUTSEQUENCENUMBER]: "OP_INPUTSEQUENCENUMBER",
  [OP_OUTPUTVALUE]: "OP_OUTPUTVALUE",
  [OP_OUTPUTBYTECODE]: "OP_OUTPUTBYTECODE",
  [OP_UTXOTOKENCATEGORY]: "OP_UTXOTOKENCATEGORY",
  [OP_UTXOTOKENCOMMITMENT]: "OP_UTXOTOKENCOMMITMENT",
  [OP_UTXOTOKENAMOUNT]: "OP_UTXOTOKENAMOUNT",
  [OP_OUTPUTTOKENCATEGORY]: "OP_OUTPUTTOKENCATEGORY",
  [OP_OUTPUTTOKENCOMMITMENT]: "OP_OUTPUTTOKENCOMMITMENT",
  [OP_OUTPUTTOKENAMOUNT]: "OP_OUTPUTTOKENAMOUNT",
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

// Function IDs: 0..15 reserved for unrolled WOTS+ jump table C_0..C_15
const FN_MERKLE = Uint8Array.of(0x10);
const FN_WOTS = Uint8Array.of(0x11);
const FN_U32LE = Uint8Array.of(0x12);
const FN_CSIZE = Uint8Array.of(0x13);
const FN_TOKPREFIX = Uint8Array.of(0x14);
const FN_SER_TXOUT = Uint8Array.of(0x15);

const ZEROS_3 = new Uint8Array(3);
const ZEROS_4 = new Uint8Array(4);
const ZEROS_8 = new Uint8Array(8);
const ZEROS_48 = new Uint8Array(48);

function emitWotsChainStep(s: ScriptBuilder, j: number): void {
  s.op(OP_OVER);
  s.data(Uint8Array.of(j));
  s.op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
}

function defineWotsChainTable(s: ScriptBuilder): void {
  // C_15: no-op
  s.defineFn(encodeScriptNum(15), new ScriptBuilder(), "C_15");
  // C_14..C_10
  for (let k = 14; k >= 10; k--) {
    const b = new ScriptBuilder();
    for (let j = k; j < 15; j++) emitWotsChainStep(b, j);
    s.defineFn(encodeScriptNum(k), b, `C_${k}`);
  }
  // C_9..C_5 -> jump to C_10
  for (let k = 9; k >= 5; k--) {
    const b = new ScriptBuilder();
    for (let j = k; j < 10; j++) emitWotsChainStep(b, j);
    b.invoke(encodeScriptNum(10), "C_10");
    s.defineFn(encodeScriptNum(k), b, `C_${k}`);
  }
  // C_4..C_0 -> jump to C_5
  for (let k = 4; k >= 0; k--) {
    const b = new ScriptBuilder();
    for (let j = k; j < 5; j++) emitWotsChainStep(b, j);
    b.invoke(encodeScriptNum(5), "C_5");
    s.defineFn(encodeScriptNum(k), b, `C_${k}`);
  }
}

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
  s.num(4).op(OP_PICK).data(ZEROS_3).op(OP_CAT);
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
  s.op(OP_DUP).num(480).num(16);
  s.op(OP_BEGIN);
  s.op(OP_ROT).num(1).op(OP_SPLIT);
  s.op(OP_SWAP).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_DUP, OP_4, OP_RSHIFTNUM);
  s.op(OP_TUCK, OP_4, OP_LSHIFTNUM, OP_SUB, OP_ADD);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_1SUB);
  s.op(OP_DUP, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_NIP);

  s.op(OP_4, OP_LSHIFTNUM, OP_2, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  s.num(3).op(OP_PICK).data(Uint8Array.of(0x01)).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT).data(ZEROS_8).op(OP_CAT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);

  s.data(new Uint8Array(0)).op(OP_2SWAP).num(0).num(140);
  s.op(OP_BEGIN);
  s.num(2).op(OP_PICK, OP_OVER, OP_RSHIFTNUM);
  s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_ROT);
  s.num(4).op(OP_ROLL).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(6).op(OP_PICK).data(ZEROS_3).op(OP_CAT);
  s.num(5).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.data(ZEROS_3).op(OP_CAT);
  s.op(OP_SWAP, OP_ROT, OP_INVOKE, OP_NIP);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(3).op(OP_ROLL);
  s.num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL, OP_4, OP_SUB);
  s.op(OP_OVER).num(35).op(OP_NUMEQUAL);
  s.op(OP_UNTIL);

  s.op(OP_2DROP, OP_2DROP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  return s;
}

function buildSlhDsaVerifyBody(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== SLH-DSA-SHA2-128s VERIFY ===");
  s.op(OP_SWAP).op(OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
  s.num(16).op(OP_SPLIT);
  s.op(OP_DUP, OP_TOALTSTACK);

  s.num(3).op(OP_ROLL).op(OP_SIZE).num(7856).op(OP_NUMEQUALVERIFY);
  s.num(16).op(OP_SPLIT).num(2912).op(OP_SPLIT);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK);

  s.comment("H_msg");
  s.num(2).op(OP_PICK, OP_CAT);
  s.op(OP_DUP, OP_ROT, OP_CAT);
  s.data(Uint8Array.of(0x00, 0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.op(OP_SHA256);
  s.op(OP_CAT).data(ZEROS_4).op(OP_CAT, OP_SHA256);
  s.num(30).op(OP_SPLIT, OP_DROP);

  s.op(OP_SWAP).data(ZEROS_48).op(OP_CAT, OP_SWAP);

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

  s.comment("FORS pkFromSig (k=14, a=12)");
  s.num(3).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.op(OP_2DUP).data(Uint8Array.of(0x04)).op(OP_SWAP, OP_CAT, OP_CAT).data(ZEROS_8).op(OP_CAT);
  s.op(OP_ROT).data(Uint8Array.of(0x03)).op(OP_CAT, OP_ROT, OP_CAT);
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

  s.num(7).op(OP_PICK).data(ZEROS_4).op(OP_CAT);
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

  s.op(OP_FROMALTSTACK).data(Uint8Array.of(0x02, 0x00, 0x00, 0x00, 0x00)).op(OP_CAT);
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

  s.op(OP_DROP);
  s.op(OP_NIP, OP_NIP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_DROP);
  s.op(OP_FROMALTSTACK);
  s.op(OP_EQUAL);
  return s;
}

function buildFnU32Le(): ScriptBuilder {
  return new ScriptBuilder().num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP);
}

function buildFnCsize16(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_DUP).num(253).op(OP_LESSTHAN, OP_IF);
  s.num(2).op(OP_NUM2BIN).num(1).op(OP_SPLIT, OP_DROP);
  s.op(OP_ELSE);
  s.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP);
  s.data(Uint8Array.of(0xfd)).op(OP_SWAP, OP_CAT);
  s.op(OP_ENDIF);
  return s;
}

function buildFnCsize64(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_DUP).num(253).op(OP_LESSTHAN, OP_IF);
  s.num(2).op(OP_NUM2BIN).num(1).op(OP_SPLIT, OP_DROP);
  s.op(OP_ELSE);
  s.op(OP_DUP).num(65536).op(OP_LESSTHAN, OP_IF);
  s.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP);
  s.data(Uint8Array.of(0xfd)).op(OP_SWAP, OP_CAT);
  s.op(OP_ELSE);
  s.op(OP_DUP).num(4294967296n).op(OP_LESSTHAN, OP_IF);
  s.num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP);
  s.data(Uint8Array.of(0xfe)).op(OP_SWAP, OP_CAT);
  s.op(OP_ELSE);
  s.num(8).op(OP_NUM2BIN);
  s.data(Uint8Array.of(0xff)).op(OP_SWAP, OP_CAT);
  s.op(OP_ENDIF);
  s.op(OP_ENDIF);
  s.op(OP_ENDIF);
  return s;
}

function buildFnTokPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.num(2).op(OP_PICK, OP_SIZE, OP_NIP, OP_NOT, OP_IF);
  s.op(OP_2DROP);
  s.op(OP_ELSE);
  s.op(OP_DUP, OP_IF);
  s.invoke(FN_CSIZE, "CSIZE").num(16);
  s.op(OP_ELSE);
  s.num(0);
  s.op(OP_ENDIF);
  s.num(2).op(OP_ROLL);
  s.op(OP_SIZE, OP_DUP, OP_IF);
  s.invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_SWAP).num(64).op(OP_ADD);
  s.op(OP_ELSE);
  s.op(OP_2DROP);
  s.op(OP_ENDIF);
  s.num(2).op(OP_ROLL).num(32).op(OP_SPLIT);
  s.op(OP_SWAP, OP_TOALTSTACK);
  s.op(OP_DUP, OP_IF);
  s.op(OP_BIN2NUM).num(32).op(OP_ADD, OP_ADD);
  s.op(OP_ELSE);
  s.op(OP_DROP);
  s.op(OP_DUP).num(16).op(OP_NUMNOTEQUAL, OP_IF);
  s.num(32).op(OP_ADD);
  s.op(OP_ENDIF);
  s.op(OP_ENDIF);
  s.num(1).op(OP_NUM2BIN);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);
  s.data(Uint8Array.of(0xef)).op(OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_ENDIF);
  return s;
}

function buildFnSerTxOut(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_CAT);
  s.op(OP_SIZE).invoke(FN_CSIZE, "CSIZE");
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_SWAP).num(8).op(OP_NUM2BIN, OP_SWAP, OP_CAT);
  return s;
}

function buildBip143SighashV1(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== BIP-143 SIGHASH_ALL|FORKID (0x41, non-token) ===");
  s.data(new Uint8Array(0)).data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPOINTTXHASH);
  s.op(OP_OVER, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_OVER, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE");
  s.num(3).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_ROT, OP_1ADD);
  s.op(OP_DUP, OP_TXINPUTCOUNT, OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_DROP);
  s.op(OP_HASH256, OP_SWAP, OP_HASH256, OP_SWAP);

  s.data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPUTTOKENCATEGORY, OP_NOT, OP_VERIFY);
  s.op(OP_DUP, OP_OUTPUTVALUE).num(8).op(OP_NUM2BIN);
  s.op(OP_OVER, OP_OUTPUTBYTECODE);
  s.op(OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT);
  s.op(OP_CAT);
  s.op(OP_ROT, OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_1ADD);
  s.op(OP_DUP, OP_TXOUTPUTCOUNT, OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_HASH256);

  s.op(OP_INPUTINDEX, OP_UTXOTOKENCATEGORY, OP_NOT, OP_VERIFY);

  s.op(OP_TXVERSION).invoke(FN_U32LE, "U32LE");
  s.num(3).op(OP_ROLL, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.op(OP_ACTIVEBYTECODE, OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT, OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_TXLOCKTIME).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.data(Uint8Array.of(0x41, 0x00, 0x00, 0x00)).op(OP_CAT);
  s.op(OP_HASH256);
  return s;
}

function buildBip143SighashCashTokens(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== BIP-143 CashTokens + SIGHASH_ALL|UTXOS|FORKID (0x61) ===");
  s.data(new Uint8Array(0)).data(new Uint8Array(0)).data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPOINTTXHASH);
  s.op(OP_OVER, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);

  s.op(OP_OVER, OP_UTXOVALUE);
  s.num(2).op(OP_PICK, OP_UTXOTOKENCATEGORY);
  s.num(3).op(OP_PICK, OP_UTXOTOKENCOMMITMENT);
  s.num(4).op(OP_PICK, OP_UTXOTOKENAMOUNT);
  s.invoke(FN_TOKPREFIX, "TOKPREFIX");
  s.num(3).op(OP_PICK, OP_UTXOBYTECODE);
  s.invoke(FN_SER_TXOUT, "SER_TXOUT");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);

  s.num(2).op(OP_PICK, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);

  s.num(3).op(OP_ROLL, OP_1ADD);
  s.op(OP_DUP, OP_TXINPUTCOUNT, OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_DROP);
  s.op(OP_HASH256, OP_ROT, OP_HASH256, OP_ROT, OP_HASH256, OP_ROT);

  s.data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPUTVALUE);
  s.op(OP_OVER, OP_OUTPUTTOKENCATEGORY);
  s.num(2).op(OP_PICK, OP_OUTPUTTOKENCOMMITMENT);
  s.num(3).op(OP_PICK, OP_OUTPUTTOKENAMOUNT);
  s.invoke(FN_TOKPREFIX, "TOKPREFIX");
  s.num(2).op(OP_PICK, OP_OUTPUTBYTECODE);
  s.invoke(FN_SER_TXOUT, "SER_TXOUT");
  s.op(OP_ROT, OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_1ADD);
  s.op(OP_DUP, OP_TXOUTPUTCOUNT, OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_HASH256);

  s.op(OP_TXVERSION).invoke(FN_U32LE, "U32LE");
  s.num(4).op(OP_ROLL, OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENCATEGORY);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENCOMMITMENT);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENAMOUNT);
  s.invoke(FN_TOKPREFIX, "TOKPREFIX").op(OP_CAT);
  s.op(OP_ACTIVEBYTECODE, OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT, OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_TXLOCKTIME).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.data(Uint8Array.of(0x61, 0x00, 0x00, 0x00)).op(OP_CAT);
  s.op(OP_HASH256);
  return s;
}

export function buildSlhDsaCheckDataSigScript(): ScriptBuilder {
  const s = new ScriptBuilder();
  defineWotsChainTable(s);
  s.defineFn(FN_MERKLE, buildFnMerkle(), "MERKLE");
  s.defineFn(FN_WOTS, buildFnWots(), "WOTS");
  s.raw(buildSlhDsaVerifyBody());
  return s;
}

export function buildVaultRedeemScript(
  pubkey32: Uint8Array,
  version: VaultScriptVersion = "v2-cashtokens"
): ScriptBuilder {
  if (pubkey32.length !== 32) {
    throw new Error(`SLH-DSA-SHA2-128s public key must be 32 bytes, got ${pubkey32.length}`);
  }
  const s = new ScriptBuilder();
  defineWotsChainTable(s);
  s.defineFn(FN_MERKLE, buildFnMerkle(), "MERKLE");
  s.defineFn(FN_WOTS, buildFnWots(), "WOTS");
  s.defineFn(FN_U32LE, buildFnU32Le(), "U32LE");
  if (version === "v2-cashtokens") {
    s.defineFn(FN_CSIZE, buildFnCsize64(), "CSIZE64");
    s.defineFn(FN_TOKPREFIX, buildFnTokPrefix(), "TOKPREFIX");
    s.defineFn(FN_SER_TXOUT, buildFnSerTxOut(), "SER_TXOUT");
    s.data(pubkey32, "SLHDSA_PK32");
    s.raw(buildBip143SighashCashTokens());
  } else {
    s.defineFn(FN_CSIZE, buildFnCsize16(), "CSIZE");
    s.data(pubkey32, "SLHDSA_PK32");
    s.raw(buildBip143SighashV1());
  }
  s.raw(buildSlhDsaVerifyBody());
  return s;
}

export interface CompiledVaultContract {
  version: VaultScriptVersion;
  pubkey32: Uint8Array;
  pubkey32Hex: string;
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
  pubkey32: Uint8Array,
  prefix: CashAddrPrefix = "bitcoincash",
  version: VaultScriptVersion = "v2-cashtokens"
): CompiledVaultContract {
  const builder = buildVaultRedeemScript(pubkey32, version);
  const redeemScript = builder.toBytes();
  const redeemHash32 = hash256(redeemScript);
  const lockingScript = buildP2sh32LockingScript(redeemHash32);
  const cashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, false);
  const tokenCashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, true);
  const electrumScripthash = lockingScriptToElectrumScripthash(lockingScript);
  // scriptSig = OP_PUSHDATA2 <7856> <sig> OP_PUSHDATA2 <len> <redeem>
  const expectedScriptSigBytes = 3 + 7856 + 3 + redeemScript.length;
  return {
    version,
    pubkey32,
    pubkey32Hex: bytesToHex(pubkey32),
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
    sighashType: version === "v2-cashtokens" ? 0x61 : 0x41,
    expectedScriptSigBytes,
  };
}

/** Build minimal push-only P2SH32 scriptSig: <7856-byte SLH-DSA sig> <redeemScript>. */
export function buildVaultScriptSig(sig7856: Uint8Array, redeemScript: Uint8Array): Uint8Array {
  if (sig7856.length !== 7856) {
    throw new Error(`Expected 7856-byte SLH-DSA signature, got ${sig7856.length}`);
  }
  return concatBytes(encodeMinimalPush(sig7856), encodeMinimalPush(redeemScript));
}

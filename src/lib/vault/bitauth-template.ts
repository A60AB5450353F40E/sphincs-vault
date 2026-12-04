/**
 * Annotated Bitauth IDE WalletTemplate (`wallet-template-v0`) builder for SphincsVault's
 * deployed `v2-cashtokens` (1,412 B) and `v1-bch` (1,243 B) P2SH32 redeemScripts.
 *
 * Zero WASM / zero `@bitauth/libauth` runtime imports so UI routes (`/`) stay lean;
 * exact byte-for-byte equivalence against `compileVaultContract()` is verified in
 * `src/lib/__tests__/vault.test.ts` using `@bitauth/libauth`'s `walletTemplateToCompilerBch`.
 */

import { MAINNET_PROOFS } from "../network/config";
import type { VaultScriptVersion } from "./script";

export interface BitauthWalletTemplate {
  $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json";
  name: string;
  description: string;
  entities: Record<string, never>;
  scenarios: Record<
    string,
    {
      name: string;
      description: string;
      transaction: {
        version: number;
        inputs: Array<{
          outpointTransactionHash: string;
          outpointIndex: number;
          unlockingBytecode: ["slot"];
          sequenceNumber: number;
        }>;
        outputs: Array<{
          lockingBytecode: string;
          valueSatoshis: number;
          token?: {
            amount: string;
            category: string;
            nft?: {
              capability: "none" | "mutable" | "minting";
              commitment: string;
            };
          };
        }>;
        locktime: number;
      };
      sourceOutputs: Array<{
        lockingBytecode: ["slot"];
        valueSatoshis: number;
        token?: {
          amount: string;
          category: string;
          nft?: {
            capability: "none" | "mutable" | "minting";
            commitment: string;
          };
        };
      }>;
    }
  >;
  scripts: Record<
    string,
    {
      name: string;
      script: string;
      lockingType?: "p2sh32";
      unlocks?: string;
      passes?: string[];
    }
  >;
  supported: ["BCH_2026_05", "BCH_SPEC"];
}

function wotsStepAsm(step: number): string {
  const pushStep = step === 0 ? "<0x00>" : `<${step}>`;
  return `OP_OVER ${pushStep} OP_CAT OP_SWAP OP_CAT OP_SHA256 <16> OP_SPLIT OP_DROP`;
}

function buildStaticWotsTableAsm(): string {
  const lines: string[] = [
    "// ============================================================================",
    "// 1. 5-Step Chunked WOTS+ Hash-Chain Dispatch Table (Functions 0..15, 474 B)",
    "// ============================================================================",
    "// Invoking Fn d runs hash steps d..14 in at most 2 hops (C_0..4 -> C_5 -> C_10).",
    "// Kept static at 474 B for maximum May 2026 standard density headroom (+277 hashes)",
    "// and exact P2SH32 compatibility with live BCH Mainnet Proof #2.",
    "<0> <15> OP_DEFINE // Fn 15: no-op (0 steps)",
  ];

  // C_14..C_10 (direct steps k..14)
  for (let k = 14; k >= 10; k--) {
    const steps: string[] = [];
    for (let j = k; j < 15; j++) steps.push(wotsStepAsm(j));
    lines.push(`<${steps.join(" ")}> <${k}> OP_DEFINE // Fn ${k}: steps ${k}..14`);
  }

  // C_9..C_5 (steps k..9, then tail-call Fn 10)
  for (let k = 9; k >= 5; k--) {
    const steps: string[] = [];
    for (let j = k; j < 10; j++) steps.push(wotsStepAsm(j));
    steps.push("<10> OP_INVOKE");
    lines.push(`<${steps.join(" ")}> <${k}> OP_DEFINE // Fn ${k}: steps ${k}..9 -> Fn 10`);
  }

  // C_4..C_0 (steps k..4, then tail-call Fn 5)
  for (let k = 4; k >= 0; k--) {
    const steps: string[] = [];
    for (let j = k; j < 5; j++) steps.push(wotsStepAsm(j));
    steps.push("<5> OP_INVOKE");
    lines.push(`<${steps.join(" ")}> <${k}> OP_DEFINE // Fn ${k}: steps ${k}..4 -> Fn 5`);
  }

  return lines.join("\n");
}

const FN_MERKLE_ASM = `// Fn 16 (0x10): Walk a Merkle authentication path (shared by FORS and XMSS)
// Input:  [adrs_prefix, auth_path, leaf_node, leaf_idx, tree_height]
// Output: [root_node]
<3> OP_ROLL OP_SWAP
<3> OP_ROLL
<3> OP_ROLL
<3> OP_ROLL
<1>  // height h = 1
OP_BEGIN
  // Split next 16-byte sibling node from auth_path
  OP_SWAP <16> OP_SPLIT OP_TOALTSTACK

  // Compute bit = idx & 1 and idx = idx >> 1
  <3> OP_ROLL
  OP_DUP <1> OP_RSHIFTNUM
  OP_TUCK <1> OP_LSHIFTNUM OP_SUB
  OP_SWAP OP_TOALTSTACK

  // Order (left || right) based on parity bit
  <3> OP_ROLL OP_ROT OP_ROT
  OP_IF
    OP_SWAP
  OP_ENDIF
  OP_CAT

  // Build compressed ADRS: adrs_prefix || 0x000000 || byte(h) || BE4(idx >> h)
  OP_FROMALTSTACK
  <4> OP_PICK <0x000000> OP_CAT
  <3> OP_PICK <1> OP_NUM2BIN OP_CAT
  OP_OVER <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  OP_ROT OP_CAT

  // Hash parent node (truncated SHA-256, 16 bytes)
  OP_SHA256 <16> OP_SPLIT OP_DROP

  // Advance h++ until h > tree_height
  OP_FROMALTSTACK
  <3> OP_ROLL OP_1ADD
  OP_DUP <5> OP_PICK OP_GREATERTHAN
OP_UNTIL
OP_2DROP OP_NIP OP_NIP OP_NIP`;

const FN_WOTS_PK_ASM = `// Fn 17 (0x11): Recover 16-byte WOTS+ public key from 560-byte signature
// Input:  [layer_tree_prefix, kp_be4, wots_sig, msg_16B]
// Output: [wots_pk_16B]

// 1. Compute WOTS+ checksum: csum = 480 - sum(32 nibbles of msg_16B)
OP_DUP
<480>  // 32 * (w - 1) = 32 * 15
<16>   // 16 bytes in msg
OP_BEGIN
  OP_ROT <1> OP_SPLIT OP_SWAP
  <0x00> OP_CAT OP_BIN2NUM
  OP_DUP <4> OP_RSHIFTNUM
  OP_TUCK <4> OP_LSHIFTNUM OP_SUB
  OP_ADD
  <3> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_1SUB
  OP_DUP OP_NOT
OP_UNTIL
OP_DROP OP_NIP

// 2. Pack msg (16B) || (csum << 4) (2B BE) into a 144-bit BigInt
<4> OP_LSHIFTNUM <2> OP_NUM2BIN OP_REVERSEBYTES
OP_CAT OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM

// 3. Stash WOTS_PK (type = 1) prefix on altstack, prepare WOTS_HASH (type = 0) prefix
<3> OP_PICK <0x01> OP_CAT
<3> OP_PICK OP_CAT
<0x0000000000000000> OP_CAT
OP_TOALTSTACK
<3> OP_ROLL <0x00> OP_CAT
<3> OP_ROLL OP_CAT

// 4. Loop over all 35 chains (32 msg + 3 checksum), extracting 4-bit nibbles
<0> OP_2SWAP <0> <140>  // chain_idx = 0, shift = 140 down to 4
OP_BEGIN
  // Extract 4-bit digit d = packed >> shift; packed -= d << shift
  <2> OP_PICK OP_OVER OP_RSHIFTNUM
  OP_DUP <2> OP_PICK OP_LSHIFTNUM
  <4> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_ROT

  // Split next 16-byte signature chunk
  <4> OP_ROLL <16> OP_SPLIT OP_TOALTSTACK

  // Build chain prefix: wots_hash_prefix || 0x000000 || byte(chain_idx) || 0x000000
  <6> OP_PICK <0x000000> OP_CAT
  <5> OP_PICK <1> OP_NUM2BIN OP_CAT
  <0x000000> OP_CAT

  // Dynamic dispatch into Fn d (executes hash steps d..14)
  OP_SWAP OP_ROT OP_INVOKE
  OP_NIP

  // Append endpoint to accumulator, advance chain_idx++ and shift -= 4
  <4> OP_ROLL OP_SWAP OP_CAT
  OP_FROMALTSTACK
  <3> OP_ROLL <4> OP_ROLL OP_1ADD
  <4> OP_ROLL <4> OP_SUB
  OP_OVER <35> OP_NUMEQUAL
OP_UNTIL
OP_2DROP OP_2DROP OP_NIP

// 5. Compress all 35 endpoints under WOTS_PK -> 16-byte wots_pk
OP_FROMALTSTACK OP_SWAP OP_CAT
OP_SHA256 <16> OP_SPLIT OP_DROP`;

const FN_LE4_ASM = `// Fn 18 (0x12): Encode unsigned integer as 4-byte little-endian
<5> OP_NUM2BIN
<4> OP_SPLIT OP_DROP`;

const FN_VARINT_V2_ASM = `// Fn 19 (0x13): Encode non-negative integer as Bitcoin CompactSize (VarInt, up to 64-bit)
OP_DUP <253> OP_LESSTHAN
OP_IF
  <2> OP_NUM2BIN <1> OP_SPLIT OP_DROP
OP_ELSE
  OP_DUP <65536> OP_LESSTHAN
  OP_IF
    <3> OP_NUM2BIN <2> OP_SPLIT OP_DROP
    <0xfd> OP_SWAP OP_CAT
  OP_ELSE
    OP_DUP <4294967296> OP_LESSTHAN
    OP_IF
      <5> OP_NUM2BIN <4> OP_SPLIT OP_DROP
      <0xfe> OP_SWAP OP_CAT
    OP_ELSE
      <8> OP_NUM2BIN
      <0xff> OP_SWAP OP_CAT
    OP_ENDIF
  OP_ENDIF
OP_ENDIF`;

const FN_VARINT_V1_ASM = `// Fn 19 (0x13): Encode non-negative integer as Bitcoin CompactSize (up to 16-bit)
OP_DUP <253> OP_LESSTHAN
OP_IF
  <2> OP_NUM2BIN <1> OP_SPLIT OP_DROP
OP_ELSE
  <3> OP_NUM2BIN <2> OP_SPLIT OP_DROP
  <0xfd> OP_SWAP OP_CAT
OP_ENDIF`;

const FN_TOKEN_PREFIX_ASM = `// Fn 20 (0x14): Serialize CashTokens PREFIX_TOKEN (0xef)
// Input:  [category, commitment, amount]
// Output: [serialized_token_prefix] (empty if no token)
<2> OP_PICK OP_SIZE OP_NIP OP_NOT
OP_IF
  OP_2DROP  // No token on this UTXO/output -> returns empty byte array
OP_ELSE
  // Encode fungible amount (bitfield flag 0x10 = 16)
  OP_DUP
  OP_IF
    <19> OP_INVOKE <16>
  OP_ELSE
    <0>
  OP_ENDIF

  // Encode NFT commitment if non-empty (bitfield flag 0x40 = 64)
  <2> OP_ROLL OP_SIZE OP_DUP
  OP_IF
    <19> OP_INVOKE OP_SWAP OP_CAT
    <2> OP_ROLL OP_CAT
    OP_SWAP <64> OP_ADD
  OP_ELSE
    OP_2DROP
  OP_ENDIF

  // Split 32-byte category ID from optional capability byte (flag 0x20 = 32)
  <2> OP_ROLL <32> OP_SPLIT OP_SWAP OP_TOALTSTACK
  OP_DUP
  OP_IF
    OP_BIN2NUM <32> OP_ADD OP_ADD
  OP_ELSE
    OP_DROP
    OP_DUP <16> OP_NUMNOTEQUAL
    OP_IF
      <32> OP_ADD
    OP_ENDIF
  OP_ENDIF

  // Assemble 0xef || category(32B) || bitfield(1B) || commitment || amount
  <1> OP_NUM2BIN
  OP_FROMALTSTACK OP_SWAP OP_CAT
  <0xef> OP_SWAP OP_CAT
  OP_SWAP OP_CAT
OP_ENDIF`;

const FN_SERIALIZE_OUT_ASM = `// Fn 21 (0x15): Serialize UTXO or transaction output for sighash
// Input:  [value, token_prefix, locking_bytecode]
// Output: [LE8(value) || varint(len(token_prefix||bytecode)) || token_prefix || bytecode]
OP_CAT
OP_SIZE <19> OP_INVOKE OP_SWAP OP_CAT
OP_SWAP <8> OP_NUM2BIN OP_SWAP OP_CAT`;

const SIGHASH_V2_ASM = `// ============================================================================
// 4. Reconstruct BCH Sighash 0x61 (SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID)
// ============================================================================
// 4a. Accumulate all inputs -> hashPrevouts, hashUtxos, hashSequence
<0> <0> <0> <0>  // [prevouts='', utxos='', sequences='', i=0]
OP_BEGIN
  // Outpoint: txid || LE4(vout)
  OP_DUP OP_OUTPOINTTXHASH
  OP_OVER OP_OUTPOINTINDEX <18> OP_INVOKE
  OP_CAT
  <4> OP_ROLL OP_SWAP OP_CAT

  // Spent UTXO (including CashTokens)
  OP_OVER OP_UTXOVALUE
  <2> OP_PICK OP_UTXOTOKENCATEGORY
  <3> OP_PICK OP_UTXOTOKENCOMMITMENT
  <4> OP_PICK OP_UTXOTOKENAMOUNT
  <20> OP_INVOKE
  <3> OP_PICK OP_UTXOBYTECODE
  <21> OP_INVOKE
  <4> OP_ROLL OP_SWAP OP_CAT

  // Sequence number: LE4(nSequence)
  <2> OP_PICK OP_INPUTSEQUENCENUMBER <18> OP_INVOKE
  <4> OP_ROLL OP_SWAP OP_CAT

  // Next input
  <3> OP_ROLL OP_1ADD
  OP_DUP OP_TXINPUTCOUNT OP_NUMEQUAL
OP_UNTIL
OP_DROP
OP_HASH256 OP_ROT  // hashSequence
OP_HASH256 OP_ROT  // hashPrevouts
OP_HASH256 OP_ROT  // hashUtxos

// 4b. Accumulate all outputs -> hashOutputs
<0> <0>  // [outputs='', i=0]
OP_BEGIN
  OP_DUP OP_OUTPUTVALUE
  OP_OVER OP_OUTPUTTOKENCATEGORY
  <2> OP_PICK OP_OUTPUTTOKENCOMMITMENT
  <3> OP_PICK OP_OUTPUTTOKENAMOUNT
  <20> OP_INVOKE
  <2> OP_PICK OP_OUTPUTBYTECODE
  <21> OP_INVOKE
  OP_ROT OP_SWAP OP_CAT
  OP_SWAP OP_1ADD
  OP_DUP OP_TXOUTPUTCOUNT OP_NUMEQUAL
OP_UNTIL
OP_DROP
OP_HASH256  // hashOutputs

// 4c. Assemble full preimage and double-SHA256 -> 32-byte message M
OP_TXVERSION <18> OP_INVOKE
<4> OP_ROLL OP_CAT                                     // || hashPrevouts
<3> OP_ROLL OP_CAT                                     // || hashUtxos
<2> OP_ROLL OP_CAT                                     // || hashSequence
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT                 // || current txid
OP_INPUTINDEX OP_OUTPOINTINDEX <18> OP_INVOKE OP_CAT   // || LE4(vout)
OP_INPUTINDEX OP_UTXOTOKENCATEGORY
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
OP_INPUTINDEX OP_UTXOTOKENAMOUNT
<20> OP_INVOKE OP_CAT                                  // || current token prefix
OP_ACTIVEBYTECODE
OP_SIZE <19> OP_INVOKE OP_SWAP OP_CAT OP_CAT           // || varint || scriptCode
OP_INPUTINDEX OP_UTXOVALUE <8> OP_NUM2BIN OP_CAT       // || LE8(value)
OP_INPUTINDEX OP_INPUTSEQUENCENUMBER <18> OP_INVOKE OP_CAT // || LE4(nSequence)
OP_SWAP OP_CAT                                         // || hashOutputs
OP_TXLOCKTIME <18> OP_INVOKE OP_CAT                    // || LE4(nLockTime)
<0x61000000> OP_CAT                                    // || sighash type 0x61
OP_HASH256                                             // M = HASH256(preimage)`;

const SIGHASH_V1_ASM = `// ============================================================================
// 4. Reconstruct BCH Sighash 0x41 (SIGHASH_ALL | SIGHASH_FORKID, non-token)
// ============================================================================
// 4a. Accumulate all inputs -> hashPrevouts, hashSequence
<0> <0> <0>  // [prevouts='', sequences='', i=0]
OP_BEGIN
  OP_DUP OP_OUTPOINTTXHASH
  OP_OVER OP_OUTPOINTINDEX <18> OP_INVOKE OP_CAT
  <3> OP_ROLL OP_SWAP OP_CAT
  OP_OVER OP_INPUTSEQUENCENUMBER <18> OP_INVOKE
  <3> OP_ROLL OP_SWAP OP_CAT
  OP_ROT OP_1ADD
  OP_DUP OP_TXINPUTCOUNT OP_NUMEQUAL
OP_UNTIL
OP_DROP
OP_HASH256 OP_SWAP OP_HASH256 OP_SWAP

// 4b. Accumulate all outputs (enforcing zero tokens) -> hashOutputs
<0> <0>
OP_BEGIN
  OP_DUP OP_OUTPUTTOKENCATEGORY OP_NOT OP_VERIFY
  OP_DUP OP_OUTPUTVALUE <8> OP_NUM2BIN
  OP_OVER OP_OUTPUTBYTECODE
  OP_SIZE <19> OP_INVOKE OP_SWAP OP_CAT
  OP_CAT
  OP_ROT OP_SWAP OP_CAT
  OP_SWAP OP_1ADD
  OP_DUP OP_TXOUTPUTCOUNT OP_NUMEQUAL
OP_UNTIL
OP_DROP OP_HASH256

// Enforce non-token spent UTXO
OP_INPUTINDEX OP_UTXOTOKENCATEGORY OP_NOT OP_VERIFY

// 4c. Assemble full preimage and double-SHA256 -> 32-byte message M
OP_TXVERSION <18> OP_INVOKE
<3> OP_ROLL OP_CAT
<2> OP_ROLL OP_CAT
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <18> OP_INVOKE OP_CAT
OP_ACTIVEBYTECODE OP_SIZE <19> OP_INVOKE OP_SWAP OP_CAT OP_CAT
OP_INPUTINDEX OP_UTXOVALUE <8> OP_NUM2BIN OP_CAT
OP_INPUTINDEX OP_INPUTSEQUENCENUMBER <18> OP_INVOKE OP_CAT
OP_SWAP OP_CAT
OP_TXLOCKTIME <18> OP_INVOKE OP_CAT
<0x41000000> OP_CAT
OP_HASH256`;

const SLHDSA_VERIFY_BODY_ASM = `// ============================================================================
// 5. Parse Public Key & 7,856-byte Signature, Compute H_msg (m = 30 bytes)
// ============================================================================
OP_SWAP
OP_SIZE <32> OP_NUMEQUALVERIFY
<16> OP_SPLIT                                          // PK.seed (16B) || PK.root (16B)
OP_DUP OP_TOALTSTACK                                   // Altstack: [PK.root]

<3> OP_ROLL
OP_SIZE <7856> OP_NUMEQUALVERIFY                       // SLH-DSA-128s sig length
<16> OP_SPLIT                                          // R (16B) || rest
<2912> OP_SPLIT                                        // SIG_FORS (2,912B) || SIG_HT (4,928B)
OP_TOALTSTACK                                          // Altstack: [PK.root, SIG_HT]
OP_TOALTSTACK                                          // Altstack: [PK.root, SIG_HT, SIG_FORS]

// FIPS 205 Pure SLH-DSA H_msg (ctx = '' -> domain 0x00 || len 0x00 || M):
//   inner  = SHA256(R || PK.seed || PK.root || 0x0000 || M)
//   digest = SHA256(R || PK.seed || inner || 0x00000000)[0..30]
<2> OP_PICK OP_CAT                                     // R || PK.seed
OP_DUP OP_ROT OP_CAT                                   // R || PK.seed || PK.root
<0x0000> OP_CAT                                        // || 0x00 || 0x00
<3> OP_ROLL OP_CAT                                     // || M
OP_SHA256
OP_CAT                                                 // R || PK.seed || inner
<0x00000000> OP_CAT                                    // || MGF1 counter 0
OP_SHA256
<30> OP_SPLIT OP_DROP                                  // 30-byte digest

// Pad PK.seed to 64-byte SHA-256 block size (PK.seed || 48 zero bytes)
OP_SWAP
<0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000>
OP_CAT
OP_SWAP

// Split digest into md (21B = 168b), idx_tree (54b), idx_leaf (9b)
<21> OP_SPLIT
<7> OP_SPLIT
<0x01ff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM             // idx_leaf (0..511)
OP_SWAP
<0x3fffffffffffff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM   // idx_tree (54-bit)
OP_ROT
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM                             // md (168-bit BigInt)

// ============================================================================
// 6. FORS Verification (k = 14 trees, height a = 12)
// ============================================================================
// Build compressed ADRS prefixes for FORS_ROOTS (type = 4) and FORS_TREE (type = 3)
<3> OP_PICK <0x00> OP_CAT                              // PK.seed_pad || layer(0)
<2> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT      // || BE8(idx_tree)
<3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES             // BE4(idx_leaf)
OP_2DUP
<0x04> OP_SWAP OP_CAT OP_CAT                           // || type=4 || BE4(kp)
<0x0000000000000000> OP_CAT                            // || height(0) || index(0)
OP_ROT <0x03> OP_CAT OP_ROT OP_CAT                     // || type=3 || BE4(kp)
OP_FROMALTSTACK                                        // Pop SIG_FORS
OP_ROT OP_TOALTSTACK                                   // Save FORS_ROOTS prefix

<0> OP_SWAP <0> <4> OP_ROLL <156>                      // i = 0, shift = 156 down to 0
OP_BEGIN
  // Extract next 12-bit leaf index from md
  OP_2DUP OP_RSHIFTNUM
  OP_DUP <2> OP_PICK OP_LSHIFTNUM
  <3> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_ROT

  // Global FORS leaf index = (i << 12) + idx_i
  <3> OP_PICK <12> OP_LSHIFTNUM OP_ADD

  // Split 208B from SIG_FORS: 16B secret leaf || 192B auth path (12 * 16B)
  <4> OP_ROLL <208> OP_SPLIT OP_TOALTSTACK
  <16> OP_SPLIT

  // Hash secret leaf at tree_height = 0
  <7> OP_PICK
  <0x00000000> OP_CAT                                  // BE4(tree_height = 0)
  <3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT    // BE4(tree_index)
  <2> OP_ROLL OP_CAT                                   // || secret_leaf
  OP_SHA256 <16> OP_SPLIT OP_DROP

  // Compute 16-byte FORS tree root via Fn 16 (height = 12)
  <7> OP_PICK
  <2> OP_ROLL <3> OP_ROLL <3> OP_ROLL
  <12> <16> OP_INVOKE

  // Append root to accumulator, advance i++ and shift -= 12
  <4> OP_ROLL OP_SWAP OP_CAT
  OP_FROMALTSTACK
  <4> OP_ROLL OP_1ADD
  <4> OP_ROLL <4> OP_ROLL <12> OP_SUB
  <2> OP_PICK <14> OP_NUMEQUAL
OP_UNTIL
OP_2DROP OP_2DROP OP_NIP

// Compress all 14 FORS roots under FORS_ROOTS -> 16-byte fors_pk
OP_FROMALTSTACK OP_SWAP OP_CAT
OP_SHA256 <16> OP_SPLIT OP_DROP

// ============================================================================
// 7. XMSS Hypertree Verification (d = 7 layers, subtree height h' = 9)
// ============================================================================
<0>  // layer = 0
OP_BEGIN
  // Split 704B from SIG_HT: 560B WOTS+ sig || 144B XMSS auth path (9 * 16B)
  OP_FROMALTSTACK
  <704> OP_SPLIT OP_TOALTSTACK
  <560> OP_SPLIT OP_TOALTSTACK

  // Build layer/tree ADRS prefix: PK.seed_pad || byte(layer) || BE8(idx_tree)
  <5> OP_PICK
  <2> OP_PICK <1> OP_NUM2BIN OP_CAT
  <4> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  OP_DUP OP_TOALTSTACK

  // Recover 16-byte WOTS+ public key via Fn 17
  <5> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES           // BE4(idx_leaf)
  <2> OP_ROLL <4> OP_ROLL                              // wots_sig, current node
  <17> OP_INVOKE

  // Walk 9-level XMSS Merkle path (type = TREE(2), kp = 0) via Fn 16
  OP_FROMALTSTACK <0x0200000000> OP_CAT
  OP_FROMALTSTACK
  <5> OP_ROLL <3> OP_ROLL
  <9> <16> OP_INVOKE

  // Advance layer++ and shift indices: idx_leaf = idx_tree & 0x1ff, idx_tree >>= 9
  OP_SWAP OP_1ADD
  <2> OP_ROLL
  OP_DUP <9> OP_RSHIFTNUM
  OP_TUCK <9> OP_LSHIFTNUM OP_SUB
  OP_SWAP OP_2SWAP
  OP_DUP <7> OP_NUMEQUAL
OP_UNTIL

// ============================================================================
// 8. Final Cleanup & Root Verification
// ============================================================================
OP_DROP OP_NIP OP_NIP OP_NIP
OP_FROMALTSTACK OP_DROP  // Drop empty SIG_HT remainder
OP_FROMALTSTACK          // Pop hardcoded PK.root
OP_EQUAL`;

/**
 * Construct a fully annotated Bitauth IDE WalletTemplate (`wallet-template-v0`)
 * that compiles byte-for-byte identically to `compileVaultContract(pubkey32, prefix, version)`.
 */
export function buildVaultBitauthTemplate(params: {
  pubkey32Hex: string;
  version: VaultScriptVersion;
  label?: string;
}): BitauthWalletTemplate {
  const pkHex = params.pubkey32Hex.trim().toLowerCase().replace(/^0x/i, "");
  if (!/^[0-9a-f]{64}$/.test(pkHex)) {
    throw new Error("Expected 32-byte (64-hex) SLH-DSA-SHA2-128s public key");
  }

  const isV2 = params.version === "v2-cashtokens";
  const fnDefs = isV2
    ? [
        "// ============================================================================",
        "// 2. Register SLH-DSA & BCH Sighash Subroutines (Functions 16..21)",
        "// ============================================================================",
        "<fn_merkle>        <16> OP_DEFINE",
        "<fn_wots_pk>       <17> OP_DEFINE",
        "<fn_le4>           <18> OP_DEFINE",
        "<fn_varint>        <19> OP_DEFINE",
        "<fn_token_prefix>  <20> OP_DEFINE",
        "<fn_serialize_out> <21> OP_DEFINE",
      ].join("\n")
    : [
        "// ============================================================================",
        "// 2. Register SLH-DSA & BCH Sighash Subroutines (Functions 16..19)",
        "// ============================================================================",
        "<fn_merkle> <16> OP_DEFINE",
        "<fn_wots_pk> <17> OP_DEFINE",
        "<fn_le4> <18> OP_DEFINE",
        "<fn_varint> <19> OP_DEFINE",
      ].join("\n");

  const pkSection = [
    "// ============================================================================",
    "// 3. Hardcoded SLH-DSA-SHA2-128s Public Key (PK.seed 16B || PK.root 16B)",
    "// ============================================================================",
    `<0x${pkHex}>`,
  ].join("\n");

  const prevoutScript = [
    buildStaticWotsTableAsm(),
    "",
    fnDefs,
    "",
    pkSection,
    "",
    isV2 ? SIGHASH_V2_ASM : SIGHASH_V1_ASM,
    "",
    SLHDSA_VERIFY_BODY_ASM,
  ].join("\n");

  const isMainnetProof2 = isV2 && pkHex === MAINNET_PROOFS.v2CashTokens.pubkey32Hex;

  const scenarios: BitauthWalletTemplate["scenarios"] = isMainnetProof2
    ? {
        debug_tx_input_0: {
          name: "Mainnet Proof #2 (Input 0)",
          description: `Live BCH Mainnet CashTokens spend ${MAINNET_PROOFS.v2CashTokens.spendTxid}`,
          transaction: {
            version: 2,
            inputs: [
              {
                outpointTransactionHash: MAINNET_PROOFS.v2CashTokens.fundingTxid,
                outpointIndex: 0,
                unlockingBytecode: ["slot"],
                sequenceNumber: 4294967295,
              },
            ],
            outputs: [
              {
                lockingBytecode: "76a914006e739017dde1a4054d72e21096b182f3d7f04988ac",
                valueSatoshis: 8500,
                token: {
                  amount: "2100000000000000",
                  category: MAINNET_PROOFS.v1Bch.spendTxid,
                  nft: {
                    capability: "mutable",
                    commitment: "50512d5350454e542d534c482d4453412d31323873",
                  },
                },
              },
              {
                lockingBytecode:
                  "6a3c534c482d4453412d534841322d31323873202b2043617368546f6b656e7320534947484153485f5554584f5320707572652042434820536372697074",
                valueSatoshis: 0,
              },
            ],
            locktime: 0,
          },
          sourceOutputs: [
            {
              lockingBytecode: ["slot"],
              valueSatoshis: 20000,
              token: {
                amount: "2100000000000000",
                category: MAINNET_PROOFS.v1Bch.spendTxid,
                nft: {
                  capability: "mutable",
                  commitment: "535048494e43532b207631",
                },
              },
            },
          ],
        },
      }
    : {
        debug_tx_input_0: {
          name: "Vault Spend (Input 0)",
          description: `Bitauth IDE template for ${params.label ?? "SphincsVault"} (${params.version})`,
          transaction: {
            version: 2,
            inputs: [
              {
                outpointTransactionHash: "00".repeat(32),
                outpointIndex: 0,
                unlockingBytecode: ["slot"],
                sequenceNumber: 4294967295,
              },
            ],
            outputs: [
              {
                lockingBytecode: "76a914000000000000000000000000000000000000000088ac",
                valueSatoshis: 8500,
              },
            ],
            locktime: 0,
          },
          sourceOutputs: [
            {
              lockingBytecode: ["slot"],
              valueSatoshis: 20000,
            },
          ],
        },
      };

  const scripts: BitauthWalletTemplate["scripts"] = {
    input_0: {
      name: "input_0",
      script: "<> // Paste 7,856-byte SLH-DSA-SHA2-128s signature here",
      unlocks: "prevout_0",
      passes: ["debug_tx_input_0"],
    },
    prevout_0: {
      name: "prevout_0",
      lockingType: "p2sh32",
      script: prevoutScript,
    },
    fn_merkle: {
      name: "Fn 16: Merkle Auth Path",
      script: FN_MERKLE_ASM,
    },
    fn_wots_pk: {
      name: "Fn 17: wots_pkFromSig",
      script: FN_WOTS_PK_ASM,
    },
    fn_le4: {
      name: "Fn 18: LE4 Encoder",
      script: FN_LE4_ASM,
    },
    fn_varint: {
      name: isV2 ? "Fn 19: CompactSize VarInt (64-bit)" : "Fn 19: CompactSize VarInt (16-bit)",
      script: isV2 ? FN_VARINT_V2_ASM : FN_VARINT_V1_ASM,
    },
    ...(isV2
      ? {
          fn_token_prefix: {
            name: "Fn 20: CashTokens Prefix",
            script: FN_TOKEN_PREFIX_ASM,
          },
          fn_serialize_out: {
            name: "Fn 21: Serialize Output/UTXO",
            script: FN_SERIALIZE_OUT_ASM,
          },
        }
      : {}),
  };

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `SphincsVault · ${params.label}`
      : isV2
        ? "SphincsVault SLH-DSA-SHA2-128s (v2 CashTokens)"
        : "SphincsVault SLH-DSA-SHA2-128s (v1 BCH)",
    description: isV2
      ? "FIPS 205 Pure SLH-DSA-SHA2-128s P2SH32 verifier (1,412 B) with CashTokens SIGHASH_UTXOS (0x61) in BCH Script"
      : "FIPS 205 Pure SLH-DSA-SHA2-128s P2SH32 verifier (1,243 B) with SIGHASH_ALL|FORKID (0x41) in BCH Script",
    entities: {},
    scenarios,
    scripts,
    supported: ["BCH_2026_05", "BCH_SPEC"],
  };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let base64: string;
  if (typeof btoa === "function") {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    base64 = btoa(binary);
  } else {
    base64 = Buffer.from(bytes).toString("base64");
  }
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Compress a Bitauth IDE WalletTemplate using standard RFC 1950 zlib (`CompressionStream("deflate")`)
 * and build a direct `https://ide.bitauth.com/import-template/<base64url>` URL.
 */
export async function encodeBitauthIdeImportUrl(template: BitauthWalletTemplate): Promise<string> {
  if (typeof CompressionStream !== "function") {
    throw new Error("CompressionStream is unavailable in this browser — copy the JSON template instead.");
  }
  const jsonBytes = new TextEncoder().encode(JSON.stringify(template));
  const stream = new Blob([jsonBytes])
    .stream()
    .pipeThrough(new CompressionStream("deflate"));
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
  return `https://ide.bitauth.com/import-template/${bytesToBase64Url(compressed)}`;
}

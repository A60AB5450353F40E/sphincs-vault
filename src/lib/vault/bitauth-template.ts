/**
 * Annotated Bitauth IDE WalletTemplate (`wallet-template-v0`) builder for
 * CHIP-2026-06 Hybrid secp256k1 (Schnorr) + SLH-DSA-SHA2-128s P2SH32 vaults
 * with CashTokens SIGHASH_UTXOS (0x61).
 */

import { hexToBytes } from "../crypto/bytes";
import { parseHybridCompoundPubkey } from "../crypto/secp256k1-check";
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

const VM_BUDGET_PAD_ASM = `// 512-byte extra VM budget. NOT as input, so we avoid malleability.
<0x${"00".repeat(512)}> OP_DROP`;

const WOTS_STEP_SUFFIX_ASM = `// Shared 7-byte suffix for each WOTS+ hash chain step:
// Stack: [prefix, x, prefix, byte(step)] -> [prefix, SHA256(prefix||byte(step)||x)[0..16]]
OP_CAT
OP_SWAP
OP_CAT
OP_SHA256
<16> OP_SPLIT OP_DROP`;

const DYNAMIC_WOTS_TABLE_ASM = `// ============================================================================
// 2. Dynamically Generate WOTS+ Hash-Chain Dispatch Table (Functions 0..15)
// ============================================================================
// Invoking function d runs steps d..14 of SHA256(prefix || byte(step) || x)[0..16].
<wots_step_suffix>
<0> OP_DUP <15> OP_DEFINE        // Fn 15: empty body (0 hashes)
<14>
OP_BEGIN
  <0x78>                         // OP_OVER
  OP_OVER <80> OP_ADD            // Opcode byte OP_k (0x50 + k, for k = 1..14)
  OP_CAT
  <3> OP_PICK OP_CAT             // Step k = OP_OVER || OP_k || wots_step_suffix
  OP_ROT OP_CAT                  // Prepend step k to body(k+1)
  OP_TUCK OP_OVER OP_DEFINE      // Register Fn k, keep body(k) on stack
  OP_1SUB OP_DUP OP_NOT
OP_UNTIL
OP_DROP OP_SWAP
<0x780100>                       // Step 0 prefix: OP_OVER <0x00> (1-byte zero)
OP_SWAP OP_CAT
OP_SWAP OP_CAT
<0> OP_DEFINE                    // Fn 0: full 15-step chain (steps 0..14)`;

const FN_MERKLE_ASM = `// Fn 16 (0x10): Walk a Merkle authentication path (shared by FORS and XMSS)
// Input:  [adrs_prefix, auth_path, leaf_idx, leaf_node, tree_height]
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

const FN_VARINT_ASM = `// Fn 19 (0x13): Encode non-negative integer as Bitcoin CompactSize (VarInt)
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

const SLHDSA_VERIFY_BODY_HYBRID_ASM = `// ============================================================================
// 5. Split SLH-DSA Public Key & 7,856-byte Signature, Compute H_msg (m = 30B)
// ============================================================================
OP_SWAP
<16> OP_SPLIT                                          // PK.seed (16B) || PK.root (16B)
OP_DUP OP_TOALTSTACK                                   // Altstack: [PK.root]

<3> OP_ROLL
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

function buildHybridPreludeAsm(compoundPubkey66Hex: string): string {
  return `// ============================================================================
// 1. Parse CHIP-2026-06 Compound Sig & PubKey, Verify secp256k1 Leg First
// ============================================================================
// Compound signature: frame(secp_sig) || slhdsa_sig (7,856B) || ht (1B = 0x61)
<1> OP_SPLIT                                           // [len_byte, rest]
OP_SWAP <0x00> OP_CAT OP_BIN2NUM                       // [rest, L]
OP_DUP <1> <76> OP_WITHIN OP_VERIFY                    // Enforce 1 <= L <= 75 (0x01..0x4b, non-empty minimal frame())
OP_SPLIT                                               // [secp_sig, after_secp]
OP_SIZE <7857> OP_NUMEQUALVERIFY                       // Enforce exact 7,856B SLH-DSA sig + 1B sighash type
<7856> OP_SPLIT                                        // [secp_sig, slhdsa_sig, ht]
OP_DUP <0x61> OP_EQUALVERIFY                           // Enforce SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID (0x61)
OP_ROT OP_SWAP OP_CAT                                  // [slhdsa_sig, secp_sig || 0x61]

// Hardcoded CHIP-2026-06 Compound Public Key (66B):
//   compressed secp256k1 (33B) || dispatch byte 0x08 (1B) || SLH-DSA-SHA2-128s (32B)
<0x${compoundPubkey66Hex}>
OP_SIZE <66> OP_NUMEQUALVERIFY
<33> OP_SPLIT                                          // [slhdsa_sig, secp_sig || 0x61, secp_pk, slhdsa_elem]
<1> OP_SPLIT                                           // [slhdsa_sig, secp_sig || 0x61, secp_pk, dispatch, slhdsa_pk]
OP_SWAP <0x08> OP_EQUALVERIFY                          // Enforce hardcoded SLH-DSA-SHA2-128s dispatch byte 0x08
OP_TOALTSTACK                                          // Altstack: [slhdsa_pk (32B)]
OP_CHECKSIGVERIFY                                      // Verify secp256k1 Schnorr leg
OP_FROMALTSTACK                                        // [slhdsa_sig (7,856B), slhdsa_pk (32B)]`;
}

/**
 * Construct a fully annotated Bitauth IDE WalletTemplate (`wallet-template-v0`)
 * that compiles byte-for-byte identically to `compileVaultContract(compoundPubkey66, prefix)`.
 */
export function buildVaultBitauthTemplate(params: {
  compoundPubkey66Hex: string;
  version?: VaultScriptVersion;
  label?: string;
}): BitauthWalletTemplate {
  const pkHex = params.compoundPubkey66Hex.trim().toLowerCase().replace(/^0x/i, "");
  parseHybridCompoundPubkey(hexToBytes(pkHex));

  const fnDefs = [
    "// ============================================================================",
    "// 3. Register SLH-DSA & BCH Sighash Subroutines (Functions 16..21)",
    "// ============================================================================",
    "<fn_merkle>        <16> OP_DEFINE",
    "<fn_wots_pk>       <17> OP_DEFINE",
    "<fn_le4>           <18> OP_DEFINE",
    "<fn_varint>        <19> OP_DEFINE",
    "<fn_token_prefix>  <20> OP_DEFINE",
    "<fn_serialize_out> <21> OP_DEFINE",
  ].join("\n");

  const prevoutScript = [
    VM_BUDGET_PAD_ASM,
    "",
    buildHybridPreludeAsm(pkHex),
    "",
    DYNAMIC_WOTS_TABLE_ASM,
    "",
    fnDefs,
    "",
    SIGHASH_V2_ASM,
    "",
    SLHDSA_VERIFY_BODY_HYBRID_ASM,
  ].join("\n");

  const scenarios: BitauthWalletTemplate["scenarios"] = {
    debug_tx_input_0: {
      name: "Vault Spend (Input 0)",
      description: `Bitauth IDE template for ${params.label ?? "Hybrid SphincsVault"}`,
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
      script:
        "<> // Paste CHIP-2026-06 compound signature here: 0x40 || schnorr_sig(64B) || slhdsa_sig(7856B) || 0x61 (7,922B)",
      unlocks: "prevout_0",
      passes: ["debug_tx_input_0"],
    },
    prevout_0: {
      name: "prevout_0",
      lockingType: "p2sh32",
      script: prevoutScript,
    },
    wots_step_suffix: {
      name: "WOTS+ Chain Step Suffix",
      script: WOTS_STEP_SUFFIX_ASM,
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
      name: "Fn 19: CompactSize VarInt",
      script: FN_VARINT_ASM,
    },
    fn_token_prefix: {
      name: "Fn 20: CashTokens Prefix",
      script: FN_TOKEN_PREFIX_ASM,
    },
    fn_serialize_out: {
      name: "Fn 21: Serialize Output/UTXO",
      script: FN_SERIALIZE_OUT_ASM,
    },
  };

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `SphincsVault Hybrid · ${params.label}`
      : "Hybrid secp256k1 + SLH-DSA-SHA2-128s Verifier",
    description:
      "CHIP-2026-06 Hybrid secp256k1 (Schnorr) + FIPS 205 Pure SLH-DSA-SHA2-128s verifier with CashTokens SIGHASH_UTXOS (0x61) in BCH Script",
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

export async function encodeBitauthIdeImportUrl(template: BitauthWalletTemplate): Promise<string> {
  if (typeof CompressionStream !== "function") {
    throw new Error(
      "CompressionStream is unavailable in this browser — copy the JSON template instead."
    );
  }
  const jsonBytes = new TextEncoder().encode(JSON.stringify(template));
  const stream = new Blob([jsonBytes])
    .stream()
    .pipeThrough(new CompressionStream("deflate"));
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
  return `https://ide.bitauth.com/import-template/${bytesToBase64Url(compressed)}`;
}

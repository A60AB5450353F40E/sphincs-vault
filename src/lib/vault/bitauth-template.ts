/**
 * Annotated Bitauth IDE WalletTemplate (`wallet-template-v0`) builder for
 * CHIP-2026-06 Hybrid Schnorr-secp256k1 + FIPS 205 Pure SLH-DSA-SHA2-128s verifier
 * (CS+CDS, all BCH sighash types, strict NULLFAIL, init flag, P2SH32 self-pinning
 * for DSProofs, non-malleable input filler, modular 'SLH'-namespaced verifier bodies).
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
  supported: ["BCH_2026_05"];
}

const HYBRID_PREFIX_ASM = `// Stack on entry: [compound_sig, mid, compound_pk, init]
// Stack on exit:  [slhdsa_sig, M, slhdsa_pk, init] (or ['', mid, compound_pk, init] if empty sig)
OP_TOALTSTACK                         // Alt: [init]
OP_ROT OP_SIZE OP_IF                  // [[ mid, compound_pk, compound_sig ]]
  // Parse compound_sig: 0x40 || secp_sig (64B) || slhdsa_sig (7,856B) || ht (1B)
  <1> OP_SPLIT                        // [[ len_byte, rest ]]
  OP_SWAP <0x40> OP_EQUALVERIFY       // Strictly require 64B Schnorr (PQ soundness!)
  <64> OP_SPLIT                       // [[ secp_sig, after_secp ]]
  OP_SIZE <7857> OP_NUMEQUALVERIFY    // Exact 7,856B SLH-DSA sig + 1B sighash type
  <7856> OP_SPLIT                     // [[ slhdsa_sig, ht ]]
  OP_SWAP OP_TOALTSTACK               // Alt: [init, slhdsa_sig]

  // Parse 66B compound_pk: secp_pk (33B) || 0x08 || slhdsa_pk (32B)
  <2> OP_ROLL                         // [[ compound_pk ]]
  OP_SIZE <66> OP_NUMEQUALVERIFY
  <33> OP_SPLIT                       // [[ secp_pk, slhdsa_elem ]]
  <1> OP_SPLIT                        // [[ dispatch, slhdsa_pk ]]
  OP_SWAP <0x08> OP_EQUALVERIFY
  OP_TOALTSTACK                       // Alt: [init, slhdsa_sig, slhdsa_pk]

  // Verify secp_sig || ht against TX sighash via OP_CHECKSIGVERIFY
  <2> OP_PICK <2> OP_ROLL OP_CAT      // [[ secp_sig_ht ]]
  OP_OVER                             // [[ secp_pk ]]
  OP_CHECKSIGVERIFY

  // Enforce canonical 32B mid and verify the SAME 64B Schnorr sig via OP_CHECKDATASIGVERIFY
  <2> OP_PICK                         // [[ mid ]]
  OP_SIZE <32> OP_NUMEQUALVERIFY
  OP_SWAP                             // [[ mid, secp_pk ]]
  OP_CHECKDATASIGVERIFY

  // Compute M = SHA256(mid) = HASH256(preimage) -> [M, slhdsa_pk, slhdsa_sig]
  OP_SHA256                           // [[ M ]]
  OP_FROMALTSTACK                     // [[ slhdsa_pk ]]
  OP_FROMALTSTACK                     // [[ slhdsa_sig ]]
OP_ENDIF
OP_ROT OP_ROT                         // [[ slhdsa_sig, M, slhdsa_pk ]]
OP_FROMALTSTACK                       // [[ init ]]  Alt: []`;

const SLHDSA_CDS_BODY_ASM = `// Stack on entry:  [slhdsa_sig (7,856B or ''), msg (<= 9,950B), slhdsa_pk (32B), init (bool)]
// Stack on exit:   [valid (bool)] (strict NULLFAIL: empty sig -> 0, valid -> 1, invalid non-empty -> abort)
// Internal Fn IDs: 0x534c4800..0x534c480f (WOTS+ chains 0..15), 0x534c4810 (Merkle), 0x534c4811 (wots_pkFromSig)
// ============================================================================
// 1. Optional One-Time Table & Helper Registration (Fns 'SLH' || 0x00..0x11)
// ============================================================================
OP_IF
  // Invoking Fn 0x534c48||byte(d) takes [prefix, x], runs steps d..14, and returns [x_15] (consuming prefix).
  <0x77> <0x534c480f> OP_DEFINE         // Fn ...0f (d=15): OP_NIP (0 hashes)
  <wots_step_suffix>                    // [[ wots_step_suffix ]]
  <0x7c5e> OP_OVER OP_CAT               // Step 14 = OP_SWAP || OP_14 || wots_step_suffix [[ wots_chain_14 ]]
  OP_DUP <0x534c480e> OP_DEFINE         // Fn ...0e (d=14): 1-step chain
  <13>                                  // [[ step_k ]]
  OP_BEGIN
    <0x78>                              // OP_OVER
    OP_OVER <80> OP_ADD                 // Opcode byte OP_k (0x50 + k, for k = 1..13)
    OP_CAT
    <3> OP_PICK OP_CAT                  // Step k = OP_OVER || OP_k || wots_step_suffix
    OP_ROT OP_CAT                       // Prepend step k to body(k+1) [[ wots_chain_k ]]
    OP_TUCK OP_OVER
    <0x534c48> OP_SWAP OP_CAT           // Fn ID: 'SLH' || byte(k) [[ fn_id ]]
    OP_DEFINE                           // Register Fn ...01..0d, keep body(k)
    OP_1SUB OP_IFDUP OP_NOT
  OP_UNTIL
  OP_SWAP
  <0x780100>                            // Step 0 prefix: OP_OVER <0x00> (1-byte zero)
  OP_SWAP OP_CAT
  OP_SWAP OP_CAT                        // [[ wots_chain_0 ]]
  <0x534c4800> OP_DEFINE                // Fn ...00 (d=0): full 15-step chain (steps 0..14)

  <fn_merkle>  <0x534c4810> OP_DEFINE
  <fn_wots_pk> <0x534c4811> OP_DEFINE
OP_ENDIF

// ============================================================================
// 2. Strict NULLFAIL Empty-Signature Check & SLH-DSA Verification
// ============================================================================
OP_ROT                                  // [[ msg, slhdsa_pk, slhdsa_sig ]]
OP_SIZE OP_DUP OP_IF
  <7856> OP_NUMEQUALVERIFY              // Enforce exact 7,856B SLH-DSA sig
  OP_SWAP OP_SIZE <32> OP_NUMEQUALVERIFY // Enforce exact 32B SLH-DSA pubkey

  // Split PK & signature, compute FIPS 205 Pure SLH-DSA H_msg (ctx = '', m = 30B)
  <16> OP_SPLIT                                          // [[ pk_seed, pk_root ]]
  OP_DUP OP_TOALTSTACK                                   // Altstack: [pk_root]

  <2> OP_ROLL
  <16> OP_SPLIT                                          // [[ R, sig_rest ]]
  <2912> OP_SPLIT                                        // [[ sig_fors, sig_ht ]]
  OP_TOALTSTACK                                          // Altstack: [pk_root, sig_ht]
  OP_TOALTSTACK                                          // Altstack: [pk_root, sig_ht, sig_fors]

  // inner  = SHA256(R || PK.seed || PK.root || 0x0000 || msg)
  // digest = SHA256(R || PK.seed || inner || 0x00000000)[0..30]
  <2> OP_PICK OP_CAT                                     // [[ r_pk_seed ]]
  OP_DUP OP_ROT OP_CAT                                   // [[ r_pk_seed_root ]]
  <0x0000> OP_CAT                                        // || 0x00 || 0x00
  <3> OP_ROLL OP_CAT                                     // || msg
  OP_SHA256                                              // [[ h_msg_inner ]]
  OP_CAT                                                 // R || PK.seed || inner
  <0> <4> OP_NUM2BIN OP_CAT                              // || MGF1 counter 0 (0x00000000)
  OP_SHA256
  <30> OP_SPLIT OP_DROP                                  // [[ digest_30B ]]

  // Pad PK.seed to 64-byte SHA-256 block size (PK.seed || 48 zero bytes)
  OP_SWAP
  <0> <48> OP_NUM2BIN
  OP_CAT                                                 // [[ pk_seed_pad ]]
  OP_SWAP

  // Split digest into md (21B = 168b), idx_tree (54b), idx_leaf (9b)
  <21> OP_SPLIT
  <7> OP_SPLIT
  <0x01ff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM             // [[ idx_leaf ]]
  OP_SWAP
  <0x3fffffffffffff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM   // [[ idx_tree ]]
  OP_ROT
  OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM                             // [[ md ]]

  // ==========================================================================
  // 3. FORS Verification (k = 14 trees, height a = 12)
  // ==========================================================================
  // Build compressed ADRS prefixes for FORS_ROOTS (type = 4) and FORS_TREE (type = 3, + 0x000000)
  <3> OP_PICK <0x00> OP_CAT                                      // PK.seed_pad || layer(0)
  <2> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT              // || BE8(idx_tree)
  <3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES                     // [[ kp_be4 ]]
  OP_2DUP
  <0x04> OP_SWAP OP_CAT OP_CAT                                   // || type=4 || BE4(kp)
  <0> <8> OP_NUM2BIN OP_CAT                                      // [[ fors_roots_adrs ]]
  OP_ROT <0x03> OP_CAT OP_ROT OP_CAT <0x000000> OP_CAT           // [[ fors_tree_adrs ]]
  OP_FROMALTSTACK                                                // [[ sig_fors ]]
  OP_ROT OP_TOALTSTACK                                           // Altstack: [pk_root, sig_ht, fors_roots_adrs]

  <0> OP_SWAP <0> <4> OP_ROLL <156>                              // [[ fors_roots, sig_fors, tree_i, md_rem, shift ]]
  OP_BEGIN
    // Extract next 12-bit leaf index from md
    OP_2DUP OP_RSHIFTNUM                                         // [[ idx_i ]]
    OP_DUP <2> OP_PICK OP_LSHIFTNUM
    <3> OP_ROLL OP_SWAP OP_SUB
    OP_ROT OP_ROT

    // Global FORS leaf index = (i << 12) + idx_i
    <3> OP_PICK <12> OP_LSHIFTNUM OP_ADD                         // [[ global_leaf_idx ]]

    // Split 208B from SIG_FORS: 16B secret leaf || 192B auth path (12 * 16B)
    <4> OP_ROLL <208> OP_SPLIT OP_TOALTSTACK
    <16> OP_SPLIT                                                // [[ secret_leaf, fors_auth_path ]]

    // Hash secret leaf at tree_height = 0 (prefix already ends in 0x000000)
    <7> OP_PICK
    <0x00> OP_CAT                                                // BE4(tree_height = 0)
    <3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT            // BE4(tree_index)
    <2> OP_ROLL OP_CAT                                           // || secret_leaf
    OP_SHA256 <16> OP_SPLIT OP_DROP                              // [[ leaf_node ]]

    // Compute 16-byte FORS tree root via Fn 0x534c4810 (height = 12)
    <7> OP_PICK
    <2> OP_ROLL <3> OP_ROLL <3> OP_ROLL
    <12> <0x534c4810> OP_INVOKE                                  // [[ fors_tree_root ]]

    // Append root to accumulator, advance i++ and shift -= 12
    <4> OP_ROLL OP_SWAP OP_CAT                                   // [[ fors_roots ]]
    OP_FROMALTSTACK                                              // [[ sig_fors ]]
    <4> OP_ROLL OP_1ADD                                          // [[ tree_i ]]
    <4> OP_ROLL <4> OP_ROLL <12> OP_SUB                          // [[ md_rem, shift ]]
    <2> OP_PICK <14> OP_NUMEQUAL
  OP_UNTIL
  OP_2DROP OP_2DROP OP_NIP

  // Compress all 14 FORS roots under FORS_ROOTS -> 16-byte fors_pk
  OP_FROMALTSTACK OP_SWAP OP_CAT
  OP_SHA256 <16> OP_SPLIT OP_DROP                                // [[ fors_pk ]]

  // ==========================================================================
  // 4. XMSS Hypertree Verification (d = 7 layers, subtree height h' = 9)
  // ==========================================================================
  <0>                                                            // [[ layer ]]
  OP_BEGIN
    // Split 704B from SIG_HT: 560B WOTS+ sig || 144B XMSS auth path (9 * 16B)
    OP_FROMALTSTACK
    <704> OP_SPLIT OP_TOALTSTACK
    <560> OP_SPLIT OP_TOALTSTACK                                 // [[ wots_sig ]]

    // Build layer/tree ADRS prefix: PK.seed_pad || byte(layer) || BE8(idx_tree)
    <5> OP_PICK
    <2> OP_PICK <1> OP_NUM2BIN OP_CAT
    <4> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT            // [[ layer_tree_prefix ]]
    OP_DUP OP_TOALTSTACK

    // Recover 16-byte WOTS+ public key via Fn 0x534c4811
    <5> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES                   // [[ kp_be4 ]]
    <2> OP_ROLL <4> OP_ROLL                                      // [[ wots_sig, current_node ]]
    <0x534c4811> OP_INVOKE                                       // [[ wots_pk ]]

    // Walk 9-level XMSS Merkle path (type = TREE(2), kp = 0, pad = 0x000000) via Fn 0x534c4810
    OP_FROMALTSTACK <2> <8> OP_NUM2BIN OP_CAT                    // [[ tree_adrs ]]
    OP_FROMALTSTACK                                              // [[ xmss_auth_path ]]
    <5> OP_ROLL <3> OP_ROLL                                      // [[ idx_leaf, wots_pk ]]
    <9> <0x534c4810> OP_INVOKE                                   // [[ xmss_root ]]

    // Advance layer++ and shift indices: idx_leaf = idx_tree & 0x1ff, idx_tree >>= 9
    OP_SWAP OP_1ADD                                              // [[ layer ]]
    <2> OP_ROLL
    OP_DUP <9> OP_RSHIFTNUM                                      // [[ idx_tree_next ]]
    OP_TUCK <9> OP_LSHIFTNUM OP_SUB                              // [[ idx_leaf_next ]]
    OP_SWAP OP_2SWAP
    OP_DUP <7> OP_NUMEQUAL
  OP_UNTIL

  // ==========================================================================
  // 5. Final Cleanup & Strict Root Verification
  // ==========================================================================
  OP_DROP OP_NIP OP_NIP OP_NIP                                   // [[ ht_root ]]
  OP_FROMALTSTACK OP_DROP                                        // Drop empty SIG_HT remainder
  OP_FROMALTSTACK                                                // [[ pk_root ]]
  OP_EQUALVERIFY <1>                                             // Strict NULLFAIL [[ valid ]]
OP_ELSE
  OP_2DROP OP_2DROP <0>                                          // Empty sig -> false [[ valid ]]
OP_ENDIF`;

const VERIFIER_BODY_ASM = `// Stack on entry:  [compound_sig, mid (32B = SHA256(preimage)), compound_pk (66B), init (bool)]
// Stack on exit:   [valid (bool)] (strict NULLFAIL: empty sig -> 0, valid -> 1, invalid non-empty -> abort)
// Internal Fn IDs: 0x534c4800..0x534c4811 ('SLH' || 0x00..0x11)
hybrid_prefix
slhdsa_cds_body`;

const WOTS_STEP_SUFFIX_ASM = `// Shared 7-byte suffix for each WOTS+ hash chain step:
// Steps 0..13: [prefix, x, prefix, byte(step)] -> [prefix, x']
// Step 14:     [x, prefix, 0x0e]               -> [x_15] (consumes prefix)
OP_CAT
OP_SWAP
OP_CAT
OP_SHA256
<16> OP_SPLIT OP_DROP // [[ x_next ]]`;

const FN_MERKLE_ASM = `// Fn 0x534c4810: Walk a Merkle authentication path (shared by FORS and XMSS)
// Input:  [adrs_prefix (81B, ending in 0x000000), auth_path, leaf_idx, leaf_node, tree_height]
// Output: [root_node]
<3> OP_ROLL OP_SWAP
<3> OP_ROLL
<3> OP_ROLL
<3> OP_ROLL
<1>                                            // [[ h ]]
OP_BEGIN
  // Split next 16-byte sibling node from auth_path
  OP_SWAP <16> OP_SPLIT OP_TOALTSTACK          // [[ sibling ]]

  // Compute bit = idx & 1 and idx = idx >> 1
  <3> OP_ROLL
  OP_DUP <1> OP_RSHIFTNUM                      // [[ parent_idx ]]
  OP_TUCK <1> OP_LSHIFTNUM OP_SUB              // [[ parity_bit ]]
  OP_SWAP OP_TOALTSTACK

  // Order (left || right) based on parity bit
  <3> OP_ROLL OP_ROT OP_ROT
  OP_IF
    OP_SWAP
  OP_ENDIF
  OP_CAT                                       // [[ children_32B ]]

  // Build compressed ADRS: adrs_prefix (ends in 0x000000) || byte(h) || BE4(idx >> h)
  OP_FROMALTSTACK                              // [[ parent_idx ]]
  <4> OP_PICK
  <3> OP_PICK <1> OP_NUM2BIN OP_CAT
  OP_OVER <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  OP_ROT OP_CAT                                // [[ parent_preimage ]]

  // Hash parent node (truncated SHA-256, 16 bytes)
  OP_SHA256 <16> OP_SPLIT OP_DROP              // [[ parent_node ]]

  // Advance h++ until h > tree_height
  OP_FROMALTSTACK                              // [[ auth_path_rem ]]
  <3> OP_ROLL OP_1ADD                          // [[ h ]]
  OP_DUP <5> OP_PICK OP_GREATERTHAN
OP_UNTIL
OP_2DROP OP_NIP OP_NIP OP_NIP                  // [[ root_node ]]`;

const FN_WOTS_PK_ASM = `// Fn 0x534c4811: Recover 16-byte WOTS+ public key from 560-byte signature
// Input:  [layer_tree_prefix, kp_be4, wots_sig, msg_16B]
// Output: [wots_pk_16B]

// 1. Compute WOTS+ checksum backward: csum = 480 - sum(32 nibbles of msg_16B)
OP_DUP                                         // [[ msg_rem ]]
<-480> OP_TOALTSTACK                           // Alt: [..., -480]
<16>                                           // [[ byte_i ]]
OP_BEGIN
  OP_1SUB
  OP_TUCK OP_SPLIT                             // [[ msg_rem, byte ]]
  OP_DUP
  <4> OP_RSHIFTBIN OP_BIN2NUM                  // [[ hi_nibble ]]
  OP_SWAP <0x0f> OP_AND OP_BIN2NUM             // [[ lo_nibble ]]
  OP_ADD
  OP_FROMALTSTACK OP_ADD OP_TOALTSTACK
  OP_SWAP
  OP_IFDUP OP_NOT
OP_UNTIL
OP_DROP
OP_FROMALTSTACK OP_NEGATE                      // [[ csum ]]

// 2. Pack msg (16B) || (csum << 4) (2B BE) into a 144-bit BigInt
<4> OP_LSHIFTNUM <2> OP_NUM2BIN OP_REVERSEBYTES // [[ csum_be2 ]]
OP_CAT OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM // [[ packed_144b ]]

// 3. Stash WOTS_PK (type = 1) prefix on altstack, prepare WOTS_HASH (type = 0, + 0x000000) prefix
<3> OP_PICK <0x01> OP_CAT
<3> OP_PICK OP_CAT
<0> <8> OP_NUM2BIN OP_CAT                      // [[ wots_pk_adrs ]]
OP_TOALTSTACK
<3> OP_ROLL <0x00> OP_CAT
<3> OP_ROLL OP_CAT
<0x000000> OP_CAT                              // [[ wots_hash_adrs ]]

// 4. Loop over all 35 chains (32 msg + 3 checksum), extracting 4-bit nibbles
<0> OP_2SWAP <0> <140>                         // [[ endpoints, wots_sig, packed_rem, chain_idx, shift ]]
OP_BEGIN
  // Extract 4-bit digit d = packed >> shift; packed -= d << shift
  <2> OP_PICK OP_OVER OP_RSHIFTNUM             // [[ digit_d ]]
  OP_DUP <2> OP_PICK OP_LSHIFTNUM
  <4> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_ROT

  // Split next 16-byte signature chunk
  <4> OP_ROLL <16> OP_SPLIT OP_TOALTSTACK      // [[ sig_chunk ]]

  // Build chain prefix: wots_hash_prefix (ends in 0x000000) || byte(chain_idx) || 0x000000
  <6> OP_PICK
  <5> OP_PICK <1> OP_NUM2BIN OP_CAT
  <0x000000> OP_CAT                            // [[ chain_prefix ]]

  // Dynamic dispatch into Fn 0x534c48||byte(d) (runs steps d..14 and consumes chain_prefix)
  OP_SWAP OP_ROT
  <0x534c48> OP_SWAP <1> OP_NUM2BIN OP_CAT     // [[ chain_fn_id ]]
  OP_INVOKE                                    // [[ chain_endpoint ]]

  // Append endpoint to accumulator, advance chain_idx++ and shift -= 4
  <4> OP_ROLL OP_SWAP OP_CAT                   // [[ endpoints ]]
  OP_FROMALTSTACK                              // [[ wots_sig_rem ]]
  <3> OP_ROLL <4> OP_ROLL OP_1ADD              // [[ chain_idx ]]
  <4> OP_ROLL <4> OP_SUB                       // [[ shift ]]
  OP_OVER <35> OP_NUMEQUAL
OP_UNTIL
OP_2DROP OP_2DROP OP_NIP

// 5. Compress all 35 endpoints under WOTS_PK -> 16-byte wots_pk
OP_FROMALTSTACK OP_SWAP OP_CAT
OP_SHA256 <16> OP_SPLIT OP_DROP                // [[ wots_pk ]]`;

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

  const prevoutScript = [
    "// [0] P2SH32 self-pinning preamble (12B): bind signed redeemScript to exact UTXO locking bytecode (DSProof support)",
    "<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT // [[ expected_p2sh32 ]]",
    "OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
    "",
    "// [1] Non-malleable VM budget padding check (6B): verifies 1,024 zero-byte filler pushed by input_0",
    "<0> <1024> OP_NUM2BIN OP_EQUALVERIFY",
    "",
    "// [2] Per-UTXO compound public key (66B) and table init flag (<1>)",
    `<0x${pkHex}> // [[ compound_pk ]]`,
    "<1> // [[ init ]]",
    "",
    "// [3] Static, auditable verifier body (hybrid_prefix || slhdsa_cds_body)",
    "verifier_body",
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
      script: [
        "<> // [[ compound_sig ]] Paste CHIP-2026-06 compound signature here (0x40 || schnorr_sig(64B) || slhdsa_sig(7856B) || ht(1B))",
        "<> // [[ mid ]] Paste 32B mid-hash = SHA256(sighash_preimage)",
        "<$(<0><1024>OP_NUM2BIN)> // [[ filler ]]",
      ].join("\n"),
      unlocks: "prevout_0",
      passes: ["debug_tx_input_0"],
    },
    prevout_0: {
      name: "prevout_0",
      lockingType: "p2sh32",
      script: prevoutScript,
    },
    verifier_body: {
      name: "Hybrid Schnorr-secp256k1 + SLH-DSA-SHA2-128s Verifier Body",
      script: VERIFIER_BODY_ASM,
    },
    hybrid_prefix: {
      name: "CHIP-2026-06 Hybrid Schnorr + CDS Prefix",
      script: HYBRID_PREFIX_ASM,
    },
    slhdsa_cds_body: {
      name: "FIPS 205 Pure SLH-DSA-SHA2-128s CheckDataSig Body",
      script: SLHDSA_CDS_BODY_ASM,
    },
    wots_step_suffix: {
      name: "WOTS+ Chain Step Suffix",
      script: WOTS_STEP_SUFFIX_ASM,
    },
    fn_merkle: {
      name: "Fn 0x534c4810: Merkle Auth Path",
      script: FN_MERKLE_ASM,
    },
    fn_wots_pk: {
      name: "Fn 0x534c4811: wots_pkFromSig",
      script: FN_WOTS_PK_ASM,
    },
  };

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `SphincsVault Hybrid · ${params.label}`
      : "Hybrid Schnorr-secp256k1 + SLH-DSA-SHA2-128s Verifier",
    description:
      "CHIP-2026-06 Hybrid Schnorr-secp256k1 + FIPS 205 Pure SLH-DSA-SHA2-128s verifier (CS+CDS, all BCH sighash types, strict NULLFAIL, init flag, P2SH32 self-pinning for DSProofs, non-malleable input filler, modular 'SLH'-namespaced verifier bodies) in BCH Script",
    entities: {},
    scenarios,
    scripts,
    supported: ["BCH_2026_05"],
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

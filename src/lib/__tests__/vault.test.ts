import { describe, expect, it } from "vitest";
import { inflateSync } from "node:zlib";
import { sha256 } from "@noble/hashes/sha2.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  decodeTransactionBch,
  encodeTransactionBch,
  walletTemplateToCompilerBch,
} from "@bitauth/libauth";
import { bytesToHex, hexToBytes } from "../crypto/bytes";
import { secp256k1DerivePubkey33 } from "../crypto/schnorr";
import { buildHybridCompoundPubkey } from "../crypto/secp256k1-check";
import {
  slhdsaKeygenSeeded,
  slhdsaSign,
  slhdsaValidateSeckey,
  slhdsaVerify,
} from "../crypto/slhdsa128s";
import { decodeAddress, encodeCashAddr } from "../bch/cashaddr";
import {
  formatTokenAmount,
  formatTokenAmountForInput,
  formatTokenDisplay,
  mergeBcmrEntries,
  parseBcmrIndexerPayload,
  parseTokenAmountToRaw,
  resolveBcmrForUtxos,
  sanitizeBcmrMediaUri,
} from "../bch/bcmr";
import { BCH_NETWORKS } from "../network/config";
import { parseBchToSats } from "../format";
import {
  buildVaultBitauthTemplate,
  encodeBitauthIdeImportUrl,
} from "../vault/bitauth-template";
import {
  buildSlhDsaCheckDataSigScript,
  compileVaultContract,
  encodeMinimalPush,
} from "../vault/script";
import {
  buildWalletAnchorMessage,
  computeWalletAnchor,
  createWatchOnlyVault,
  decryptVaultBackup,
  deriveDeterministicVault,
  deriveMasterSecretFromMnemonic,
  deriveMasterSecretFromWallet,
  deriveVaultSecp256k1PrivKey32,
  deriveVaultSeed48,
  encryptVaultBackup,
  estimatePassphraseBits,
  generatePqVaultMnemonic,
  generateQuantumPassphrase,
  importSpendableVault,
  isPassphraseQuantumSafe,
  isValidPqMnemonic,
} from "../vault/derivation";
import {
  buildAndSignVaultSpend,
  buildDepositWcRequest,
  fulcrumTokenToLibauth,
  getMinTokenOutputSat,
  getOutputDustThreshold,
} from "../vault/transactions";
import { evaluateInputWithLibauth, verifyTransactionWithLibauth } from "../vault/vm";

const TEST_SEED_48 = hexToBytes(
  "00112233445566778899aabbccddeeff0123456789abcdef00112233445566778899aabbccddeeff0123456789abcdef"
);
const TEST_KP = slhdsaKeygenSeeded(TEST_SEED_48);
const TEST_SECP_PRIV = hexToBytes(
  "1111111111111111111111111111111111111111111111111111111111111111"
);
const TEST_SECP_PUB33 = secp256k1DerivePubkey33(TEST_SECP_PRIV);
const TEST_COMPOUND_PK66 = buildHybridCompoundPubkey(TEST_SECP_PUB33, TEST_KP.publicKey);
const TEST_CONTRACT = compileVaultContract(
  TEST_COMPOUND_PK66,
  "bitcoincash",
  "v3-hybrid-cashtokens"
);

const RECIPIENT_PLAIN = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";
const RECIPIENT_TOKEN = encodeCashAddr(
  "bitcoincash",
  "p2pkh",
  decodeAddress(RECIPIENT_PLAIN, "bitcoincash").hash,
  true
);
const CHIPNET_PLAIN = encodeCashAddr(
  "bchtest",
  "p2pkh",
  decodeAddress(RECIPIENT_PLAIN, "bitcoincash").hash
);
const TEST_CATEGORY = "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5";

describe("CHIP-2026-06 Hybrid Schnorr + FIPS 205 SLH-DSA-SHA2-128s Vault + @bitauth/libauth BCH_2026_05 VM", () => {
  // ═══════════════════════════════════════════════════════════════════════════
  // 1. OFFICIAL NIST FIPS 205 (Section 11.2 SHA2) ACVP KNOWN-ANSWER TESTS
  // ═══════════════════════════════════════════════════════════════════════════
  it("matches official NIST FIPS 205 ACVP SLH-DSA-SHA2-128s KeyGen tcId=1, deterministic SigGen (@noble/post-quantum exact match), and pure BCH Script CHECKDATASIG", () => {
    const acvpSeed48 = hexToBytes(
      "173D04C938C1C36BF289C3C022D04B14" + // SK.seed
        "63AE23C41AA546DA589774AC20B745C4" + // SK.prf
        "0D794777914C99766827F0F09CA972BE" // PK.seed
    );
    const expectedPkHex = "0d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c";
    const kp = slhdsaKeygenSeeded(acvpSeed48);
    expect(bytesToHex(kp.publicKey)).toBe(expectedPkHex);
    expect(bytesToHex(kp.secretKey)).toBe(
      "173d04c938c1c36bf289c3c022d04b1463ae23c41aa546da589774ac20b745c4" + expectedPkHex
    );

    const nobleKp = slh_dsa_sha2_128s.keygen(acvpSeed48);
    expect(bytesToHex(nobleKp.publicKey)).toBe(expectedPkHex);
    expect(bytesToHex(nobleKp.secretKey)).toBe(bytesToHex(kp.secretKey));

    const msg32 = hexToBytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    const addrnd = hexToBytes("aabbccddeeff00112233445566778899");
    const sig = slhdsaSign(kp.secretKey, msg32, { addrnd });
    const nobleSig = slh_dsa_sha2_128s.sign(msg32, nobleKp.secretKey, { extraEntropy: addrnd });
    expect(sig.length).toBe(7856);
    expect(bytesToHex(sig)).toBe(bytesToHex(nobleSig));
    expect(bytesToHex(sha256(sig))).toBe(
      "e65c96de7b0be6b1a5ba5023c3673cc2dca5101e7e2c212bc37747564fd11b92"
    );
    expect(slhdsaVerify(kp.publicKey, nobleSig, msg32)).toBe(true);
    expect(slh_dsa_sha2_128s.verify(sig, msg32, nobleKp.publicKey)).toBe(true);

    const checkDataSigRedeem = buildSlhDsaCheckDataSigScript().toBytes();
    const locking = decodeAddress(RECIPIENT_PLAIN, "bitcoincash").lockingScript;
    const redeemHash = sha256(sha256(checkDataSigRedeem));
    const p2sh32Lock = Uint8Array.from([0xaa, 0x20, ...redeemHash, 0x87]);
    const unlocking = Uint8Array.from([
      ...encodeMinimalPush(sig),
      ...encodeMinimalPush(kp.publicKey),
      ...encodeMinimalPush(msg32),
      ...encodeMinimalPush(checkDataSigRedeem),
    ]);
    const tx = {
      version: 2,
      inputs: [
        {
          outpointIndex: 0,
          outpointTransactionHash: new Uint8Array(32).fill(1),
          sequenceNumber: 0xffffffff,
          unlockingBytecode: unlocking,
        },
      ],
      outputs: [{ lockingBytecode: locking, valueSatoshis: 1000n }],
      locktime: 0,
    };
    const vmRes = evaluateInputWithLibauth(
      tx,
      [{ lockingBytecode: p2sh32Lock, valueSatoshis: 2000n }],
      0
    );
    expect(vmRes.standardValid).toBe(true);
    expect(vmRes.consensusValid).toBe(true);
    expect(vmRes.signatureCheckCount).toBe(0);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 2. HYBRID BITAUTH IDE TEMPLATE BYTE-FOR-BYTE MATCH
  // ═══════════════════════════════════════════════════════════════════════════
  it("compiles byte-for-byte identical P2SH32 redeemScript & lockingBytecode to the CHIP-2026-06 Hybrid Bitauth IDE template", async () => {
    const templateCompoundPkHex =
      "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
      "08" +
      "e76a8e57b1238d95213301c78c089c0e53558c9f0cbb937df0ccfdda6739ef4a";
    const compiled = compileVaultContract(
      hexToBytes(templateCompoundPkHex),
      "bitcoincash",
      "v3-hybrid-cashtokens"
    );
    expect(compiled.redeemScript.length).toBe(690);
    expect(compiled.expectedScriptSigBytes).toBe(9745);
    expect(compiled.expectedScriptSigBytes).toBeLessThanOrEqual(10_000);

    const tpl = buildVaultBitauthTemplate({
      compoundPubkey66Hex: templateCompoundPkHex,
      label: "Hybrid Verifier",
    });

    const p2shCompiler = walletTemplateToCompilerBch(tpl);
    const p2shCompiled = p2shCompiler.generateBytecode({ data: {}, scriptId: "prevout_0" });
    expect(p2shCompiled.success).toBe(true);
    if (!p2shCompiled.success) throw new Error(JSON.stringify(p2shCompiled.errors));
    expect(bytesToHex(p2shCompiled.bytecode)).toBe(compiled.lockingScriptHex);

    const rawTpl = structuredClone(tpl);
    delete rawTpl.scripts.prevout_0.lockingType;
    const rawCompiler = walletTemplateToCompilerBch(rawTpl);
    const rawCompiled = rawCompiler.generateBytecode({ data: {}, scriptId: "prevout_0" });
    expect(rawCompiled.success).toBe(true);
    if (!rawCompiled.success) throw new Error(JSON.stringify(rawCompiled.errors));
    expect(rawCompiled.bytecode.length).toBe(compiled.redeemScript.length);
    expect(bytesToHex(rawCompiled.bytecode)).toBe(compiled.redeemScriptHex);

    const ideUrl = await encodeBitauthIdeImportUrl(tpl);
    expect(ideUrl.startsWith("https://ide.bitauth.com/import-template/")).toBe(true);
    const b64url = ideUrl.slice("https://ide.bitauth.com/import-template/".length);
    const inflated = JSON.parse(
      inflateSync(Buffer.from(b64url, "base64url")).toString("utf8")
    ) as { name: string };
    expect(inflated.name).toBe(tpl.name);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 3. DETERMINISTIC HYBRID DERIVATION, IMPORT VALIDATION & ENCRYPTED BACKUP V2
  // ═══════════════════════════════════════════════════════════════════════════
  it("derives deterministic domain-separated hybrid keys, validates imports, and encrypts/decrypts v2 backups", async () => {
    const anchorMsg = buildWalletAnchorMessage("mainnet");
    expect(bytesToHex(sha256(new TextEncoder().encode(anchorMsg)))).toBe(
      "6406af65c7eade09eb5681f86008f6177b456f7feac7f4ec5090b22259847b01"
    );
    const anchor = computeWalletAnchor("IA==frozen-kat-signature-vector-0001");
    expect(bytesToHex(anchor)).toBe(
      "ebb913f9b62b3c3ca31616aa376d448d1cc09164e5e2e42bd332569900cb73da"
    );
    const strongPass =
      "abandon-ability-able-about-above-absent-absorb-abstract-absurd-abuse-access-accident";
    const msW = deriveMasterSecretFromWallet(anchor, strongPass);
    expect(bytesToHex(msW)).toBe(
      "59feec8bd3ff71db98647b87a6d0062d40b4ef78505387ea887b2a927facd5be4954df3647b276b5b2c971f136138e565e341b69b11b8965609bd37aac828ad8"
    );

    const secp0 = deriveVaultSecp256k1PrivKey32(msW, "mainnet", "v3-hybrid-cashtokens", 0);
    const seed0 = deriveVaultSeed48(msW, "mainnet", "v3-hybrid-cashtokens", 0);
    expect(secp0.length).toBe(32);
    expect(seed0.length).toBe(48);
    expect(bytesToHex(secp0)).not.toBe(bytesToHex(seed0.subarray(0, 32)));

    const v0 = deriveDeterministicVault({
      masterSecret64: msW,
      index: 0,
      network: "mainnet",
      version: "v3-hybrid-cashtokens",
      sourceMode: "wallet-passphrase",
      quantumSafe: true,
    });
    const v0Again = deriveDeterministicVault({
      masterSecret64: msW,
      index: 0,
      network: "mainnet",
      version: "v3-hybrid-cashtokens",
      sourceMode: "wallet-passphrase",
      quantumSafe: true,
    });
    const v1 = deriveDeterministicVault({
      masterSecret64: msW,
      index: 1,
      network: "mainnet",
      version: "v3-hybrid-cashtokens",
      sourceMode: "wallet-passphrase",
      quantumSafe: true,
    });

    expect(v0.record.compoundPubkey66Hex).toBe(v0Again.record.compoundPubkey66Hex);
    expect(v0.record.tokenCashAddr).toBe(v0Again.record.tokenCashAddr);
    expect(v0.record.compoundPubkey66Hex.length).toBe(132);
    expect(v0.record.compoundPubkey66Hex.slice(66, 68)).toBe("08");
    expect(v0.record.tokenCashAddr.startsWith("bitcoincash:r")).toBe(true);
    expect(v1.record.compoundPubkey66Hex).not.toBe(v0.record.compoundPubkey66Hex);
    expect(v1.record.secp256k1Pubkey33Hex).not.toBe(v0.record.secp256k1Pubkey33Hex);
    expect(v1.record.slhdsaPubkey32Hex).not.toBe(v0.record.slhdsaPubkey32Hex);

    const msM = deriveMasterSecretFromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "pq-test"
    );
    expect(bytesToHex(msM)).toBe(
      "715d6b61c2871fb8e3e719e038c09685fb2947fb926c2880e46e6a9697fd0ea4b43c984e01a2b07693fb4ed8920e9352e366aadc7f6c1fe8d6eb589d6e5522a0"
    );

    // Watch-only hybrid vault validation
    const watchRec = createWatchOnlyVault({
      compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
      network: "mainnet",
    });
    expect(watchRec.tokenCashAddr.startsWith("bitcoincash:r")).toBe(true);
    expect(watchRec.cashAddr.startsWith("bitcoincash:p")).toBe(true);
    expect(() =>
      createWatchOnlyVault({
        compoundPubkey66Hex:
          TEST_CONTRACT.secp256k1Pubkey33Hex + "09" + TEST_CONTRACT.slhdsaPubkey32Hex,
        network: "mainnet",
      })
    ).toThrow(/dispatch byte/i);

    // Corrupted SLH-DSA key or invalid secp256k1 key MUST be rejected
    const corruptedSk = TEST_KP.secretKey.slice();
    corruptedSk[63] ^= 0x01;
    expect(() => slhdsaValidateSeckey(corruptedSk)).toThrow(/PK\.root/);
    expect(() =>
      importSpendableVault({
        secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
        slhdsaSeckeyOrSeedHex: bytesToHex(corruptedSk),
        network: "mainnet",
        version: "v3-hybrid-cashtokens",
      })
    ).toThrow(/PK\.root/);
    expect(() =>
      importSpendableVault({
        secp256k1PrivKeyHex: "00".repeat(32),
        slhdsaSeckeyOrSeedHex: bytesToHex(TEST_KP.secretKey),
        network: "mainnet",
        version: "v3-hybrid-cashtokens",
      })
    ).toThrow(/secp256k1/i);

    // Valid combined 96-byte (192 hex) and 80-byte (160 hex) imports succeed
    const validImport96 = importSpendableVault({
      combinedSecretHex: bytesToHex(TEST_SECP_PRIV) + bytesToHex(TEST_KP.secretKey),
      network: "mainnet",
      version: "v3-hybrid-cashtokens",
    });
    expect(validImport96.record.compoundPubkey66Hex).toBe(TEST_CONTRACT.compoundPubkey66Hex);
    const validImport80 = importSpendableVault({
      combinedSecretHex: bytesToHex(TEST_SECP_PRIV) + bytesToHex(TEST_SEED_48),
      network: "mainnet",
      version: "v3-hybrid-cashtokens",
    });
    expect(validImport80.record.compoundPubkey66Hex).toBe(TEST_CONTRACT.compoundPubkey66Hex);

    // Conservative passphrase strength & BIP-39 validation
    expect(isPassphraseQuantumSafe("password")).toBe(false);
    expect(isPassphraseQuantumSafe("correct-horse-battery-staple")).toBe(false);
    expect(estimatePassphraseBits("password").tier).toBe("weak");
    expect(isPassphraseQuantumSafe(strongPass)).toBe(true);
    const generatedPhrase = generateQuantumPassphrase(12);
    expect(generatedPhrase.includes("-")).toBe(false);
    expect(generatedPhrase.split(" ").length).toBe(12);
    expect(isValidPqMnemonic(generatedPhrase)).toBe(true);
    expect(isPassphraseQuantumSafe(generatedPhrase)).toBe(true);
    expect(estimatePassphraseBits(generatedPhrase).bits).toBe(128);
    expect(generatePqVaultMnemonic().split(" ").length).toBe(12);
    expect(isValidPqMnemonic(generatePqVaultMnemonic())).toBe(true);
    expect(generatePqVaultMnemonic(256).split(" ").length).toBe(24);
    expect(isValidPqMnemonic(generatePqVaultMnemonic(256))).toBe(true);
    expect(
      isValidPqMnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
      )
    ).toBe(false);
    expect(
      isValidPqMnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
      )
    ).toBe(false);
    expect(
      isValidPqMnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
      )
    ).toBe(true);

    // AES-256-GCM Encrypted Backup v2 round-trip & wrong-passphrase rejection
    const encrypted = await encryptVaultBackup({
      record: v0.record,
      secp256k1PrivKey: v0.secp256k1PrivKey,
      slhdsaSecretKey: v0.slhdsaSecretKey,
      slhdsaSeed48: v0.slhdsaSeed48,
      backupPassphrase: "backup-vault-passphrase-2026!",
    });
    expect(encrypted.format).toBe("bch-sphincs-vault-encrypted-backup-v2");
    const serialized = JSON.stringify(encrypted);
    expect(serialized).not.toContain(bytesToHex(v0.secp256k1PrivKey));
    expect(serialized).not.toContain(bytesToHex(v0.slhdsaSecretKey));
    const decrypted = await decryptVaultBackup(encrypted, "backup-vault-passphrase-2026!");
    expect(decrypted.secp256k1PrivKeyHex).toBe(bytesToHex(v0.secp256k1PrivKey));
    expect(decrypted.slhdsaSeckeyHex).toBe(bytesToHex(v0.slhdsaSecretKey));
    expect(decrypted.compoundPubkey66Hex).toBe(v0.record.compoundPubkey66Hex);
    await expect(decryptVaultBackup(encrypted, "wrong-passphrase")).rejects.toThrow();

    // Cross-network address prefix validation & exact decimal parseBchToSats
    expect(() => decodeAddress(RECIPIENT_PLAIN, "bchtest", true)).toThrow(/network mismatch/i);
    expect(() => decodeAddress(CHIPNET_PLAIN, "bitcoincash", true)).toThrow(/network mismatch/i);
    expect(parseBchToSats("0")).toBe(0n);
    expect(parseBchToSats("0.00000546")).toBe(546n);
    expect(parseBchToSats("0.29")).toBe(29_000_000n);
    expect(parseBchToSats("21000000")).toBe(2_100_000_000_000_000n);
    expect(() => parseBchToSats("-1")).toThrow();
    expect(() => parseBchToSats("0.123456789")).toThrow();
  }, 30_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 4. DYNAMIC BCHN DUST THRESHOLD
  // ═══════════════════════════════════════════════════════════════════════════
  it("computes exact dynamic BCHN GetDustThreshold across plain BCH, pure FT, and 128-byte May 2026 NFT commitments", () => {
    const p2pkhLock = decodeAddress(RECIPIENT_PLAIN, "bitcoincash").lockingScript;
    const p2sh32Lock = TEST_CONTRACT.lockingScript;
    const catBytes = hexToBytes(TEST_CATEGORY);

    expect(getOutputDustThreshold({ lockingBytecode: p2pkhLock, valueSatoshis: 0n })).toBe(546n);
    expect(getOutputDustThreshold({ lockingBytecode: p2sh32Lock, valueSatoshis: 0n })).toBe(576n);
    expect(
      getOutputDustThreshold({
        lockingBytecode: Uint8Array.of(0x6a, 0x02, 0x68, 0x69),
        valueSatoshis: 0n,
      })
    ).toBe(0n);

    const pureFtP2pkh = {
      lockingBytecode: p2pkhLock,
      valueSatoshis: 0n,
      token: { amount: 2_100_000_000_000_000n, category: catBytes },
    };
    expect(getOutputDustThreshold(pureFtP2pkh)).toBe(675n);
    expect(getMinTokenOutputSat(pureFtP2pkh)).toBe(800n);

    const maxNftP2pkh = {
      lockingBytecode: p2pkhLock,
      valueSatoshis: 0n,
      token: {
        amount: 2_100_000_000_000_000n,
        category: catBytes,
        nft: { capability: "mutable" as const, commitment: new Uint8Array(128).fill(0xab) },
      },
    };
    const maxNftP2sh32 = { ...maxNftP2pkh, lockingBytecode: p2sh32Lock };
    expect(getOutputDustThreshold(maxNftP2pkh)).toBe(1062n);
    expect(getMinTokenOutputSat(maxNftP2pkh)).toBe(1062n);
    expect(getOutputDustThreshold(maxNftP2sh32)).toBe(1092n);
    expect(getMinTokenOutputSat(maxNftP2sh32)).toBe(1092n);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 5. TRI-FOLD CASE 1: Hybrid Plain BCH (no CashTokens at all)
  // ═══════════════════════════════════════════════════════════════════════════
  it("Hybrid Tri-Fold [1/3]: Plain BCH spend (exact 546 sat dust + vault change) passes @bitauth/libauth BCH_2026_05 standard VM", () => {
    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "1111111111111111111111111111111111111111111111111111111111111111",
          vout: 0,
          valueSat: 30_000n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
        },
      ],
      recipientAddress: RECIPIENT_PLAIN,
      bchAmountSat: 546n,
      sendMaxBch: false,
      changeLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].sighashType).toBe(0x61);
    expect(signed.inputs[0].schnorrSelfVerified).toBe(true);
    expect(signed.inputs[0].slhdsaSelfVerified).toBe(true);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(2);
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(546n);
    expect(signed.outputs[0].token).toBeUndefined();
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(15_000n);

    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);
    decoded.outputs[0].valueSatoshis -= 1n;
    const src = [{ lockingBytecode: TEST_CONTRACT.lockingScript, valueSatoshis: 30_000n }];
    expect(verifyTransactionWithLibauth(decoded, src).consensusValid).toBe(false);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 6. TRI-FOLD CASE 2: Hybrid CashTokens with MINIMAL satoshi amounts
  // ═══════════════════════════════════════════════════════════════════════════
  it("Hybrid Tri-Fold [2a/3]: Minimal-satoshi CashTokens (800 sat FT + 30k plain BCH vault UTXO) multi-input spend passes @bitauth/libauth VM", () => {
    const pureFtToken = { amount: "500000", category: TEST_CATEGORY };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "2222222222222222222222222222222222222222222222222222222222222222",
          vout: 0,
          valueSat: 800n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
          token: pureFtToken,
        },
        {
          txid: "3333333333333333333333333333333333333333333333333333333333333333",
          vout: 1,
          valueSat: 30_000n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 500_000n,
        sendNft: false,
      },
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs.length).toBe(2);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(2);
    expect(signed.inputs[1].vmMetrics.signatureCheckCount).toBe(2);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(800n);
    expect(signed.outputs[0].token?.amount).toBe("500000");
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(5_000n);
  }, 90_000);

  it("Hybrid Tri-Fold [2b/3]: Standalone minimal-satoshi CashToken UTXO (1,092 sat 128B May 2026 NFT) with external wallet P2PKH fee sponsor passes @bitauth/libauth VM", () => {
    const maxCommitmentHex = bytesToHex(new Uint8Array(128).fill(0x42));
    const nftToken128 = {
      amount: "1000",
      category: TEST_CATEGORY,
      nft: {
        capability: "mutable" as const,
        commitment: maxCommitmentHex,
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "4444444444444444444444444444444444444444444444444444444444444444",
          vout: 0,
          valueSat: 1092n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
          token: nftToken128,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 1000n,
        sendNft: true,
        nftCapability: "mutable",
        nftCommitmentHex: maxCommitmentHex,
      },
      feeSponsor: {
        walletAddress: RECIPIENT_PLAIN,
        plainUtxos: [
          {
            height: 980260,
            tx_hash: "5555555555555555555555555555555555555555555555555555555555555555",
            tx_pos: 0,
            value: 25_000,
          },
        ],
      },
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(true);
    expect(signed.feeSponsorWcRequest).toBeDefined();
    expect(signed.feeSponsorWcRequest!.sourceOutputs.length).toBe(2);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].vmMetrics.standardValid).toBe(true);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(2);
    expect(BigInt(signed.outputs[0].valueSat)).toBeGreaterThanOrEqual(1038n);
    expect(BigInt(signed.outputs[0].valueSat)).toBeLessThanOrEqual(1062n);
    expect(signed.outputs[0].token?.nft?.commitment).toBe(maxCommitmentHex);
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(10_000n);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 7. TRI-FOLD CASE 3: Hybrid CashTokens with ABOVE-MINIMAL satoshis
  //    + BOTH-LEG TAMPERING & EMPTY-COMMITMENT IMMUTABLE NFT TESTS
  // ═══════════════════════════════════════════════════════════════════════════
  it("Hybrid Tri-Fold [3a/3]: Above-minimal satoshi CashTokens (20k sats + 64-bit FT + mutable NFT sweep) passes @bitauth/libauth VM & rejects tampering on either leg", () => {
    const inputToken = {
      amount: "2100000000000000",
      category: TEST_CATEGORY,
      nft: {
        capability: "mutable" as const,
        commitment: bytesToHex(new TextEncoder().encode("SPHINCS+ v1")),
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "b55a54690eb22a0d7190ea1fb56209175a56db37b6d9e266729b4093e59fa39b",
          vout: 0,
          valueSat: 20_000n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
          token: inputToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 8_500n,
      sendMaxBch: true,
      changeLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 2_100_000_000_000_000n,
        sendNft: true,
        nftCapability: "mutable",
        nftCommitmentHex: bytesToHex(new TextEncoder().encode("PQ-SPENT-SLH-DSA-128s")),
      },
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(2);
    expect(signed.inputs[0].vmMetrics.scriptSigBytes).toBe(TEST_CONTRACT.expectedScriptSigBytes);

    const sourceOutputs = [
      {
        lockingBytecode: TEST_CONTRACT.lockingScript,
        valueSatoshis: 20_000n,
        token: fulcrumTokenToLibauth(inputToken),
      },
    ];
    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);

    // Tamper FT amount -> FAIL
    const txTamperFt = structuredClone(decoded);
    txTamperFt.outputs[0].token!.amount -= 1n;
    expect(verifyTransactionWithLibauth(txTamperFt, sourceOutputs).consensusValid).toBe(false);

    // Tamper NFT commitment -> FAIL
    const txTamperComm = structuredClone(decoded);
    txTamperComm.outputs[0].token!.nft!.commitment = new TextEncoder().encode("TAMPERED");
    expect(verifyTransactionWithLibauth(txTamperComm, sourceOutputs).consensusValid).toBe(false);

    // Strip token -> FAIL
    const txStripTok = structuredClone(decoded);
    delete txStripTok.outputs[0].token;
    expect(verifyTransactionWithLibauth(txStripTok, sourceOutputs).consensusValid).toBe(false);

    // Flip 1 bit in 1,024B input filler (3B + 7922B + 1B + 66B + 1B + 32B + 3B + offset 0) -> FAIL
    const txFlipFiller = structuredClone(decoded);
    txFlipFiller.inputs[0].unlockingBytecode[3 + 7922 + 1 + 66 + 1 + 32 + 3] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipFiller, sourceOutputs).consensusValid).toBe(false);

    // Flip 1 bit in Schnorr leg (OP_PUSHDATA2 3B + frame len 1B + offset 10) -> FAIL
    const txFlipSchnorr = structuredClone(decoded);
    txFlipSchnorr.inputs[0].unlockingBytecode[3 + 1 + 10] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipSchnorr, sourceOutputs).consensusValid).toBe(false);

    // Flip 1 bit in SLH-DSA leg (OP_PUSHDATA2 3B + frame len 1B + Schnorr 64B + offset 100) -> FAIL
    const txFlipSlhdsa = structuredClone(decoded);
    txFlipSlhdsa.inputs[0].unlockingBytecode[3 + 1 + 64 + 100] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipSlhdsa, sourceOutputs).consensusValid).toBe(false);

    // Flip 1 bit in compound_pk (3B push + 7922B sig + 1B push + offset 10) -> FAIL
    const txFlipPk = structuredClone(decoded);
    txFlipPk.inputs[0].unlockingBytecode[3 + 7922 + 1 + 10] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipPk, sourceOutputs).consensusValid).toBe(false);

    // Flip 1 bit in mid-hash (3B push + 7922B sig + 1B push + 66B pk + 1B push + offset 5) -> FAIL
    const txFlipMid = structuredClone(decoded);
    txFlipMid.inputs[0].unlockingBytecode[3 + 7922 + 1 + 66 + 1 + 5] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipMid, sourceOutputs).consensusValid).toBe(false);

    // Mutate sighash type byte (0x61 -> 0x41) -> FAIL
    const txMutateSighash = structuredClone(decoded);
    txMutateSighash.inputs[0].unlockingBytecode[3 + 7921] = 0x41;
    expect(verifyTransactionWithLibauth(txMutateSighash, sourceOutputs).consensusValid).toBe(false);
  }, 60_000);

  it("Hybrid Tri-Fold [3b/3]: Auto-splits FT + empty-commitment immutable NFT into 2 unambiguous outputs so burning or moving the NFT FAILS @bitauth/libauth VM", () => {
    const inputToken = {
      amount: "1000000",
      category: TEST_CATEGORY,
      nft: {
        capability: "none" as const,
        commitment: "",
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "6666666666666666666666666666666666666666666666666666666666666666",
          vout: 0,
          valueSat: 50_000n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
          token: inputToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 15_000n,
      sendMaxBch: false,
      changeLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 400_000n,
        sendNft: true,
        nftCapability: "none",
        nftCommitmentHex: "",
      },
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.outputs.length).toBe(3);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(15_000n);
    expect(signed.outputs[0].token?.amount).toBe("400000");
    expect(signed.outputs[0].token?.nft).toBeUndefined();
    expect(BigInt(signed.outputs[1].valueSat)).toBe(800n);
    expect(signed.outputs[1].token?.amount).toBe("0");
    expect(signed.outputs[1].token?.nft?.capability).toBe("none");
    expect(signed.outputs[2].token?.amount).toBe("600000");

    const sourceOutputs = [
      {
        lockingBytecode: TEST_CONTRACT.lockingScript,
        valueSatoshis: 50_000n,
        token: fulcrumTokenToLibauth(inputToken),
      },
    ];
    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);

    const txBurnNft = structuredClone(decoded);
    delete txBurnNft.outputs[1].token;
    expect(verifyTransactionWithLibauth(txBurnNft, sourceOutputs).consensusValid).toBe(false);

    const txMoveNft = structuredClone(decoded);
    txMoveNft.outputs[0].token!.nft = txMoveNft.outputs[1].token!.nft;
    delete txMoveNft.outputs[1].token;
    expect(verifyTransactionWithLibauth(txMoveNft, sourceOutputs).consensusValid).toBe(false);
  }, 60_000);

  it("Hybrid fn_varint 64-bit branch (<8> OP_NUM2BIN) handles exact CashTokens consensus max INT64_MAX (2^63 - 1 = 9,223,372,036,854,775,807)", () => {
    const MAX_TOKEN_AMOUNT = 9_223_372_036_854_775_807n;
    const maxFtToken = { amount: MAX_TOKEN_AMOUNT.toString(), category: TEST_CATEGORY };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "7777777777777777777777777777777777777777777777777777777777777777",
          vout: 0,
          valueSat: 20_000n,
          lockingScriptHex: TEST_CONTRACT.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(TEST_SECP_PRIV),
          slhdsaSeckeyHex: bytesToHex(TEST_KP.secretKey),
          compoundPubkey66Hex: TEST_CONTRACT.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
          token: maxFtToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 8_500n,
      sendMaxBch: true,
      changeLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: MAX_TOKEN_AMOUNT,
        sendNft: false,
      },
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.outputs[0].token?.amount).toBe(MAX_TOKEN_AMOUNT.toString());
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 8. TRI-FOLD DEPOSIT BUILDER (WC2 / Cashonize)
  // ═══════════════════════════════════════════════════════════════════════════
  it("builds valid WC2/Cashonize deposit transactions for all 3 modes (plain BCH, minimal-sat tokens, above-minimal-sat tokens)", () => {
    const walletUtxos = [
      {
        height: 980254,
        tx_hash: "b55a54690eb22a0d7190ea1fb56209175a56db37b6d9e266729b4093e59fa39b",
        tx_pos: 1,
        value: 231267,
      },
      {
        height: 980260,
        tx_hash: "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86",
        tx_pos: 0,
        value: 8500,
        token_data: {
          amount: "2100000000000000",
          category: TEST_CATEGORY,
          nft: { capability: "mutable" as const, commitment: "50512d5350454e54" },
        },
      },
    ];
    const tokKey = "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86:0";

    const depPlain = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      vaultLabel: "Hybrid Vault #0",
      bchDepositSat: 25_000n,
      selectedTokenUtxoKeys: [],
      prefix: "bitcoincash",
    });
    const decPlain = decodeTransactionBch(hexToBytes(depPlain.wcRequest.transaction));
    if (typeof decPlain === "string") throw new Error(decPlain);
    expect(decPlain.inputs.length).toBe(1);
    expect(decPlain.outputs[0].valueSatoshis).toBe(25_000n);
    expect(decPlain.outputs[0].token).toBeUndefined();

    const depMinTok = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      vaultLabel: "Hybrid Vault #0",
      bchDepositSat: 0n,
      selectedTokenUtxoKeys: [tokKey],
      prefix: "bitcoincash",
    });
    const decMinTok = decodeTransactionBch(hexToBytes(depMinTok.wcRequest.transaction));
    if (typeof decMinTok === "string") throw new Error(decMinTok);
    expect(decMinTok.outputs[0].valueSatoshis).toBe(800n);
    expect(decMinTok.outputs[0].token?.amount).toBe(2_100_000_000_000_000n);
    expect(decMinTok.outputs.length).toBe(2);

    const depAboveMin = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT.lockingScriptHex,
      vaultLabel: "Hybrid Vault #0",
      bchDepositSat: 25_000n,
      selectedTokenUtxoKeys: [tokKey],
      prefix: "bitcoincash",
    });
    const decAboveMin = decodeTransactionBch(hexToBytes(depAboveMin.wcRequest.transaction));
    if (typeof decAboveMin === "string") throw new Error(decAboveMin);
    expect(decAboveMin.inputs.length).toBe(2);
    expect(decAboveMin.outputs.length).toBe(2);
    expect(decAboveMin.outputs[0].valueSatoshis).toBe(25_800n);
    expect(decAboveMin.outputs[0].token?.amount).toBe(2_100_000_000_000_000n);
    expect(bytesToHex(decAboveMin.outputs[0].lockingBytecode)).toBe(TEST_CONTRACT.lockingScriptHex);
    expect(bytesToHex(encodeTransactionBch(decAboveMin))).toBe(depAboveMin.wcRequest.transaction);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 9. BCMR METADATA RESOLUTION, EXACT DECIMALS & URI SANITIZATION
  // ═══════════════════════════════════════════════════════════════════════════
  it("resolves BCMR token/NFT metadata, formats & parses exact BigInt decimals, and sanitizes untrusted URIs", async () => {
    expect(formatTokenAmount(2_100_000_000_000_000n, 8)).toBe("21,000,000");
    expect(formatTokenAmount(123_450_000n, 6)).toBe("123.45");
    expect(formatTokenAmount(1n, 8)).toBe("0.00000001");
    expect(formatTokenAmount(500_000n, 0)).toBe("500,000");
    expect(formatTokenAmountForInput(123_450_000n, 6)).toBe("123.45");
    expect(parseTokenAmountToRaw("0.29", 8)).toBe(29_000_000n);
    expect(parseTokenAmountToRaw("21,000,000", 8)).toBe(2_100_000_000_000_000n);
    expect(parseTokenAmountToRaw("123.45", 6)).toBe(123_450_000n);
    expect(() => parseTokenAmountToRaw("1.234", 2)).toThrow(/decimal/i);
    expect(() => parseTokenAmountToRaw("1.5", 0)).toThrow(/0 decimals/i);
    expect(() => parseTokenAmountToRaw("-5", 2)).toThrow();

    expect(sanitizeBcmrMediaUri("https://example.cash/icon.png")).toBe(
      "https://example.cash/icon.png"
    );
    expect(
      sanitizeBcmrMediaUri(
        "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.svg"
      )
    ).toBe(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.svg"
    );
    expect(sanitizeBcmrMediaUri("javascript:alert(1)")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("data:image/svg+xml,<svg/>")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("http://insecure.example/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("ipfs://cid/../secret")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://localhost/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://127.0.0.1/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://10.0.0.1/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://169.254.169.254/latest/meta-data")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://192.168.1.5/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://[::1]/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://intranet/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://user:pass@example.cash/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://example.cash:8443/icon.png")).toBeUndefined();

    const catB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    expect(
      parseBcmrIndexerPayload(
        { name: "Spoof", token: { category: catB, symbol: "SPOOF", decimals: 2 } },
        TEST_CATEGORY
      )
    ).toBeNull();
    expect(
      parseBcmrIndexerPayload({ category: TEST_CATEGORY, error: "not found" }, TEST_CATEGORY)
    ).toBeNull();
    const bidiParsed = parseBcmrIndexerPayload(
      {
        name: "BCH\u202eFake\u200b\u2060\ufeff\u0007Token",
        token: { category: TEST_CATEGORY, symbol: "\u202eUS\u200bD\u200d\u0000T\ufeff", decimals: 2 },
      },
      TEST_CATEGORY
    );
    expect(bidiParsed?.name).toBe("BCHFakeToken");
    expect(bidiParsed?.symbol).toBe("USDT");
    expect(sanitizeBcmrMediaUri("https://example.cash/\u200bicon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://example.cash/\u200bicon.png")).toBeUndefined();

    const existingWithDecimals = {
      category: TEST_CATEGORY,
      status: "resolved" as const,
      name: "Sphinx Proof Token",
      symbol: "SPX",
      decimals: 6,
      hasExplicitDecimals: true,
      nfts: {},
      checkedCommitments: { "5051": 1000 },
      fetchedAt: 1000,
    };
    const partialWithoutDecimalsPayload = parseBcmrIndexerPayload(
      {
        name: "Sphinx Proof Token",
        token: { category: TEST_CATEGORY, symbol: "SPX" },
        type_metadata: { name: "NFT #2" },
      },
      TEST_CATEGORY
    );
    expect(partialWithoutDecimalsPayload?.hasExplicitDecimals).toBe(false);
    expect(partialWithoutDecimalsPayload?.decimals).toBe(0);
    const mergedPreserved = mergeBcmrEntries(existingWithDecimals, {
      category: TEST_CATEGORY,
      status: "resolved",
      name: partialWithoutDecimalsPayload!.name,
      symbol: partialWithoutDecimalsPayload!.symbol,
      decimals: partialWithoutDecimalsPayload!.decimals,
      hasExplicitDecimals: partialWithoutDecimalsPayload!.hasExplicitDecimals,
      nfts: { "6061": partialWithoutDecimalsPayload!.nftMetadata! },
      checkedCommitments: { "6061": 2000 },
      fetchedAt: 2000,
    });
    expect(mergedPreserved.decimals).toBe(6);
    expect(mergedPreserved.hasExplicitDecimals).toBe(true);
    expect(mergedPreserved.nfts["6061"]?.name).toBe("NFT #2");

    const mergedExplicitZero = mergeBcmrEntries(existingWithDecimals, {
      category: TEST_CATEGORY,
      status: "resolved",
      name: "Sphinx Proof Token",
      symbol: "SPX",
      decimals: 0,
      hasExplicitDecimals: true,
      nfts: {},
      checkedCommitments: {},
      fetchedAt: 3000,
    });
    expect(mergedExplicitZero.decimals).toBe(0);

    const catRetry = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let retryAttempt = 0;
    const retryFetch = (async () => {
      retryAttempt += 1;
      if (retryAttempt === 1) {
        return new Response("Service Unavailable", { status: 503 });
      }
      return new Response(
        JSON.stringify({
          name: "Retry Token",
          token: { category: catRetry, symbol: "RTRY", decimals: 5 },
          type_metadata: { name: "Retry NFT" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;
    const retryUtxo = {
      height: 980260,
      tx_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      tx_pos: 0,
      value: 1000,
      token_data: {
        amount: "0",
        category: catRetry,
        nft: { capability: "none" as const, commitment: "aabb" },
      },
    };
    const firstTry = await resolveBcmrForUtxos([retryUtxo], "mainnet", {}, { fetchImpl: retryFetch });
    expect(retryAttempt).toBe(1);
    expect(firstTry[catRetry]).toBeUndefined();
    const secondTry = await resolveBcmrForUtxos(
      [retryUtxo],
      "mainnet",
      firstTry,
      { fetchImpl: retryFetch }
    );
    expect(retryAttempt).toBe(2);
    expect(secondTry[catRetry]?.status).toBe("resolved");
    expect(secondTry[catRetry]?.symbol).toBe("RTRY");
    expect(secondTry[catRetry]?.decimals).toBe(5);
    expect(secondTry[catRetry]?.nfts["aabb"]?.name).toBe("Retry NFT");

    const catAuthErr = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let authErrCount = 0;
    const authErrFetch = (async () => {
      authErrCount += 1;
      return new Response("Forbidden", { status: 403 });
    }) as typeof fetch;
    const authErrUtxo = {
      height: 980260,
      tx_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      tx_pos: 0,
      value: 1000,
      token_data: {
        amount: "100",
        category: catAuthErr,
        nft: { capability: "none" as const, commitment: "ccdd" },
      },
    };
    const authMap1 = await resolveBcmrForUtxos(
      [authErrUtxo],
      "mainnet",
      {},
      { fetchImpl: authErrFetch }
    );
    expect(authErrCount).toBe(1);
    expect(authMap1[catAuthErr]?.status).toBe("error");
    expect(authMap1[catAuthErr]?.httpStatus).toBe(403);
    const authMap2 = await resolveBcmrForUtxos(
      [authErrUtxo],
      "mainnet",
      authMap1,
      { fetchImpl: authErrFetch }
    );
    expect(authErrCount).toBe(1);
    expect(Object.keys(authMap2).length).toBe(0);
    const resolvedKept = mergeBcmrEntries(existingWithDecimals, authMap1[catAuthErr]!);
    expect(resolvedKept.status).toBe("resolved");
    expect(resolvedKept.decimals).toBe(6);

    const catLift = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let liftFetchCount = 0;
    const liftFetch = (async () => {
      liftFetchCount += 1;
      return new Response(
        JSON.stringify({
          name: "LIFT Token",
          token: { category: catLift, symbol: "LIFT", decimals: 4 },
          is_nft: true,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;
    const liftUtxo = {
      height: 980260,
      tx_hash: "3333333333333333333333333333333333333333333333333333333333333333",
      tx_pos: 0,
      value: 1000,
      token_data: {
        amount: "0",
        category: catLift,
        nft: { capability: "none" as const, commitment: "0102" },
      },
    };
    const liftMap1 = await resolveBcmrForUtxos([liftUtxo], "mainnet", {}, { fetchImpl: liftFetch });
    expect(liftFetchCount).toBe(1);
    expect(liftMap1[catLift]?.status).toBe("resolved");
    const liftMap2 = await resolveBcmrForUtxos(
      [liftUtxo],
      "mainnet",
      liftMap1,
      { fetchImpl: liftFetch }
    );
    expect(liftFetchCount).toBe(1);
    expect(Object.keys(liftMap2).length).toBe(0);

    const catRace = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const requestedUrls: string[] = [];
    const raceFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith(`/tokens/${catRace}/5051/`)) {
        return new Response(
          JSON.stringify({
            name: "Race Token",
            token: { category: catRace, symbol: "RACE", decimals: 6 },
            type_metadata: { name: "Race NFT #1" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith(`/tokens/${catRace}/6061/`)) {
        await new Promise((r) => setTimeout(r, 30));
        return new Response(JSON.stringify({ category: catRace, error: "not found" }), {
          status: 404,
        });
      }
      return new Response(JSON.stringify({ category: catRace, error: "not found" }), {
        status: 404,
      });
    }) as typeof fetch;

    const raceUpdates = await resolveBcmrForUtxos(
      [
        {
          height: 980260,
          tx_hash: "4444444444444444444444444444444444444444444444444444444444444444",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "1000000",
            category: catRace,
            nft: { capability: "mutable", commitment: "5051" },
          },
        },
        {
          height: 980260,
          tx_hash: "5555555555555555555555555555555555555555555555555555555555555555",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "0",
            category: catRace,
            nft: { capability: "none", commitment: "6061" },
          },
        },
        {
          height: 980260,
          tx_hash: "6666666666666666666666666666666666666666666666666666666666666666",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "0",
            category: catRace,
            nft: { capability: "none", commitment: "../../admin?x=1#frag" },
          },
        },
      ],
      "mainnet",
      {},
      { fetchImpl: raceFetch }
    );
    expect(raceUpdates[catRace]?.status).toBe("resolved");
    expect(raceUpdates[catRace]?.symbol).toBe("RACE");
    expect(raceUpdates[catRace]?.decimals).toBe(6);
    expect(raceUpdates[catRace]?.nfts["5051"]?.name).toBe("Race NFT #1");
    expect(requestedUrls.some((u) => u.includes("admin") || u.includes(".."))).toBe(false);

    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith(`/tokens/${TEST_CATEGORY}/5051/`)) {
        return new Response(
          JSON.stringify({
            name: "Sphinx Proof Token",
            description: "Post-quantum test token",
            token: { category: TEST_CATEGORY, symbol: "SPX", decimals: 6 },
            uris: { icon: "ipfs://bafybeihash/spx.png" },
            type_metadata: {
              name: "Sphinx Genesis NFT #1",
              uris: { image: "https://sphincsvault.cash/brand/sphincsvault-mark.svg" },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ category: catB, error: "not found" }), { status: 404 });
    }) as typeof fetch;

    const updates = await resolveBcmrForUtxos(
      [
        {
          height: 980260,
          tx_hash: "1111111111111111111111111111111111111111111111111111111111111111",
          tx_pos: 0,
          value: 20_000,
          token_data: {
            amount: "1250500000",
            category: TEST_CATEGORY,
            nft: { capability: "mutable", commitment: "5051" },
          },
        },
        {
          height: 980260,
          tx_hash: "2222222222222222222222222222222222222222222222222222222222222222",
          tx_pos: 0,
          value: 800,
          token_data: { amount: "42", category: catB },
        },
      ],
      "mainnet",
      {},
      { fetchImpl: mockFetch }
    );

    const spx = updates[TEST_CATEGORY];
    expect(spx?.status).toBe("resolved");
    expect(spx?.name).toBe("Sphinx Proof Token");
    expect(spx?.symbol).toBe("SPX");
    expect(spx?.decimals).toBe(6);
    expect(spx?.iconUrl).toBe("https://dweb.link/ipfs/bafybeihash/spx.png");
    expect(spx?.nfts["5051"]?.name).toBe("Sphinx Genesis NFT #1");
    expect(formatTokenDisplay(1_250_500_000n, spx)).toMatchObject({
      formatted: "1,250.5",
      symbol: "SPX",
      isResolved: true,
      decimals: 6,
    });

    const unreg = updates[catB];
    expect(unreg?.status).toBe("unregistered");
    expect(formatTokenDisplay(42n, unreg)).toMatchObject({
      formatted: "42",
      symbol: "raw",
      isResolved: false,
      decimals: 0,
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 10. CHIPNET END-TO-END SUPPORT (DERIVATION, DEPOSIT, BCMR, LIBAUTH SPEND)
  // ═══════════════════════════════════════════════════════════════════════════
  it("supports BCH Chipnet end-to-end: isolated hybrid derivation, bchtest: deposit, Chipnet BCMR endpoint, and @bitauth/libauth BCH_2026_05 spend", async () => {
    expect(
      BCH_NETWORKS.chipnet.fulcrumServers.some((s) => s.url.includes("chipnet.chaingraph.cash"))
    ).toBe(false);
    expect(BCH_NETWORKS.chipnet.fulcrumServers.length).toBeGreaterThanOrEqual(2);

    const legacyMainnetP2pkh = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    const legacyMainnetP2sh = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    const legacyTestnetP2pkh = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
    const legacyTestnetP2sh = "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc";
    expect(decodeAddress(legacyMainnetP2pkh, "bitcoincash", true)).toMatchObject({
      prefix: "bitcoincash",
      type: "p2pkh",
    });
    expect(decodeAddress(legacyMainnetP2sh, "bitcoincash", true)).toMatchObject({
      prefix: "bitcoincash",
      type: "p2sh20",
    });
    expect(() => decodeAddress(legacyMainnetP2pkh, "bchtest", true)).toThrow();
    expect(() => decodeAddress(legacyMainnetP2sh, "bchtest", true)).toThrow();
    expect(decodeAddress(legacyTestnetP2pkh, "bchtest", true)).toMatchObject({
      prefix: "bchtest",
      type: "p2pkh",
    });
    expect(decodeAddress(legacyTestnetP2sh, "bchtest", true)).toMatchObject({
      prefix: "bchtest",
      type: "p2sh20",
    });
    expect(() => decodeAddress(legacyTestnetP2pkh, "bitcoincash", true)).toThrow();
    expect(() => decodeAddress(legacyTestnetP2sh, "bitcoincash", true)).toThrow();
    expect(() => decodeAddress("1BoatSLRHtKNngkdXEeobR76b53LETtpyU", "bitcoincash", true)).toThrow(
      /checksum/i
    );

    const ms = deriveMasterSecretFromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "chipnet-test"
    );
    const vMain = deriveDeterministicVault({
      masterSecret64: ms,
      index: 0,
      network: "mainnet",
      version: "v3-hybrid-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const vChip = deriveDeterministicVault({
      masterSecret64: ms,
      index: 0,
      network: "chipnet",
      version: "v3-hybrid-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(vChip.record.cashAddr.startsWith("bchtest:p")).toBe(true);
    expect(vChip.record.tokenCashAddr.startsWith("bchtest:r")).toBe(true);
    expect(vChip.record.compoundPubkey66Hex).not.toBe(vMain.record.compoundPubkey66Hex);
    expect(vChip.record.redeemScriptBytes).toBe(vMain.record.redeemScriptBytes);

    const depChip = buildDepositWcRequest({
      walletAddress: CHIPNET_PLAIN,
      walletUtxos: [
        {
          height: 250000,
          tx_hash: "7777777777777777777777777777777777777777777777777777777777777777",
          tx_pos: 0,
          value: 50_000,
        },
      ],
      vaultLockingScriptHex: vChip.record.lockingScriptHex,
      vaultLabel: "Chipnet Hybrid Vault #0",
      bchDepositSat: 25_000n,
      prefix: "bchtest",
    });
    expect(decodeTransactionBch(hexToBytes(depChip.wcRequest.transaction))).not.toBeTypeOf("string");
    expect(() =>
      buildDepositWcRequest({
        walletAddress: RECIPIENT_PLAIN,
        walletUtxos: [],
        vaultLockingScriptHex: vChip.record.lockingScriptHex,
        vaultLabel: "Chipnet Hybrid Vault #0",
        bchDepositSat: 25_000n,
        prefix: "bchtest",
      })
    ).toThrow(/network mismatch/i);

    let chipBcmrUrl = "";
    const chipFetch = (async (input: RequestInfo | URL) => {
      chipBcmrUrl = String(input);
      return new Response(
        JSON.stringify({
          name: "Chipnet Test Token",
          token: { category: TEST_CATEGORY, symbol: "tSPX", decimals: 4 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;
    const chipMeta = await resolveBcmrForUtxos(
      [
        {
          height: 250000,
          tx_hash: "8888888888888888888888888888888888888888888888888888888888888888",
          tx_pos: 0,
          value: 20_000,
          token_data: { amount: "12345", category: TEST_CATEGORY },
        },
      ],
      "chipnet",
      {},
      { fetchImpl: chipFetch }
    );
    expect(chipBcmrUrl).toContain("https://bcmr-chipnet.paytaca.com/api/tokens/");
    expect(chipMeta[TEST_CATEGORY]?.symbol).toBe("tSPX");

    const chipSigned = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "9999999999999999999999999999999999999999999999999999999999999999",
          vout: 0,
          valueSat: 25_000n,
          lockingScriptHex: vChip.record.lockingScriptHex,
          redeemScriptHex: vChip.record.redeemScriptHex,
          secp256k1PrivKeyHex: bytesToHex(vChip.secp256k1PrivKey),
          slhdsaSeckeyHex: bytesToHex(vChip.slhdsaSecretKey),
          compoundPubkey66Hex: vChip.record.compoundPubkey66Hex,
          version: "v3-hybrid-cashtokens",
          token: { amount: "12345", category: TEST_CATEGORY },
        },
      ],
      recipientAddress: CHIPNET_PLAIN,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: vChip.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 12_345n,
        sendNft: false,
      },
      prefix: "bchtest",
    });
    expect(chipSigned.recipientAddress.startsWith("bchtest:")).toBe(true);
    expect(chipSigned.libauthVerification.standardValid).toBe(true);
    expect(chipSigned.libauthVerification.consensusValid).toBe(true);
    expect(chipSigned.inputs[0].vmMetrics.signatureCheckCount).toBe(2);
  }, 60_000);
});

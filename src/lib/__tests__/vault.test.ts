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
import { buildSlhDsaCheckDataSigScript, compileVaultContract, encodeMinimalPush } from "../vault/script";
import {
  buildWalletAnchorMessage,
  computeWalletAnchor,
  createWatchOnlyVault,
  decryptVaultBackup,
  deriveDeterministicVault,
  deriveMasterSecretFromMnemonic,
  deriveMasterSecretFromWallet,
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
const TEST_CONTRACT_V2 = compileVaultContract(TEST_KP.publicKey, "bitcoincash", "v2-cashtokens");
const RECIPIENT_PLAIN = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";
const RECIPIENT_TOKEN = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
const CHIPNET_PLAIN = encodeCashAddr(
  "bchtest",
  "p2pkh",
  decodeAddress(RECIPIENT_PLAIN, "bitcoincash").hash
);
const TEST_CATEGORY = "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5";

describe("Pure BCH Script FIPS 205 SLH-DSA-SHA2-128s Vault + @bitauth/libauth BCH_2026_05 VM", () => {
  // ═══════════════════════════════════════════════════════════════════════════
  // 1. OFFICIAL NIST FIPS 205 (Section 11.2 SHA2) ACVP KNOWN-ANSWER TESTS
  // ═══════════════════════════════════════════════════════════════════════════
  it("matches official NIST FIPS 205 ACVP SLH-DSA-SHA2-128s KeyGen tcId=1, deterministic SigGen (@noble/post-quantum exact match), and pure BCH Script CHECKDATASIG", () => {
    // Official NIST ACVP-Server `SLH-DSA-keyGen-FIPS205` tcId=1 (SLH-DSA-SHA2-128s, FIPS 205 Section 11.2 22-byte ADRS_c)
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

    // Live cross-implementation FIPS 205 check against `@noble/post-quantum` `slh_dsa_sha2_128s`!
    const nobleKp = slh_dsa_sha2_128s.keygen(acvpSeed48);
    expect(bytesToHex(nobleKp.publicKey)).toBe(expectedPkHex);
    expect(bytesToHex(nobleKp.secretKey)).toBe(bytesToHex(kp.secretKey));

    // Deterministic hedged signature cross-verified live byte-for-byte against `@noble/post-quantum`!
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

    // Verify that EXACT NIST FIPS 205 signature inside pure BCH Script CHECKDATASIG in `@bitauth/libauth`!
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
  // 2. LIVE BCH MAINNET PROOF BYTE-FOR-BYTE MATCH
  // ═══════════════════════════════════════════════════════════════════════════
  it("compiles byte-for-byte identical P2SH32 redeemScripts & CashAddrs to live BCH Mainnet proofs", async () => {
    // Proof 1: v1 Plain BCH spend mined in Mainnet block #980,254 (tx a6991db9...ce5)
    const pkV1 = hexToBytes("607fee33b3ba6e8bf1076078431ddeb1c6b14b98e72d8e22670ce516cdfe4640");
    const cV1 = compileVaultContract(pkV1, "bitcoincash", "v1-bch");
    expect(cV1.redeemScript.length).toBe(1243);
    expect(cV1.redeemHash32Hex).toBe(
      "da9d02205498da9325f244a8d733dc5efa887267dac9252d9496e45a3e0ef90e"
    );
    expect(cV1.cashAddr).toBe(
      "bitcoincash:p0df6q3q2jvd4ye97fz234enm3004zrjvldvjffdjjtwgk37pmusufhw4dt5l"
    );

    // Proof 2: v2 CashTokens + SIGHASH_UTXOS spend on Mainnet (tx 6302dd40...f86)
    const pkV2 = hexToBytes("e76a8e57b1238d95213301c78c089c0e53558c9f0cbb937df0ccfdda6739ef4a");
    const cV2 = compileVaultContract(pkV2, "bitcoincash", "v2-cashtokens");
    expect(cV2.redeemScript.length).toBe(1412);
    expect(cV2.redeemHash32Hex).toBe(
      "58ab4ed61aa3c9ae280bf3948e941add8ce7846bccffe5e4e58a7f31f22d6cee"
    );
    expect(cV2.cashAddr).toBe(
      "bitcoincash:pdv2knkkr23unt3gp0eefr55rtwceeuyd0x0le0yuk987v0j94kwucym4h3lm"
    );
    expect(cV2.tokenCashAddr).toBe(
      "bitcoincash:rdv2knkkr23unt3gp0eefr55rtwceeuyd0x0le0yuk987v0j94kwu2h85wsxs"
    );

    // Annotated Bitauth IDE templates compile via @bitauth/libauth to exact byte-for-byte
    // identical P2SH32 locking scripts & redeemScripts for both live mainnet proofs!
    for (const [ver, pkHex, expected] of [
      ["v2-cashtokens", bytesToHex(pkV2), cV2],
      ["v1-bch", bytesToHex(pkV1), cV1],
    ] as const) {
      const tpl = buildVaultBitauthTemplate({ pubkey32Hex: pkHex, version: ver });
      const p2shCompiler = walletTemplateToCompilerBch(tpl);
      const p2shCompiled = p2shCompiler.generateBytecode({ data: {}, scriptId: "prevout_0" });
      expect(p2shCompiled.success).toBe(true);
      if (!p2shCompiled.success) throw new Error(JSON.stringify(p2shCompiled.errors));
      expect(bytesToHex(p2shCompiled.bytecode)).toBe(expected.lockingScriptHex);

      // Also verify inner redeemScript bytes directly!
      const rawTpl = structuredClone(tpl);
      delete rawTpl.scripts.prevout_0.lockingType;
      const rawCompiler = walletTemplateToCompilerBch(rawTpl);
      const rawCompiled = rawCompiler.generateBytecode({ data: {}, scriptId: "prevout_0" });
      expect(rawCompiled.success).toBe(true);
      if (!rawCompiled.success) throw new Error(JSON.stringify(rawCompiled.errors));
      expect(rawCompiled.bytecode.length).toBe(expected.redeemScript.length);
      expect(bytesToHex(rawCompiled.bytecode)).toBe(expected.redeemScriptHex);
    }

    // Verify Bitauth IDE import URL compresses with RFC 1950 zlib and round-trips cleanly
    const v2Tpl = buildVaultBitauthTemplate({
      pubkey32Hex: bytesToHex(pkV2),
      version: "v2-cashtokens",
      label: "Mainnet Proof #2",
    });
    const ideUrl = await encodeBitauthIdeImportUrl(v2Tpl);
    expect(ideUrl.startsWith("https://ide.bitauth.com/import-template/")).toBe(true);
    const b64url = ideUrl.slice("https://ide.bitauth.com/import-template/".length);
    const inflated = JSON.parse(
      inflateSync(Buffer.from(b64url, "base64url")).toString("utf8")
    ) as { name: string };
    expect(inflated.name).toBe(v2Tpl.name);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 3. FROZEN DERIVATION KNOWN-ANSWER TESTS + SECURITY GUARDS
  // ═══════════════════════════════════════════════════════════════════════════
  it("matches frozen derivation KAT vectors, hides tokenCashAddr on v1, rejects corrupted 64B keys, and enforces conservative passphrase entropy", async () => {
    // Frozen KATs — any accidental domain string or prompt drift breaks this immediately!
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
    const seed0 = deriveVaultSeed48(msW, "mainnet", "v2-cashtokens", 0);
    expect(bytesToHex(seed0)).toBe(
      "f55ecbdde2573f90ba1b999d11a1d65918cb91c964842bb72d611bf7c433ab914d96c004d40762adc5f6827c26dde9d4"
    );
    const v0 = deriveDeterministicVault({
      masterSecret64: msW,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "wallet-passphrase",
      quantumSafe: true,
    });
    expect(v0.record.pubkey32Hex).toBe(
      "4d96c004d40762adc5f6827c26dde9d4a4da8c9f981a4062604efb64e322592f"
    );
    expect(v0.record.tokenCashAddr).toBe(
      "bitcoincash:r07a8u86ayy4aau2jkrlv23dlvr8wdxhpfzpvysmahz7u7sytaexjfzjpgzz2"
    );

    const msM = deriveMasterSecretFromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "pq-test"
    );
    expect(bytesToHex(msM)).toBe(
      "715d6b61c2871fb8e3e719e038c09685fb2947fb926c2880e46e6a9697fd0ea4b43c984e01a2b07693fb4ed8920e9352e366aadc7f6c1fe8d6eb589d6e5522a0"
    );

    // v1 vaults MUST NOT expose tokenCashAddr (prevents locking CashTokens in v1!)
    const v1Watch = createWatchOnlyVault({
      pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
      network: "mainnet",
      version: "v1-bch",
    });
    expect(v1Watch.tokenCashAddr).toBeUndefined();
    expect(v1Watch.cashAddr.startsWith("bitcoincash:p")).toBe(true);

    // Corrupted 64-byte secret key import MUST be rejected (re-derives PK.root!)
    const corruptedSk = TEST_KP.secretKey.slice();
    corruptedSk[63] ^= 0x01; // flip 1 bit in embedded PK.root!
    expect(() => slhdsaValidateSeckey(corruptedSk)).toThrow(/PK\.root/);
    expect(() =>
      importSpendableVault({
        seckeyOrSeedHex: bytesToHex(corruptedSk),
        network: "mainnet",
        version: "v2-cashtokens",
      })
    ).toThrow(/PK\.root/);

    // Valid 64-byte secret key import succeeds
    const validImport = importSpendableVault({
      seckeyOrSeedHex: bytesToHex(TEST_KP.secretKey),
      network: "mainnet",
      version: "v2-cashtokens",
    });
    expect(validImport.record.pubkey32Hex).toBe(TEST_CONTRACT_V2.pubkey32Hex);

    // Conservative passphrase strength: "password" & 4-word phrases are NOT quantum-safe; 12 random words ARE!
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
    // Reject bad BIP-39 checksum and non-wordlist words via @bitauth/libauth decodeBip39Mnemonic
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

    // AES-256-GCM Encrypted Backup round-trip & wrong-passphrase rejection
    const encrypted = await encryptVaultBackup({
      record: v0.record,
      secretKey: v0.secretKey,
      seed48: v0.seed48,
      backupPassphrase: "backup-vault-passphrase-2026!",
    });
    expect(encrypted.format).toBe("bch-sphincs-vault-encrypted-backup-v1");
    expect(JSON.stringify(encrypted)).not.toContain(bytesToHex(v0.secretKey));
    const decrypted = await decryptVaultBackup(encrypted, "backup-vault-passphrase-2026!");
    expect(decrypted.seckeyHex).toBe(bytesToHex(v0.secretKey));
    await expect(decryptVaultBackup(encrypted, "wrong-passphrase")).rejects.toThrow();

    // Cross-network address prefix validation & exact decimal parseBchToSats
    expect(() => decodeAddress(RECIPIENT_PLAIN, "bchtest", true)).toThrow(/network mismatch/i);
    expect(() => decodeAddress(CHIPNET_PLAIN, "bitcoincash", true)).toThrow(/network mismatch/i);
    expect(parseBchToSats("0")).toBe(0n);
    expect(parseBchToSats("0.00000546")).toBe(546n);
    expect(parseBchToSats("0.29")).toBe(29_000_000n); // classic float trap: 0.29 * 1e8 === 28999999.999999996!
    expect(parseBchToSats("21000000")).toBe(2_100_000_000_000_000n);
    expect(() => parseBchToSats("-1")).toThrow();
    expect(() => parseBchToSats("0.123456789")).toThrow();
  }, 30_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 4. DYNAMIC BCHN DUST THRESHOLD
  // ═══════════════════════════════════════════════════════════════════════════
  it("computes exact dynamic BCHN GetDustThreshold across plain BCH, pure FT, and 128-byte May 2026 NFT commitments", () => {
    const p2pkhLock = decodeAddress(RECIPIENT_PLAIN, "bitcoincash").lockingScript;
    const p2sh32Lock = TEST_CONTRACT_V2.lockingScript;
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
  // 5. TRI-FOLD CASE 1: v2-cashtokens Plain BCH (no CashTokens at all)
  // ═══════════════════════════════════════════════════════════════════════════
  it("v2 Tri-Fold [1/3]: Plain BCH spend (exact 546 sat dust + vault change) passes @bitauth/libauth BCH_2026_05 standard VM", () => {
    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "1111111111111111111111111111111111111111111111111111111111111111",
          vout: 0,
          valueSat: 30_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
        },
      ],
      recipientAddress: RECIPIENT_PLAIN,
      bchAmountSat: 546n,
      sendMaxBch: false,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].sighashType).toBe(0x61);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(546n);
    expect(signed.outputs[0].token).toBeUndefined();
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(15_000n);

    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);
    decoded.outputs[0].valueSatoshis -= 1n;
    const src = [{ lockingBytecode: TEST_CONTRACT_V2.lockingScript, valueSatoshis: 30_000n }];
    expect(verifyTransactionWithLibauth(decoded, src).consensusValid).toBe(false);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 6. TRI-FOLD CASE 2: v2-cashtokens CashTokens with MINIMAL satoshi amounts
  // ═══════════════════════════════════════════════════════════════════════════
  it("v2 Tri-Fold [2a/3]: Minimal-satoshi CashTokens (800 sat FT + 30k plain BCH vault UTXO) pure multi-input SPHINCS+ spend passes @bitauth/libauth VM", () => {
    const pureFtToken = { amount: "500000", category: TEST_CATEGORY };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "2222222222222222222222222222222222222222222222222222222222222222",
          vout: 0,
          valueSat: 800n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: pureFtToken,
        },
        {
          txid: "3333333333333333333333333333333333333333333333333333333333333333",
          vout: 1,
          valueSat: 30_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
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
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(signed.inputs[1].vmMetrics.signatureCheckCount).toBe(0);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(800n);
    expect(signed.outputs[0].token?.amount).toBe("500000");
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(5_000n);
  }, 90_000);

  it("v2 Tri-Fold [2b/3]: Standalone minimal-satoshi CashToken UTXO (1,092 sat 128B May 2026 NFT) with external wallet P2PKH fee sponsor passes @bitauth/libauth VM", () => {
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
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: nftToken128,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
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
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(BigInt(signed.outputs[0].valueSat)).toBeGreaterThanOrEqual(1038n);
    expect(BigInt(signed.outputs[0].valueSat)).toBeLessThanOrEqual(1062n);
    expect(signed.outputs[0].token?.nft?.commitment).toBe(maxCommitmentHex);
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(10_000n);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 7. TRI-FOLD CASE 3: v2-cashtokens CashTokens with ABOVE-MINIMAL satoshis
  //    + EMPTY-COMMITMENT IMMUTABLE NFT MALLEABILITY PREVENTION TEST
  // ═══════════════════════════════════════════════════════════════════════════
  it("v2 Tri-Fold [3a/3]: Above-minimal satoshi CashTokens (20k sats + 64-bit FT + mutable NFT sweep) passes @bitauth/libauth VM & rejects all tampering", () => {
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
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: inputToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 8_500n,
      sendMaxBch: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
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
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(signed.inputs[0].vmMetrics.scriptSigBytes).toBe(9274);

    const sourceOutputs = [
      {
        lockingBytecode: TEST_CONTRACT_V2.lockingScript,
        valueSatoshis: 20_000n,
        token: fulcrumTokenToLibauth(inputToken),
      },
    ];
    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);

    const txTamperFt = structuredClone(decoded);
    txTamperFt.outputs[0].token!.amount -= 1n;
    expect(verifyTransactionWithLibauth(txTamperFt, sourceOutputs).consensusValid).toBe(false);

    const txTamperComm = structuredClone(decoded);
    txTamperComm.outputs[0].token!.nft!.commitment = new TextEncoder().encode("TAMPERED");
    expect(verifyTransactionWithLibauth(txTamperComm, sourceOutputs).consensusValid).toBe(false);

    const txStripTok = structuredClone(decoded);
    delete txStripTok.outputs[0].token;
    expect(verifyTransactionWithLibauth(txStripTok, sourceOutputs).consensusValid).toBe(false);

    const txFlipSig = structuredClone(decoded);
    txFlipSig.inputs[0].unlockingBytecode[100] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipSig, sourceOutputs).consensusValid).toBe(false);
  }, 60_000);

  it("v2 Tri-Fold [3b/3]: Auto-splits FT + empty-commitment immutable NFT into 2 unambiguous outputs so burning or moving the NFT FAILS @bitauth/libauth VM", () => {
    const inputToken = {
      amount: "1000000",
      category: TEST_CATEGORY,
      nft: {
        capability: "none" as const,
        commitment: "", // Externally deposited ambiguous UTXO (bitfield 0x30)
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "6666666666666666666666666666666666666666666666666666666666666666",
          vout: 0,
          valueSat: 50_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: inputToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 15_000n,
      sendMaxBch: false,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 400_000n,
        sendNft: true, // Send BOTH FT and empty-commitment immutable NFT -> MUST auto-split!
        nftCapability: "none",
        nftCommitmentHex: "",
      },
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    // Output 0: recipient FT only (15k sats, bitfield 0x10)
    // Output 1: recipient immutable empty-commitment NFT only (800 sats, bitfield 0x20)
    // Output 2: vault FT + BCH change (600k FT)
    expect(signed.outputs.length).toBe(3);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(15_000n);
    expect(signed.outputs[0].token?.amount).toBe("400000");
    expect(signed.outputs[0].token?.nft).toBeUndefined();
    expect(BigInt(signed.outputs[1].valueSat)).toBe(800n);
    expect(signed.outputs[1].token?.amount).toBe("0");
    expect(signed.outputs[1].token?.nft?.capability).toBe("none");
    expect(signed.outputs[2].token?.amount).toBe("600000");

    // Malleability negative tests: burning OR moving the empty-commitment immutable NFT MUST FAIL!
    const sourceOutputs = [
      {
        lockingBytecode: TEST_CONTRACT_V2.lockingScript,
        valueSatoshis: 50_000n,
        token: fulcrumTokenToLibauth(inputToken),
      },
    ];
    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);

    // 1. Third-party attempts to BURN the immutable NFT from Output 1 -> MUST FAIL!
    const txBurnNft = structuredClone(decoded);
    delete txBurnNft.outputs[1].token;
    expect(verifyTransactionWithLibauth(txBurnNft, sourceOutputs).consensusValid).toBe(false);

    // 2. Third-party attempts to MOVE the immutable NFT from Output 1 onto Output 0 -> MUST FAIL!
    const txMoveNft = structuredClone(decoded);
    txMoveNft.outputs[0].token!.nft = txMoveNft.outputs[1].token!.nft;
    delete txMoveNft.outputs[1].token;
    expect(verifyTransactionWithLibauth(txMoveNft, sourceOutputs).consensusValid).toBe(false);
  }, 60_000);

  it("v2 fn_varint 64-bit branch (<8> OP_NUM2BIN) handles exact CashTokens consensus max INT64_MAX (2^63 - 1 = 9,223,372,036,854,775,807)", () => {
    const MAX_TOKEN_AMOUNT = 9_223_372_036_854_775_807n; // INT64_MAX (BCHN token::SafeAmount max)
    const maxFtToken = { amount: MAX_TOKEN_AMOUNT.toString(), category: TEST_CATEGORY };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "7777777777777777777777777777777777777777777777777777777777777777",
          vout: 0,
          valueSat: 20_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: maxFtToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 8_500n,
      sendMaxBch: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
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
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault #0",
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
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault #0",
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
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault #0",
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
    expect(bytesToHex(decAboveMin.outputs[0].lockingBytecode)).toBe(TEST_CONTRACT_V2.lockingScriptHex);
    expect(bytesToHex(encodeTransactionBch(decAboveMin))).toBe(depAboveMin.wcRequest.transaction);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 9. BCMR METADATA RESOLUTION, EXACT DECIMALS & URI SANITIZATION
  // ═══════════════════════════════════════════════════════════════════════════
  it("resolves BCMR token/NFT metadata, formats & parses exact BigInt decimals, and sanitizes untrusted URIs", async () => {
    // Exact BigInt token decimal formatting & input parsing (zero floating-point drift!)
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

    // URI sanitization: allow public https:// (port 443, no creds, no IP/loopback) and ipfs:// only
    expect(sanitizeBcmrMediaUri("https://example.cash/icon.png")).toBe(
      "https://example.cash/icon.png"
    );
    expect(sanitizeBcmrMediaUri("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.svg")).toBe(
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

    // Schema validation, category binding & bidi/control character stripping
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
    // Repeated zero-width URI rejection must be deterministic (no stateful /g lastIndex bug)
    expect(sanitizeBcmrMediaUri("https://example.cash/\u200bicon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://example.cash/\u200bicon.png")).toBeUndefined();

    // Merging two resolved BCMR entries must not downgrade known decimals (e.g. 6) to 0
    // when the incoming partial/NFT payload omits `token.decimals`.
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
        token: { category: TEST_CATEGORY, symbol: "SPX" }, // decimals omitted!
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
    // Explicit `decimals: 0` update IS respected when explicitly present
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

    // Transient 5xx / network failures must not populate `checkedCommitments` or cache
    // `"unregistered"`, allowing a clean retry on the next sync!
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
    expect(firstTry[catRetry]).toBeUndefined(); // 503 was NOT cached!
    const secondTry = await resolveBcmrForUtxos(
      [retryUtxo],
      "mainnet",
      firstTry,
      { fetchImpl: retryFetch }
    );
    expect(retryAttempt).toBe(2); // Retried immediately!
    expect(secondTry[catRetry]?.status).toBe("resolved");
    expect(secondTry[catRetry]?.symbol).toBe("RTRY");
    expect(secondTry[catRetry]?.decimals).toBe(5);
    expect(secondTry[catRetry]?.nfts["aabb"]?.name).toBe("Retry NFT");

    // Permanent 4xx client errors (401/403) must cache with backoff (1 fetch across
    // repeated syncs) so a misconfigured custom indexer is NOT hammered on every block, while
    // never clobbering an already-resolved entry.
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
    expect(authErrCount).toBe(1); // Backed off — zero extra requests on next block sync!
    expect(Object.keys(authMap2).length).toBe(0);
    // And a 403 error entry never clobbers an already-resolved entry
    const resolvedKept = mergeBcmrEntries(existingWithDecimals, authMap1[catAuthErr]!);
    expect(resolvedKept.status).toBe("resolved");
    expect(resolvedKept.decimals).toBe(6);

    // NFT response without `type_metadata` must cache-hit on 2nd call (1 fetch total)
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
    expect(liftFetchCount).toBe(1); // Zero extra fetches — served from TTL cache!
    expect(Object.keys(liftMap2).length).toBe(0);

    // Concurrent commitment race (fast resolved 5051 + delayed 404 on 6061) must preserve resolved metadata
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

    // Malicious non-hex commitment ("../../admin?x=1") must never be interpolated into URL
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

    // End-to-end mocked Paytaca BCMR indexer resolution (registered FT+NFT + unregistered fallback)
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
  it("supports BCH Chipnet end-to-end: isolated derivation, bchtest: deposit, Chipnet BCMR endpoint, and @bitauth/libauth BCH_2026_05 spend", async () => {
    // 0. Configured Chipnet Fulcrum endpoints exclude dead explorer-only hosts
    expect(
      BCH_NETWORKS.chipnet.fulcrumServers.some((s) => s.url.includes("chipnet.chaingraph.cash"))
    ).toBe(false);
    expect(BCH_NETWORKS.chipnet.fulcrumServers.length).toBeGreaterThanOrEqual(2);

    // 0b. Strict Legacy Base58 network enforcement (used by WalletContext.walletNetworkMismatch)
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

    // 1. Chipnet vault derivation is cryptographically domain-separated from Mainnet!
    const ms = deriveMasterSecretFromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "chipnet-test"
    );
    const vMain = deriveDeterministicVault({
      masterSecret64: ms,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const vChip = deriveDeterministicVault({
      masterSecret64: ms,
      index: 0,
      network: "chipnet",
      version: "v2-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(vChip.record.cashAddr.startsWith("bchtest:p")).toBe(true);
    expect(vChip.record.tokenCashAddr?.startsWith("bchtest:r")).toBe(true);
    expect(vChip.record.pubkey32Hex).not.toBe(vMain.record.pubkey32Hex);
    expect(vChip.record.redeemScriptBytes).toBe(1412);

    // 2. Chipnet deposit builder accepts bchtest: wallet address and rejects mainnet bitcoincash: address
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
      vaultLabel: "Chipnet PQ Vault #0",
      bchDepositSat: 25_000n,
      prefix: "bchtest",
    });
    expect(decodeTransactionBch(hexToBytes(depChip.wcRequest.transaction))).not.toBeTypeOf("string");
    expect(() =>
      buildDepositWcRequest({
        walletAddress: RECIPIENT_PLAIN, // mainnet address on chipnet!
        walletUtxos: [],
        vaultLockingScriptHex: vChip.record.lockingScriptHex,
        vaultLabel: "Chipnet PQ Vault #0",
        bchDepositSat: 25_000n,
        prefix: "bchtest",
      })
    ).toThrow(/network mismatch/i);

    // 3. Chipnet BCMR resolver queries bcmr-chipnet.paytaca.com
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

    // 4. Full pure BCH Script Chipnet spend (bchtest:) verified inside @bitauth/libauth BCH_2026_05 VM!
    const chipSigned = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "9999999999999999999999999999999999999999999999999999999999999999",
          vout: 0,
          valueSat: 25_000n,
          lockingScriptHex: vChip.record.lockingScriptHex,
          redeemScriptHex: vChip.record.redeemScriptHex,
          seckeyHex: bytesToHex(vChip.secretKey),
          pubkey32Hex: vChip.record.pubkey32Hex,
          version: "v2-cashtokens",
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
    expect(chipSigned.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
  }, 60_000);
});

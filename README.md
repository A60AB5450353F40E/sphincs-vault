# SphincsVault (`sphincsvault.cash`) — Post-Quantum Bitcoin Cash Vaults

A pure-TypeScript Next.js 15 dApp for creating, discovering, funding, and spending **post-quantum Bitcoin Cash P2SH32 vaults** secured entirely by **pure BCH Script NIST FIPS 205 `SLH-DSA-SHA2-128s` (SPHINCS+)** — **zero `secp256k1`**, **zero fork**, live on **BCH Mainnet (May 2026 Upgrade 12)** today, with full tri-fold **BCH + CashTokens (`SIGHASH_UTXOS`, `0x61`)** support.

![SphincsVault Banner](./public/og-banner.png)

## Highlights

- **NIST FIPS 205 §11.2 `SLH-DSA-SHA2-128s` in Pure BCH Script (`1,412 B` `redeemScript`, `9,274 B` `scriptSig`):**
  - Cross-verified live on every test run against official **NIST ACVP `SLH-DSA-keyGen-FIPS205` `tcId=1`** and **`@noble/post-quantum` `slh_dsa_sha2_128s`** (exact byte-for-byte keypair & 7,856-byte signature match, verified inside pure BCH Script `CHECKDATASIG` on `@bitauth/libauth`).
  - Fits inside unmodified May 2026 **standard relay** (`<= 10,000 B` `scriptSig`, `<= 4,657` hash iterations, `<= 7,452,000` op cost) AND **consensus** limits.
- **Tri-Fold `v2-cashtokens` Asset Support:**
  1. **Plain BCH** (exact `546` sat P2PKH / `576` sat P2SH32 dust floor).
  2. **CashTokens with minimal satoshi amounts** (`getOutputDustThreshold` dynamic BCHN dust up to `1,092` sats for 128-byte May 2026 NFT commitments), spendable via multi-input pure SPHINCS+ OR connected-wallet P2PKH fee sponsorship.
  3. **CashTokens with above-minimal satoshi amounts** (self-funded single-input spends, partial FT splits, automatic anti-malleability split for FT + empty-commitment immutable NFTs).
- **Official `@bitauth/libauth` `BCH_2026_05` VM Verification:**
  - Every withdrawal is signed inside an isolated Web Worker and verified against `createVirtualMachineBch2026(true)` before broadcast, automatically retrying CSPRNG `addrnd` if an outlier hits the tight standard hash-iteration cap.
  - Built-in live on-chain verifier checks `reverse(HASH256(rawTx)) === txid` for target and parent txs before executing `@bitauth/libauth` in the browser, plus 1-click Bitauth IDE template export.
- **Hardened Key Custody & Security:**
  - **Worker-Isolated Secrets:** `masterSecret` and SLH-DSA `secretKey`/`seed48` `Uint8Array` buffers live strictly inside `src/workers/vault.worker.ts` (zeroed via `.fill(0)` on Lock / network switch).
  - **Nonce-Based CSP (`src/middleware.ts`):** Per-request cryptographic nonces (`script-src 'self' 'nonce-...' 'strict-dynamic' 'wasm-unsafe-eval'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
  - **AES-256-GCM Encrypted Backups:** `scrypt(N=32768)` + Web Crypto `AES-256-GCM` with authenticated AAD bound to network, script version, and pubkey; 64-byte key imports re-derive and validate `PK.root`.
- **Wallet Connectors:**
  - **Cashonize Browser Extension** & BCH EIP-6963 (`bitcoincash:requestProvider` / `bitcoincash:announceProvider`, `window.cashonize`, `window.bitcoincash`, `window.paytaca`).
  - **WalletConnect v2** (`@walletconnect/sign-client` with QR + Cashonize web & Paytaca deep-links, strict active-network `chainId` enforcement).
- **Privacy-Preserving Deterministic Discovery:**
  - **Wallet-Anchored + Quantum Passphrase:** Double-sign determinism check via `bch_signMessage` + `scrypt(N=32768)` with ≥100-bit conservative entropy threshold + passphrase confirmation + gap-limit scan up to index 256 (supports custom/private Fulcrum WSS nodes).
  - **Standalone 12-Word PQ Seed** (128-bit Bitcoin-style BIP-39, also accepts 24-word seeds; zero `secp256k1` dependency).

## Live BCH Mainnet Proofs

- **v1 Plain BCH Spend (confirmed in block `#980,254`):**
  `a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5`
- **v2 CashTokens + `SIGHASH_UTXOS` (`0x61`) Spend (Mutable NFT + 64-bit `2,100,000,000,000,000` FT):**
  `6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86`

## Commands

```bash
npm install
npm test        # Vitest + NIST FIPS 205 ACVP + live @noble/post-quantum + @bitauth/libauth BCH_2026_05
npm run typecheck
npm run dev     # http://localhost:3000
npm run build   # 100% offline deterministic build (self-hosted fonts)
```

## Deploying to Vercel (`sphincsvault.cash`)

1. Import `https://github.com/mainnet-pat/sphincs-vault` into Vercel (Next.js 15 App Router + Middleware auto-detected via `vercel.json`).
2. Configure environment variables in Vercel Project Settings:
   - `NEXT_PUBLIC_WC_PROJECT_ID` — your Reown / WalletConnect Cloud project ID with `https://sphincsvault.cash` added to Allowed Origins.
   - `NEXT_PUBLIC_WC_RELAY_URL=wss://relay.walletconnect.com`
   - `NEXT_PUBLIC_DEFAULT_NETWORK=mainnet`
3. Attach custom domain `sphincsvault.cash` (and optional `www.sphincsvault.cash` redirect) in Vercel → Domains and update DNS records as prompted.

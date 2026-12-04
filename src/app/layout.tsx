import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import localFont from "next/font/local";
import { Toaster } from "sonner";
import "./globals.css";

// Self-hosted SIL Open Font License (OFL) variable fonts for deterministic offline builds
// and zero third-party Google Fonts network requests at build time or runtime.
const spaceGrotesk = localFont({
  src: "./fonts/space-grotesk-latin.woff2",
  weight: "500 700",
  style: "normal",
  variable: "--font-display",
  display: "swap",
});

const inter = localFont({
  src: "./fonts/inter-latin.woff2",
  weight: "400 700",
  style: "normal",
  variable: "--font-sans",
  display: "swap",
});

const jetbrainsMono = localFont({
  src: "./fonts/jetbrains-mono-latin.woff2",
  weight: "400 600",
  style: "normal",
  variable: "--font-mono",
  display: "swap",
});

export const viewport: Viewport = {
  themeColor: "#070B14",
  colorScheme: "dark",
};

export const metadata: Metadata = {
  metadataBase: new URL("https://sphincsvault.cash"),
  title: "SphincsVault · Post-Quantum Bitcoin Cash Vaults (SLH-DSA-SHA2-128s)",
  description:
    "Pure Bitcoin Cash Script FIPS 205 SLH-DSA-SHA2-128s P2SH32 vaults — live on BCH Mainnet today with CashTokens, SIGHASH_UTXOS, Cashonize extension, WalletConnect v2, and @bitauth/libauth May 2026 VM verification.",
  applicationName: "SphincsVault",
  keywords: [
    "Bitcoin Cash",
    "BCH",
    "Post-Quantum",
    "SPHINCS+",
    "SLH-DSA",
    "FIPS 205",
    "CashTokens",
    "P2SH32",
    "SphincsVault",
  ],
  openGraph: {
    type: "website",
    url: "https://sphincsvault.cash",
    siteName: "SphincsVault",
    title: "SphincsVault · Post-Quantum Bitcoin Cash Vaults",
    description:
      "Pure BCH Script FIPS 205 SLH-DSA-SHA2-128s vaults for BCH & CashTokens — live on Mainnet today. Zero secp256k1. Zero fork.",
    images: [
      {
        url: "/og-banner.png",
        width: 1200,
        height: 630,
        alt: "SphincsVault — Post-Quantum Bitcoin Cash Vaults",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: "SphincsVault · Post-Quantum Bitcoin Cash Vaults",
    description:
      "Pure BCH Script FIPS 205 SLH-DSA-SHA2-128s vaults for BCH & CashTokens — live on Mainnet today.",
    images: ["/og-banner.png"],
  },
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // Reading x-nonce from middleware opts into dynamic per-request CSP nonce propagation.
  const nonce = (await headers()).get("x-nonce") ?? undefined;

  return (
    <html
      lang="en"
      className={`dark ${spaceGrotesk.variable} ${inter.variable} ${jetbrainsMono.variable}`}
      data-csp-nonce={nonce ? "active" : undefined}
    >
      <body className="min-h-screen bg-[#070B14] text-[#C2CEE2] antialiased selection:bg-[#12C87E]/30 selection:text-white">
        {children}
        <Toaster
          theme="dark"
          position="bottom-right"
          toastOptions={{
            style: {
              background: "rgba(12, 18, 32, 0.94)",
              border: "1px solid rgba(164, 180, 214, 0.22)",
              color: "#FFFFFF",
              backdropFilter: "blur(12px)",
            },
          }}
        />
      </body>
    </html>
  );
}

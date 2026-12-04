"use client";

import React, { useEffect, useState } from "react";
import type { ResolvedBcmrToken } from "@/lib/bch/bcmr";

const hasOwn = Object.prototype.hasOwnProperty;

/**
 * Renders a sanitized BCMR token/NFT icon (`https://` public host or IPFS-gateway URL)
 * with lazy loading, error state reset on URL change, and deterministic monogram fallback.
 */
export function TokenIcon({
  meta,
  category,
  nftCommitment,
  size = 24,
  className = "",
}: {
  meta?: ResolvedBcmrToken;
  category: string;
  nftCommitment?: string;
  size?: number;
  className?: string;
}) {
  const commKey = nftCommitment !== undefined ? nftCommitment.toLowerCase() : undefined;
  const nftMeta =
    commKey !== undefined && meta?.nfts && hasOwn.call(meta.nfts, commKey)
      ? meta.nfts[commKey]
      : undefined;
  const rawSrc = nftMeta?.iconUrl ?? nftMeta?.imageUrl ?? meta?.iconUrl;

  const [imgFailed, setImgFailed] = useState(false);

  // Reset image error state whenever metadata updates and provides a new URL
  useEffect(() => {
    setImgFailed(false);
  }, [rawSrc]);

  const src = !imgFailed ? rawSrc : undefined;

  if (src) {
    return (
      <img
        src={src}
        alt={nftMeta?.name || meta?.symbol || meta?.name || category.slice(0, 6)}
        width={size}
        height={size}
        loading="lazy"
        decoding="async"
        referrerPolicy="no-referrer"
        onError={() => setImgFailed(true)}
        className={`shrink-0 rounded-full border border-white/15 bg-[#070B14] object-cover ${className}`}
        style={{ width: size, height: size }}
      />
    );
  }

  const label = (meta?.symbol || meta?.name || category).slice(0, 2).toUpperCase();
  const isResolved = meta?.status === "resolved";
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center rounded-full border font-mono font-bold ${
        isResolved
          ? "border-[#12C87E]/45 bg-[#12C87E]/15 text-[#24DDA2]"
          : "border-[#7C5CFF]/40 bg-[#7C5CFF]/15 text-[#A794FF]"
      } ${className}`}
      style={{ width: size, height: size, fontSize: Math.max(9, Math.round(size * 0.38)) }}
      aria-hidden="true"
    >
      {label}
    </span>
  );
}

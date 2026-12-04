"use client";

import React, { useId } from "react";

/**
 * SphincsVault Brand Mark:
 * Isometric obsidian hexagon vault framing a 3-tier architectural Merkle / Sphinx
 * step-pyramid crest culminating in a luminous emerald-aqua PK.root capstone,
 * surrounded by twin luminous violet quantum orbital rings.
 */
export function BrandMark({
  size = 44,
  variant = "full",
  animated = false,
  className = "",
}: {
  size?: number;
  variant?: "full" | "compact";
  animated?: boolean;
  className?: string;
}) {
  const uid = useId().replace(/:/g, "");
  const gradMint = `sv-mint-${uid}`;
  const gradViolet = `sv-violet-${uid}`;
  const gradObsidian = `sv-obs-${uid}`;
  const glowFilter = `sv-glow-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradMint} x1="16" y1="48" x2="48" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#12C87E" />
          <stop offset="55%" stopColor="#24DDA2" />
          <stop offset="100%" stopColor="#44EECD" />
        </linearGradient>
        <linearGradient id={gradViolet} x1="6" y1="12" x2="58" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#A794FF" />
          <stop offset="50%" stopColor="#7C5CFF" />
          <stop offset="100%" stopColor="#44EECD" />
        </linearGradient>
        <linearGradient id={gradObsidian} x1="12" y1="8" x2="52" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#162138" />
          <stop offset="100%" stopColor="#070B14" />
        </linearGradient>
        <filter id={glowFilter} x="-25%" y="-25%" width="150%" height="150%">
          <feGaussianBlur stdDeviation="1.6" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Outer violet quantum orbital rings (full variant) */}
      {variant === "full" && (
        <g className={animated ? "sphinx-orbital-group" : undefined} opacity="0.9">
          <ellipse
            cx="32"
            cy="32"
            rx="28.5"
            ry="13.5"
            transform="rotate(-28 32 32)"
            stroke={`url(#${gradViolet})`}
            strokeWidth="1.25"
            strokeOpacity="0.72"
          />
          <ellipse
            cx="32"
            cy="32"
            rx="28.5"
            ry="13.5"
            transform="rotate(28 32 32)"
            stroke={`url(#${gradViolet})`}
            strokeWidth="1.25"
            strokeOpacity="0.58"
          />
          <ellipse
            cx="32"
            cy="32"
            rx="26"
            ry="26"
            stroke="#7C5CFF"
            strokeWidth="0.75"
            strokeOpacity="0.22"
            strokeDasharray="2 4"
          />
        </g>
      )}

      {/* Isometric Obsidian Vault Hexagon Shield */}
      <polygon
        points="32,8 52,19.5 52,44.5 32,56 12,44.5 12,19.5"
        fill={`url(#${gradObsidian})`}
        stroke={`url(#${gradViolet})`}
        strokeOpacity="0.65"
        strokeWidth="1.4"
      />

      {/* Subtle inner isometric wireframe facets */}
      <polygon
        points="32,12 48.5,21.5 48.5,42.5 32,52 15.5,42.5 15.5,21.5"
        fill="none"
        stroke="#FFFFFF"
        strokeOpacity="0.08"
        strokeWidth="0.8"
      />

      {/* 3-Tier Architectural Merkle / Sphinx Step-Pyramid Crest */}
      {/* Base stratum (WOTS+ / Hypertree base) */}
      <path
        d="M19.5 44.5 L23 39.2 H41 L44.5 44.5 H34.5 V41.2 H29.5 V44.5 Z"
        fill={`url(#${gradMint})`}
        fillOpacity="0.82"
      />
      {/* Mid stratum (FORS / Sphinx nemes wings) */}
      <path
        d="M23.5 37 L26.4 31.8 H37.6 L40.5 37 H34.2 V34.3 H29.8 V37 Z"
        fill={`url(#${gradMint})`}
        fillOpacity="0.92"
      />
      {/* Hovering Emerald-Aqua Capstone (PK.root) */}
      <polygon
        points="32,18 37.5,28.8 26.5,28.8"
        fill={`url(#${gradMint})`}
        filter={variant === "full" ? `url(#${glowFilter})` : undefined}
      />
      {/* Vault Keyhole Core inside Capstone */}
      <circle cx="32" cy="25.2" r="1.45" fill="#070B14" />
      <rect x="31.35" y="25.8" width="1.3" height="2.8" rx="0.5" fill="#070B14" />
    </svg>
  );
}

/**
 * Subtle banner-matched ambient cryptographic backdrop:
 * Top-left violet aurora, top-right emerald aurora, faint Merkle tree (`h / hh / hf / hb`),
 * and crisp isometric wireframe polyhedra fixed behind the workspace.
 */
export function AmbientVaultBackdrop() {
  return (
    <div
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
      aria-hidden="true"
    >
      {/* Top-left PQ violet aurora */}
      <div
        className="absolute -left-40 -top-40 h-[520px] w-[520px] rounded-full opacity-25 blur-[130px]"
        style={{ background: "radial-gradient(circle, #7C5CFF 0%, #3B2878 45%, transparent 75%)" }}
      />
      {/* Top-right BCH emerald-mint aurora */}
      <div
        className="absolute -right-32 -top-28 h-[480px] w-[540px] rounded-full opacity-20 blur-[130px]"
        style={{ background: "radial-gradient(circle, #15C981 0%, #0D6E52 45%, transparent 75%)" }}
      />
      {/* Bottom-right subtle violet lattice wash */}
      <div
        className="absolute -bottom-48 right-10 h-[440px] w-[440px] rounded-full opacity-15 blur-[140px]"
        style={{ background: "radial-gradient(circle, #7C5CFF 0%, transparent 70%)" }}
      />

      {/* Right-hand atmospheric Merkle tree & isometric wireframe polyhedra */}
      <svg
        className="absolute right-0 top-12 h-[540px] w-[540px] opacity-[0.07]"
        viewBox="0 0 540 540"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        {/* Faint Merkle hash tree */}
        <g stroke="#24DDA2" strokeWidth="1" strokeOpacity="0.65">
          <line x1="215" y1="88" x2="178" y2="148" />
          <line x1="215" y1="88" x2="255" y2="148" />
          <line x1="295" y1="88" x2="255" y2="148" />
          <line x1="295" y1="88" x2="335" y2="148" />
          <line x1="255" y1="168" x2="225" y2="232" />
          <line x1="255" y1="168" x2="288" y2="232" />
        </g>
        <g fill="#44EECD" fontFamily="monospace" fontSize="13" opacity="0.75">
          <text x="210" y="76">h</text>
          <text x="290" y="76">h</text>
          <text x="155" y="160">hh ··· h</text>
          <text x="330" y="160">h</text>
          <text x="248" y="163">hf</text>
          <text x="212" y="250">hb</text>
          <text x="278" y="250">hb ···</text>
        </g>

        {/* Top-right isometric wireframe polyhedron */}
        <g stroke="#44EECD" strokeWidth="1" strokeOpacity="0.45">
          <polygon points="455,20 520,58 520,132 455,170 390,132 390,58" />
          <line x1="455" y1="20" x2="455" y2="170" strokeDasharray="3 4" />
          <line x1="390" y1="58" x2="520" y2="132" strokeDasharray="3 4" />
          <line x1="520" y1="58" x2="390" y2="132" />
        </g>

        {/* Mid-right violet isometric polyhedron */}
        <g stroke="#A794FF" strokeWidth="1.1" strokeOpacity="0.6">
          <polygon points="465,240 532,278 532,356 465,394 398,356 398,278" />
          <line x1="465" y1="240" x2="465" y2="394" />
          <line x1="398" y1="278" x2="532" y2="356" strokeDasharray="3 4" />
          <line x1="532" y1="278" x2="398" y2="356" strokeDasharray="3 4" />
          <polygon points="465,274 502,296 502,338 465,360 428,338 428,296" strokeOpacity="0.35" />
        </g>
      </svg>
    </div>
  );
}

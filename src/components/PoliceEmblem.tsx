'use client';

import React from 'react';

export default function PoliceEmblem({ className = 'w-10 h-10' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      className={className}
      role="img"
      aria-label="Cyber Crime Wing Police Emblem"
    >
      {/* Outer Brass-Gold Shield Rim */}
      <path
        d="M32 4 L56 12 V30 C56 45.5 45.5 55.8 32 60 C18.5 55.8 8 45.5 8 30 V12 L32 4 Z"
        fill="#0E2240"
        stroke="#C99A3B"
        strokeWidth="3"
      />
      {/* Inner Authority Border */}
      <path
        d="M32 9 L51 15.5 V30 C51 42.5 42.5 51 32 54.8 C21.5 51 13 42.5 13 30 V15.5 L32 9 Z"
        fill="none"
        stroke="#C99A3B"
        strokeOpacity="0.45"
        strokeWidth="1.2"
      />
      {/* Ashoka-inspired / Sovereign Star & Cyber Shield Motif */}
      <circle cx="32" cy="29" r="10.5" fill="none" stroke="#E5C16C" strokeWidth="1.8" />
      <circle cx="32" cy="29" r="3" fill="#E5C16C" />
      <path
        d="M32 18.5 V39.5 M21.5 29 H42.5 M24.6 21.6 L39.4 36.4 M39.4 21.6 L24.6 36.4"
        stroke="#E5C16C"
        strokeWidth="1.3"
        strokeOpacity="0.85"
      />
      {/* Ribbon Base */}
      <rect x="20" y="43.5" width="24" height="5" rx="1.5" fill="#C99A3B" />
    </svg>
  );
}

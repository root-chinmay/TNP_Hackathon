'use client';

import React, { useEffect } from 'react';

interface StatusBannerProps {
  message: string | null;
  triggerId?: number;
  variant?: 'success' | 'error';
  onDismiss: () => void;
  durationMs?: number;
}

/**
 * Shared auto-dismissing notification banner (10s default) with explicit Dismiss control.
 */
export default function StatusBanner({
  message,
  triggerId = 0,
  variant = 'success',
  onDismiss,
  durationMs = 10000,
}: StatusBannerProps) {
  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(onDismiss, durationMs);
    return () => clearTimeout(timer);
  }, [message, triggerId, durationMs, onDismiss]);

  if (!message) return null;

  const isError = variant === 'error';

  return (
    <div
      role={isError ? 'alert' : 'status'}
      className={`rounded border px-4 py-2.5 text-xs flex items-center justify-between gap-3 font-medium ${
        isError
          ? 'border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] text-[var(--status-critical-text)]'
          : 'border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-text)]'
      }`}
    >
      <span>{message}</span>
      <button
        type="button"
        onClick={onDismiss}
        className="font-mono underline cursor-pointer shrink-0"
      >
        Dismiss
      </button>
    </div>
  );
}

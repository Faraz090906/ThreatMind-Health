import React from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { AlertStatus, RiskLevel, Surface } from '../types/api';

export function GlassCard({
  children,
  className = '',
  elevated = false,
  hover = false,
}: {
  children: React.ReactNode;
  className?: string;
  elevated?: boolean;
  hover?: boolean;
}) {
  return (
    <div
      className={`rounded-3xl ${elevated ? 'forest-panel' : 'obsidian-panel'} ${
        hover ? 'transition-all duration-300 hover:-translate-y-0.5 hover:border-[#B7FF35]/35' : ''
      } ${className}`}
    >
      {children}
    </div>
  );
}

export function SectionLabel({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={`text-[11px] font-semibold uppercase tracking-[0.16em] text-[#929B88] ${className}`}>
      {children}
    </div>
  );
}

const RISK_STYLES: Record<RiskLevel, { bg: string; text: string; border: string }> = {
  CRITICAL: {
    bg: 'bg-[#FF4D4D]/12',
    text: 'text-[#FF6B6B]',
    border: 'border-[#FF4D4D]/40',
  },
  HIGH: {
    bg: 'bg-[#FF8A3D]/12',
    text: 'text-[#FFA35C]',
    border: 'border-[#FF8A3D]/40',
  },
  MEDIUM: {
    bg: 'bg-[#E5FFB5]/10',
    text: 'text-[#E5FFB5]',
    border: 'border-[#E5FFB5]/30',
  },
  LOW: {
    bg: 'bg-[#B7FF35]/12',
    text: 'text-[#B7FF35]',
    border: 'border-[#B7FF35]/35',
  },
};

export function RiskBadge({ level }: { level?: RiskLevel | string | null }) {
  if (!level) {
    return (
      <span className="inline-flex items-center rounded-full border border-[#929B88]/25 bg-[#0B1009] px-2.5 py-0.5 text-[11px] font-medium text-[#929B88]">
        UNASSESSED
      </span>
    );
  }
  const normalized = (level.toUpperCase() as RiskLevel) in RISK_STYLES ? (level.toUpperCase() as RiskLevel) : 'MEDIUM';
  const style = RISK_STYLES[normalized];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wider ${style.bg} ${style.text} ${style.border}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {normalized}
    </span>
  );
}

export function StatusPill({ status }: { status?: AlertStatus | string }) {
  const s = (status || 'PENDING').toUpperCase();
  if (s === 'RESOLVED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[#B7FF35]/35 bg-[#142000] px-2.5 py-0.5 text-[11px] font-semibold text-[#B7FF35]">
        <CheckCircle2 className="h-3 w-3" />
        RESOLVED
      </span>
    );
  }
  if (s === 'INVESTIGATED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[#E5FFB5]/30 bg-[#142000]/60 px-2.5 py-0.5 text-[11px] font-semibold text-[#E5FFB5]">
        <Info className="h-3 w-3" />
        INVESTIGATED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-[#929B88]/25 bg-[#0B1009] px-2.5 py-0.5 text-[11px] font-medium text-[#929B88]">
      PENDING
    </span>
  );
}

export function SurfaceBadge({ surface }: { surface: Surface | string }) {
  return (
    <span className="inline-flex items-center rounded-lg border border-[#B7FF35]/22 bg-[#142000]/80 px-2.5 py-0.5 text-[11px] font-semibold text-[#E5FFB5]">
      {surface}
    </span>
  );
}

export function SkeletonBlock({ className = 'h-24 w-full' }: { className?: string }) {
  return <div className={`animate-pulse rounded-3xl bg-[#142000]/45 ${className}`} />;
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="rounded-2xl border border-[#FF4D4D]/40 bg-[#FF4D4D]/10 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <AlertTriangle className="h-5 w-5 shrink-0 text-[#FF6B6B]" />
          <div>
            <div className="text-sm font-semibold text-[#F5F7EF]">Operation Error</div>
            <div className="text-xs text-[#929B88]">{message}</div>
          </div>
        </div>
        {onRetry && (
          <button
            onClick={onRetry}
            className="rounded-xl border border-[#FF4D4D]/40 bg-[#FF4D4D]/15 px-3 py-1.5 text-xs font-semibold text-[#F5F7EF] hover:bg-[#FF4D4D]/25"
          >
            Retry
          </button>
        )}
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <GlassCard className="flex flex-col items-center justify-center p-10 text-center">
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-[#B7FF35]/30 bg-[#142000] text-[#B7FF35]">
        <ShieldAlert className="h-5 w-5" />
      </div>
      <h3 className="text-sm font-semibold text-[#F5F7EF]">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-[#929B88]">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </GlassCard>
  );
}

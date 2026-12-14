import type { ReactNode } from 'react';
import { AlertCircle, Info, ShieldAlert } from 'lucide-react';

export function Card({
  children,
  className = '',
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`rounded-2xl border border-[#E2E8F0] bg-[#FFFFFF] shadow-sm ${className}`}
    >
      {children}
    </div>
  );
}

export function Badge({
  children,
  tone = 'slate',
}: {
  children: ReactNode;
  tone?: 'teal' | 'sky' | 'amber' | 'rose' | 'emerald' | 'slate';
}) {
  const tones: Record<typeof tone, string> = {
    teal: 'bg-teal-50 text-teal-800 border-teal-200',
    sky: 'bg-sky-50 text-sky-800 border-sky-200',
    amber: 'bg-amber-50 text-amber-800 border-amber-200',
    rose: 'bg-rose-50 text-rose-800 border-rose-200',
    emerald: 'bg-emerald-50 text-emerald-800 border-emerald-200',
    slate: 'bg-slate-100 text-slate-700 border-slate-200',
  };
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${tones[tone]}`}
    >
      {children}
    </span>
  );
}

export function ErrorBanner({ message, onDismiss }: { message: string; onDismiss?: () => void }) {
  return (
    <div className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
      <div className="flex-1">{message}</div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="text-xs font-semibold text-rose-700 hover:text-rose-900"
        >
          Dismiss
        </button>
      )}
    </div>
  );
}

export function BackendGapNotice({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
      <div>
        <div className="font-semibold">{title} — not available on backend</div>
        <div className="mt-0.5 text-xs text-amber-800">{detail}</div>
      </div>
    </div>
  );
}

export function AccessLoggedBanner({
  userDept,
  recordDept,
}: {
  userDept: string;
  recordDept: string;
}) {
  return (
    <div className="flex items-start gap-2.5 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950">
      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
      <div>
        <div className="font-semibold">
          Cross-department record access — this access has been logged
        </div>
        <div className="mt-0.5 text-xs text-amber-800">
          Your department is <strong>{userDept || 'Unspecified'}</strong>, and this patient record
          belongs to <strong>{recordDept || 'Unspecified'}</strong>. An audit entry and ThreatMind
          EHR_DB telemetry event were emitted by the backend.
        </div>
      </div>
    </div>
  );
}

export function formatTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatRoleLabel(role: string): string {
  return role
    .split('_')
    .map((part) => part.charAt(0) + part.slice(1).toLowerCase())
    .join(' ');
}

export function riskTone(
  risk?: string | null,
): 'rose' | 'amber' | 'sky' | 'emerald' | 'slate' {
  switch ((risk || '').toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'rose';
    case 'MEDIUM':
      return 'amber';
    case 'LOW':
      return 'emerald';
    default:
      return 'slate';
  }
}

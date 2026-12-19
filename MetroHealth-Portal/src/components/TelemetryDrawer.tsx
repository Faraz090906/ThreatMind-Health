import { useState } from 'react';
import {
  Activity,
  ExternalLink,
  Loader2,
  Radar,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  ApiError,
  SOC_DASHBOARD_URL,
  socApi,
  type DualInvestigationResponse,
  type SocAlertSummary,
} from '../api';
import { Badge, ErrorBanner, formatTime, riskTone } from './Ui';

interface TelemetryDrawerProps {
  open: boolean;
  onClose: () => void;
  alerts: SocAlertSummary[];
  pollError: string | null;
  lastPolledAt: string | null;
  onRefresh: () => void;
}

export function TelemetryDrawer({
  open,
  onClose,
  alerts,
  pollError,
  lastPolledAt,
  onRefresh,
}: TelemetryDrawerProps) {
  const [runningId, setRunningId] = useState<string | null>(null);
  const [invError, setInvError] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, DualInvestigationResponse>>({});

  if (!open) return null;

  const handleRunCheck = async (alertId: string) => {
    setRunningId(alertId);
    setInvError(null);
    try {
      const res = await socApi.runInvestigation(alertId);
      setResults((prev) => ({ ...prev, [alertId]: res }));
      onRefresh();
    } catch (err) {
      setInvError(
        err instanceof ApiError
          ? `ThreatMind check failed (${err.status}): ${err.message}`
          : 'Unable to run ThreatMind investigation.',
      );
    } finally {
      setRunningId(null);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/25 backdrop-blur-[1px]">
      <div className="flex h-full w-full max-w-lg flex-col border-l border-[#E2E8F0] bg-[#FFFFFF] shadow-2xl">
        {/* Drawer header */}
        <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-teal-50 text-[#0D9488] border border-teal-200">
              <Radar className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-[#0F172A]">Live SOC Telemetry</h2>
              <p className="text-[11px] text-[#475569]">
                Polling <code>GET /api/alerts</code> every 3s · HOSP-* events ({alerts.length})
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={onRefresh}
              aria-label="Refresh alerts"
              className="rounded-lg border border-[#E2E8F0] p-1.5 text-[#475569] hover:border-[#0D9488] hover:text-[#0D9488]"
            >
              <RefreshCw className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close telemetry drawer"
              className="rounded-lg border border-[#E2E8F0] p-1.5 text-[#475569] hover:border-slate-400"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Status strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F8FAFC] px-5 py-2.5 text-[11px] text-[#475569]">
          <span className="inline-flex items-center gap-1.5">
            <Activity className="h-3.5 w-3.5 text-[#0D9488]" />
            Last poll: {lastPolledAt || 'Pending...'}
          </span>
          <a
            href={SOC_DASHBOARD_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-semibold text-[#0284C7] hover:underline"
          >
            Open SOC Dashboard
            <ExternalLink className="h-3 w-3" />
          </a>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-3 overflow-y-auto p-5 scrollbar-thin">
          {pollError && <ErrorBanner message={pollError} />}
          {invError && <ErrorBanner message={invError} onDismiss={() => setInvError(null)} />}

          {alerts.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-[#E2E8F0] bg-[#F8FAFC] p-8 text-center">
              <ShieldAlert className="mx-auto h-7 w-7 text-slate-400" />
              <p className="mt-2 text-sm font-semibold text-[#0F172A]">No HOSP-* alerts yet</p>
              <p className="mt-1 text-xs text-[#475569]">
                Trigger a cross-department read, an unauthorized patient lookup, a chatbot probe, or
                an unapproved export to see real events appear here within 3 seconds.
              </p>
            </div>
          ) : (
            alerts.map((alert) => {
              const inv = results[alert.alert_id];
              const isRunning = runningId === alert.alert_id;
              const displayRisk = inv?.hindsight.risk_level || alert.hindsight_risk || alert.stateless_risk;
              const outcome =
                alert.metadata && typeof alert.metadata.outcome === 'string'
                  ? alert.metadata.outcome
                  : undefined;

              return (
                <div
                  key={alert.alert_id}
                  className="rounded-2xl border border-[#E2E8F0] bg-[#FFFFFF] p-4 shadow-sm space-y-2.5"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <code className="text-[11px] font-bold text-[#0F172A]">
                          {alert.alert_id.slice(0, 18)}…
                        </code>
                        <Badge tone="sky">{alert.surface}</Badge>
                        {displayRisk && <Badge tone={riskTone(displayRisk)}>{displayRisk}</Badge>}
                      </div>
                      <p className="mt-1 text-xs text-[#0F172A]">{alert.description}</p>
                      <div className="mt-0.5 text-[11px] text-[#475569]">
                        {formatTime(alert.timestamp)} · account:{' '}
                        <code>{alert.account.slice(0, 12)}</code>
                        {outcome ? ` · ${outcome}` : ''}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1">
                    <button
                      type="button"
                      disabled={isRunning}
                      onClick={() => void handleRunCheck(alert.alert_id)}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-[#0D9488] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0F766E] disabled:opacity-60"
                    >
                      {isRunning ? (
                        <>
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          Running check...
                        </>
                      ) : (
                        <>
                          <Radar className="h-3.5 w-3.5" />
                          Run ThreatMind Check
                        </>
                      )}
                    </button>
                    {alert.status && <Badge tone="slate">{alert.status}</Badge>}
                  </div>

                  {inv && (
                    <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs space-y-2.5">
                      <div className="grid grid-cols-2 gap-2">
                        <div className="rounded-lg border border-[#E2E8F0] bg-white p-2.5">
                          <div className="text-[10px] font-bold uppercase tracking-wide text-[#475569]">
                            Stateless
                          </div>
                          <div className="mt-1 flex items-center gap-1.5">
                            <Badge tone={riskTone(inv.stateless.risk_level)}>
                              {inv.stateless.risk_level}
                            </Badge>
                            <span className="text-[11px] text-[#475569]">
                              {Math.round(inv.stateless.confidence * 100)}%
                            </span>
                          </div>
                        </div>
                        <div className="rounded-lg border border-teal-200 bg-teal-50/50 p-2.5">
                          <div className="text-[10px] font-bold uppercase tracking-wide text-[#0F766E]">
                            Hindsight Memory
                          </div>
                          <div className="mt-1 flex items-center gap-1.5">
                            <Badge tone={riskTone(inv.hindsight.risk_level)}>
                              {inv.hindsight.risk_level}
                            </Badge>
                            <span className="text-[11px] text-[#475569]">
                              {Math.round(inv.hindsight.confidence * 100)}%
                            </span>
                          </div>
                        </div>
                      </div>

                      <div>
                        <div className="text-[11px] font-bold text-[#0F172A]">
                          What Memory Changed
                        </div>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-[#475569]">
                          {inv.hindsight.what_memory_changed ||
                            'No material difference reported by memory mode.'}
                        </p>
                      </div>

                      {inv.hindsight.summary && (
                        <p className="text-[11px] text-[#475569]">{inv.hindsight.summary}</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}

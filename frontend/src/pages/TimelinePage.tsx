import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import { Clock, ExternalLink } from 'lucide-react';
import {
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from 'recharts';
import {
  EmptyState,
  GlassCard,
  RiskBadge,
  SectionLabel,
  StatusPill,
  SurfaceBadge,
} from '../components/UIPrimitives';
import type { AlertSummary } from '../types/api';

const SURFACE_Y: Record<string, number> = {
  CHATBOT_AI: 1,
  EHR_DB: 2,
  IAM: 3,
  OUTBOUND_API: 4,
};

export function TimelinePage({
  alerts,
  onOpenAlert,
}: {
  alerts: AlertSummary[];
  onOpenAlert: (id: string) => void;
}) {
  const [surfaceFilter, setSurfaceFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [accountFilter, setAccountFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [chainFilter, setChainFilter] = useState('CURATED');
  const [activeId, setActiveId] = useState<string | null>(null);

  const chains = useMemo(
    () => Array.from(new Set(alerts.map((a) => a.attack_chain_id).filter(Boolean) as string[])).sort(),
    [alerts],
  );

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (chainFilter === 'CURATED' && a.metadata?.demo_role === 'generated_eval') return false;
      if (chainFilter !== 'ALL' && chainFilter !== 'CURATED' && a.attack_chain_id !== chainFilter) return false;
      if (surfaceFilter !== 'ALL' && a.surface !== surfaceFilter) return false;
      const sev = a.hindsight_risk || a.stateless_risk || 'UNASSESSED';
      if (severityFilter !== 'ALL' && sev !== severityFilter) return false;
      if (accountFilter.trim() && !a.account.toLowerCase().includes(accountFilter.trim().toLowerCase())) return false;
      const day = a.timestamp.slice(0, 10);
      if (startDate && day < startDate) return false;
      if (endDate && day > endDate) return false;
      return true;
    });
  }, [alerts, chainFilter, surfaceFilter, severityFilter, accountFilter, startDate, endDate]);

  const activeAlert = useMemo(
    () => filtered.find((a) => a.alert_id === activeId) || filtered[0] || null,
    [filtered, activeId],
  );

  const scatterData = useMemo(
    () =>
      filtered.slice(0, 150).map((a) => ({
        x: new Date(a.timestamp).getTime(),
        y: SURFACE_Y[a.surface] || 1,
        z: Math.max(a.query_count || 1, 1),
        alert_id: a.alert_id,
        surface: a.surface,
        account: a.account,
        timestamp: a.timestamp,
      })),
    [filtered],
  );

  return (
    <div className="space-y-8">
      <div>
        <SectionLabel className="text-[#FCEE0A]">Chronological Event Exploration</SectionLabel>
        <h1 className="mt-1 text-3xl font-extrabold tracking-tight text-[#F5F7FA]">Attack Timeline</h1>
        <p className="mt-1 text-sm text-[#94A3B8]">
          Trace connected hospital security events across dates, accounts, and clinical surfaces.
        </p>
      </div>

      {/* Horizontal Attack-Chain Ribbon */}
      <div className="forest-panel px-5 py-4">
        <div className="flex items-center justify-between gap-2 mb-3">
          <SectionLabel className="text-[#00F0FF]">Attack-Chain Stage Ribbon</SectionLabel>
          <span className="text-[11px] font-mono text-[#94A3B8]">Click any stage to filter</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 sm:gap-3">
          {(['IAM', 'EHR_DB', 'CHATBOT_AI', 'OUTBOUND_API'] as const).map((stage, i) => {
            const count = alerts.filter((a) => a.surface === stage).length;
            const active = surfaceFilter === stage;
            return (
              <div key={stage} className="flex items-center gap-2 sm:gap-3 flex-1 min-w-[140px]">
                <button
                  type="button"
                  onClick={() => setSurfaceFilter(active ? 'ALL' : stage)}
                  className={`flex-1 text-left px-3.5 py-2.5 transition border-l-2 ${
                    active
                      ? 'bg-[#FCEE0A]/12 border-[#FCEE0A] text-[#FCEE0A]'
                      : 'bg-[#07070B]/60 border-white/15 text-[#F5F7FA] hover:border-[#00F0FF]'
                  }`}
                >
                  <div className="text-[10px] font-mono uppercase text-[#94A3B8]">Stage 0{i + 1}</div>
                  <div className="text-xs font-bold tracking-wide">{stage}</div>
                  <div className="text-[11px] font-mono text-[#00F0FF]">{count} events</div>
                </button>
                {i < 3 && <span className="hidden sm:inline text-[#00F0FF]/50 font-mono text-sm">→</span>}
              </div>
            );
          })}
        </div>
      </div>

      {/* Filters */}
      <GlassCard className="p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <select
            value={chainFilter}
            onChange={(e) => setChainFilter(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
          >
            <option value="CURATED">Curated Scenarios</option>
            <option value="ALL">All Alerts (500)</option>
            {chains.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          <select
            value={surfaceFilter}
            onChange={(e) => setSurfaceFilter(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
          >
            <option value="ALL">All Surfaces</option>
            <option value="CHATBOT_AI">CHATBOT_AI</option>
            <option value="EHR_DB">EHR_DB</option>
            <option value="IAM">IAM</option>
            <option value="OUTBOUND_API">OUTBOUND_API</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="UNASSESSED">UNASSESSED</option>
          </select>

          <input
            value={accountFilter}
            onChange={(e) => setAccountFilter(e.target.value)}
            placeholder="Filter account..."
            className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
          />

          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
          />

          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
          />
        </div>
      </GlassCard>

      {/* Horizontal Connected Incident Track + Floating Detail */}
      <GlassCard elevated className="p-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-[#FCEE0A]" />
            <SectionLabel className="text-[#00F0FF]">Horizontal Incident Progression</SectionLabel>
          </div>
          <span className="text-xs text-[#94A3B8]">{filtered.length} matching events</span>
        </div>

        {filtered.length === 0 ? (
          <div className="mt-4">
            <EmptyState title="No events in range" description="Adjust your date, surface, or account filters." />
          </div>
        ) : (
          <>
            <div className="mt-6 overflow-x-auto pb-4">
              <div className="relative flex min-w-max items-center gap-6 px-2">
                <div className="absolute left-4 right-4 top-6 h-0.5 bg-gradient-to-r from-[#FCEE0A]/20 via-[#FCEE0A]/55 to-[#FCEE0A]/20" />
                {filtered.slice(0, 30).map((a, idx) => {
                  const isSelected = activeAlert?.alert_id === a.alert_id;
                  return (
                    <motion.button
                      key={a.alert_id}
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ delay: Math.min(idx * 0.02, 0.3) }}
                      onClick={() => setActiveId(a.alert_id)}
                      className={`relative z-10 flex w-44 shrink-0 flex-col items-start rounded-2xl border p-3 text-left transition-all ${
                        isSelected
                          ? 'border-white/15 bg-[#1E1C07] shadow-[0_0_24px_-8px_rgba(183,255,53,0.55)]'
                          : 'border-white/10 bg-[#07070B]/90 hover:border-white/10'
                      }`}
                    >
                      <div className="flex w-full items-center justify-between">
                        <span className="h-3 w-3 rounded-full bg-[#FCEE0A] shadow-[0_0_10px_#FCEE0A]" />
                        <span className="text-[10px] text-[#94A3B8]">{a.timestamp.slice(0, 10)}</span>
                      </div>
                      <div className="mt-2.5 text-xs font-bold text-[#F5F7FA]">{a.alert_id}</div>
                      <div className="mt-0.5 text-[11px] text-[#94A3B8] truncate w-full">{a.account}</div>
                      <div className="mt-2 flex items-center gap-1.5">
                        <SurfaceBadge surface={a.surface} />
                      </div>
                    </motion.button>
                  );
                })}
              </div>
            </div>

            {activeAlert && (
              <div className="mt-4 rounded-2xl border border-white/10 bg-[#07070B]/85 p-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-base font-bold text-[#FCEE0A]">{activeAlert.alert_id}</span>
                    <SurfaceBadge surface={activeAlert.surface} />
                    <RiskBadge level={activeAlert.hindsight_risk || activeAlert.stateless_risk} />
                    <StatusPill status={activeAlert.status} />
                    {activeAlert.attack_chain_id && (
                      <span className="rounded-lg bg-[#1E1C07] px-2.5 py-0.5 text-[11px] font-semibold text-[#00F0FF]">
                        {activeAlert.attack_chain_id}
                      </span>
                    )}
                  </div>
                  <button
                    onClick={() => onOpenAlert(activeAlert.alert_id)}
                    className="lime-cta inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs"
                  >
                    Inspect Forensics <ExternalLink className="h-3.5 w-3.5" />
                  </button>
                </div>
                <p className="mt-2.5 text-xs leading-relaxed text-[#94A3B8]">{activeAlert.description}</p>
                <div className="mt-2 text-[11px] text-[#94A3B8]">
                  {activeAlert.timestamp.replace('T', ' ').slice(0, 19)} · Account: {activeAlert.account}
                </div>
              </div>
            )}
          </>
        )}
      </GlassCard>

      {/* Cross-Surface Scatter Visualization */}
      {scatterData.length > 0 && (
        <GlassCard className="p-6">
          <SectionLabel>Cross-Surface Temporal Distribution</SectionLabel>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 10, right: 20, bottom: 10, left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(183,255,53,0.08)" />
                <XAxis
                  type="number"
                  dataKey="x"
                  domain={['auto', 'auto']}
                  tickFormatter={(v) => new Date(v).toLocaleDateString()}
                  stroke="#94A3B8"
                  fontSize={11}
                />
                <YAxis
                  type="number"
                  dataKey="y"
                  domain={[0.5, 4.5]}
                  ticks={[1, 2, 3, 4]}
                  tickFormatter={(v) =>
                    ({ 1: 'CHATBOT_AI', 2: 'EHR_DB', 3: 'IAM', 4: 'OUTBOUND_API' }[v as number] || '')
                  }
                  stroke="#94A3B8"
                  fontSize={10}
                  width={95}
                />
                <ZAxis type="number" dataKey="z" range={[60, 260]} />
                <Tooltip
                  cursor={{ strokeDasharray: '3 3' }}
                  contentStyle={{
                    backgroundColor: '#0D0E17',
                    border: '1px solid rgba(183,255,53,0.3)',
                    borderRadius: '12px',
                    fontSize: '12px',
                    color: '#F5F7FA',
                  }}
                  formatter={(_val, _name, props) => {
                    const p = props?.payload as { alert_id: string; account: string; timestamp: string } | undefined;
                    return p ? [`${p.alert_id} (${p.account})`, p.timestamp.slice(0, 16)] : ['', ''];
                  }}
                />
                <Scatter data={scatterData} fill="#FCEE0A" />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </GlassCard>
      )}
    </div>
  );
}

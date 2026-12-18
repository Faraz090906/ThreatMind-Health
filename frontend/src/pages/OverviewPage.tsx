import React, { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  ArrowUpDown,
  Bot,
  Brain,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Database,
  ExternalLink,
  KeyRound,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  EmptyState,
  ErrorBanner,
  GlassCard,
  RiskBadge,
  SectionLabel,
  SkeletonBlock,
  StatusPill,
  SurfaceBadge,
} from '../components/UIPrimitives';
import type { AlertSummary, DashboardSummary, RiskLevel, Surface } from '../types/api';

const SURFACE_META: Array<{
  id: Surface;
  label: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'CHATBOT_AI', label: 'Clinical AI Chatbots', desc: 'Paraphrased prompts & plugin abuse', icon: Bot },
  { id: 'EHR_DB', label: 'EHR & Patient DB', desc: 'FHIR reads & cross-dept chart access', icon: Database },
  { id: 'IAM', label: 'Identity & Access', desc: 'Off-hours logins & OAuth scopes', icon: KeyRound },
  { id: 'OUTBOUND_API', label: 'Outbound APIs', desc: 'External egress & webhook beacons', icon: ExternalLink },
];

const RISK_COLORS: Record<RiskLevel, string> = {
  CRITICAL: '#FF4D4D',
  HIGH: '#FF8A3D',
  MEDIUM: '#E5FFB5',
  LOW: '#B7FF35',
};

function AnimatedShieldHero() {
  return (
    <div className="relative flex h-72 w-full items-center justify-center sm:h-80">
      {/* Glowing ambient network SVG */}
      <svg
        viewBox="0 0 420 320"
        className="pointer-events-none absolute inset-0 h-full w-full opacity-65"
        fill="none"
      >
        <motion.path
          d="M40 70 L145 120 L210 55 L295 115 L380 65"
          stroke="rgba(183,255,53,0.28)"
          strokeWidth="1.2"
          strokeDasharray="5 5"
          animate={{ strokeDashoffset: [0, -20] }}
          transition={{ duration: 4, repeat: Infinity, ease: 'linear' }}
        />
        <motion.path
          d="M55 245 L155 195 L210 265 L285 195 L365 240"
          stroke="rgba(183,255,53,0.22)"
          strokeWidth="1.2"
          strokeDasharray="4 6"
          animate={{ strokeDashoffset: [0, 20] }}
          transition={{ duration: 5, repeat: Infinity, ease: 'linear' }}
        />
        <line x1="145" y1="120" x2="155" y2="195" stroke="rgba(183,255,53,0.18)" />
        <line x1="295" y1="115" x2="285" y2="195" stroke="rgba(183,255,53,0.18)" />
        {[
          [40, 70],
          [145, 120],
          [210, 55],
          [295, 115],
          [380, 65],
          [55, 245],
          [155, 195],
          [210, 265],
          [285, 195],
          [365, 240],
        ].map(([cx, cy], idx) => (
          <motion.circle
            key={idx}
            cx={cx}
            cy={cy}
            r="3.5"
            fill="#B7FF35"
            animate={{ opacity: [0.35, 1, 0.35], scale: [1, 1.3, 1] }}
            transition={{ duration: 2.8 + idx * 0.2, repeat: Infinity }}
          />
        ))}
      </svg>

      {/* Orbital Rings */}
      <motion.div
        animate={{ rotate: 360 }}
        transition={{ duration: 36, repeat: Infinity, ease: 'linear' }}
        className="absolute h-56 w-56 rounded-full border border-dashed border-[#B7FF35]/25"
      />
      <motion.div
        animate={{ rotate: -360 }}
        transition={{ duration: 24, repeat: Infinity, ease: 'linear' }}
        className="absolute h-40 w-40 rounded-full border border-[#B7FF35]/30"
      />

      {/* Center Floating Shield */}
      <motion.div
        animate={{ y: [-6, 6, -6] }}
        transition={{ duration: 5, repeat: Infinity, ease: 'easeInOut' }}
        className="relative z-10 flex h-28 w-28 items-center justify-center rounded-3xl border border-[#B7FF35]/50 bg-gradient-to-br from-[#142000] to-[#050805] shadow-[0_0_50px_-8px_rgba(183,255,53,0.45)]"
      >
        <ShieldCheck className="h-12 w-12 text-[#B7FF35]" />
      </motion.div>

      {/* Floating Micro Telemetry Pills */}
      <motion.div
        animate={{ y: [4, -4, 4] }}
        transition={{ duration: 4.5, repeat: Infinity, ease: 'easeInOut' }}
        className="absolute left-3 top-6 rounded-xl border border-[#B7FF35]/25 bg-[#0B1009]/90 px-3 py-1.5 text-[11px] font-semibold text-[#E5FFB5] backdrop-blur-md"
      >
        PHI Guard · Active
      </motion.div>
      <motion.div
        animate={{ y: [-4, 4, -4] }}
        transition={{ duration: 5.2, repeat: Infinity, ease: 'easeInOut' }}
        className="absolute right-3 bottom-7 rounded-xl border border-[#B7FF35]/25 bg-[#0B1009]/90 px-3 py-1.5 text-[11px] font-semibold text-[#B7FF35] backdrop-blur-md"
      >
        Hindsight Memory · Linked
      </motion.div>
    </div>
  );
}

export function OverviewPage({
  summary,
  alerts,
  loading,
  error,
  lastUpdated,
  globalSearch,
  onRefresh,
  onInvestigate,
  onSeedMemory,
  onOpenMemory,
}: {
  summary: DashboardSummary | null;
  alerts: AlertSummary[];
  loading: boolean;
  error: string | null;
  lastUpdated: Date | null;
  globalSearch: string;
  onRefresh: () => void;
  onInvestigate: (alertId: string) => void;
  onSeedMemory: () => Promise<void>;
  onOpenMemory: () => void;
}) {
  const [localSearch, setLocalSearch] = useState('');
  const [surfaceFilter, setSurfaceFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [sortField, setSortField] = useState<'timestamp' | 'alert_id' | 'severity'>('timestamp');
  const [sortDesc, setSortDesc] = useState(true);
  const [page, setPage] = useState(1);
  const [seeding, setSeeding] = useState(false);
  const pageSize = 10;

  const effectiveSearch = (localSearch || globalSearch).trim().toLowerCase();

  const criticalCount = useMemo(
    () => alerts.filter((a) => (a.hindsight_risk || a.stateless_risk) === 'CRITICAL').length,
    [alerts],
  );
  const highCount = useMemo(
    () => alerts.filter((a) => (a.hindsight_risk || a.stateless_risk) === 'HIGH').length,
    [alerts],
  );

  const riskChartData = useMemo(() => {
    const counts: Record<RiskLevel, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    alerts.forEach((a) => {
      const r = a.hindsight_risk || a.stateless_risk;
      if (r && r in counts) counts[r] += 1;
    });
    return (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as RiskLevel[]).map((level) => ({
      level,
      count: counts[level],
      color: RISK_COLORS[level],
    }));
  }, [alerts]);

  const trendData = useMemo(() => {
    const byDay: Record<string, { date: string; alerts: number }> = {};
    alerts.forEach((a) => {
      const d = a.timestamp ? a.timestamp.slice(0, 10) : 'Unknown';
      if (!byDay[d]) byDay[d] = { date: d, alerts: 0 };
      byDay[d].alerts += 1;
    });
    return Object.values(byDay).sort((a, b) => a.date.localeCompare(b.date));
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    const riskRank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    const list = alerts.filter((a) => {
      if (surfaceFilter !== 'ALL' && a.surface !== surfaceFilter) return false;
      if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
      const sev = a.hindsight_risk || a.stateless_risk || 'UNASSESSED';
      if (severityFilter !== 'ALL' && sev !== severityFilter) return false;
      if (effectiveSearch) {
        const hay = `${a.alert_id} ${a.account} ${a.app_id || ''} ${a.external_domain || ''} ${a.description}`.toLowerCase();
        if (!hay.includes(effectiveSearch)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'timestamp') cmp = a.timestamp.localeCompare(b.timestamp);
      else if (sortField === 'alert_id') cmp = a.alert_id.localeCompare(b.alert_id);
      else {
        const ra = riskRank[a.hindsight_risk || a.stateless_risk || ''] || 0;
        const rb = riskRank[b.hindsight_risk || b.stateless_risk || ''] || 0;
        cmp = ra - rb;
      }
      return sortDesc ? -cmp : cmp;
    });
  }, [alerts, surfaceFilter, statusFilter, severityFilter, effectiveSearch, sortField, sortDesc]);

  const totalPages = Math.max(1, Math.ceil(filteredAlerts.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pagedAlerts = filteredAlerts.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  const handleSeed = async () => {
    setSeeding(true);
    try {
      await onSeedMemory();
    } finally {
      setSeeding(false);
    }
  };

  if (loading && !summary) {
    return (
      <div className="space-y-6">
        <SkeletonBlock className="h-80" />
        <SkeletonBlock className="h-64" />
      </div>
    );
  }

  return (
    <div className="space-y-10">
      {error && <ErrorBanner message={error} onRetry={onRefresh} />}

      {/* Cinematic Asymmetric Hero */}
      <section className="relative overflow-hidden rounded-[32px] border border-[#B7FF35]/20 bg-gradient-to-br from-[#142000]/80 via-[#0B1009] to-[#050805] p-7 sm:p-10">
        <div className="grid grid-cols-1 items-center gap-8 lg:grid-cols-12">
          <div className="lg:col-span-7 space-y-5">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#B7FF35]/30 bg-[#142000] px-3.5 py-1 text-[11px] font-semibold uppercase tracking-[0.16em] text-[#B7FF35]">
              <span className="h-2 w-2 rounded-full bg-[#B7FF35] animate-pulse" />
              Continuous Hospital Threat Monitoring
            </div>

            <h1 className="text-3xl font-extrabold tracking-tight text-[#F5F7EF] sm:text-5xl leading-[1.08]">
              Your Hospital. <br />
              <span className="text-[#B7FF35]">Your Security Intelligence.</span>
            </h1>

            <p className="max-w-xl text-sm leading-relaxed text-[#929B88] sm:text-base">
              Detect slow, paraphrased PHI exfiltration across clinical AI chatbots, EHR databases, identity systems, and outbound APIs—combining deterministic rules with Hindsight persistent memory.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                onClick={() => onInvestigate(alerts[0]?.alert_id || 'INC-002')}
                className="lime-cta inline-flex items-center gap-2 rounded-xl px-5 py-2.5 text-xs"
              >
                <Shield className="h-4 w-4" />
                Launch Investigation
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={handleSeed}
                disabled={seeding}
                className="lime-ghost-btn inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-xs font-semibold disabled:opacity-50"
              >
                <Sparkles className="h-3.5 w-3.5 text-[#B7FF35]" />
                {seeding ? 'Seeding...' : 'Seed Curated Memories'}
              </button>
              <button
                onClick={onRefresh}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#929B88]/25 bg-[#050805]/60 px-3.5 py-2.5 text-xs font-medium text-[#929B88] hover:text-[#F5F7EF]"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-[#B7FF35]' : ''}`} />
                {lastUpdated ? lastUpdated.toLocaleTimeString() : 'Refresh'}
              </button>
            </div>
          </div>

          <div className="lg:col-span-5">
            <AnimatedShieldHero />
          </div>
        </div>

        {/* Floating Bottom Telemetry Strip */}
        <div className="mt-8 grid grid-cols-2 gap-4 border-t border-[#B7FF35]/15 pt-6 sm:grid-cols-3 lg:grid-cols-6">
          <div>
            <SectionLabel>Total Telemetry</SectionLabel>
            <div className="mt-1 text-2xl font-bold text-[#F5F7EF]">{summary?.counts.alerts ?? 0}</div>
            <div className="text-[11px] text-[#929B88]">{summary?.counts.pending ?? 0} pending</div>
          </div>
          <div>
            <SectionLabel>Critical</SectionLabel>
            <div className="mt-1 text-2xl font-bold text-[#FF6B6B]">{criticalCount}</div>
            <div className="text-[11px] text-[#929B88]">Immediate triage</div>
          </div>
          <div>
            <SectionLabel>High Risk</SectionLabel>
            <div className="mt-1 text-2xl font-bold text-[#FFA35C]">{highCount}</div>
            <div className="text-[11px] text-[#929B88]">Escalated alerts</div>
          </div>
          <div>
            <SectionLabel>Investigated</SectionLabel>
            <div className="mt-1 text-2xl font-bold text-[#B7FF35]">
              {(summary?.counts.investigated ?? 0) + (summary?.counts.resolved ?? 0)}
            </div>
            <div className="text-[11px] text-[#929B88]">{summary?.counts.resolved ?? 0} resolved</div>
          </div>
          <div>
            <SectionLabel>Retained Memory</SectionLabel>
            <button onClick={onOpenMemory} className="mt-1 text-left">
              <div className="text-2xl font-bold text-[#E5FFB5]">{summary?.memory.retained_count ?? 0}</div>
              <div className="text-[11px] text-[#B7FF35] hover:underline">
                {summary?.memory.live_hindsight ? 'Hindsight Cloud' : 'SQLite Fallback'}
              </div>
            </button>
          </div>
          <div>
            <SectionLabel>Advisory Engine</SectionLabel>
            <div className="mt-1 text-base font-bold text-[#B7FF35]">
              {summary?.agent.configured ? 'Groq + Rules' : 'Rules Baseline'}
            </div>
            <div className="text-[11px] text-[#929B88]">Human-in-the-loop</div>
          </div>
        </div>
      </section>

      {/* Asymmetric Middle Section: Charts (7 cols) + Perimeter & System Health (5 cols) */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="space-y-6 xl:col-span-7">
          <GlassCard className="p-6">
            <div className="flex items-center justify-between">
              <div>
                <SectionLabel>Threat Activity Timeline</SectionLabel>
                <div className="mt-1 text-sm font-semibold text-[#F5F7EF]">Hospital Alert Volume</div>
              </div>
              <span className="rounded-lg bg-[#142000] px-2.5 py-1 text-[11px] font-semibold text-[#B7FF35]">
                Chronological
              </span>
            </div>
            <div className="mt-5 h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData}>
                  <defs>
                    <linearGradient id="limeGlowArea" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#B7FF35" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#B7FF35" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(183,255,53,0.08)" />
                  <XAxis dataKey="date" stroke="#929B88" fontSize={11} />
                  <YAxis stroke="#929B88" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1009',
                      border: '1px solid rgba(183,255,53,0.3)',
                      borderRadius: '12px',
                      fontSize: '12px',
                      color: '#F5F7EF',
                    }}
                  />
                  <Area type="monotone" dataKey="alerts" stroke="#B7FF35" strokeWidth={2.2} fill="url(#limeGlowArea)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </GlassCard>

          <GlassCard className="p-6">
            <div className="flex items-center justify-between">
              <div>
                <SectionLabel>Risk Distribution</SectionLabel>
                <div className="mt-1 text-sm font-semibold text-[#F5F7EF]">Assessed Severity Breakdown</div>
              </div>
            </div>
            <div className="mt-4 h-44">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={riskChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(183,255,53,0.08)" />
                  <XAxis dataKey="level" stroke="#929B88" fontSize={11} />
                  <YAxis stroke="#929B88" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1009',
                      border: '1px solid rgba(183,255,53,0.3)',
                      borderRadius: '12px',
                      fontSize: '12px',
                      color: '#F5F7EF',
                    }}
                  />
                  <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                    {riskChartData.map((entry) => (
                      <Cell key={entry.level} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </GlassCard>
        </div>

        <div className="space-y-6 xl:col-span-5">
          <GlassCard elevated className="p-6">
            <div className="flex items-center justify-between">
              <SectionLabel>Attack Surface Perimeter</SectionLabel>
              {surfaceFilter !== 'ALL' && (
                <button
                  onClick={() => {
                    setSurfaceFilter('ALL');
                    setPage(1);
                  }}
                  className="text-xs font-semibold text-[#B7FF35] hover:underline"
                >
                  Clear filter
                </button>
              )}
            </div>
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
              {SURFACE_META.map((s) => {
                const Icon = s.icon;
                const count = summary?.by_surface?.[s.id] ?? 0;
                const active = surfaceFilter === s.id;
                return (
                  <button
                    key={s.id}
                    onClick={() => {
                      setSurfaceFilter(active ? 'ALL' : s.id);
                      setPage(1);
                    }}
                    className={`rounded-2xl border p-4 text-left transition-all ${
                      active
                        ? 'border-[#B7FF35] bg-[#142000] shadow-[0_0_24px_-8px_rgba(183,255,53,0.45)]'
                        : 'border-[#B7FF35]/15 bg-[#050805]/65 hover:border-[#B7FF35]/40'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <Icon className="h-4 w-4 text-[#B7FF35]" />
                      <span className="text-xl font-bold text-[#F5F7EF]">{count}</span>
                    </div>
                    <div className="mt-2.5 text-xs font-bold text-[#F5F7EF]">{s.id}</div>
                    <div className="mt-0.5 text-[11px] text-[#929B88]">{s.desc}</div>
                  </button>
                );
              })}
            </div>
          </GlassCard>

          <GlassCard className="p-6">
            <SectionLabel>Subsystem Health</SectionLabel>
            <div className="mt-4 space-y-2.5 text-xs">
              <div className="flex items-center justify-between rounded-xl bg-[#050805]/70 px-3.5 py-2.5">
                <span className="flex items-center gap-2 font-medium text-[#F5F7EF]">
                  <Cpu className="h-3.5 w-3.5 text-[#B7FF35]" /> Groq LLM
                </span>
                <span className={summary?.agent.configured ? 'font-semibold text-[#B7FF35]' : 'text-[#FFA35C]'}>
                  {summary?.agent.configured ? summary.agent.model : 'Offline Baseline'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl bg-[#050805]/70 px-3.5 py-2.5">
                <span className="flex items-center gap-2 font-medium text-[#F5F7EF]">
                  <Brain className="h-3.5 w-3.5 text-[#B7FF35]" /> Hindsight Memory
                </span>
                <span className={summary?.memory.live_hindsight ? 'font-semibold text-[#B7FF35]' : 'text-[#E5FFB5]'}>
                  {summary?.memory.live_hindsight ? 'Cloud Verified' : 'SQLite Fallback'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl bg-[#050805]/70 px-3.5 py-2.5">
                <span className="flex items-center gap-2 font-medium text-[#F5F7EF]">
                  <Database className="h-3.5 w-3.5 text-[#B7FF35]" /> SQLite Storage
                </span>
                <span className="font-semibold text-[#B7FF35]">
                  {summary?.counts.reports ?? 0} reports · {summary?.counts.verdicts ?? 0} verdicts
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl bg-[#050805]/70 px-3.5 py-2.5">
                <span className="flex items-center gap-2 font-medium text-[#F5F7EF]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#B7FF35]" /> Deterministic Engine
                </span>
                <span className="font-semibold text-[#B7FF35]">Active</span>
              </div>
            </div>
          </GlassCard>
        </div>
      </div>

      {/* Live Incident Stream */}
      <GlassCard className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <SectionLabel>Live Incident Stream</SectionLabel>
            <div className="mt-1 text-xs text-[#929B88]">
              Showing {pagedAlerts.length} of {filteredAlerts.length} matching hospital security events
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#929B88]" />
              <input
                type="text"
                value={localSearch}
                onChange={(e) => {
                  setLocalSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Filter ID, account, app..."
                className="rounded-xl border border-[#B7FF35]/15 bg-[#050805] pl-8 pr-3 py-2 text-xs text-[#F5F7EF] placeholder-[#929B88] focus:border-[#B7FF35]/50 focus:outline-none"
              />
            </div>

            <select
              value={surfaceFilter}
              onChange={(e) => {
                setSurfaceFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-xl border border-[#B7FF35]/15 bg-[#050805] px-3 py-2 text-xs text-[#F5F7EF]"
            >
              <option value="ALL">All Surfaces</option>
              <option value="CHATBOT_AI">CHATBOT_AI</option>
              <option value="EHR_DB">EHR_DB</option>
              <option value="IAM">IAM</option>
              <option value="OUTBOUND_API">OUTBOUND_API</option>
            </select>

            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-xl border border-[#B7FF35]/15 bg-[#050805] px-3 py-2 text-xs text-[#F5F7EF]"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="UNASSESSED">UNASSESSED</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-xl border border-[#B7FF35]/15 bg-[#050805] px-3 py-2 text-xs text-[#F5F7EF]"
            >
              <option value="ALL">All Statuses</option>
              <option value="PENDING">PENDING</option>
              <option value="INVESTIGATED">INVESTIGATED</option>
              <option value="RESOLVED">RESOLVED</option>
            </select>
          </div>
        </div>

        {pagedAlerts.length === 0 ? (
          <div className="mt-6">
            <EmptyState title="No matching incidents" description="Clear your search or surface/severity filters." />
          </div>
        ) : (
          <div className="mt-5 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#B7FF35]/15 text-[11px] uppercase tracking-wider text-[#929B88]">
                  <th className="py-3 pr-3">
                    <button
                      onClick={() => {
                        setSortField('alert_id');
                        setSortDesc((d) => !d);
                      }}
                      className="inline-flex items-center gap-1 hover:text-[#F5F7EF]"
                    >
                      Incident <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="py-3 px-3">
                    <button
                      onClick={() => {
                        setSortField('timestamp');
                        setSortDesc((d) => !d);
                      }}
                      className="inline-flex items-center gap-1 hover:text-[#F5F7EF]"
                    >
                      Timestamp <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="py-3 px-3">Account</th>
                  <th className="py-3 px-3">Application</th>
                  <th className="py-3 px-3">Destination</th>
                  <th className="py-3 px-3">Surface</th>
                  <th className="py-3 px-3">
                    <button
                      onClick={() => {
                        setSortField('severity');
                        setSortDesc((d) => !d);
                      }}
                      className="inline-flex items-center gap-1 hover:text-[#F5F7EF]"
                    >
                      Severity <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="py-3 px-3">Status</th>
                  <th className="py-3 pl-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#B7FF35]/8">
                {pagedAlerts.map((alert) => (
                  <motion.tr
                    key={alert.alert_id}
                    whileHover={{ backgroundColor: 'rgba(20, 32, 0, 0.45)' }}
                    className="transition-colors"
                  >
                    <td className="py-3.5 pr-3 font-bold text-[#B7FF35]">{alert.alert_id}</td>
                    <td className="py-3.5 px-3 whitespace-nowrap text-[#929B88]">
                      {alert.timestamp.replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-3.5 px-3 font-medium text-[#F5F7EF]">{alert.account}</td>
                    <td className="py-3.5 px-3 text-[#929B88]">{alert.app_id || '—'}</td>
                    <td className="py-3.5 px-3 text-[#929B88]">{alert.external_domain || 'Internal'}</td>
                    <td className="py-3.5 px-3">
                      <SurfaceBadge surface={alert.surface} />
                    </td>
                    <td className="py-3.5 px-3">
                      <RiskBadge level={alert.hindsight_risk || alert.stateless_risk} />
                    </td>
                    <td className="py-3.5 px-3">
                      <StatusPill status={alert.status} />
                    </td>
                    <td className="py-3.5 pl-3 text-right">
                      <button
                        onClick={() => onInvestigate(alert.alert_id)}
                        className="lime-ghost-btn inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-[11px] font-semibold"
                      >
                        <Activity className="h-3 w-3 text-[#B7FF35]" />
                        Investigate
                      </button>
                    </td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="mt-5 flex items-center justify-between border-t border-[#B7FF35]/12 pt-4 text-xs text-[#929B88]">
          <div>
            Page {currentPage} of {totalPages}
          </div>
          <div className="flex items-center gap-2">
            <button
              disabled={currentPage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 rounded-xl border border-[#B7FF35]/15 bg-[#050805] px-3 py-1.5 font-medium text-[#F5F7EF] disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" /> Prev
            </button>
            <button
              disabled={currentPage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="inline-flex items-center gap-1 rounded-xl border border-[#B7FF35]/15 bg-[#050805] px-3 py-1.5 font-medium text-[#F5F7EF] disabled:opacity-40"
            >
              Next <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </GlassCard>
    </div>
  );
}

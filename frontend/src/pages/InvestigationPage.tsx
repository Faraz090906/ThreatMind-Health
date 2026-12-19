import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileText,
  FlaskConical,
  GitCompare,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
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
import { api } from '../lib/api';
import type {
  AlertSummary,
  DualInvestigationPayload,
  InvestigationReport,
  Surface,
} from '../types/api';

function parseBandHandoffMessage(raw: string): Array<{ label: string; value: string }> {
  const cleaned = raw.replace(/^\[[^\]]+\]\s*/, '').trim();
  const parts = cleaned
    .split(/\s*\|\s*/)
    .map((p) => p.trim())
    .filter(Boolean);
  const items: Array<{ label: string; value: string }> = [];
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    const colIdx = part.indexOf(':');
    const splitAt =
      eqIdx > 0 && (colIdx === -1 || eqIdx < colIdx)
        ? eqIdx
        : colIdx > 0 && colIdx < 28
          ? colIdx
          : -1;
    if (splitAt > 0) {
      items.push({
        label: part.slice(0, splitAt).trim(),
        value: part.slice(splitAt + 1).trim(),
      });
    } else {
      items.push({ label: 'Note', value: part });
    }
  }
  return items;
}

function parseMemorySummary(raw: string): {
  meta: Array<{ label: string; value: string }>;
  notes: string[];
} {
  const parts = String(raw || '')
    .split(/\s*\|\s*/)
    .map((p) => p.trim())
    .filter(Boolean);
  const meta: Array<{ label: string; value: string }> = [];
  const notes: string[] = [];
  const seen = new Set<string>();

  for (const part of parts) {
    const match = part.match(/^(When|Where|Involving|Surface|Account|App|Entity):\s*(.+)$/i);
    if (match) {
      const key = `${match[1].toLowerCase()}:${match[2].trim().toLowerCase()}`;
      if (!seen.has(key)) {
        seen.add(key);
        meta.push({ label: match[1], value: match[2].trim() });
      }
    } else {
      const norm = part.toLowerCase().replace(/\s+/g, ' ');
      if (!seen.has(norm)) {
        seen.add(norm);
        notes.push(part);
      }
    }
  }
  return { meta, notes };
}

const RULE_KEYS: Array<{ key: string; label: string }> = [
  { key: 'possible_phi', label: 'possible_phi' },
  { key: 'off_hours', label: 'off_hours' },
  { key: 'unknown_domain', label: 'unknown_domain' },
  { key: 'bulk_access', label: 'bulk_access' },
  { key: 'privilege_escalation', label: 'privilege_escalation' },
  { key: 'sensitive_data_export', label: 'sensitive_data_export' },
  { key: 'attack_chain_correlation', label: 'attack_chain_correlation' },
];

function buildMarkdownReport(data: DualInvestigationPayload): string {
  const a = data.alert;
  const s = data.stateless;
  const h = data.hindsight;
  const lines = [
    `# ThreatMind Health — Cyber Attack Investigation Report`,
    ``,
    `- **Alert ID:** ${a.alert_id}`,
    `- **Timestamp:** ${a.timestamp}`,
    `- **Attack Surface:** ${a.surface}`,
    `- **Account:** ${a.account}`,
    `- **Application:** ${a.app_id || 'N/A'}`,
    `- **Destination:** ${a.external_domain || 'Internal'}`,
    `- **PHI Types:** ${a.phi_types.length ? a.phi_types.join(', ') : 'None'}`,
    `- **Query Count:** ${a.query_count ?? 'N/A'}`,
    `- **Memory Backend:** ${data.memory_backend || 'N/A'}`,
    ``,
    `## Raw Event Evidence`,
    `${a.description}`,
    ``,
    `## Deterministic Rule Signals`,
    ...(data.rule_flags?.triggered?.length
      ? data.rule_flags.triggered.map((r) => `- **TRIGGERED:** \`${r}\``)
      : ['- No deterministic rules triggered.']),
    ``,
  ];

  if (s) {
    lines.push(
      `## Stateless Investigation`,
      `- **Risk Level:** ${s.risk_level} (Confidence: ${Math.round(s.confidence * 100)}%)`,
      `- **Summary:** ${s.summary}`,
      `- **Reasoning:** ${s.reasoning_summary}`,
      `- **Evidence:**`,
      ...s.evidence.map((e) => `  - ${e}`),
      `- **Advisory Steps (Human Review Required):**`,
      ...s.advisory_steps.map((st) => `  - ${st}`),
      ``,
    );
  }

  if (h) {
    lines.push(
      `## Hindsight-Assisted Investigation`,
      `- **Risk Level:** ${h.risk_level} (Confidence: ${Math.round(h.confidence * 100)}%)`,
      `- **Summary:** ${h.summary}`,
      `- **What Memory Changed:** ${h.what_memory_changed || 'None'}`,
      `- **Linked Past Incidents:** ${h.linked_past_incidents.length ? h.linked_past_incidents.join(', ') : 'None'}`,
      `- **HIPAA References:** ${h.hipaa_tags.length ? h.hipaa_tags.join(', ') : 'None'}`,
      `- **MITRE Tags:** ${h.mitre_tags.length ? h.mitre_tags.join(', ') : 'None'}`,
      `- **Evidence:**`,
      ...h.evidence.map((e) => `  - ${e}`),
      `- **Advisory Steps (Human Review Required):**`,
      ...h.advisory_steps.map((st) => `  - ${st}`),
      ``,
    );
  }

  lines.push(`---`, `*Advisory output only. Human SOC analyst verification is required before taking any enforcement action.*`);
  return lines.join('\n');
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function openPrintablePdfReport(data: DualInvestigationPayload): void {
  const a = data.alert;
  const s = data.stateless;
  const h = data.hindsight;
  const triggered = data.rule_flags?.triggered || [];
  const recalled = data.recalled_memories || [];

  const renderSection = (title: string, rep?: InvestigationReport) => {
    if (!rep) return '';
    return `
      <div class="section">
        <h2>${escapeHtml(title)} — <span class="badge badge-${rep.risk_level.toLowerCase()}">${escapeHtml(rep.risk_level)}</span> (${Math.round((rep.confidence || 0) * 100)}% confidence)</h2>
        <p><strong>Summary:</strong> ${escapeHtml(rep.summary)}</p>
        ${rep.what_memory_changed ? `<p class="callout"><strong>What Memory Changed:</strong> ${escapeHtml(rep.what_memory_changed)}</p>` : ''}
        <p><strong>Reasoning:</strong> ${escapeHtml(rep.reasoning_summary)}</p>
        <p><strong>Evidence:</strong></p>
        <ul>${rep.evidence.map((e) => `<li>${escapeHtml(e)}</li>`).join('') || '<li>None</li>'}</ul>
        <p><strong>HIPAA Tags:</strong> ${escapeHtml(rep.hipaa_tags.join(', ') || 'None')} &nbsp;|&nbsp; <strong>MITRE Tags:</strong> ${escapeHtml(rep.mitre_tags.join(', ') || 'None')}</p>
        <p><strong>Advisory Steps (Human Review Required):</strong></p>
        <ul>${rep.advisory_steps.map((st) => `<li>${escapeHtml(st)}</li>`).join('')}</ul>
      </div>
    `;
  };

  const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(a.alert_id)} — ThreatMind Health Cyber Attack Report</title>
  <style>
    body { font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; font-size: 12px; }
    .header { border-bottom: 3px solid #1E1C07; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
    .brand { font-size: 11px; font-weight: 700; letter-spacing: 0.14em; color: #1E1C07; text-transform: uppercase; }
    h1 { margin: 4px 0 0; font-size: 20px; }
    h2 { font-size: 14px; margin: 18px 0 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
    table { width: 100%; border-collapse: collapse; margin: 10px 0 16px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; font-size: 11px; }
    th { background: #f8fafc; font-weight: 600; width: 18%; }
    .section { margin-bottom: 16px; page-break-inside: avoid; }
    .callout { background: #f0fdf4; border-left: 3px solid #65a30d; padding: 8px 10px; }
    .badge { padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; }
    .badge-critical { background: #fee2e2; color: #b91c1c; }
    .badge-high { background: #ffedd5; color: #c2410c; }
    .badge-medium { background: #fef3c7; color: #b45309; }
    .badge-low { background: #ecfccb; color: #3f6212; }
    .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 10px; color: #475569; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">ThreatMind Health · Healthcare SOC Advisory Report</div>
      <h1>Cyber Attack Investigation Report: ${escapeHtml(a.alert_id)}</h1>
    </div>
    <div>Generated: ${escapeHtml(new Date().toISOString())}</div>
  </div>
  <table>
    <tr><th>Alert ID</th><td>${escapeHtml(a.alert_id)}</td><th>Surface</th><td>${escapeHtml(a.surface)}</td></tr>
    <tr><th>Timestamp</th><td>${escapeHtml(a.timestamp)}</td><th>Account</th><td>${escapeHtml(a.account)}</td></tr>
    <tr><th>Application</th><td>${escapeHtml(a.app_id || 'N/A')}</td><th>Destination</th><td>${escapeHtml(a.external_domain || 'Internal')}</td></tr>
    <tr><th>PHI Types</th><td>${escapeHtml(a.phi_types.join(', ') || 'None')}</td><th>Memory Backend</th><td>${escapeHtml(data.memory_backend || 'local_fallback')}</td></tr>
  </table>
  <div class="section">
    <h2>Raw Event Evidence & Deterministic Rules</h2>
    <p>${escapeHtml(a.description)}</p>
    <p><strong>Triggered Rules:</strong> ${escapeHtml(triggered.length ? triggered.join(', ') : 'None')}</p>
  </div>
  ${renderSection('Stateless Investigation', s)}
  ${renderSection('Hindsight-Assisted Investigation', h)}
  <div class="section">
    <h2>Recalled Historical Context (${recalled.length})</h2>
    <ul>${recalled.map((m) => `<li><strong>${escapeHtml(m.incident_id)}</strong> (${escapeHtml(m.analyst_verdict || 'UNREVIEWED')}): ${escapeHtml(m.summary.slice(0, 240))}</li>`).join('') || '<li>No historical memories retrieved.</li>'}</ul>
  </div>
  <div class="footer">
    Advisory Report Only — ThreatMind Health never auto-locks accounts, blocks hospital IPs, or modifies EHR data without human SOC analyst approval.
  </div>
  <script>window.onload = () => { window.print(); };</script>
</body>
</html>`;

  const win = window.open('', '_blank', 'width=960,height=800');
  if (win) {
    win.document.open();
    win.document.write(html);
    win.document.close();
  }
}

function ForensicsEnvironment({
  title,
  subtitle,
  report,
  isHindsight,
}: {
  title: string;
  subtitle: string;
  report?: InvestigationReport;
  isHindsight: boolean;
}) {
  if (!report) {
    return (
      <GlassCard elevated={isHindsight} className="p-6">
        <SectionLabel>{title}</SectionLabel>
        <p className="mt-2 text-xs text-[#94A3B8]">Run side-by-side investigation to populate this environment.</p>
      </GlassCard>
    );
  }

  const confPct = Math.round((report.confidence || 0) * 100);

  return (
    <GlassCard
      elevated={isHindsight}
      className={`p-6 flex flex-col gap-5 ${
        isHindsight ? 'ring-1 ring-[#FCEE0A]/30' : 'border-[#94A3B8]/20'
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/10 pb-4">
        <div>
          <SectionLabel className={isHindsight ? 'text-[#FCEE0A]' : ''}>{title}</SectionLabel>
          <div className="mt-1 text-xs text-[#94A3B8]">{subtitle}</div>
        </div>
        <RiskBadge level={report.risk_level} />
      </div>

      <div>
        <div className="flex items-center justify-between text-xs">
          <span className="text-[#94A3B8]">Confidence</span>
          <span className="font-bold text-[#F5F7FA]">{confPct}%</span>
        </div>
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#07070B]">
          <div
            className="h-full rounded-full transition-all duration-500"
            style={{
              width: `${confPct}%`,
              backgroundColor: isHindsight ? '#FCEE0A' : '#94A3B8',
            }}
          />
        </div>
      </div>

      <div>
        <SectionLabel>Assessment Summary</SectionLabel>
        <p className="mt-1.5 text-sm leading-relaxed text-[#F5F7FA]">{report.summary}</p>
      </div>

      {report.mode === 'HINDSIGHT' && report.what_memory_changed && (
        <div className="rounded-2xl border border-white/10 bg-[#1E1C07]/80 p-4">
          <SectionLabel className="text-[#FCEE0A]">Memory Lift & Context Shift</SectionLabel>
          <p className="mt-1.5 text-xs leading-relaxed text-[#00F0FF]">{report.what_memory_changed}</p>
        </div>
      )}

      <div>
        <SectionLabel>Forensic Reasoning</SectionLabel>
        <p className="mt-1.5 whitespace-pre-line text-xs leading-relaxed text-[#94A3B8]">
          {report.reasoning_summary}
        </p>
      </div>

      <div>
        <SectionLabel>Observable Evidence</SectionLabel>
        {report.evidence.length ? (
          <ul className="mt-2 space-y-2 text-xs text-[#F5F7FA]">
            {report.evidence.map((ev, i) => (
              <li key={i} className="flex items-start gap-2.5 rounded-xl bg-[#07070B]/70 px-3 py-2">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#FCEE0A]" />
                <span>{ev}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1.5 text-xs text-[#94A3B8]">No additional evidence items listed.</p>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div>
          <SectionLabel>HIPAA Controls</SectionLabel>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {report.hipaa_tags.length ? (
              report.hipaa_tags.map((t) => (
                <span key={t} className="rounded-lg border border-white/10 bg-[#07070B] px-2.5 py-0.5 text-[11px] text-[#00F0FF]">
                  {t}
                </span>
              ))
            ) : (
              <span className="text-xs text-[#94A3B8]">None</span>
            )}
          </div>
        </div>
        <div>
          <SectionLabel>MITRE Mapping</SectionLabel>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {report.mitre_tags.length ? (
              report.mitre_tags.map((t) => (
                <span key={t} className="rounded-lg border border-white/10 bg-[#1E1C07] px-2.5 py-0.5 text-[11px] text-[#FCEE0A]">
                  {t}
                </span>
              ))
            ) : (
              <span className="text-xs text-[#94A3B8]">None</span>
            )}
          </div>
        </div>
      </div>

      {report.linked_past_incidents.length > 0 && (
        <div>
          <SectionLabel>Linked Historical Incidents</SectionLabel>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {report.linked_past_incidents.map((id) => (
              <span key={id} className="rounded-lg bg-[#FCEE0A] px-2.5 py-1 text-xs font-bold text-[#07070B]">
                {id}
              </span>
            ))}
          </div>
        </div>
      )}

      <div>
        <SectionLabel>Advisory Steps (Human Verification Required)</SectionLabel>
        <ul className="mt-2 space-y-2 text-xs text-[#94A3B8]">
          {report.advisory_steps.map((step, i) => (
            <li key={i} className="flex items-start gap-2">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#FCEE0A]" />
              <span>{step}</span>
            </li>
          ))}
        </ul>
      </div>

      {report.error && (
        <div className="rounded-xl border border-[#FF003C]/40 bg-[#FF003C]/10 p-3 text-xs text-[#FF3366]">
          {report.error}
        </div>
      )}
    </GlassCard>
  );
}

export function InvestigationPage({
  alerts,
  selectedAlertId,
  onSelectAlert,
  onAlertCreated,
  onVerdictSaved,
}: {
  alerts: AlertSummary[];
  selectedAlertId: string;
  onSelectAlert: (id: string) => void;
  onAlertCreated: () => Promise<void>;
  onVerdictSaved: () => Promise<void>;
}) {
  const [data, setData] = useState<DualInvestigationPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [verdictNote, setVerdictNote] = useState('');
  const [savingVerdict, setSavingVerdict] = useState(false);
  const [verdictBanner, setVerdictBanner] = useState<string | null>(null);
  const [recallBudget, setRecallBudget] = useState<'low' | 'mid' | 'high'>('high');
  const [eventIdQuery, setEventIdQuery] = useState('');
  const [railFilter, setRailFilter] = useState<'ANOMALIES' | 'ALL' | 'HOSP' | 'DENIED' | 'PENDING'>('ANOMALIES');
  const [viewStep, setViewStep] = useState<'queue' | 'results'>('queue');
  const [resultTab, setResultTab] = useState<'comparison' | 'memory' | 'diffs' | 'band'>('comparison');
  const [bandRoomId, setBandRoomId] = useState('');
  const [bandLoading, setBandLoading] = useState(false);
  const [bandResult, setBandResult] = useState<{
    band_status: string;
    band_ready: boolean;
    delivery_status: string;
    sent_count: number;
    errors: string[];
    handoffs: Array<{
      agent_id: string;
      agent_name: string;
      message: string;
      privacy_scrubbed: boolean;
    }>;
  } | null>(null);
  const [bandError, setBandError] = useState<string | null>(null);

  const [showTester, setShowTester] = useState(false);
  const [testSurface, setTestSurface] = useState<Surface>('CHATBOT_AI');
  const [testAccount, setTestAccount] = useState('');
  const [testApp, setTestApp] = useState('');
  const [testDomain, setTestDomain] = useState('');
  const [testPhi, setTestPhi] = useState('Diagnosis, MRN');
  const [testCount, setTestCount] = useState('12');
  const [testDesc, setTestDesc] = useState('');
  const [submittingTest, setSubmittingTest] = useState(false);

  const loadAlertInvestigation = async (id: string) => {
    if (!id) return;
    setLoading(true);
    setViewStep('queue');
    setResultTab('comparison');
    setBandResult(null);
    setBandError(null);
    setError(null);
    setVerdictBanner(null);
    try {
      const res = await api.getInvestigation(id);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load investigation.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (selectedAlertId) {
      void loadAlertInvestigation(selectedAlertId);
    }
  }, [selectedAlertId]);

  const handleRun = async () => {
    if (!selectedAlertId) return;
    setRunning(true);
    setError(null);
    setVerdictBanner(null);
    try {
      const res = await api.runInvestigation(selectedAlertId, 'DUAL', recallBudget);
      setData(res);
      setResultTab('comparison');
      setViewStep('results');
      window.scrollTo({ top: 0, behavior: 'smooth' });
      await onVerdictSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Investigation failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleVerdict = async (verdict: string) => {
    if (!selectedAlertId) return;
    setSavingVerdict(true);
    setError(null);
    try {
      const res = await api.submitVerdict(selectedAlertId, {
        verdict,
        note: verdictNote,
        analyst_id: 'soc-analyst',
      });
      if (verdict === 'NEEDS_FURTHER_INVESTIGATION') {
        setVerdictBanner('Marked as Needs Further Investigation (kept in review queue; no automated enforcement).');
      } else {
        const backend = String(res.memory_backend || 'local_fallback');
        setVerdictBanner(`Verdict ${verdict} persisted and retained in memory (${backend}).`);
      }
      await onVerdictSaved();
      await loadAlertInvestigation(selectedAlertId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save verdict.');
    } finally {
      setSavingVerdict(false);
    }
  };

  const handleDownload = (format: 'md' | 'json') => {
    if (!data) return;
    const content =
      format === 'md' ? buildMarkdownReport(data) : JSON.stringify(data, null, 2);
    const blob = new Blob([content], {
      type: format === 'md' ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${data.alert_id}-investigation-report.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCreateSynthetic = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testAccount.trim() || !testDesc.trim()) return;
    setSubmittingTest(true);
    setError(null);
    try {
      const newId = `CUSTOM-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      await api.createAlert({
        alert_id: newId,
        surface: testSurface,
        timestamp: new Date().toISOString(),
        account: testAccount.trim(),
        app_id: testApp.trim() || null,
        external_domain: testDomain.trim() || null,
        phi_types: testPhi
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        query_count: Number(testCount) || 0,
        description: testDesc.trim(),
        metadata: { is_custom: true, title: `Synthetic test alert (${testSurface})` },
      });
      await onAlertCreated();
      onSelectAlert(newId);
      setShowTester(false);
      setTestDesc('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create synthetic alert.');
    } finally {
      setSubmittingTest(false);
    }
  };

  const alert = data?.alert;
  const ruleFlags = data?.hindsight_rule_flags || data?.rule_flags;
  const RISK_STEPS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const statelessIdx = data?.comparison ? Math.max(0, RISK_STEPS.indexOf(data.comparison.stateless_risk)) : 0;
  const hindsightIdx = data?.comparison ? Math.max(0, RISK_STEPS.indexOf(data.comparison.hindsight_risk)) : 0;

  const railAlerts = [...alerts]
    .sort((a, b) => (b.timestamp || '').localeCompare(a.timestamp || ''))
    .filter((a) => {
      const outcome = String(a.metadata?.outcome || '').toLowerCase();
      const injected = Boolean(a.metadata?.prompt_injection_detected);
      const isRoutineAllowed =
        a.alert_id.startsWith('HOSP-') &&
        outcome === 'allowed' &&
        !injected &&
        !a.external_domain &&
        (a.query_count ?? 0) < 25;
      if (railFilter === 'ANOMALIES' && isRoutineAllowed) return false;
      if (railFilter === 'HOSP' && !a.alert_id.startsWith('HOSP-')) return false;
      if (railFilter === 'DENIED' && outcome !== 'denied') return false;
      if (railFilter === 'PENDING' && a.status !== 'PENDING') return false;
      const q = eventIdQuery.trim().toLowerCase();
      if (q && !`${a.alert_id} ${a.surface} ${a.account} ${a.description}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    })
    .slice(0, 60);

  return (
    <div className="space-y-8">
      {/* Forensics Command Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <SectionLabel className="text-[#FCEE0A]">Digital Forensics Workspace</SectionLabel>
          <h1 className="mt-1 text-3xl font-extrabold tracking-tight text-[#F5F7FA]">
            Investigation Center
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const q = eventIdQuery.trim();
              if (!q) return;
              const match =
                alerts.find((a) => a.alert_id.toLowerCase() === q.toLowerCase()) ||
                alerts.find((a) => a.alert_id.toLowerCase().includes(q.toLowerCase()));
              onSelectAlert(match ? match.alert_id : q);
              if (match) setEventIdQuery(match.alert_id);
            }}
            className="flex items-center gap-1.5"
          >
            <input
              type="text"
              value={eventIdQuery}
              onChange={(e) => setEventIdQuery(e.target.value)}
              placeholder="Enter Security Event ID (e.g. HOSP-...)"
              aria-label="Enter Security Event ID"
              className="w-60 rounded-xl border border-white/10 bg-[#0D0E17] px-3 py-2 text-xs text-[#F5F7FA] placeholder-[#94A3B8] focus:border-white/15 focus:outline-none"
            />
            <button
              type="submit"
              className="lime-ghost-btn rounded-xl px-3 py-2 text-xs font-semibold"
            >
              Open
            </button>
          </form>

          <select
            value={recallBudget}
            onChange={(e) => setRecallBudget(e.target.value as 'low' | 'mid' | 'high')}
            aria-label="Recall budget"
            className="rounded-xl border border-white/10 bg-[#0D0E17] px-3 py-2 text-xs font-medium text-[#00F0FF]"
          >
            <option value="low">Budget: Low (700)</option>
            <option value="mid">Budget: Mid (1,800)</option>
            <option value="high">Budget: High (3,000)</option>
          </select>

          <button
            onClick={handleRun}
            disabled={running || !selectedAlertId}
            className="lime-cta inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {running ? 'Investigating...' : 'Run Dual Investigation'}
          </button>

          <button
            onClick={() => setShowTester((v) => !v)}
            className="lime-ghost-btn inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold"
          >
            <Plus className="h-3.5 w-3.5" />
            Synthetic Alert
          </button>

          {data?.investigated && (
            <div className="flex items-center gap-1.5">
              <button
                onClick={() => openPrintablePdfReport(data)}
                className="lime-ghost-btn inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold"
              >
                <Download className="h-3.5 w-3.5" />
                Export PDF
              </button>
              <button
                onClick={() => handleDownload('md')}
                className="rounded-xl border border-[#94A3B8]/25 bg-[#0D0E17] px-3 py-2 text-xs text-[#94A3B8] hover:text-[#F5F7FA]"
              >
                <FileText className="inline h-3.5 w-3.5 mr-1" />.md
              </button>
              <button
                onClick={() => handleDownload('json')}
                className="rounded-xl border border-[#94A3B8]/25 bg-[#0D0E17] px-3 py-2 text-xs text-[#94A3B8] hover:text-[#F5F7FA]"
              >
                JSON
              </button>
            </div>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => loadAlertInvestigation(selectedAlertId)} />}
      {verdictBanner && (
        <div className="rounded-2xl border border-white/10 bg-[#1E1C07] p-4 text-xs font-semibold text-[#FCEE0A] flex items-center gap-2.5">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{verdictBanner}</span>
        </div>
      )}

      {showTester && (
        <GlassCard elevated className="p-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-[#FCEE0A]" />
              <span className="text-sm font-semibold text-[#F5F7FA]">Submit Synthetic Test Event</span>
            </div>
            <button onClick={() => setShowTester(false)} className="text-[#94A3B8] hover:text-[#F5F7FA]">
              <X className="h-4 w-4" />
            </button>
          </div>
          <form onSubmit={handleCreateSynthetic} className="mt-4 grid grid-cols-1 gap-3.5 sm:grid-cols-3">
            <select
              value={testSurface}
              onChange={(e) => setTestSurface(e.target.value as Surface)}
              className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            >
              <option value="CHATBOT_AI">CHATBOT_AI</option>
              <option value="EHR_DB">EHR_DB</option>
              <option value="IAM">IAM</option>
              <option value="OUTBOUND_API">OUTBOUND_API</option>
            </select>
            <input
              required
              value={testAccount}
              onChange={(e) => setTestAccount(e.target.value)}
              placeholder="Account (e.g. nurse.temp04)"
              className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            />
            <input
              value={testApp}
              onChange={(e) => setTestApp(e.target.value)}
              placeholder="Application (e.g. SymptomAssist-Pro)"
              className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            />
            <input
              value={testDomain}
              onChange={(e) => setTestDomain(e.target.value)}
              placeholder="External Domain (optional)"
              className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            />
            <input
              value={testPhi}
              onChange={(e) => setTestPhi(e.target.value)}
              placeholder="PHI Types (comma separated)"
              className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            />
            <input
              type="number"
              value={testCount}
              onChange={(e) => setTestCount(e.target.value)}
              placeholder="Query count"
              className="rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            />
            <textarea
              required
              rows={2}
              value={testDesc}
              onChange={(e) => setTestDesc(e.target.value)}
              placeholder="Describe the synthetic security event..."
              className="sm:col-span-3 rounded-xl border border-white/10 bg-[#07070B] px-3 py-2 text-xs text-[#F5F7FA]"
            />
            <div className="sm:col-span-3 flex justify-end">
              <button type="submit" disabled={submittingTest} className="lime-cta rounded-xl px-4 py-2 text-xs">
                {submittingTest ? 'Saving...' : 'Create & Open Alert'}
              </button>
            </div>
          </form>
        </GlassCard>
      )}

      {loading && !data ? (
        <div className="space-y-4">
          <SkeletonBlock className="h-44" />
          <SkeletonBlock className="h-96" />
        </div>
      ) : viewStep === 'queue' || !data?.investigated ? (
        <div className="grid grid-cols-1 gap-8 xl:grid-cols-12">
          {/* Sleek Left Vertical Alert Rail (no heavy boxes) */}
          <aside className="xl:col-span-3 space-y-3 xl:border-r xl:border-[#00F0FF]/15 xl:pr-5">
            <div className="flex items-center justify-between">
              <SectionLabel className="text-[#00F0FF]">Alert Stream</SectionLabel>
              <span className="text-[10px] font-mono text-[#94A3B8]">{railAlerts.length} shown</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(['ANOMALIES', 'ALL', 'HOSP', 'DENIED', 'PENDING'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setRailFilter(f)}
                  className={`px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider transition ${
                    railFilter === f
                      ? 'bg-[#FCEE0A] text-[#07070B]'
                      : 'border-b border-white/15 text-[#94A3B8] hover:text-[#00F0FF]'
                  }`}
                >
                  {f === 'HOSP' ? 'Live HOSP' : f}
                </button>
              ))}
            </div>
            <div className="max-h-[680px] overflow-y-auto divide-y divide-[#00F0FF]/10 pr-1">
              {railAlerts.length === 0 ? (
                <p className="py-4 text-xs text-[#94A3B8]">No alerts match this filter.</p>
              ) : (
                railAlerts.map((item) => {
                  const active = item.alert_id === selectedAlertId;
                  const denied = item.metadata?.outcome === 'denied';
                  return (
                    <button
                      key={item.alert_id}
                      type="button"
                      onClick={() => onSelectAlert(item.alert_id)}
                      className={`w-full text-left py-3 px-2.5 transition border-l-2 ${
                        active
                          ? 'border-white/15 bg-[#FCEE0A]/[0.08]'
                          : 'border-transparent hover:border-[#00F0FF]/50 hover:bg-[#00F0FF]/[0.04]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className={`font-mono text-[11px] font-bold truncate ${active ? 'text-[#FCEE0A]' : 'text-[#F5F7FA]'}`}>
                          {item.alert_id.length > 18 ? `${item.alert_id.slice(0, 16)}…` : item.alert_id}
                        </span>
                        <span className={`text-[9px] font-bold uppercase ${denied ? 'text-[#FF3366]' : 'text-[#00F0FF]'}`}>
                          {denied ? 'DENIED' : item.surface}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-[#94A3B8] truncate">{item.description}</div>
                    </button>
                  );
                })
              )}
            </div>
          </aside>

          {/* Main Open-Canvas Forensics Area */}
          <div className="xl:col-span-9 space-y-8">
            {!alert ? (
              <EmptyState title="Select an incident" description="Choose an alert from the left rail or search by Event ID." />
            ) : (
              <>
          {/* Large Incident Identification Header + Floating Rule Signals */}
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            <GlassCard elevated className="p-6 xl:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                  <span className="font-mono text-lg font-extrabold tracking-tight text-[#FCEE0A] break-all">
                    {alert.alert_id}
                  </span>
                  <SurfaceBadge surface={alert.surface} />
                  <StatusPill status={data?.status || alert.status} />
                </div>
                <RiskBadge level={data?.hindsight?.risk_level || data?.stateless?.risk_level || alert.hindsight_risk || alert.stateless_risk} />
              </div>

              <h2 className="mt-3 text-lg font-bold text-[#F5F7FA]">
                {String((alert.metadata?.title as string) || alert.alert_id)}
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">{alert.description}</p>

              <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
                <div className="rounded-xl bg-[#07070B]/70 p-3">
                  <SectionLabel>Account</SectionLabel>
                  <div className="mt-1 font-semibold text-[#F5F7FA] truncate">{alert.account}</div>
                </div>
                <div className="rounded-xl bg-[#07070B]/70 p-3">
                  <SectionLabel>Application</SectionLabel>
                  <div className="mt-1 font-semibold text-[#F5F7FA] truncate">{alert.app_id || '—'}</div>
                </div>
                <div className="rounded-xl bg-[#07070B]/70 p-3">
                  <SectionLabel>Destination</SectionLabel>
                  <div className="mt-1 font-semibold text-[#F5F7FA] truncate">{alert.external_domain || 'Internal'}</div>
                </div>
                <div className="rounded-xl bg-[#07070B]/70 p-3">
                  <SectionLabel>Timestamp</SectionLabel>
                  <div className="mt-1 font-semibold text-[#F5F7FA] truncate">{alert.timestamp.replace('T', ' ').slice(0, 19)}</div>
                </div>
              </div>
            </GlassCard>

            <GlassCard className="p-6 xl:col-span-5">
              <SectionLabel>Deterministic Rule Signals</SectionLabel>
              <div className="mt-4 flex flex-wrap gap-2">
                {RULE_KEYS.map((r) => {
                  const triggered = Boolean(ruleFlags?.[r.key as keyof typeof ruleFlags]);
                  return (
                    <span
                      key={r.key}
                      className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1 text-xs font-semibold ${
                        triggered
                          ? 'border-[#FF8A3D]/45 bg-[#FF8A3D]/15 text-[#FFA35C]'
                          : 'border-[#94A3B8]/15 bg-[#07070B]/70 text-[#94A3B8]'
                      }`}
                    >
                      <span className={`h-1.5 w-1.5 rounded-full ${triggered ? 'bg-[#FFA35C]' : 'bg-[#94A3B8]/40'}`} />
                      {r.label}
                    </span>
                  );
                })}
              </div>
              {ruleFlags && ruleFlags.suspicious_patterns.length > 0 && (
                <div className="mt-4 space-y-1.5 text-xs text-[#00F0FF]">
                  {ruleFlags.suspicious_patterns.map((p, i) => (
                    <div key={i} className="flex items-center gap-2">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#FFA35C]" />
                      <span>{p}</span>
                    </div>
                  ))}
                </div>
              )}
            </GlassCard>
          </div>

          {/* Action Banner on Queue Step */}
          <div className="forest-panel px-6 py-6 flex flex-wrap items-center justify-between gap-4">
            <div>
              <SectionLabel className="text-[#00F0FF]">
                {data?.investigated ? 'Investigation Ready' : 'Ready to Investigate'}
              </SectionLabel>
              <p className="mt-1.5 text-sm text-[#F5F7FA]">
                {data?.investigated
                  ? 'This alert already has a Dual Investigation report. Open the full workspace or re-run with a new recall budget.'
                  : 'Click Run Dual Investigation to open the full Stateless vs. Hindsight comparison, Memory Connections, and Band AI Room.'}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              {data?.investigated && (
                <button
                  type="button"
                  onClick={() => {
                    setResultTab('comparison');
                    setViewStep('results');
                    window.scrollTo({ top: 0, behavior: 'smooth' });
                  }}
                  className="lime-ghost-btn px-4 py-2.5 text-xs font-bold"
                >
                  View Results Workspace →
                </button>
              )}
              <button
                type="button"
                onClick={handleRun}
                disabled={running}
                className="lime-cta inline-flex items-center gap-2 px-4 py-2.5 text-xs"
              >
                <Play className="h-3.5 w-3.5" />
                {running ? 'Running Dual Investigation...' : 'Run Dual Investigation'}
              </button>
            </div>
          </div>
              </>
            )}
          </div>
        </div>
      ) : (
        /* STEP 2: FULL-WIDTH INVESTIGATION RESULTS WORKSPACE (no left rail clutter) */
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-4">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  setViewStep('queue');
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className="lime-ghost-btn px-3.5 py-2 text-xs font-bold"
              >
                ← Back to Alert Queue
              </button>
              <span className="font-mono text-lg font-extrabold text-[#FCEE0A]">{alert?.alert_id}</span>
              {alert && <SurfaceBadge surface={alert.surface} />}
              <StatusPill status={data?.status || alert?.status} />
            </div>
            <RiskBadge level={data?.hindsight?.risk_level || data?.stateless?.risk_level} />
          </div>

          {data?.comparison && (
            <div className="forest-panel px-5 py-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <GitCompare className="h-4 w-4 text-[#FCEE0A]" />
                  <span className="text-xs font-semibold text-[#F5F7FA]">{data.comparison.honest_comparison_note}</span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="bg-[#07070B]/70 px-2.5 py-1 text-[#94A3B8]">
                    Direction: <strong className="text-[#FCEE0A] uppercase">{data.comparison.risk_direction}</strong>
                  </span>
                  <span className="bg-[#07070B]/70 px-2.5 py-1 text-[#94A3B8]">
                    Backend: <strong className="text-[#00F0FF]">{data.memory_backend || 'local_fallback'}</strong>
                  </span>
                  <span className="bg-[#07070B]/70 px-2.5 py-1 text-[#94A3B8]">
                    Budget:{' '}
                    <strong className="text-[#FCEE0A]">
                      {data.memory_is_live_hindsight
                        ? `${(data.recall_budget || 'high').toUpperCase()} (${(data.recall_max_tokens ?? 3000).toLocaleString()})`
                        : `${(data.recall_budget || 'high').toUpperCase()} · Fallback`}
                    </strong>
                  </span>
                </div>
              </div>

              {/* Risk-Delta Meter: Stateless -> Hindsight */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-widest text-[#94A3B8]">
                  <span>Stateless: <strong className="text-[#00F0FF]">{data.comparison.stateless_risk}</strong></span>
                  <span>Hindsight: <strong className="text-[#FCEE0A]">{data.comparison.hindsight_risk}</strong></span>
                </div>
                <div className="relative h-2 w-full bg-[#07070B]/80 overflow-hidden">
                  <div
                    className="h-full bg-gradient-to-r from-[#00F0FF] via-[#FCEE0A] to-[#FF003C] transition-all duration-500"
                    style={{ width: `${((Math.max(statelessIdx, hindsightIdx) + 1) / 4) * 100}%` }}
                  />
                  <div
                    className="absolute top-0 bottom-0 w-1 bg-[#00F0FF]"
                    style={{ left: `${((statelessIdx + 1) / 4) * 100 - 1}%` }}
                    title={`Stateless: ${data.comparison.stateless_risk}`}
                  />
                  <div
                    className="absolute top-0 bottom-0 w-1.5 bg-[#FCEE0A] shadow-[0_0_10px_#FCEE0A]"
                    style={{ left: `${((hindsightIdx + 1) / 4) * 100 - 1.5}%` }}
                    title={`Hindsight: ${data.comparison.hindsight_risk}`}
                  />
                </div>
                <div className="grid grid-cols-4 text-[9px] font-mono uppercase text-[#94A3B8]/80">
                  <span>Low</span>
                  <span className="text-center">Medium</span>
                  <span className="text-center">High</span>
                  <span className="text-right">Critical</span>
                </div>
              </div>
            </div>
          )}

          {/* Clean Sub-Page Workspace Tabs */}
          <div className="flex flex-wrap items-center gap-2 border-b border-white/10 pb-3">
            {[
              { id: 'comparison', label: 'Dual Comparison' },
              { id: 'memory', label: `Historical Memory (${data?.recalled_memories?.length ?? 0})` },
              {
                id: 'diffs',
                label: `Behavioural Differences (${(data?.workflow_comparisons || []).reduce((acc, wc) => acc + (wc.deviations?.length || 0), 0)})`,
              },
              { id: 'band', label: 'Band AI 3-Agent Room' },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setResultTab(t.id as 'comparison' | 'memory' | 'diffs' | 'band')}
                className={`px-4 py-2 text-xs font-bold uppercase tracking-wider transition ${
                  resultTab === t.id ? 'bg-[#FCEE0A] text-[#07070B]' : 'lime-ghost-btn'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {resultTab === 'comparison' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <ForensicsEnvironment
                  title="STATELESS ENVIRONMENT"
                  subtitle="Isolated current alert + deterministic rules only"
                  report={data?.stateless}
                  isHindsight={false}
                />
                <ForensicsEnvironment
                  title="HINDSIGHT-ASSISTED ENVIRONMENT"
                  subtitle="Current alert + rules + persistent Hindsight memory"
                  report={data?.hindsight}
                  isHindsight={true}
                />
              </div>

              {alert && (
                <GlassCard elevated className="p-6">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <SectionLabel className="text-[#FCEE0A]">Analyst Decision Interface</SectionLabel>
                      <p className="mt-1 text-xs text-[#94A3B8]">
                        Advisory boundary enforced — ThreatMind never auto-locks accounts, blocks IPs, or modifies EHR data.
                      </p>
                    </div>
                    {alert.verdict && (
                      <span className="rounded-xl bg-[#FCEE0A] px-3 py-1 text-xs font-bold text-[#07070B]">
                        Verdict: {alert.verdict.verdict}
                      </span>
                    )}
                  </div>

                  <div className="mt-4 flex flex-col gap-3">
                    <textarea
                      rows={2}
                      value={verdictNote}
                      onChange={(e) => setVerdictNote(e.target.value)}
                      placeholder="Document your forensic verification rationale..."
                      className="w-full rounded-xl border border-white/10 bg-[#07070B]/85 px-4 py-2.5 text-xs text-[#F5F7FA] placeholder-[#94A3B8] focus:border-white/15 focus:outline-none"
                    />
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        disabled={savingVerdict}
                        onClick={() => handleVerdict('CONFIRMED_THREAT')}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-[#FF003C]/45 bg-[#FF003C]/15 px-4 py-2 text-xs font-semibold text-[#FF3366] hover:bg-[#FF003C]/25 disabled:opacity-50"
                      >
                        <ShieldAlert className="h-3.5 w-3.5" />
                        Confirmed Threat
                      </button>
                      <button
                        disabled={savingVerdict}
                        onClick={() => handleVerdict('FALSE_POSITIVE')}
                        className="lime-cta inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        False Positive
                      </button>
                      <button
                        disabled={savingVerdict}
                        onClick={() => handleVerdict('NEEDS_FURTHER_INVESTIGATION')}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-[#FF8A3D]/45 bg-[#FF8A3D]/15 px-4 py-2 text-xs font-semibold text-[#FFA35C] hover:bg-[#FF8A3D]/25 disabled:opacity-50"
                      >
                        <Cpu className="h-3.5 w-3.5" />
                        Needs Further Investigation
                      </button>
                    </div>
                  </div>
                </GlassCard>
              )}
            </div>
          )}

          {resultTab === 'memory' && (
            <GlassCard className="p-6">
              <div className="flex items-center justify-between">
                <SectionLabel>Historical Memory Connections</SectionLabel>
                <span className="text-xs font-semibold text-[#FCEE0A]">
                  {data?.recalled_memories?.length ?? 0} retrieved
                </span>
              </div>
              {data?.recalled_memories && data.recalled_memories.length > 0 ? (
                <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                  {data.recalled_memories.map((mem) => {
                    const parsed = parseMemorySummary(mem.summary);
                    const explanation = data.recall_explanations?.find(
                      (e) => e.incident_id === mem.incident_id,
                    );
                    const isThreat = mem.analyst_verdict === 'CONFIRMED_THREAT';
                    return (
                      <div
                        key={mem.memory_id}
                        className={`border-l-2 ${
                          isThreat ? 'border-[#FF003C]' : 'border-[#00F0FF]'
                        } bg-[#07070B]/75 p-4 space-y-3`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-sm font-bold text-[#FCEE0A]">{mem.incident_id}</span>
                          <div className="flex items-center gap-2">
                            {mem.analyst_verdict && (
                              <span
                                className={`px-2 py-0.5 text-[10px] font-bold uppercase ${
                                  isThreat
                                    ? 'bg-[#FF003C]/15 text-[#FF3366]'
                                    : 'bg-[#00F0FF]/12 text-[#00F0FF]'
                                }`}
                              >
                                {mem.analyst_verdict}
                              </span>
                            )}
                            {typeof mem.relevance_score === 'number' && (
                              <span className="font-mono text-[11px] text-[#94A3B8]">
                                Score {mem.relevance_score.toFixed(2)}
                              </span>
                            )}
                          </div>
                        </div>

                        {parsed.meta.length > 0 && (
                          <div className="flex flex-wrap gap-1.5">
                            {parsed.meta.map((m, i) => (
                              <span
                                key={i}
                                className="bg-[#0D0E17] border border-white/10 px-2.5 py-1 text-[11px] text-[#F5F7FA]"
                              >
                                <span className="font-mono uppercase text-[10px] text-[#94A3B8] mr-1">
                                  {m.label}:
                                </span>
                                {m.value}
                              </span>
                            ))}
                          </div>
                        )}

                        <ul className="space-y-1.5 text-xs leading-relaxed text-[#E2E8F0]">
                          {parsed.notes.slice(0, 4).map((note, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <span className={isThreat ? 'text-[#FF3366]' : 'text-[#00F0FF]'}>•</span>
                              <span>{note}</span>
                            </li>
                          ))}
                        </ul>

                        {explanation?.why_relevant && (
                          <div className="border-t border-white/8 pt-2 text-[11px] text-[#94A3B8]">
                            <strong className="text-[#00F0FF] uppercase font-mono text-[10px] mr-1.5">
                              Why Linked:
                            </strong>
                            {explanation.why_relevant}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="mt-4 text-xs text-[#94A3B8]">No historical memories retrieved for this alert.</p>
              )}
            </GlassCard>
          )}

          {resultTab === 'diffs' && (
            <GlassCard className="p-6">
              <SectionLabel>Behavioural Differences</SectionLabel>
              <div className="mt-4 overflow-x-auto">
                {data?.workflow_comparisons &&
                data.workflow_comparisons.some((wc) => wc.deviations && wc.deviations.length > 0) ? (
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-white/10 text-[11px] uppercase text-[#94A3B8]">
                        <th className="py-2 pr-3">Attribute</th>
                        <th className="py-2 px-3">Previous</th>
                        <th className="py-2 px-3">Current</th>
                        <th className="py-2 px-3">Deviation</th>
                        <th className="py-2 pl-3">Evidence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/8">
                      {data.workflow_comparisons.flatMap((wc) =>
                        (wc.deviations || []).map((dev, idx) => (
                          <tr key={`${wc.incident_id}-${idx}`}>
                            <td className="py-3 pr-3 font-semibold text-[#F5F7FA]">{dev.attribute}</td>
                            <td className="py-3 px-3 text-[#94A3B8]">{dev.baseline}</td>
                            <td className="py-3 px-3 font-semibold text-[#FCEE0A]">{dev.current}</td>
                            <td className="py-3 px-3">
                              <RiskBadge level={dev.severity} />
                            </td>
                            <td className="py-3 pl-3 text-[#94A3B8]">
                              [{wc.incident_id}] {dev.reason}
                            </td>
                          </tr>
                        )),
                      )}
                    </tbody>
                  </table>
                ) : (
                  <p className="text-xs text-[#94A3B8]">No behavioural deviations observed against recalled baselines.</p>
                )}
              </div>
            </GlassCard>
          )}

          {resultTab === 'band' && (
            <GlassCard className="p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <SectionLabel className="text-[#FCEE0A]">Band AI Multi-Agent Room</SectionLabel>
                  <p className="mt-1 text-xs text-[#94A3B8]">
                    Sanitized 3-agent handoff (<strong>Investigation Agent</strong> · <strong>Memory Agent</strong> ·{' '}
                    <strong>Verification Agent</strong>) through Privacy Gateway — zero raw PHI or credentials.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={bandRoomId}
                    onChange={(e) => setBandRoomId(e.target.value)}
                    placeholder="Optional Band Room ID"
                    className="w-44 border border-white/10 bg-[#07070B] px-3 py-1.5 text-xs text-[#F5F7FA] placeholder-[#94A3B8]"
                  />
                  <button
                    type="button"
                    disabled={bandLoading}
                    onClick={async () => {
                      if (!selectedAlertId) return;
                      setBandLoading(true);
                      setBandError(null);
                      try {
                        const res = await api.runBandHandoff(selectedAlertId, {
                          live_send: Boolean(bandRoomId.trim()),
                          ...(bandRoomId.trim() ? { room_id: bandRoomId.trim() } : {}),
                        });
                        setBandResult(res);
                      } catch (err) {
                        setBandError(err instanceof Error ? err.message : 'Failed to run Band handoff.');
                      } finally {
                        setBandLoading(false);
                      }
                    }}
                    className="lime-cta px-3.5 py-1.5 text-xs"
                  >
                    {bandLoading ? 'Generating...' : 'Run 3-Agent Handoff'}
                  </button>
                </div>
              </div>

              {bandError && <div className="text-xs text-[#FF3366]">{bandError}</div>}

              {bandResult ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                    <span className="bg-[#07070B] px-2.5 py-1 text-[#00F0FF]">
                      Band Status: {bandResult.band_status}
                    </span>
                    <span className="bg-[#07070B] px-2.5 py-1 text-[#FCEE0A]">
                      Delivery: {bandResult.delivery_status}
                    </span>
                    <span className="bg-[#07070B] px-2.5 py-1 text-[#94A3B8]">
                      Privacy Gateway: Sanitized
                    </span>
                  </div>
                  <div className="space-y-3">
                    {bandResult.handoffs.map((h, idx) => {
                      const nextTarget =
                        idx === 0
                          ? 'Handoff → @Memory Agent'
                          : idx === 1
                            ? 'Handoff → @Verification Agent'
                            : 'Handoff → @Human SOC Analyst';
                      const accent =
                        idx === 0
                          ? 'border-[#00F0FF]'
                          : idx === 1
                            ? 'border-[#FCEE0A]'
                            : 'border-[#10B981]';
                      const segments = parseBandHandoffMessage(h.message);
                      return (
                        <div key={h.agent_id} className={`border-l-2 ${accent} bg-[#07070B]/75 p-4 space-y-3`}>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2.5">
                              <span className="inline-flex h-6 w-6 items-center justify-center bg-[#0D0E17] border border-white/15 font-mono text-[10px] font-bold text-[#FCEE0A]">
                                0{idx + 1}
                              </span>
                              <span className="text-sm font-bold text-[#F5F7FA]">{h.agent_name}</span>
                              <span className="text-[11px] font-mono text-[#94A3B8]">{nextTarget}</span>
                            </div>
                            <span className="bg-[#0D0E17] border border-[#00F0FF]/30 px-2 py-0.5 text-[10px] font-mono uppercase text-[#00F0FF]">
                              {h.privacy_scrubbed ? 'PHI-Safe · Sanitized' : 'Review'}
                            </span>
                          </div>

                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                            {segments.map((seg, sIdx) => {
                              const isLong =
                                seg.value.length > 75 ||
                                seg.label.toLowerCase().includes('summary') ||
                                seg.label.toLowerCase().includes('what memory') ||
                                seg.label.toLowerCase().includes('deviation');
                              const listParts = seg.label.toLowerCase().includes('deviation')
                                ? seg.value.split(/\s*;\s*/).filter(Boolean)
                                : null;
                              return (
                                <div
                                  key={sIdx}
                                  className={`bg-[#0D0E17]/90 px-3 py-2 border border-white/8 ${
                                    isLong ? 'sm:col-span-2' : ''
                                  }`}
                                >
                                  <div className="text-[10px] font-mono uppercase tracking-wider text-[#94A3B8]">
                                    {seg.label}
                                  </div>
                                  {listParts && listParts.length > 1 ? (
                                    <ul className="mt-1 space-y-1 text-xs text-[#F5F7FA]">
                                      {listParts.map((item, lIdx) => (
                                        <li key={lIdx} className="flex items-start gap-2">
                                          <span className="text-[#FCEE0A]">•</span>
                                          <span>{item}</span>
                                        </li>
                                      ))}
                                    </ul>
                                  ) : (
                                    <div className="mt-0.5 text-xs leading-relaxed text-[#F5F7FA]">{seg.value}</div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <p className="text-xs text-[#94A3B8]">
                  Click <strong>Run 3-Agent Handoff</strong> to generate sanitized Band room messages for this alert.
                </p>
              )}
            </GlassCard>
          )}
        </div>
      )}
    </div>
  );
}

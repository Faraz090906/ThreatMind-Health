import { useEffect, useState } from 'react';
import { FlaskConical, History, Play, ShieldCheck } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ErrorBanner,
  GlassCard,
  SectionLabel,
  SkeletonBlock,
} from '../components/UIPrimitives';
import { api } from '../lib/api';

export function EvaluationPage() {
  const [history, setHistory] = useState<Array<Record<string, unknown>>>([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [datasetTotal, setDatasetTotal] = useState(500);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [sampleLimit, setSampleLimit] = useState(16);
  const [useLive, setUseLive] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await api.getEval();
        const runs = res.history && res.history.length > 0 ? res.history : res.saved_eval ? [res.saved_eval] : [];
        setHistory(runs);
        setSelectedIdx(0);
        setDatasetTotal(res.dataset_total);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load evaluation data.');
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runEval(sampleLimit, useLive);
      setHistory(res.history && res.history.length > 0 ? res.history : [res.result]);
      setSelectedIdx(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Benchmark run failed.');
    } finally {
      setRunning(false);
    }
  };

  const active = history[selectedIdx] || null;
  const stateless = (active?.stateless as Record<string, unknown> | undefined) || {};
  const hindsight = (active?.hindsight as Record<string, unknown> | undefined) || {};
  const isLiveRun = Boolean(active?.live_requested && active?.groq_configured);

  const chartData = active
    ? [
        {
          metric: 'Precision',
          Stateless: Number(stateless.precision ?? 0),
          Hindsight: Number(hindsight.precision ?? 0),
        },
        {
          metric: 'Recall / Detection',
          Stateless: Number(stateless.recall ?? stateless.detection_rate ?? stateless.threat_detection_rate ?? 0),
          Hindsight: Number(hindsight.recall ?? hindsight.detection_rate ?? hindsight.threat_detection_rate ?? 0),
        },
        {
          metric: 'False Positive Rate',
          Stateless: Number(stateless.false_positive_rate ?? (1 - Number(stateless.fp_suppression_rate ?? 0))),
          Hindsight: Number(hindsight.false_positive_rate ?? (1 - Number(hindsight.fp_suppression_rate ?? 0))),
        },
      ]
    : [];

  const mcs = active?.memory_contribution_score as
    | { overall_mcs?: number; experimental_disclaimer?: string; components?: Record<string, number> }
    | undefined;
  const consistency = active?.evidence_consistency as
    | { total_evaluated?: number; all_checks_passed?: number; pass_rate?: number }
    | undefined;
  const relevance = active?.memory_relevance as
    | { chain_linked_alerts_evaluated?: number; relevant_seed_recalled?: number; hit_rate?: number | null }
    | undefined;
  const cases = (active?.cases as Array<Record<string, unknown>> | undefined) || [];

  if (loading) {
    return (
      <div className="space-y-6">
        <SkeletonBlock className="h-32" />
        <SkeletonBlock className="h-72" />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <SectionLabel className="text-[#FCEE0A]">AI Intelligence Lab</SectionLabel>
          <h1 className="mt-1 text-3xl font-extrabold tracking-tight text-[#F5F7FA]">
            Stateless vs. Hindsight Benchmark
          </h1>
          <p className="mt-1 text-sm text-[#94A3B8]">
            Empirical evaluation on balanced synthetic healthcare alerts with strict ground-truth isolation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {history.length > 1 && (
            <select
              value={selectedIdx}
              onChange={(e) => setSelectedIdx(Number(e.target.value))}
              className="rounded-xl border border-[#FCEE0A]/20 bg-[#0D0E17] px-3.5 py-2 text-xs text-[#F5F7FA]"
            >
              {history.map((run, idx) => {
                const liveTag = run.live_requested && run.groq_configured ? 'LIVE' : 'OFFLINE';
                const size = String(run.sample_size ?? (run.stateless as Record<string, unknown>)?.total_evaluated ?? '?');
                const ts = typeof run.generated_at === 'string' ? run.generated_at.slice(0, 16).replace('T', ' ') : `Run #${idx + 1}`;
                return (
                  <option key={idx} value={idx}>
                    [{liveTag}] {size} alerts · {ts}
                  </option>
                );
              })}
            </select>
          )}

          <select
            value={sampleLimit}
            onChange={(e) => setSampleLimit(Number(e.target.value))}
            className="rounded-xl border border-[#FCEE0A]/20 bg-[#0D0E17] px-3.5 py-2 text-xs text-[#F5F7FA]"
          >
            <option value={8}>8 alerts</option>
            <option value={16}>16 alerts</option>
            <option value={24}>24 alerts</option>
          </select>

          <label className="flex items-center gap-2 rounded-xl border border-[#FCEE0A]/20 bg-[#0D0E17] px-3.5 py-2 text-xs text-[#00F0FF]">
            <input
              type="checkbox"
              checked={useLive}
              onChange={(e) => setUseLive(e.target.checked)}
              className="accent-[#FCEE0A]"
            />
            Use Live APIs
          </label>

          <button
            onClick={handleRun}
            disabled={running}
            className="lime-cta inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {running ? 'Running Benchmark...' : 'Run Benchmark'}
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}

      <GlassCard className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#FCEE0A]" />
            <SectionLabel>Anti-Leakage & Evaluation Methodology</SectionLabel>
          </div>
          {active && (
            <span
              className={`rounded-full border px-3 py-0.5 text-[11px] font-bold ${
                isLiveRun
                  ? 'border-[#FCEE0A]/40 bg-[#1E1C07] text-[#FCEE0A]'
                  : 'border-[#FF8A3D]/40 bg-[#FF8A3D]/10 text-[#FFA35C]'
              }`}
            >
              {isLiveRun ? 'LIVE EVALUATION (Groq + Hindsight Cloud)' : 'OFFLINE BASELINE EVALUATION'}
            </span>
          )}
        </div>
        <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
          Dataset: <strong className="text-[#F5F7FA]">{datasetTotal}</strong> synthetic alerts across{' '}
          <code>CHATBOT_AI</code>, <code>EHR_DB</code>, <code>IAM</code>, and <code>OUTBOUND_API</code>.{' '}
          <code>Alert.for_llm()</code> strips <code>expected_label</code>, <code>expected_verdict</code>,{' '}
          <code>day</code>, and <code>attack_chain_id</code> before any prompt or Hindsight retention call.
        </p>
        {typeof active?.note === 'string' && (
          <div className="mt-2.5 inline-block rounded-lg bg-[#1E1C07] px-3 py-1 text-xs font-semibold text-[#FCEE0A]">
            {active.note}
          </div>
        )}
      </GlassCard>

      {active && (
        <>
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
            <GlassCard elevated className="p-6">
              <SectionLabel>Sample Size</SectionLabel>
              <div className="mt-2 text-4xl font-extrabold tracking-tight text-[#F5F7FA]">
                {String(active.sample_size ?? stateless.total_evaluated ?? 0)}
              </div>
              <div className="mt-1 text-xs text-[#94A3B8]">
                Seeds retained: {String(active.seed_count ?? 0)}
              </div>
            </GlassCard>

            <GlassCard elevated className="p-6">
              <SectionLabel>Evidence Consistency</SectionLabel>
              <div className="mt-2 text-4xl font-extrabold tracking-tight text-[#FCEE0A]">
                {consistency ? `${Math.round((consistency.pass_rate ?? 0) * 100)}%` : 'N/A'}
              </div>
              <div className="mt-1 text-xs text-[#94A3B8]">
                {consistency
                  ? `${consistency.all_checks_passed}/${consistency.total_evaluated} grounded & advisory-safe`
                  : 'Run benchmark to compute'}
              </div>
            </GlassCard>

            <GlassCard elevated className="p-6">
              <SectionLabel>Memory Relevance</SectionLabel>
              <div className="mt-2 text-4xl font-extrabold tracking-tight text-[#00F0FF]">
                {relevance?.hit_rate != null ? `${Math.round(relevance.hit_rate * 100)}%` : 'N/A'}
              </div>
              <div className="mt-1 text-xs text-[#94A3B8]">
                {relevance
                  ? `${relevance.relevant_seed_recalled}/${relevance.chain_linked_alerts_evaluated} chain hits`
                  : 'Run benchmark to compute'}
              </div>
            </GlassCard>

            <GlassCard elevated className="p-6">
              <SectionLabel>Experimental MCS</SectionLabel>
              <div className="mt-2 text-4xl font-extrabold tracking-tight text-[#FCEE0A]">
                {mcs?.overall_mcs != null ? mcs.overall_mcs.toFixed(2) : 'N/A'}
              </div>
              <div className="mt-1 text-[11px] text-[#94A3B8]">
                {mcs?.experimental_disclaimer || 'Run benchmark for MCS breakdown'}
              </div>
            </GlassCard>
          </div>

          <GlassCard className="p-6">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-[#FCEE0A]" />
              <SectionLabel>Performance Comparison</SectionLabel>
            </div>
            <div className="mt-5 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(183,255,53,0.08)" />
                  <XAxis dataKey="metric" stroke="#94A3B8" fontSize={11} />
                  <YAxis domain={[0, 1]} stroke="#94A3B8" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0D0E17',
                      border: '1px solid rgba(183,255,53,0.3)',
                      borderRadius: '12px',
                      fontSize: '12px',
                      color: '#F5F7FA',
                    }}
                  />
                  <Legend />
                  <Bar dataKey="Stateless" fill="#94A3B8" radius={[8, 8, 0, 0]} />
                  <Bar dataKey="Hindsight" fill="#FCEE0A" radius={[8, 8, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </GlassCard>

          {history.length > 0 && (
            <GlassCard className="p-6">
              <div className="flex items-center gap-2">
                <History className="h-4 w-4 text-[#FCEE0A]" />
                <SectionLabel>Preserved Benchmark History ({history.length})</SectionLabel>
              </div>
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#FCEE0A]/15 text-[11px] uppercase text-[#94A3B8]">
                      <th className="py-2 pr-3">Mode</th>
                      <th className="py-2 px-3">Sample</th>
                      <th className="py-2 px-3">Stateless Recall</th>
                      <th className="py-2 px-3">Hindsight Recall</th>
                      <th className="py-2 px-3">Hindsight FPR</th>
                      <th className="py-2 pl-3">MCS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#FCEE0A]/8">
                    {history.map((run, idx) => {
                      const st = (run.stateless as Record<string, unknown>) || {};
                      const hs = (run.hindsight as Record<string, unknown>) || {};
                      const rmcs = (run.memory_contribution_score as Record<string, unknown>) || {};
                      const live = Boolean(run.live_requested && run.groq_configured);
                      return (
                        <tr
                          key={idx}
                          onClick={() => setSelectedIdx(idx)}
                          className={`cursor-pointer transition-colors ${
                            selectedIdx === idx ? 'bg-[#1E1C07]/70' : 'hover:bg-[#1E1C07]/30'
                          }`}
                        >
                          <td className="py-2.5 pr-3 font-semibold text-[#FCEE0A]">
                            {live ? 'LIVE' : 'OFFLINE'}
                          </td>
                          <td className="py-2.5 px-3 text-[#F5F7FA]">
                            {String(run.sample_size ?? st.total_evaluated ?? 0)}
                          </td>
                          <td className="py-2.5 px-3 text-[#94A3B8]">
                            {Number(st.recall ?? st.detection_rate ?? 0).toFixed(2)}
                          </td>
                          <td className="py-2.5 px-3 font-semibold text-[#00F0FF]">
                            {Number(hs.recall ?? hs.detection_rate ?? 0).toFixed(2)}
                          </td>
                          <td className="py-2.5 px-3 text-[#94A3B8]">
                            {Number(hs.false_positive_rate ?? 0).toFixed(2)}
                          </td>
                          <td className="py-2.5 pl-3 font-semibold text-[#FCEE0A]">
                            {rmcs.overall_mcs != null ? Number(rmcs.overall_mcs).toFixed(4) : '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </GlassCard>
          )}

          {cases.length > 0 && (
            <GlassCard className="p-6">
              <SectionLabel>Evaluated Cases</SectionLabel>
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#FCEE0A]/15 text-[11px] uppercase text-[#94A3B8]">
                      <th className="py-2.5 pr-3">Alert ID</th>
                      <th className="py-2.5 px-3">Surface</th>
                      <th className="py-2.5 px-3">Expected</th>
                      <th className="py-2.5 px-3">Stateless</th>
                      <th className="py-2.5 px-3">Hindsight</th>
                      <th className="py-2.5 pl-3">Recalled Seeds</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#FCEE0A]/8">
                    {cases.map((c) => (
                      <tr key={String(c.alert_id)}>
                        <td className="py-3 pr-3 font-bold text-[#FCEE0A]">{String(c.alert_id)}</td>
                        <td className="py-3 px-3 text-[#94A3B8]">{String(c.surface)}</td>
                        <td className="py-3 px-3 text-[#F5F7FA]">{String(c.label)}</td>
                        <td className="py-3 px-3 text-[#94A3B8]">{String(c.stateless)}</td>
                        <td className="py-3 px-3 font-semibold text-[#00F0FF]">{String(c.hindsight)}</td>
                        <td className="py-3 pl-3 text-[#94A3B8]">
                          {Array.isArray(c.recalled_ids) && c.recalled_ids.length
                            ? c.recalled_ids.join(', ')
                            : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </GlassCard>
          )}
        </>
      )}
    </div>
  );
}

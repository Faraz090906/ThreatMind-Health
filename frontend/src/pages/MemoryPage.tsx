import React, { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import {
  Brain,
  Database,
  Maximize2,
  Network,
  RefreshCw,
  Search,
  Sparkles,
  UploadCloud,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  EmptyState,
  ErrorBanner,
  GlassCard,
  SectionLabel,
  SkeletonBlock,
} from '../components/UIPrimitives';
import { api } from '../lib/api';
import type { MemoryGraphResponse, MemoryStatusResponse } from '../types/api';

const NODE_COLORS: Record<string, string> = {
  incident: '#FCEE0A',
  alert: '#FCEE0A',
  account: '#00F0FF',
  app: '#00F0FF',
  domain: '#FF8A3D',
  cohort: '#8BD822',
  department: '#94A3B8',
};

export function MemoryPage({ onOpenAlert }: { onOpenAlert: (alertId: string) => void }) {
  const [status, setStatus] = useState<MemoryStatusResponse | null>(null);
  const [graph, setGraph] = useState<MemoryGraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeStage, setActiveStage] = useState<'retain' | 'recall' | 'reflect'>('recall');

  const [recallQuery, setRecallQuery] = useState('Oncology-Cohort-B');
  const [recalling, setRecalling] = useState(false);
  const [recallResults, setRecallResults] = useState<
    Array<{
      memory_id: string;
      incident_id: string;
      summary: string;
      account?: string | null;
      app_id?: string | null;
      external_domain?: string | null;
      phi_types: string[];
      analyst_verdict?: string | null;
      relevance_score?: number | null;
      timestamp?: string | null;
    }>
  >([]);
  const [recallBackend, setRecallBackend] = useState<string | null>(null);

  const [reflecting, setReflecting] = useState(false);
  const [reflectionData, setReflectionData] = useState<{
    text: string;
    backend: string;
    is_cloud_reflection: boolean;
    based_on_memories: unknown[];
    based_on_directives: unknown[];
    error?: string;
  } | null>(null);

  const [seeding, setSeeding] = useState(false);
  const [selectedNode, setSelectedNode] = useState<{ id: string; label: string; type: string } | null>(null);
  const [provenance, setProvenance] = useState<Record<string, unknown> | null>(null);

  const graphRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const lastGraphSigRef = useRef<string>('');
  const positionsRef = useRef<Record<string, { x: number; y: number }>>({});
  const viewportRef = useRef<{ zoom: number; pan: { x: number; y: number } } | null>(null);
  const [nodeTypeFilter, setNodeTypeFilter] = useState<string>('ALL');
  const [hermesQuery, setHermesQuery] = useState('');
  const [hermesLoading, setHermesLoading] = useState(false);
  const [hermesError, setHermesError] = useState<string | null>(null);
  const [hermesResult, setHermesResult] = useState<{
    auto_retain: boolean;
    phi_isolation_enforced: boolean;
    bank_id: string;
    memory_backend: string;
    answer: string;
    incident_ids: string[];
    recalled_incidents: Array<{ incident_id: string; analyst_verdict?: string; summary?: string }>;
  } | null>(null);

  const runHermesLookup = async (q: string) => {
    const clean = q.trim();
    if (!clean) return;
    setHermesQuery(clean);
    setHermesLoading(true);
    setHermesError(null);
    try {
      const res = await api.queryHermes(clean);
      setHermesResult(res);
    } catch (err) {
      setHermesError(err instanceof Error ? err.message : 'Hermes query failed.');
    } finally {
      setHermesLoading(false);
    }
  };

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, gr] = await Promise.all([api.getMemoryStatus(false), api.getMemoryGraph()]);
      setStatus(st);
      setGraph(gr);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load memory intelligence.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  useEffect(() => {
    if (!graphRef.current || !graph) return;
    if (graph.nodes.length === 0) {
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
      lastGraphSigRef.current = '';
      return;
    }

    const sig = `${graph.nodes.map((n) => n.id).sort().join(',')}::${graph.edges
      .map((e, i) => `${e.source}->${e.target}:${e.label || e.relation || i}`)
      .sort()
      .join(',')}`;

    if (cyRef.current && sig === lastGraphSigRef.current) {
      return;
    }

    if (cyRef.current) {
      const prevPositions: Record<string, { x: number; y: number }> = { ...positionsRef.current };
      cyRef.current.nodes().forEach((n) => {
        prevPositions[n.id()] = { ...n.position() };
      });
      positionsRef.current = prevPositions;
      viewportRef.current = {
        zoom: cyRef.current.zoom(),
        pan: { ...cyRef.current.pan() },
      };
      cyRef.current.destroy();
      cyRef.current = null;
    }

    const allHaveSavedPos = graph.nodes.every((n) => Boolean(positionsRef.current[n.id]));
    const elements = [
      ...graph.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label,
          type: n.type || 'entity',
          color: NODE_COLORS[(n.type || '').toLowerCase()] || '#FCEE0A',
        },
        ...(positionsRef.current[n.id] ? { position: positionsRef.current[n.id] } : {}),
      })),
      ...graph.edges.map((e, idx) => ({
        data: {
          id: e.id || `edge-${idx}`,
          source: e.source,
          target: e.target,
          label: e.label || e.relation || '',
        },
      })),
    ];

    const cy = cytoscape({
      container: graphRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            label: 'data(label)',
            color: '#F5F7FA',
            'font-size': '10px',
            'font-weight': 600,
            'text-valign': 'bottom',
            'text-margin-y': 6,
            width: 24,
            height: 24,
            'border-width': 2,
            'border-color': '#07070B',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.6,
            'line-color': 'rgba(183, 255, 53, 0.28)',
            'target-arrow-color': '#FCEE0A',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': '8px',
            color: '#94A3B8',
          },
        },
      ],
      layout: allHaveSavedPos
        ? { name: 'preset', fit: false }
        : ({ name: 'cose', animate: false, randomize: false, padding: 30 } as cytoscape.LayoutOptions),
    });

    if (viewportRef.current) {
      cy.zoom(viewportRef.current.zoom);
      cy.pan(viewportRef.current.pan);
    }

    cy.on('dragfree', 'node', (evt) => {
      const n = evt.target;
      positionsRef.current[n.id()] = { ...n.position() };
    });

    cy.on('viewport', () => {
      viewportRef.current = { zoom: cy.zoom(), pan: { ...cy.pan() } };
    });

    cy.on('tap', 'node', async (evt) => {
      const nodeData = evt.target.data() as { id: string; label: string; type: string };
      setSelectedNode(nodeData);
      setProvenance(null);
      if (nodeData.type === 'incident' || nodeData.type === 'alert' || nodeData.label.startsWith('INC-')) {
        try {
          const prov = await api.getProvenance(nodeData.label);
          setProvenance(prov);
        } catch {
          setProvenance(null);
        }
      }
    });

    lastGraphSigRef.current = sig;
    cyRef.current = cy;
  }, [graph]);

  useEffect(() => {
    return () => {
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
    };
  }, []);

  const handleRecall = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recallQuery.trim()) return;
    setRecalling(true);
    setError(null);
    try {
      const res = await api.recallMemory(recallQuery.trim(), 6);
      setRecallResults(res.memories);
      setRecallBackend(res.backend);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recall query failed.');
    } finally {
      setRecalling(false);
    }
  };

  const handleReflect = async () => {
    setReflecting(true);
    setError(null);
    try {
      const res = await api.reflectMemory();
      setReflectionData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reflect operation failed.');
    } finally {
      setReflecting(false);
    }
  };

  const handleSeed = async () => {
    setSeeding(true);
    setError(null);
    try {
      await api.seedMemory();
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Seeding failed.');
    } finally {
      setSeeding(false);
    }
  };

  if (loading && !status) {
    return (
      <div className="space-y-6">
        <SkeletonBlock className="h-[460px]" />
        <SkeletonBlock className="h-56" />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {/* Header + Bank Telemetry */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <SectionLabel className="text-[#FCEE0A]">Hindsight Cognitive Architecture</SectionLabel>
          <h1 className="mt-1 text-3xl font-extrabold tracking-tight text-[#F5F7FA]">
            Memory Intelligence Network
          </h1>
          <p className="mt-1 text-sm text-[#94A3B8]">
            Bank <span className="text-[#00F0FF] font-semibold">{status?.bank_id || 'N/A'}</span> ·{' '}
            <span className="text-[#FCEE0A] font-semibold">
              {status?.live_hindsight ? 'Hindsight Cloud' : 'SQLite Fallback'}
            </span>{' '}
            · {status?.retained_count ?? 0} retained cases
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={handleSeed}
            disabled={seeding}
            className="lime-cta inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {seeding ? 'Seeding...' : 'Seed Curated Memories'}
          </button>
          <button
            onClick={loadAll}
            className="lime-ghost-btn inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadAll} />}

      {/* Signature Interactive Memory Network + Floating Provenance */}
      <div className="relative overflow-hidden rounded-[32px] border border-white/10 bg-[#07070B] p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4">
          <div className="flex items-center gap-2.5">
            <Network className="h-4 w-4 text-[#FCEE0A]" />
            <SectionLabel className="text-[#00F0FF]">
              Entity & Incident Graph ({graph?.nodes.length ?? 0} nodes · {graph?.edges.length ?? 0} edges)
            </SectionLabel>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {(['ALL', 'incident', 'account', 'application', 'phi', 'external_domain'] as const).map((t) => {
              const label =
                t === 'ALL' ? 'All' : t === 'external_domain' ? 'Domains' : t === 'phi' ? 'PHI' : `${t[0].toUpperCase()}${t.slice(1)}s`;
              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => {
                    setNodeTypeFilter(t);
                    const cy = cyRef.current;
                    if (!cy) return;
                    if (t === 'ALL') {
                      cy.elements().style('opacity', 1);
                      return;
                    }
                    const matches = cy.nodes().filter((n) => String(n.data('type') || '').toLowerCase().includes(t));
                    const connectedEdges = matches.connectedEdges();
                    cy.elements().style('opacity', 0.14);
                    matches.style('opacity', 1);
                    connectedEdges.style('opacity', 0.85);
                    connectedEdges.connectedNodes().style('opacity', 0.85);
                  }}
                  className={`px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider transition ${
                    nodeTypeFilter === t
                      ? 'bg-[#FCEE0A] text-[#07070B]'
                      : 'border-b border-white/15 text-[#94A3B8] hover:text-[#00F0FF]'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 1.2)}
              aria-label="Zoom in"
              className="rounded-lg border border-white/10 bg-[#0D0E17] p-1.5 text-[#00F0FF] hover:border-white/15"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 0.85)}
              aria-label="Zoom out"
              className="rounded-lg border border-white/10 bg-[#0D0E17] p-1.5 text-[#00F0FF] hover:border-white/15"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => cyRef.current?.fit(undefined, 28)}
              aria-label="Fit graph"
              className="rounded-lg border border-white/10 bg-[#0D0E17] p-1.5 text-[#00F0FF] hover:border-white/15"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          <div className="xl:col-span-8">
            {graph && graph.nodes.length > 0 ? (
              <div
                ref={graphRef}
                className="h-[440px] w-full rounded-2xl border border-white/10 bg-[#0D0E17]/80"
              />
            ) : (
              <EmptyState
                title="No memory graph nodes yet"
                description="Seed curated memories or submit analyst verdicts to populate entity relationships."
              />
            )}
          </div>

          <div className="xl:col-span-4 rounded-2xl border border-white/10 bg-[#0D0E17]/90 p-5 flex flex-col">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-[#FCEE0A]" />
              <SectionLabel>Entity Provenance Inspector</SectionLabel>
            </div>
            {selectedNode ? (
              <div className="mt-4 space-y-3 text-xs flex-1 overflow-hidden">
                <div className="rounded-xl border border-white/10 bg-[#1E1C07] p-3">
                  <div className="text-[10px] font-semibold uppercase text-[#FCEE0A]">{selectedNode.type}</div>
                  <div className="mt-0.5 font-bold text-[#F5F7FA]">{selectedNode.label}</div>
                </div>
                {provenance ? (
                  <pre className="max-h-72 overflow-auto rounded-xl border border-white/10 bg-[#07070B] p-3 text-[11px] text-[#94A3B8]">
                    {JSON.stringify(provenance, null, 2)}
                  </pre>
                ) : (
                  <p className="text-xs text-[#94A3B8]">
                    Select an incident node (e.g. INC-001) to inspect its full SQLite & Hindsight provenance.
                  </p>
                )}
              </div>
            ) : (
              <p className="mt-4 text-xs text-[#94A3B8]">
                Click any glowing node in the graph to inspect connected users, apps, domains, and retained verdicts.
              </p>
            )}
          </div>
        </div>
      </div>

      {/* Unified RETAIN -> RECALL -> REFLECT Workflow */}
      <GlassCard elevated className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
          <div>
            <SectionLabel className="text-[#FCEE0A]">Cognitive Memory Loop</SectionLabel>
            <div className="mt-1 text-base font-bold text-[#F5F7FA]">Retain → Recall → Reflect</div>
          </div>

          <div className="flex items-center gap-1.5 rounded-xl border border-white/10 bg-[#07070B] p-1">
            {[
              { id: 'retain' as const, label: '1. Retain', icon: UploadCloud },
              { id: 'recall' as const, label: '2. Recall', icon: Search },
              { id: 'reflect' as const, label: '3. Reflect', icon: Brain },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = activeStage === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveStage(tab.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors ${
                    active ? 'bg-[#FCEE0A] text-[#07070B]' : 'text-[#94A3B8] hover:text-[#F5F7FA]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="mt-5">
          {activeStage === 'retain' && (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {status?.recent_records && status.recent_records.length > 0 ? (
                status.recent_records.slice(0, 9).map((rec, i) => (
                  <div key={`${rec.alert_id}-${i}`} className="rounded-2xl border border-white/10 bg-[#07070B]/75 p-4 text-xs">
                    <div className="flex items-center justify-between">
                      <button
                        onClick={() => onOpenAlert(rec.alert_id)}
                        className="font-bold text-[#FCEE0A] hover:underline"
                      >
                        {rec.alert_id}
                      </button>
                      <span className="rounded bg-[#1E1C07] px-2 py-0.5 text-[10px] font-semibold text-[#00F0FF]">
                        {rec.backend}
                      </span>
                    </div>
                    <div className="mt-1.5 font-medium text-[#F5F7FA]">{rec.verdict}</div>
                    <p className="mt-1 text-[11px] text-[#94A3B8] line-clamp-2">{rec.content}</p>
                  </div>
                ))
              ) : (
                <div className="text-xs text-[#94A3B8]">No retained records yet.</div>
              )}
            </div>
          )}

          {activeStage === 'recall' && (
            <div className="space-y-4">
              <form onSubmit={handleRecall} className="flex flex-wrap gap-2.5">
                <input
                  value={recallQuery}
                  onChange={(e) => setRecallQuery(e.target.value)}
                  placeholder="Query Hindsight memory (e.g. Oncology-Cohort-B, SymptomAssist-Pro, ER shift handover)..."
                  className="flex-1 min-w-[240px] rounded-xl border border-white/10 bg-[#07070B] px-4 py-2.5 text-xs text-[#F5F7FA]"
                />
                <button type="submit" disabled={recalling} className="lime-cta rounded-xl px-5 py-2.5 text-xs">
                  {recalling ? 'Recalling...' : 'Run Recall Query'}
                </button>
              </form>
              {recallBackend && (
                <div className="text-[11px] text-[#FCEE0A]">Retrieved via {recallBackend}</div>
              )}
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {recallResults.length > 0 ? (
                  recallResults.map((m) => (
                    <div key={m.memory_id} className="rounded-2xl border border-white/10 bg-[#07070B]/75 p-4 text-xs">
                      <div className="flex items-center justify-between">
                        <button
                          onClick={() => onOpenAlert(m.incident_id)}
                          className="font-bold text-[#FCEE0A] hover:underline"
                        >
                          {m.incident_id}
                        </button>
                        {typeof m.relevance_score === 'number' && (
                          <span className="rounded bg-[#1E1C07] px-2 py-0.5 text-[11px] font-semibold text-[#FCEE0A]">
                            Relevance {m.relevance_score.toFixed(2)}
                          </span>
                        )}
                      </div>
                      <p className="mt-1.5 text-[#94A3B8] line-clamp-3">{m.summary}</p>
                    </div>
                  ))
                ) : (
                  <div className="text-xs text-[#94A3B8]">Submit a recall query to retrieve matching incidents.</div>
                )}
              </div>
            </div>
          )}

          {activeStage === 'reflect' && (
            <div className="space-y-4">
              <button
                onClick={handleReflect}
                disabled={reflecting}
                className="lime-cta inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-xs"
              >
                <Brain className="h-3.5 w-3.5" />
                {reflecting ? 'Synthesizing Patterns...' : 'Synthesize Hospital Patterns (Reflect)'}
              </button>
              <div className="rounded-2xl border border-white/10 bg-[#07070B]/80 p-4 text-xs">
                {reflectionData ? (
                  <div className="space-y-2">
                    <div className="text-[11px] font-semibold text-[#FCEE0A]">
                      Source: {reflectionData.backend} ({reflectionData.is_cloud_reflection ? 'Cloud' : 'Local'})
                    </div>
                    <p className="whitespace-pre-line leading-relaxed text-[#F5F7FA]">
                      {reflectionData.text || reflectionData.error || 'No reflection text returned.'}
                    </p>
                  </div>
                ) : (
                  <span className="text-[#94A3B8]">
                    Click "Synthesize Hospital Patterns" to run Hindsight reflect() across retained incidents.
                  </span>
                )}
              </div>
            </div>
          )}
        </div>
      </GlassCard>

      {/* Hermes Read-Only SOC Memory Bridge (auto_retain=false) */}
      <GlassCard className="p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <SectionLabel className="text-[#00F0FF]">Hermes Read-Only SOC Memory Bridge</SectionLabel>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Query verified historical analyst verdicts in the shared Hindsight SOC bank — never touches private
              patient records or hospital chatbot banks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono uppercase">
            <span className="bg-[#07070B] px-2.5 py-1 text-[#FCEE0A]">auto_retain: false</span>
            <span className="bg-[#07070B] px-2.5 py-1 text-[#00F0FF]">PHI Isolation: ON</span>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {[
            'Why was the Radiology backup alert flagged when an earlier backup was marked false positive?',
            'Why was the 2 AM ER alert marked false positive?',
          ].map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => runHermesLookup(preset)}
              className="lime-ghost-btn px-3 py-1.5 text-[11px]"
            >
              {preset}
            </button>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runHermesLookup(hermesQuery);
          }}
          className="flex flex-wrap gap-2"
        >
          <input
            type="text"
            value={hermesQuery}
            onChange={(e) => setHermesQuery(e.target.value)}
            placeholder="Ask Hermes about past SOC verdicts (read-only)..."
            className="flex-1 min-w-[240px] border border-white/10 bg-[#07070B] px-3.5 py-2 text-xs text-[#F5F7FA] placeholder-[#94A3B8] focus:border-[#00F0FF] focus:outline-none"
          />
          <button type="submit" disabled={hermesLoading} className="lime-cta px-4 py-2 text-xs">
            {hermesLoading ? 'Querying...' : 'Ask Hermes'}
          </button>
        </form>

        {hermesError && <div className="text-xs text-[#FF3366]">{hermesError}</div>}

        {hermesResult && (
          <div className="space-y-3 border-l-2 border-[#00F0FF]/50 bg-[#07070B]/70 p-4 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-[#94A3B8]">
              <span>Bank: <strong className="text-[#FCEE0A]">{hermesResult.bank_id}</strong></span>
              <span>·</span>
              <span>Backend: <strong className="text-[#00F0FF]">{hermesResult.memory_backend}</strong></span>
              <span>·</span>
              <span>Matched: <strong className="text-[#F5F7FA]">{hermesResult.incident_ids.length}</strong></span>
            </div>
            <p className="whitespace-pre-line leading-relaxed text-[#F5F7FA]">{hermesResult.answer}</p>
            {hermesResult.incident_ids.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {hermesResult.incident_ids.map((iid) => (
                  <button
                    key={iid}
                    type="button"
                    onClick={() => onOpenAlert(iid)}
                    className="bg-[#1E1C07] px-2 py-0.5 font-mono text-[11px] font-bold text-[#FCEE0A] hover:underline"
                  >
                    {iid}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </GlassCard>
    </div>
  );
}

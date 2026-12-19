import type {
  AlertSummary,
  ChatbotSummaryItem,
  DashboardSummary,
  DualInvestigationPayload,
  MemoryGraphResponse,
  MemoryStatusResponse,
  RecalledMemory,
  SettingsStatusResponse,
} from '../types/api';

type Reflection = {
  text: string;
  backend: string;
  is_cloud_reflection: boolean;
  based_on_memories: unknown[];
  based_on_directives: unknown[];
  error?: string;
};

async function request<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data: unknown = await response.json();
  if (!response.ok) {
    const detail = typeof data === 'object' && data !== null && 'detail' in data
      ? String(data.detail) : response.statusText;
    throw new Error(detail || `Request failed (${response.status})`);
  }
  return data as T;
}

const id = encodeURIComponent;

export const api = {
  getDashboard: () => request<DashboardSummary>('/dashboard'),
  getAlerts: () => request<{ alerts: AlertSummary[]; total: number }>('/alerts'),
  createAlert: (alert: Record<string, unknown>) => request<AlertSummary>('/alerts', alert),
  getInvestigation: (alertId: string) =>
    request<DualInvestigationPayload>(`/investigations/${id(alertId)}`),
  runInvestigation: (alertId: string, mode: string, recallBudget?: string) =>
    request<DualInvestigationPayload>(`/investigations/${id(alertId)}/run`, {
      mode,
      ...(recallBudget ? { recall_budget: recallBudget } : {}),
    }),
  submitVerdict: (alertId: string, verdict: Record<string, unknown>) =>
    request<Record<string, unknown>>(`/alerts/${id(alertId)}/verdict`, verdict),
  getMemoryStatus: (reflect = false) =>
    request<MemoryStatusResponse>(`/memory/status?reflect=${reflect}`),
  getMemoryGraph: (alertId?: string) =>
    request<MemoryGraphResponse>(`/memory/graph${alertId ? `?alert_id=${id(alertId)}` : ''}`),
  getProvenance: (incidentId: string) =>
    request<Record<string, unknown>>(`/memory/provenance/${id(incidentId)}`),
  recallMemory: (query: string, topK = 6) =>
    request<{ query: string; backend: string; memories: RecalledMemory[] }>('/memory/recall', { query, top_k: topK }),
  reflectMemory: (query = '') => request<Reflection>('/memory/reflect', { query }),
  seedMemory: () => request<{ seeded_count: number; status: MemoryStatusResponse }>('/memory/seed', {}),
  getSettings: () => request<SettingsStatusResponse>('/settings'),
  getChatSummaries: (opts?: { limit?: number; role?: string; flaggedOnly?: boolean }) => {
    const params = new URLSearchParams();
    if (opts?.limit) params.set('limit', String(opts.limit));
    if (opts?.role && opts.role !== 'ALL') params.set('role', opts.role);
    if (opts?.flaggedOnly) params.set('flagged_only', 'true');
    const qs = params.toString();
    return request<{ summaries: ChatbotSummaryItem[]; total: number }>(
      `/soc/chat-summaries${qs ? `?${qs}` : ''}`,
    );
  },
  getEval: () =>
    request<{
      saved_eval: Record<string, unknown> | null;
      history?: Record<string, unknown>[];
      dataset_total: number;
    }>('/eval'),
  runEval: (limit: number, live: boolean) =>
    request<{ result: Record<string, unknown>; history?: Record<string, unknown>[] }>('/eval/run', { limit, live }),
  getIntegrationsStatus: () =>
    request<{
      hindsight: { configured: boolean; live: boolean; backend: string; bank_id: string; retained_count: number };
      groq: { configured: boolean; model: string; fallback_model: string };
      band_ai: {
        installed: boolean;
        ready: boolean;
        status: string;
        room_id: string;
        setup_hint: string;
        agents: Array<{ id: string; name: string; responsibility: string }>;
      };
      hermes: {
        hermes_cli_installed: boolean;
        bridge_endpoint: string;
        mode: string;
        auto_retain: boolean;
        target_bank_id: string;
        phi_isolation_enforced: boolean;
        status: string;
        setup_hint: string;
      };
    }>('/integrations/status'),
  runBandHandoff: (alertId: string, opts?: { live_send?: boolean; room_id?: string }) =>
    request<{
      band_status: string;
      band_ready: boolean;
      room_id: string;
      delivery_status: string;
      sent_count: number;
      errors: string[];
      handoffs: Array<{
        agent_id: string;
        agent_name: string;
        alert_id: string;
        message: string;
        privacy_scrubbed: boolean;
        stripped_keys?: string[];
        redacted_patterns?: string[];
      }>;
    }>(`/integrations/band/handoff/${id(alertId)}`, opts || { live_send: false }),
  queryHermes: (question: string) =>
    request<{
      bridge: string;
      auto_retain: boolean;
      phi_isolation_enforced: boolean;
      bank_id: string;
      memory_backend: string;
      question: string;
      answer: string;
      incident_ids: string[];
      recalled_incidents: Array<{
        incident_id: string;
        analyst_verdict?: string;
        summary?: string;
      }>;
      reflection_live: boolean;
      reflection_summary?: string;
    }>('/integrations/hermes/query', { question }),
};

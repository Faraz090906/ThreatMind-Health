import type {
  AlertSummary,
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
  getEval: () =>
    request<{
      saved_eval: Record<string, unknown> | null;
      history?: Record<string, unknown>[];
      dataset_total: number;
    }>('/eval'),
  runEval: (limit: number, live: boolean) =>
    request<{ result: Record<string, unknown>; history?: Record<string, unknown>[] }>('/eval/run', { limit, live }),
};

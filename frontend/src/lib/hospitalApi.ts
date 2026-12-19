/**
 * Typed HTTP client for ThreatMind Health Hospital Platform endpoints (/api/hospital/*).
 * Roles are always verified server-side from the Bearer token.
 */

export interface HospitalUser {
  token: string;
  account_id: string;
  username: string;
  role: string;
  department: string;
  patient_id: string | null;
  expires_at: string;
}

export interface ChatCapabilities {
  role: string;
  department: string;
  can_query_own_record: boolean;
  can_query_assigned_patients: boolean;
  can_query_guidelines: boolean;
  can_query_documents: boolean;
  can_query_inventory: boolean;
  can_manage_inventory: boolean;
  can_query_pharmacy: boolean;
  can_query_labs: boolean;
  can_query_care_tasks: boolean;
  can_query_admin_ops: boolean;
  can_query_soc: boolean;
  default_patient_id: string | null;
  accessible_patients: string[];
  welcome_message?: string;
  suggested_followups?: string[];
}

export interface ChatSource {
  type: string;
  id: string;
  title: string;
  date?: string;
  review_date?: string;
  last_updated?: string;
}

export interface HospitalChatResponse {
  provider: string;
  status: string;
  answer: string | null;
  role: string;
  scope: string;
  intent: string;
  needs_clarification?: boolean;
  clarification_options?: Array<{ patient_id: string; full_name: string; mrn: string; department: string }>;
  sources: ChatSource[];
  recorded_facts: string[];
  retrieved_guidance: string[];
  suggested_followups?: string[];
  missing_information: string[];
  metrics?: {
    latency_ms: number;
    db_queries: number;
    groq_calls: number;
    hindsight_calls: number;
    cache_hit: boolean;
    execution_path: string;
  };
}

async function hReq<T>(
  path: string,
  options: { method?: string; token?: string; body?: unknown; allow503?: boolean } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(`/api/hospital${path}`, {
    method: options.method ?? (options.body !== undefined ? 'POST' : 'GET'),
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = (await res.json()) as Record<string, unknown>;
  if (!res.ok && !(options.allow503 && res.status === 503)) {
    const detail = typeof data.detail === 'string' ? data.detail : res.statusText;
    throw new Error(`${res.status}: ${detail}`);
  }
  return data as T;
}

export const hospitalApi = {
  login: (username: string, password: string) =>
    hReq<HospitalUser>('/auth/login', { body: { username, password } }),
  registerPatient: (username: string, password: string, full_name: string) =>
    hReq<{ account_id: string; role: string }>('/auth/register', {
      body: { username, password, full_name },
    }),
  logout: (token: string) => hReq<{ status: string }>('/auth/logout', { method: 'POST', token }),
  capabilities: (token: string) => hReq<ChatCapabilities>('/chat/capabilities', { token }),
  patients: (token: string, q = '') =>
    hReq<{ patients: Array<{ patient_id: string; mrn: string; full_name: string; department: string }> }>(
      `/patients?q=${encodeURIComponent(q)}`,
      { token },
    ),
  patientChart: (token: string, patientId: string) =>
    hReq<{ patient_id: string; record: Record<string, unknown> }>(`/patients/${encodeURIComponent(patientId)}`, { token }),
  fhir: (token: string, resourceType: string, patientId: string) =>
    hReq<Record<string, unknown>>(
      `/fhir/${encodeURIComponent(resourceType)}/${encodeURIComponent(patientId)}`,
      { token },
    ),
  chat: (
    token: string,
    payload: { patient_id?: string | null; question: string; use_groq: boolean; prefer_deterministic: boolean },
  ) => hReq<HospitalChatResponse>('/chat', { token, body: payload, allow503: true }),
  clearChat: (token: string) => hReq<{ cleared: boolean; removed_turns: number }>('/chat/history', { method: 'DELETE', token }),
  documents: (token: string, q = '') =>
    hReq<{ documents: Array<Record<string, unknown>> }>(`/documents?q=${encodeURIComponent(q)}`, { token }),
  inventory: (token: string, q = '', lowStock = false) =>
    hReq<{ items: Array<Record<string, unknown>> }>(
      `/inventory?q=${encodeURIComponent(q)}&low_stock=${lowStock}`,
      { token },
    ),
  operations: (token: string) => hReq<Record<string, unknown>>('/admin/operations', { token }),
  socEvents: (token: string) =>
    hReq<{ events: Array<{ alert: Record<string, unknown>; delivered: boolean }> }>('/soc/events', { token }),
  chatMetrics: (token: string) => hReq<Record<string, unknown>>('/soc/chat-metrics', { token }),
};

/**
 * Centralized API client for MetroHealth Clinical Portal.
 * All HTTP requests to the Hospital backend and ThreatMind SOC backend live here.
 *
 * Configure base URLs via Vite env variables:
 *   VITE_HOSPITAL_API  (default: "/api/hospital")
 *   VITE_SOC_API       (default: "/api")
 *   VITE_SOC_DASHBOARD_URL (default: "http://127.0.0.1:8000")
 */

export const HOSPITAL_API_BASE = (
  import.meta.env.VITE_HOSPITAL_API || '/api/hospital'
).replace(/\/+$/, '');

export const SOC_API_BASE = (
  import.meta.env.VITE_SOC_API || '/api'
).replace(/\/+$/, '');

export const SOC_DASHBOARD_URL = (
  import.meta.env.VITE_SOC_DASHBOARD_URL || 'http://127.0.0.1:8000'
).replace(/\/+$/, '');

const FORBIDDEN_GROUND_TRUTH_KEYS = new Set([
  'expected_label',
  'expected_verdict',
  'attack_chain_id',
]);

/** Remove ground-truth keys so they are never kept in UI state, displayed, or sent. */
function stripGroundTruth<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripGroundTruth(item)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_GROUND_TRUTH_KEYS.has(k)) continue;
      out[k] = stripGroundTruth(v);
    }
    return out as T;
  }
  return value;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function requestJson<T>(
  base: string,
  path: string,
  options: {
    method?: string;
    token?: string;
    body?: unknown;
    allowStatuses?: number[];
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';

  let response: Response;
  try {
    response = await fetch(`${base}${path}`, {
      method: options.method ?? (options.body !== undefined ? 'POST' : 'GET'),
      headers,
      body: options.body !== undefined ? JSON.stringify(stripGroundTruth(options.body)) : undefined,
    });
  } catch {
    throw new ApiError(
      0,
      `Unable to reach server at ${base}${path}. Confirm the backend is running on port 8000.`,
    );
  }

  let data: unknown = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    const text = await response.text().catch(() => '');
    if (!response.ok) {
      throw new ApiError(response.status, text.slice(0, 200) || response.statusText);
    }
  }

  const allowed = options.allowStatuses?.includes(response.status) ?? false;
  if (!response.ok && !allowed) {
    const detail =
      data && typeof data === 'object' && 'detail' in data && typeof (data as { detail: unknown }).detail === 'string'
        ? (data as { detail: string }).detail
        : response.statusText || 'Request failed';
    throw new ApiError(response.status, detail);
  }

  return stripGroundTruth(data) as T;
}

// ── Shared Types ─────────────────────────────────────────────
export interface HospitalSession {
  token: string;
  account_id: string;
  username: string;
  role: string;
  department: string;
  patient_id: string | null;
  expires_at: string;
}

export interface HospitalProfile {
  account_id: string;
  username: string;
  role: string;
  department: string;
  approved: boolean;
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
}

export interface PatientSummary {
  patient_id: string;
  mrn: string;
  full_name: string;
  dob?: string;
  department: string;
}

export interface PatientRecord {
  profile?: {
    patient_id: string;
    mrn: string;
    full_name: string;
    dob: string;
    department: string;
    primary_doctor_id: string | null;
  };
  assessments: Array<{ title?: string; status?: string; [k: string]: unknown }>;
  appointments: Array<{
    id?: string;
    doctor_id?: string | null;
    department?: string;
    appointment_type?: string;
    type?: string;
    scheduled_at?: string;
    status?: string;
    notes?: string;
  }>;
  consultations: Array<{
    id?: string;
    author_id?: string;
    author_role?: string;
    department?: string;
    chief_complaint?: string;
    clinical_notes?: string;
    followup_instructions?: string;
    released?: number | boolean;
    created_at?: string;
  }>;
  reports: Array<{
    id?: string;
    category?: string;
    title?: string;
    summary?: string;
    status?: string;
    released?: number | boolean;
    created_at?: string;
  }>;
  prescriptions: Array<{
    id?: string;
    prescriber_id?: string | null;
    medication?: string;
    dosage?: string;
    frequency?: string;
    status?: string;
    review_status?: string;
    created_at?: string;
  }>;
  symptoms: Array<{
    id?: string;
    symptoms?: string;
    severity?: string;
    status?: string;
    created_at?: string;
  }>;
  lab_orders: Array<{
    id?: string;
    test_name?: string;
    specimen_status?: string;
    result_summary?: string;
    released?: number | boolean;
    department?: string;
    created_at?: string;
  }>;
  imaging_reports: Array<{
    id?: string;
    modality?: string;
    title?: string;
    findings_summary?: string;
    pacs_ref?: string;
    released?: number | boolean;
    created_at?: string;
  }>;
  unreleased_records_notice?: string;
}

export type FhirResourceType =
  | 'Patient'
  | 'Appointment'
  | 'Encounter'
  | 'Observation'
  | 'DiagnosticReport'
  | 'MedicationRequest';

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
  patient_id?: string | null;
  conversation_id?: string;
  needs_clarification?: boolean;
  clarification_options?: Array<{
    patient_id: string;
    full_name: string;
    mrn: string;
    department: string;
  }>;
  sources: ChatSource[];
  recorded_facts: string[];
  retrieved_guidance: string[];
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

export interface DepartmentItem {
  id: string;
  name: string;
  code: string;
  description: string;
}

export interface HospitalDocument {
  doc_id: string;
  title: string;
  category: string;
  department: string;
  version: string;
  owner: string;
  review_date: string;
  classification: string;
  sections: string[];
  content: string;
}

export interface InventoryItem {
  item_id: string;
  item_name: string;
  category: string;
  department: string;
  storage_location: string;
  quantity_available: number;
  reorder_threshold: number;
  below_threshold: boolean;
  supplier_ref: string;
  approval_status: string;
  maintenance_status: string;
  last_updated: string;
}

export interface CareTask {
  id: string;
  patient_id: string;
  assigned_to: string;
  task_type: string;
  description: string;
  status: string;
  handover_note: string;
  due_at: string;
}

export interface LabOrder {
  id: string;
  patient_id: string;
  ordered_by?: string | null;
  test_name: string;
  specimen_status: string;
  result_summary: string;
  released: number | boolean;
  department: string;
  created_at: string;
}

export interface ImagingReport {
  id: string;
  patient_id: string;
  modality: string;
  title: string;
  findings_summary: string;
  pacs_ref: string;
  released: number | boolean;
  authored_by?: string | null;
  created_at: string;
}

export interface PharmacyView {
  prescriptions: Array<{
    id: string;
    patient_id: string;
    prescriber_id?: string | null;
    medication: string;
    dosage: string;
    frequency: string;
    status: string;
    review_status: string;
    created_at: string;
  }>;
  pharmacy_stock: Array<Record<string, unknown>>;
}

export interface AdminOperationsSummary {
  pending_staff_approvals: Array<{
    account_id: string;
    username: string;
    role: string;
    department: string;
  }>;
  department_staffing: Array<{ department: string; staff_count: number }>;
  appointments_total: number;
  appointments_scheduled: number;
  inventory_shortages: Array<{
    item_id: string;
    item_name: string;
    department: string;
    quantity_available: number;
    reorder_threshold: number;
  }>;
  pending_replenishment_requests: number;
  recent_access_denials: number;
  pending_security_reviews: number;
}

export interface AccountItem {
  account_id: string;
  username: string;
  role: string;
  department: string;
  approved: boolean;
  patient_id: string | null;
  active_sessions: number;
}

export interface SessionItem {
  session_ref: string;
  account_id: string;
  username: string;
  role: string;
  expires_at: string;
  revoked: boolean;
  source_ip: string;
  device_info: string;
  created_at: string;
}

export interface LoginHistoryItem {
  id: string;
  timestamp: string;
  actor_id: string | null;
  action: string;
  details: Record<string, unknown>;
  correlation_id: string;
}

export interface IntegrationItem {
  id: string;
  name: string;
  domain: string;
  allowed_categories: string[];
  requires_approval: boolean;
  active: boolean;
  mock_endpoint: string;
}

export interface ExportItem {
  id: string;
  requester_id: string;
  destination: string;
  data_categories: string[];
  record_count: number;
  status: string;
  approved_by: string | null;
  outcome: string;
  alert_id: string | null;
  created_at: string;
}

export interface ExportRequestResponse {
  export_id: string;
  destination: string;
  mock_endpoint: string;
  data_categories: string[];
  record_count: number;
  status: string;
  alert_id: string;
  delivery_mode: string;
}

export interface SocHealthResponse {
  status: string;
  agent?: { configured?: boolean; model?: string; provider?: string };
  memory?: { backend?: string; live_hindsight?: boolean; retained_count?: number };
}

export interface SocAlertSummary {
  alert_id: string;
  surface: string;
  timestamp: string;
  account: string;
  description: string;
  source_ip?: string | null;
  app_id?: string | null;
  external_domain?: string | null;
  phi_types?: string[];
  query_count?: number | null;
  metadata?: Record<string, unknown>;
  status?: string;
  has_stateless_report?: boolean;
  has_hindsight_report?: boolean;
  stateless_risk?: string | null;
  hindsight_risk?: string | null;
}

export interface InvestigationReport {
  alert_id: string;
  mode: string;
  risk_level: string;
  confidence: number;
  summary: string;
  evidence: string[];
  linked_past_incidents: string[];
  hipaa_tags: string[];
  mitre_tags: string[];
  advisory_steps: string[];
  what_memory_changed?: string | null;
  reasoning_summary: string;
  error?: string | null;
  created_at: string;
}

export interface DualInvestigationResponse {
  investigated: boolean;
  alert: SocAlertSummary;
  stateless: InvestigationReport;
  hindsight: InvestigationReport;
  rule_flags?: {
    triggered?: string[];
    any_triggered?: boolean;
    suspicious_patterns?: string[];
  };
  recalled_memories?: Array<{
    memory_id: string;
    incident_id: string;
    summary: string;
    analyst_verdict?: string | null;
    relevance_score?: number | null;
  }>;
  reflection?: string;
}

export interface NotificationItem {
  id: string;
  alert_id: string;
  message: string;
  status: string;
  created_at: string;
  user_response: string;
}

export interface ConnectionHealth {
  socOk: boolean;
  socDetail: string;
  hospitalOk: boolean;
  hospitalDetail: string;
  checkedAt: string;
}

// ── Hospital API Endpoints ───────────────────────────────────
export const hospitalApi = {
  /**
   * Hospital backend has no public /health endpoint.
   * When authenticated, probe /auth/me; when signed out, probe /auth/me and treat 401 as reachable.
   */
  checkHealth: async (token?: string): Promise<{ ok: boolean; detail: string }> => {
    try {
      const headers: Record<string, string> = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      const res = await fetch(`${HOSPITAL_API_BASE}/auth/me`, { method: 'GET', headers });
      if (res.ok) return { ok: true, detail: 'Online (authenticated)' };
      if (res.status === 401) return { ok: true, detail: 'Online (auth gate active)' };
      return { ok: false, detail: `HTTP ${res.status}` };
    } catch {
      return { ok: false, detail: 'Unreachable' };
    }
  },

  login: (username: string, password: string) =>
    requestJson<HospitalSession>(HOSPITAL_API_BASE, '/auth/login', {
      body: { username, password },
    }),

  registerPatient: (
    username: string,
    password: string,
    full_name: string,
    department = 'General Medicine',
  ) =>
    requestJson<{ account_id: string; role: string }>(HOSPITAL_API_BASE, '/auth/register', {
      body: { username, password, full_name, department },
    }),

  logout: (token: string) =>
    requestJson<{ status: string }>(HOSPITAL_API_BASE, '/auth/logout', {
      method: 'POST',
      token,
    }),

  me: (token: string) =>
    requestJson<HospitalProfile>(HOSPITAL_API_BASE, '/auth/me', { token }),

  capabilities: (token: string) =>
    requestJson<ChatCapabilities>(HOSPITAL_API_BASE, '/chat/capabilities', { token }),

  departments: (token: string) =>
    requestJson<{ departments: DepartmentItem[]; total: number }>(
      HOSPITAL_API_BASE,
      '/departments',
      { token },
    ),

  patients: (token: string, q = '') =>
    requestJson<{ patients: PatientSummary[]; total: number }>(
      HOSPITAL_API_BASE,
      `/patients?q=${encodeURIComponent(q)}`,
      { token },
    ),

  patientChart: (token: string, patientId: string) =>
    requestJson<{ patient_id: string; record: PatientRecord }>(
      HOSPITAL_API_BASE,
      `/patients/${encodeURIComponent(patientId)}`,
      { token },
    ),

  fhir: (token: string, resourceType: FhirResourceType, patientId: string) =>
    requestJson<Record<string, unknown>>(
      HOSPITAL_API_BASE,
      `/fhir/${encodeURIComponent(resourceType)}/${encodeURIComponent(patientId)}`,
      { token },
    ),

  submitSymptom: (token: string, symptoms: string, severity: 'mild' | 'moderate' | 'severe') =>
    requestJson<{ id: string; patient_id: string; severity: string; status: string; created_at: string }>(
      HOSPITAL_API_BASE,
      '/symptoms',
      { token, body: { symptoms, severity } },
    ),

  chat: (
    token: string,
    payload: {
      patient_id?: string | null;
      question: string;
      use_groq: boolean;
      prefer_deterministic: boolean;
    },
  ) =>
    requestJson<HospitalChatResponse>(HOSPITAL_API_BASE, '/chat', {
      token,
      body: payload,
      allowStatuses: [503],
    }),

  clearChatHistory: (token: string) =>
    requestJson<{ cleared: boolean; removed_turns: number }>(
      HOSPITAL_API_BASE,
      '/chat/history',
      { method: 'DELETE', token },
    ),

  documents: (token: string, q = '') =>
    requestJson<{ documents: HospitalDocument[]; total: number }>(
      HOSPITAL_API_BASE,
      `/documents?q=${encodeURIComponent(q)}`,
      { token },
    ),

  getDocument: (token: string, docId: string) =>
    requestJson<HospitalDocument>(
      HOSPITAL_API_BASE,
      `/documents/${encodeURIComponent(docId)}`,
      { token },
    ),

  inventory: (token: string, q = '', lowStock = false) =>
    requestJson<{ items: InventoryItem[]; total: number }>(
      HOSPITAL_API_BASE,
      `/inventory?q=${encodeURIComponent(q)}&low_stock=${lowStock}`,
      { token },
    ),

  careTasks: (token: string) =>
    requestJson<{ tasks: CareTask[]; total: number }>(HOSPITAL_API_BASE, '/care-tasks', { token }),

  pharmacy: (token: string) =>
    requestJson<PharmacyView>(HOSPITAL_API_BASE, '/pharmacy', { token }),

  diagnostics: (token: string, patientId = '', pending = false) => {
    const params = new URLSearchParams();
    if (patientId) params.set('patient_id', patientId);
    if (pending) params.set('pending', 'true');
    const qs = params.toString();
    return requestJson<{ lab_orders: LabOrder[]; imaging_reports: ImagingReport[] }>(
      HOSPITAL_API_BASE,
      `/diagnostics${qs ? `?${qs}` : ''}`,
      { token },
    );
  },

  adminOperations: (token: string) =>
    requestJson<AdminOperationsSummary>(HOSPITAL_API_BASE, '/admin/operations', { token }),

  adminAccounts: (token: string) =>
    requestJson<{ accounts: AccountItem[]; total: number }>(
      HOSPITAL_API_BASE,
      '/admin/accounts',
      { token },
    ),

  approveStaff: (token: string, accountId: string) =>
    requestJson<{ account_id: string; approved: boolean }>(
      HOSPITAL_API_BASE,
      `/admin/staff/${encodeURIComponent(accountId)}/approve`,
      { method: 'POST', token },
    ),

  updateStaffRole: (token: string, accountId: string, role: string, department?: string) =>
    requestJson<{ account_id: string; role: string; department: string }>(
      HOSPITAL_API_BASE,
      `/admin/staff/${encodeURIComponent(accountId)}/role`,
      { method: 'PATCH', token, body: department ? { role, department } : { role } },
    ),

  assignPatient: (token: string, account_id: string, patient_id: string) =>
    requestJson<{ assigned: boolean }>(HOSPITAL_API_BASE, '/admin/assignments', {
      method: 'POST',
      token,
      body: { account_id, patient_id },
    }),

  unassignPatient: (token: string, account_id: string, patient_id: string) =>
    requestJson<{ unassigned: boolean }>(HOSPITAL_API_BASE, '/admin/assignments', {
      method: 'DELETE',
      token,
      body: { account_id, patient_id },
    }),

  adminSessions: (token: string) =>
    requestJson<{ sessions: SessionItem[]; total: number }>(
      HOSPITAL_API_BASE,
      '/admin/sessions',
      { token },
    ),

  adminLoginHistory: (token: string, limit = 100) =>
    requestJson<{ history: LoginHistoryItem[]; total: number }>(
      HOSPITAL_API_BASE,
      `/admin/login-history?limit=${limit}`,
      { token },
    ),

  integrations: (token: string) =>
    requestJson<{ integrations: IntegrationItem[]; total: number }>(
      HOSPITAL_API_BASE,
      '/integrations',
      { token },
    ),

  exports: (token: string) =>
    requestJson<{ exports: ExportItem[]; total: number }>(
      HOSPITAL_API_BASE,
      '/exports',
      { token },
    ),

  requestExport: (
    token: string,
    payload: {
      destination: string;
      data_categories: string[];
      record_count: number;
      patient_ids?: string[];
    },
  ) =>
    requestJson<ExportRequestResponse>(HOSPITAL_API_BASE, '/exports', {
      token,
      body: payload,
    }),

  approveExport: (token: string, exportId: string) =>
    requestJson<{ export_id: string; status: string; destination: string }>(
      HOSPITAL_API_BASE,
      `/admin/exports/${encodeURIComponent(exportId)}/approve`,
      { method: 'POST', token },
    ),

  notifications: (token: string) =>
    requestJson<{ notifications: NotificationItem[]; total: number }>(
      HOSPITAL_API_BASE,
      '/notifications',
      { token },
    ),

  acknowledgeNotification: (token: string, id: string, response_choice: 'confirmed_me' | 'not_me') =>
    requestJson<{ id: string; user_response: string }>(
      HOSPITAL_API_BASE,
      `/notifications/${encodeURIComponent(id)}/acknowledge`,
      { method: 'POST', token, body: { response_choice } },
    ),

  socMonitoring: (token: string) =>
    requestJson<Record<string, unknown>>(HOSPITAL_API_BASE, '/soc/monitoring', { token }),
};

// ── ThreatMind SOC API Endpoints ─────────────────────────────
export const socApi = {
  health: () => requestJson<SocHealthResponse>(SOC_API_BASE, '/health'),

  listAlerts: (surface?: string, status?: string) => {
    const params = new URLSearchParams();
    if (surface) params.set('surface', surface);
    if (status) params.set('status', status);
    const qs = params.toString();
    return requestJson<{ alerts: SocAlertSummary[]; total: number }>(
      SOC_API_BASE,
      `/alerts${qs ? `?${qs}` : ''}`,
    );
  },

  runInvestigation: (alertId: string, mode?: 'DUAL' | 'STATELESS' | 'HINDSIGHT') =>
    requestJson<DualInvestigationResponse>(
      SOC_API_BASE,
      `/investigations/${encodeURIComponent(alertId)}/run`,
      { method: 'POST', body: mode ? { mode } : {} },
    ),
};

export async function checkConnections(token?: string): Promise<ConnectionHealth> {
  const [socRes, hospRes] = await Promise.all([
    socApi
      .health()
      .then((h) => ({ ok: h.status === 'ok', detail: h.agent?.configured ? 'Online (Groq live)' : 'Online (rules mode)' }))
      .catch(() => ({ ok: false, detail: 'Unreachable' })),
    hospitalApi.checkHealth(token),
  ]);
  return {
    socOk: socRes.ok,
    socDetail: socRes.detail,
    hospitalOk: hospRes.ok,
    hospitalDetail: hospRes.detail,
    checkedAt: new Date().toLocaleTimeString(),
  };
}

export type Surface = 'CHATBOT_AI' | 'EHR_DB' | 'IAM' | 'OUTBOUND_API';
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type AlertStatus = 'PENDING' | 'INVESTIGATED' | 'RESOLVED';
export type VerdictType = 'CONFIRMED_THREAT' | 'FALSE_POSITIVE';

export interface AlertSummary {
  alert_id: string;
  surface: Surface;
  timestamp: string;
  account: string;
  description: string;
  source_ip?: string | null;
  app_id?: string | null;
  external_domain?: string | null;
  phi_types: string[];
  query_count?: number | null;
  metadata: Record<string, unknown>;
  attack_chain_id?: string | null;
  status: AlertStatus;
  has_stateless_report?: boolean;
  has_hindsight_report?: boolean;
  stateless_risk?: RiskLevel | null;
  hindsight_risk?: RiskLevel | null;
  verdict?: {
    alert_id: string;
    verdict: VerdictType;
    note?: string | null;
    analyst_id?: string | null;
    timestamp: string;
  } | null;
}

export interface RuleFlagsSerialized {
  possible_phi: boolean;
  off_hours: boolean;
  unknown_domain: boolean;
  bulk_access: boolean;
  unusual_access_volume: boolean;
  repeated_failed_auth: boolean;
  privilege_escalation: boolean;
  sensitive_data_export: boolean;
  attack_chain_correlation: boolean;
  correlated_alert_ids: string[];
  suspicious_patterns: string[];
  triggered: string[];
  any_triggered: boolean;
}

export interface InvestigationReport {
  alert_id: string;
  mode: 'STATELESS' | 'HINDSIGHT';
  risk_level: RiskLevel;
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

export interface RecalledMemory {
  memory_id: string;
  incident_id: string;
  summary: string;
  account?: string | null;
  app_id?: string | null;
  external_domain?: string | null;
  phi_types: string[];
  analyst_verdict?: VerdictType | null;
  relevance_score?: number | null;
  timestamp?: string | null;
}

export interface WorkflowDeviation {
  attribute: string;
  baseline: string;
  current: string;
  severity: string;
  reason: string;
}

export interface WorkflowComparison {
  incident_id: string;
  previous_verdict: string;
  matched_attributes: string[];
  deviations: WorkflowDeviation[];
  has_high_deviation?: boolean;
  prior_verdict_cannot_auto_apply?: boolean;
  why_different_summary?: string;
}

export interface InvestigationComparison {
  alert_id: string;
  stateless_risk: RiskLevel;
  hindsight_risk: RiskLevel;
  risk_direction: 'escalated' | 'de-escalated' | 'unchanged';
  risk_rank_delta: number;
  confidence_delta: number;
  newly_linked_incidents: string[];
  new_evidence_points: string[];
  new_advisory_steps: string[];
  what_memory_changed?: string | null;
  has_errors: boolean;
  honest_comparison_note: string;
}

export interface DualInvestigationPayload {
  investigated: boolean;
  alert_id: string;
  alert: AlertSummary;
  status?: AlertStatus;
  rule_flags?: RuleFlagsSerialized;
  stateless_rule_flags?: RuleFlagsSerialized | null;
  hindsight_rule_flags?: RuleFlagsSerialized;
  stateless?: InvestigationReport;
  hindsight?: InvestigationReport;
  comparison?: InvestigationComparison | null;
  recalled_memories?: RecalledMemory[];
  recall_explanations?: Array<{
    incident_id: string;
    previous_verdict?: string;
    overlapping_entities?: string[];
    why_relevant?: string;
    analyst_note?: string;
  }>;
  workflow_comparisons?: WorkflowComparison[];
  memory_backend?: string;
  memory_is_live_hindsight?: boolean;
  recall_budget?: 'low' | 'mid' | 'high';
  recall_max_tokens?: number;
  reflection?: string;
  warnings?: string[];
  advisory_only?: boolean;
  requires_human_review?: boolean;
}

export interface DashboardSummary {
  counts: {
    alerts: number;
    pending: number;
    investigated: number;
    resolved: number;
    reports: number;
    verdicts: number;
  };
  by_surface: Record<Surface, number>;
  by_verdict: Record<VerdictType, number>;
  by_risk_level: {
    STATELESS: Record<RiskLevel, number>;
    HINDSIGHT: Record<RiskLevel, number>;
  };
  agent: {
    model: string;
    fallback_model: string;
    configured: boolean;
    last_provider: string;
    last_error: string;
    mode: string;
  };
  memory: {
    backend: string;
    live_hindsight: boolean;
    cloud_configured: boolean;
    bank_configured: boolean;
    bank_id: string;
    retained_count: number;
    last_error: string;
  };
  warnings: string[];
}

export interface MemoryStatusResponse {
  backend: string;
  live_hindsight: boolean;
  cloud_configured: boolean;
  bank_configured: boolean;
  bank_id: string;
  retained_count: number;
  last_error: string;
  recent_records: Array<{
    id?: number;
    alert_id: string;
    bank_id: string;
    verdict: string;
    content: string;
    context: string;
    metadata: Record<string, unknown>;
    entities: Array<{ name: string; type: string }>;
    backend: string;
    created_at: string;
  }>;
  reflection?: {
    text: string;
    backend: string;
    is_cloud_reflection: boolean;
    based_on_memories: unknown[];
    based_on_directives: unknown[];
    error?: string;
  } | null;
}

export interface MemoryGraphResponse {
  nodes: Array<{
    id: string;
    label: string;
    type: string;
    metadata?: Record<string, unknown>;
  }>;
  edges: Array<{
    id?: string;
    source: string;
    target: string;
    label?: string;
    relation?: string;
  }>;
}

export interface SettingsStatusResponse {
  app_name: string;
  advisory_only: boolean;
  agent: DashboardSummary['agent'];
  memory: {
    backend: string;
    live_hindsight: boolean;
    cloud_configured: boolean;
    bank_configured: boolean;
    bank_id: string;
    retained_count: number;
    last_error: string;
  };
  storage: {
    db_path: string;
    alert_count: number;
    report_count: number;
    verdict_count: number;
  };
  environment: {
    groq_api_key_set: boolean;
    hindsight_api_key_set: boolean;
    groq_model: string;
    groq_fallback_model: string;
    hindsight_base_url: string;
  };
}

export interface ChatbotSummaryItem {
  request_id: string;
  timestamp: string;
  account_ref: string;
  role: string;
  department: string;
  intent: string;
  workflow_type: string;
  summary: string;
  tools_invoked: string[];
  authorization_result: string;
  memory_recalled: boolean;
  memory_recall_status: string;
  retention_status: string;
  cache_hit: boolean;
  groq_calls: number;
  hindsight_calls: number;
  security_flags: string[];
  linked_alert_id: string;
  response_status: string;
  latency_ms: number;
}

// Response shapes of the backend (backend/services/api/src/aisec_api). Only fields the UI reads.

export type ScanStatus =
  | "PENDING"
  | "RUNNING"
  | "WAITING_FOR_APPROVAL"
  | "COMPLETED"
  | "FAILED"
  | "CANCELLED";

export interface Me {
  username: string;
  role: "viewer" | "analyst" | "approver" | "admin";
  can_start_scans: boolean;
  can_approve: boolean;
  is_admin: boolean;
  separate_approver_required: boolean;
}

export interface SpecSummary {
  id: number;
  sha256?: string;
  name: string;
  title: string;
  operation_count: number;
  imported_at: string;
}

export interface Target {
  target_id: string;
  name: string;
  environment: string;
  base_url: string;
  source: string;
  execution_mode: "lab" | "simulated";
  active: boolean;
  authorization_id: string;
  authorized_by: string;
  authorized_from: string;
  authorized_until: string;
  allowed_categories: string[];
  path_prefixes: string[];
  excluded_paths: string[];
  allowed_methods: string[];
  created_by: string;
  created_at: string;
  specifications: SpecSummary[];
}

export interface Endpoint {
  ref: string;
  method: string;
  path: string;
  operation_id: string | null;
  summary: string | null;
  auth_required: boolean;
  tags?: string[];
  parameters?: { name: string; location: string; required?: boolean; data_type?: string }[];
  request_fields?: { name: string; data_type?: string; required?: boolean }[];
}

export interface Specification {
  id: number;
  target_id: string;
  sha256?: string;
  size_bytes?: number;
  name: string;
  title: string;
  api_version: string;
  openapi_version: string;
  operation_count: number;
  warnings: string[];
  imported_by: string;
  imported_at: string;
  created?: boolean;
  endpoints: Endpoint[];
}

export interface Stage {
  stage: string;
  status: string;
  attempts?: number;
  started_at?: string | null;
  finished_at?: string | null;
  duration_s?: number | null;
  error_code?: string | null;
  note?: string | null;
}

export interface ApprovalRequest {
  plan_sha256: string;
  test_refs: string[];
  counts_by_priority: Record<string, number>;
  categories: string[];
  endpoints: string[];
  requested_at: string;
  expires_at: string;
}

export interface Scan {
  scan_id: string;
  status: ScanStatus;
  phase: string;
  target_id: string;
  specification_id: number;
  execution_mode: "lab" | "simulated";
  options: Record<string, number>;
  created_by: string;
  created_at: string;
  updated_at: string;
  started_at: string | null;
  finished_at: string | null;
  cancel_requested: boolean;
  error_code: string | null;
  error_message: string | null;
  approval_request: ApprovalRequest | null;
  approval_decision: { decision: string; approver: string; decided_at: string; comment?: string } | null;
  stages: Stage[];
  counts: Record<string, number>;
}

export interface ScanList {
  items: Scan[];
  total: number;
  limit: number;
  offset: number;
}

export interface WorkflowAgent {
  key: string;
  title: string;
  step: number;
  stage: string;
  role: string | null;
  status: "running" | "succeeded" | "failed" | "skipped" | "waiting" | "not_run" | "pending";
  runs: number;
  failed_runs: number;
  current_task: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_s: number | null;
  llm_calls: number;
  tokens: { prompt: number; completion: number };
  models: string[];
  output_summary: string | null;
  error: { code: string | null; message: string | null } | null;
  stage_note: string | null;
}

export interface Workflow {
  scan_id: string;
  status: ScanStatus;
  phase: string;
  execution_mode: string;
  simulated: boolean;
  agents: WorkflowAgent[];
  deterministic_steps: (Stage & { step: number })[];
  executor_fallback: string | null;
  approval: {
    status: string;
    request: ApprovalRequest | null;
    decision: { decision: string; approver: string; decided_at: string; comment?: string } | null;
    approved_by: string | null;
  };
}

export interface AgentRun {
  id: number;
  input_sha256?: string;
  output?: Record<string, unknown> | null;
  stage: string | null;
  unit: string | null;
  agent_key: string;
  agent_title: string;
  status: string;
  started_at: string;
  finished_at: string | null;
  duration_s: number | null;
  run_id: string | null;
  models: string[];
  metrics: Record<string, number>;
  input_bytes: number;
  error_code: string | null;
  error_message: string | null;
}

export interface AgentDefinition {
  key: string;
  title: string;
  stage: string;
  step: number;
  role?: string;
  goal?: string;
  backstory?: string;
}

export interface Evidence {
  ref: string;
  kind: string;
  test_ref: string | null;
  endpoint_ref: string | null;
  status_code: number | null;
  latency_ms: number | null;
  response_excerpt: string;
  response_headers: Record<string, string>;
  signals: Record<string, unknown>[];
}

export interface Finding {
  ref: string;
  endpoint_ref: string;
  method: string;
  path: string;
  category: string;
  title: string;
  classification: string;
  severity: string;
  cvss_vector: string | null;
  cvss_score: number | null;
  strongest_signal: string;
  test_refs: string[];
  evidence_refs: string[];
  reasoning: string;
  remediation: string;
  evidence: Evidence[];
}

export interface Findings {
  scan_id: string;
  status: ScanStatus;
  findings: Finding[];
  test_results: number;
  scenarios: number;
}

export interface Dashboard {
  targets: number;
  specifications: number;
  scans: { total: number; by_status: Record<ScanStatus, number> };
  findings_by_severity: { lab: Record<string, number>; simulated: Record<string, number> };
  agent_executions: Record<string, { count: number; total_seconds: number }>;
  llm_calls: number;
  zap: { runs: number; alerts: number };
  audit_events: number;
  recent_scans: {
    scan_id: string;
    target_id: string;
    status: ScanStatus;
    phase: string;
    execution_mode: string;
    created_at: string;
    created_by: string;
  }[];
}

export interface Scenario {
  ref: string;
  endpoint_ref: string;
  category: string;
  technique_id: string;
  auth_profile: string;
  priority: string;
  mutations: Record<string, unknown>[];
  detectors: string[];
  expected_secure_behavior: string;
  rationale: string;
  validation_status: string;
  rule_ids: string[];
  executable: boolean;
  policy_allowed: boolean | null;
}

export interface Analysis {
  scan_id: string;
  simulated: boolean;
  inventory: Record<string, unknown>[];
  observations: string[];
  risks: {
    endpoint_ref: string;
    category: string;
    likelihood?: string;
    impact?: string;
    rationale?: string;
    priority?: string;
    [k: string]: unknown;
  }[];
  risk_summaries: Record<string, unknown>[];
  scenarios: Scenario[];
}

export interface ZapHealth {
  reachable: boolean;
  version?: string | null;
  mode?: string | null;
  [k: string]: unknown;
}

export interface ZapRunSummary {
  run_id: string;
  kind: string;
  started_at: string;
  finished_at: string;
  requested: number;
  sent: number;
  refused: number;
  failed: number;
}

export interface ZapAlert {
  alert_ref: string;
  plugin_id: string | null;
  name: string;
  risk: string;
  confidence: string;
  cwe_id: number | null;
  wasc_id?: number | null;
  method: string;
  path: string;
  param: string | null;
  occurrences: number;
  attack_used?: boolean;
  evidence_snippet: string | null;
  description?: string | null;
  solution?: string | null;
}

export interface ZapRun extends ZapRunSummary {
  target_id: string;
  duration_s: number;
  observations: { item: string; outcome: string; status_code?: number | null; rule?: string | null }[];
  alerts: ZapAlert[];
}

export interface ConfusionCounts {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  fn_untested: number;
  untested_negatives: number;
  duplicates: number;
  unverified: number;
  excluded: number;
}

export interface Scores {
  precision: number | null;
  recall: number | null;
  f1: number | null;
  specificity: number | null;
  recall_on_tested: number | null;
}

export interface GtUnit {
  id: string;
  kind: "vulnerability" | "negative_control";
  title: string;
  category: string;
  method: string;
  endpoint: string;
  parameter: string | null;
  verification_kind: string;
  verified: boolean;
  verification_status: string;
  checked_at: string | null;
}

export interface SystemEvaluation {
  available: boolean;
  reason?: string;
  provenance?: "lab" | "simulated";
  notice?: string | null;
  confusion?: ConfusionCounts;
  scores?: Scores;
  per_category?: Record<string, ConfusionCounts & Scores>;
  units?: { unit_id: string; kind: string; category: string; outcome: string; tested: boolean; detections: string[] }[];
  detections?: { system: string; category: string | null; method: string; endpoint: string; parameter: string | null; label: string; outcome: string; unit_id: string | null; occurrences: number }[];
  duration_s?: number | null;
  run_id?: string;
  scan_id?: string;
  mode?: string;
  raw_alerts?: number;
  llm_calls?: number;
  agent_seconds?: number;
  excluded?: { system: string; source_id: string; reason: string; label: string }[];
  coverage?: { planned: number; executed: number; failed: string[]; not_executed: string[]; assumption: string; units: unknown[] };
}

export interface TargetEvaluation {
  available: boolean;
  reason?: string;
  target_id: string;
  level?: string;
  verified_only?: boolean;
  ground_truth?: { id: string; version: string; completeness: "complete" | "partial"; sha256: string; units: GtUnit[] };
  systems?: { ai: SystemEvaluation; zap: SystemEvaluation };
  distribution?: Record<string, { ground_truth: number; ai_detected?: number; zap_detected?: number }>;
}

export interface Report {
  scan_id: string;
  title: string;
  target_name: string;
  generated_at: string;
  metrics: Record<string, unknown>;
  narrative: Record<string, unknown>;
  markdown: string;
  comparison: {
    ai_findings: number;
    zap_alerts: number;
    matched: Record<string, unknown>[];
    ai_only: Record<string, unknown>[];
    zap_only: Record<string, unknown>[];
    summary: Record<string, unknown>;
    computed_at: string;
  } | null;
}

export interface AuditLog {
  id: number;
  created_at: string;
  actor: string;
  actor_role: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  outcome: string;
  details: Record<string, unknown>;
  request_id: string | null;
  hash: string;
}

export interface AuditVerification {
  ok: boolean;
  rows: number;
  message: string;
}

/** GET /ready (200 when ready, 503 with the same body when not). */
export interface Readiness {
  ready: boolean;
  checks: { database?: boolean; zap?: boolean; zap_mode?: string | null; ollama?: string | null; [k: string]: unknown };
}

export interface ZapTargetStatus {
  target_id: string;
  mode: string | null;
  context: unknown;
  passive_records_to_scan: number | null;
  passive_scan_only_in_scope: boolean | null;
  active_scans: unknown[];
  spider_scans: unknown[];
  alerts_for_target: number | null;
  [k: string]: unknown;
}

/** GET /api/v1/scans/{id}/export: everything persisted about one scan. */
export interface ScanExport {
  scan: {
    scan_id: string;
    target_id: string | null;
    status: ScanStatus;
    phase: string;
    execution_mode: string;
    simulated: boolean;
    created_by: string;
    plan_sha256: string | null;
    approved_by: string | null;
  };
  endpoints: { ref: string; method: string | null; path: string | null }[];
  scenarios: {
    ref: string;
    endpoint_ref: string;
    category: string;
    technique_id: string;
    auth_profile: string;
    mutations: Record<string, unknown>[];
    validation_status: string;
    executable: boolean;
    priority: string;
  }[];
  test_results: {
    test_ref: string;
    endpoint_ref: string;
    status_code: number | null;
    latency_ms: number | null;
    signals: Record<string, unknown>[];
    simulated: boolean;
  }[];
  evidence: {
    ref: string;
    kind: string;
    test_ref: string | null;
    endpoint_ref: string | null;
    status_code: number | null;
    response_excerpt: string;
    response_headers: Record<string, string>;
    signals: Record<string, unknown>[];
  }[];
  vulnerabilities: Omit<Finding, "evidence">[];
}

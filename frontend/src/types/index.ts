export type Severity = "info" | "success" | "warning" | "danger";

export interface AuditLog {
  id: string;
  level: "INFO" | "WARN" | "ERROR";
  message: string;
  timestamp: string;
}

export interface Vulnerability {
  id: string;
  title: string;
  severity: Exclude<Severity, "info">;
  description: string;
  recommendation: string;
}

export interface AuditGateResult {
  status: "passed" | "failed" | "needs_review";
  risk_level: "low" | "medium" | "high" | "critical" | "unknown";
  summary: string;
  blocking_findings: Array<{ title: string; severity: string; rationale: string }>;
}

export interface ImportGateResult {
  passed: boolean;
  unsupported_imports: string[];
  message: string;
}

export interface SandboxDetails {
  ragContextCount: number | null;
  sandboxSuccess: boolean | null;
  sandboxErrorType: string | null;
  testSummary: string | null;
  repairSummary?: {
    attempts?: number;
    repair_attempts?: number;
    last_failure_kind?: string;
    attempts_detail?: Array<{
      attempt?: number;
      success?: boolean;
      error_type?: string | null;
      test_summary?: string | null;
      failure_kind?: string;
    }>;
  };
  pocRepairFallback?: {
    status?: string;
    title?: string;
    summary?: string;
    last_failure_kind?: string;
    attempts?: number;
    repair_attempts?: number;
    recommendations?: string[];
    attempts_detail?: Array<{
      attempt?: number;
      success?: boolean;
      error_type?: string | null;
      test_summary?: string | null;
      failure_kind?: string;
    }>;
  };
  importGateResult?: ImportGateResult;
}

export interface DifferentialEvidence {
  confirmed: boolean;
  confidence: "high" | "medium" | "low" | string;
  reason: string;
  target_action?: string;
  expected_delta?: string;
  pre?: Record<string, string>;
  post?: Record<string, string>;
  deltas?: Record<string, string>;
  assertion_count?: number;
  structured_log_count?: number;
}

export interface VerificationPlan {
  target_action?: string;
  pre_state_queries?: string[];
  post_state_queries?: string[];
  expected_delta?: string;
  status?: string;
}

export interface DebateFinding {
  title?: string;
  severity?: string;
  risk?: string;
  rationale?: string;
  reason?: string;
  evidence?: string;
  exploit_path?: string;
  confidence?: number;
  recommended_fix?: string;
  recommendation?: string;
  assessment?: string;
  claim_title?: string;
}

export interface DebateSummary {
  attacker?: {
    claims?: DebateFinding[];
    overall_attacker_view?: string;
  };
  defender?: {
    responses?: DebateFinding[];
    overall_defender_view?: string;
  };
  judge?: {
    verdict?: string;
    confidence?: number;
    final_summary?: string;
    confirmed_findings?: DebateFinding[];
    disputed_findings?: DebateFinding[];
    required_action?: string;
  };
}

export interface DebateMessageDto {
  id: number;
  seq: number;
  role: "system" | "attacker" | "defender" | "judge" | string;
  content: string;
  payload_json: Record<string, unknown>;
  created_at: string;
}

export interface DebateRoomDto {
  id: number;
  audit_job: number;
  status: string;
  summary: DebateSummary | Record<string, unknown>;
  error_message: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  messages: DebateMessageDto[];
}

export interface AuditProcessStep {
  key: string;
  label: string;
  status: "completed" | "running" | "warning" | "failed" | "skipped";
  summary: string;
  timestamp?: string;
  detail?: Record<string, unknown>;
}

export interface AuditReport {
  jobId?: number;
  jobStatus?: string;
  errorDetail?: string;
  passRate: number;
  dangerCount: number;
  warningCount: number;
  contractHash: string;
  generatedAt: string;
  markdownReport: string;
  pocCode: string;
  vulnerabilities: Vulnerability[];
  gate?: AuditGateResult;
  sandbox?: SandboxDetails;
  verificationPlan?: VerificationPlan;
  differentialEvidence?: DifferentialEvidence;
  debateStatus?: string;
  debateRoomId?: number;
  debateSummary?: DebateSummary;
  processTimeline?: AuditProcessStep[];
}

export interface AuditJobDto {
  id: number;
  status: string;
  mode: string;
  contract_id?: string;
  contract_summary?: string;
  source_type?: string;
  source_id?: number | null;
  gate_context?: string;
  input_contract?: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  gate_status?: string;
  gate_summary?: Record<string, unknown> | null;
}

export interface AuditEventDto {
  seq: number;
  level: string;
  source: string;
  message: string;
  payload_json: Record<string, unknown>;
  ts: string;
}

export interface AuditListResponse {
  count: number;
  results: AuditJobDto[];
}

export interface AuditStatsResponse {
  total: number;
  by_status: Record<string, number>;
  last_7_days: number;
}

/** Audit pipeline stages derived from events */
export type AuditStage =
  | "idle"
  | "queued"
  | "analyzing"
  | "sandbox"
  | "debate"
  | "reporting"
  | "done";

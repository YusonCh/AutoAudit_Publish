import { http } from "@/services/http";

export interface FixJobDto {
  id: number;
  creator: number | null;
  audit_job: number | null;
  contract_id?: string;
  contract_summary?: string;
  status: string;
  original_contract: string;
  vuln_report: Record<string, unknown> | null;
  fix_plan: string;
  fixed_contract: string;
  fix_patch: string;
  re_audit_result: Record<string, unknown> | null;
  final_report: Record<string, unknown> | null;
  error_message: string;
  post_audit_job: number | null;
  audit_gate_status: string;
  audit_gate_summary: Record<string, unknown> | null;
  project_id: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  pattern_id?: string;
  issue_class?: string;
  repairable?: boolean;
  refusal_reason?: string;
  suggestions_json?: Array<Record<string, unknown>>;
  output_mode?: string;
}

export interface FixEventDto {
  id: number;
  seq: number;
  level: string;
  source: string;
  message: string;
  payload_json: Record<string, unknown>;
  ts: string;
}

export interface FixListResponse {
  count: number;
  results: FixJobDto[];
}

export interface FixCreatePayload {
  audit_job_id?: number | null;
  original_contract?: string;
  vuln_report?: Record<string, unknown>;
  output_mode?: 'advice' | 'patch';
}

export async function createFixJob(payload: FixCreatePayload): Promise<{ job_id: number }> {
  const { data } = await http.post<{ job_id: number }>("/fix/", payload);
  return data;
}

export async function listFixJobs(params?: { limit?: number; offset?: number }): Promise<FixListResponse> {
  const { data } = await http.get<FixListResponse>("/fix/", { params });
  return data;
}

export async function getFixJob(jobId: number): Promise<FixJobDto> {
  const { data } = await http.get<FixJobDto>(`/fix/${jobId}/`);
  return data;
}

export async function getFixEvents(jobId: number): Promise<FixEventDto[]> {
  const { data } = await http.get<FixEventDto[]>(`/fix/${jobId}/events/`);
  return data;
}

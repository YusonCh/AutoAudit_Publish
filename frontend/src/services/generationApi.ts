import { http } from "@/services/http";

export interface GenerationJobDto {
  id: number;
  creator: number | null;
  contract_id?: string;
  contract_summary?: string;
  status: string;
  input_description: string;
  generated_contract: string;
  generated_test: string;
  generated_deploy: string;
  sandbox_result: Record<string, unknown> | null;
  final_package: Record<string, unknown> | null;
  error_message: string;
  post_audit_job?: number | null;
  audit_gate_status?: string;
  audit_gate_summary?: Record<string, unknown> | null;
  project_id: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  pattern_id?: string;
  pattern_confidence?: number;
  support_status?: string;
  refusal_reason?: string;
  draft_status?: string;
  output_mode?: string;
}

export interface GenerationEventDto {
  id: number;
  seq: number;
  level: string;
  source: string;
  message: string;
  payload_json: Record<string, unknown>;
  ts: string;
}

export interface GenerationListResponse {
  count: number;
  results: GenerationJobDto[];
}

export async function createGenerationJob(input_description: string, patternId?: string, mode: "draft" | "patterned" = "draft"): Promise<{ job_id: number }> {
  const body: Record<string, unknown> = { input_description, mode };
  if (patternId) {
    body.pattern_id = patternId;
    body.mode = "patterned";
  }
  const { data } = await http.post<{ job_id: number }>("/generation/", body);
  return data;
}

export async function listGenerationJobs(params?: { limit?: number; offset?: number }): Promise<GenerationListResponse> {
  const { data } = await http.get<GenerationListResponse>("/generation/", { params });
  return data;
}

export async function getGenerationJob(jobId: number): Promise<GenerationJobDto> {
  const { data } = await http.get<GenerationJobDto>(`/generation/${jobId}/`);
  return data;
}

export async function getGenerationEvents(jobId: number): Promise<GenerationEventDto[]> {
  const { data } = await http.get<GenerationEventDto[]>(`/generation/${jobId}/events/`);
  return data;
}

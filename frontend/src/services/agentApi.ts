import { http } from "@/services/http";

export type AgentWorkflow =
  | "audit_workflow"
  | "generation_workflow"
  | "fix_workflow"
  | "chat_workflow"
  | "sandbox_workflow"
  | "";

export type AgentJobType = "audit" | "generation" | "fix" | "";

export interface AgentDispatchPayload {
  instruction: string;
  contract_source?: string;
  requirements_text?: string;
  vuln_report?: Record<string, unknown> | null;
  audit_job_id?: number | null;
  preferred_mode?: "quick" | "deep";
  allow_auto_correction?: boolean;
}

export interface AgentRunStepDto {
  id: number;
  seq: number;
  status: string;
  phase: string;
  node: string;
  message: string;
  payload_json: Record<string, unknown>;
  created_at: string;
}

export interface AgentRunDto {
  id: number;
  dispatch_id: number | null;
  instruction: string;
  input_summary: string;
  status: string;
  current_phase: string;
  current_node: string;
  progress: number;
  selected_workflow: AgentWorkflow;
  validated_workflow: AgentWorkflow;
  audit_job_id: number | null;
  generation_job_id: number | null;
  fix_job_id: number | null;
  error_type: string;
  error_message: string;
  state_snapshot: Record<string, unknown>;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  updated_at: string;
  steps: AgentRunStepDto[];
}

export interface AgentDispatchResponse {
  dispatch_id: number;
  run_id: number | null;
  status: string;
  workflow: AgentWorkflow;
  job_type: AgentJobType;
  job_id: number | null;
  message: string;
  next_action: string;
  suggested_workflow: AgentWorkflow;
  route: {
    llm_selected_workflow: AgentWorkflow;
    llm_intent: string;
    llm_confidence: number | null;
    llm_reason: string;
    router_used_fallback: boolean;
    validated_workflow: AgentWorkflow;
    correction_applied: boolean;
    correction_reason: string;
    error_type: string;
  };
  run: AgentRunDto;
}

export async function dispatchAgent(payload: AgentDispatchPayload): Promise<AgentDispatchResponse> {
  const { data } = await http.post<AgentDispatchResponse>("/agent/dispatch/", payload);
  return data;
}

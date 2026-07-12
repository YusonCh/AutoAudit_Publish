/**
 * Aligned with backend `config/urls.py` and `apps/audits/urls.py`:
 * baseURL = `{VITE_API_BASE_URL}/api`, so paths here start with `/audits/...`.
 *
 * - POST `/audits/` body: `{ input_contract, mode?: "quick" | "deep" }` (default deep) -> 201 `{ job_id }`
 * - GET `/audits/` query: `limit`, `offset` -> `{ count, results }` (snake_case fields)
 * - GET `/audits/stats/` -> `{ total, by_status, last_7_days }`
 * - GET `/audits/:id/`, `/audits/:id/events/`: guest access depends on the `X-Guest-Id` header (see `http.ts`)
 */
import { http } from "@/services/http";
import type { AuditEventDto, AuditJobDto, AuditListResponse, AuditReport, AuditStatsResponse } from "@/types";
import { buildReportFromJobAndEvents } from "@/utils/auditReport";

export async function createAuditJob(input_contract: string, mode: string): Promise<{ job_id: number }> {
  const { data } = await http.post<{ job_id: number }>("/audits/", { input_contract, mode });
  return data;
}

export async function getAuditJob(jobId: number): Promise<AuditJobDto> {
  const { data } = await http.get<AuditJobDto>(`/audits/${jobId}/`);
  return data;
}

export async function getAuditEvents(jobId: number): Promise<AuditEventDto[]> {
  const { data } = await http.get<AuditEventDto[]>(`/audits/${jobId}/events/`);
  return data;
}

export async function listAuditJobs(params?: { limit?: number; offset?: number; include_embedded?: 0 | 1 }): Promise<AuditListResponse> {
  const { data } = await http.get<AuditListResponse>("/audits/", { params });
  return data;
}

export async function getAuditStats(): Promise<AuditStatsResponse> {
  const { data } = await http.get<AuditStatsResponse>("/audits/stats/");
  return data;
}

export async function deleteAuditJob(jobId: number): Promise<void> {
  await http.delete(`/audits/${jobId}/`);
}

export interface ManualReviewRequestPayload {
  review_type?: "supervisor_block" | "gate_needs_review" | "guardrail_block" | "manual_pause";
  title?: string;
  reason?: string;
  context?: Record<string, unknown>;
}

export interface ManualReviewResponse {
  review_id: number;
  run_id: number;
  status: string;
  reused: boolean;
}

export async function requestAuditManualReview(
  jobId: number,
  payload: ManualReviewRequestPayload
): Promise<ManualReviewResponse> {
  const { data } = await http.post<ManualReviewResponse>(`/audits/${jobId}/manual-review/`, payload);
  return data;
}

export async function fetchJobReport(jobId: number): Promise<AuditReport> {
  const job = await getAuditJob(jobId);
  const events = await getAuditEvents(jobId);
  return buildReportFromJobAndEvents(job, events);
}

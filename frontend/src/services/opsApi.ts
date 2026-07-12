import { http } from "@/services/http";

export interface OpsMetricsDto {
  audits: { total: number; by_status: Record<string, number>; last_7_days: number };
  generation: { total: number; by_status: Record<string, number>; last_7_days: number };
  fix: { total: number; by_status: Record<string, number>; last_7_days: number };
  celery_eager: boolean;
  server_time: string;
}

export interface OpsLLMUsageDto {
  total_records: number;
  by_app: Array<{ app: string; tokens_in: number | null; tokens_out: number | null }>;
  by_model: Array<{ model: string; records: number; tokens_in: number | null; tokens_out: number | null }>;
  last_24h: { tokens_in: number; tokens_out: number };
  error?: string;
}

export interface OpsJobStatsDto {
  celery_eager: boolean;
  broker_url: string;
  db: "connected" | "disconnected";
}

export async function getOpsMetrics(): Promise<OpsMetricsDto> {
  const { data } = await http.get<OpsMetricsDto>("/ops/metrics/");
  return data;
}

export async function getOpsLLMUsage(): Promise<OpsLLMUsageDto> {
  const { data } = await http.get<OpsLLMUsageDto>("/ops/llm-usage/");
  return data;
}

export async function getOpsJobStats(): Promise<OpsJobStatsDto> {
  const { data } = await http.get<OpsJobStatsDto>("/ops/job-stats/");
  return data;
}

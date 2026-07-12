import { http } from "@/services/http";

export interface LLMConfigDto {
  provider: "deepseek" | "kimi" | "glm" | "qwen" | "openai" | "compatible";
  base_url: string;
  model_name: string;
  key_prefix: string;
  has_key: boolean;
  is_active: boolean;
  updated_at: string;
}

export interface SupportedLLMModelDto {
  id: string;
  label: string;
  provider: LLMConfigDto["provider"];
  base_url: string;
  description: string;
  default: boolean;
}

export interface LLMConfigResponse {
  config: LLMConfigDto;
  supported_models: SupportedLLMModelDto[];
  default_quota: {
    daily_limit: number;
    used_today: number;
    remaining_today: number;
  };
}

export interface LLMConfigUpdatePayload {
  provider?: LLMConfigDto["provider"];
  base_url?: string;
  model_name?: string;
  api_key?: string;
  clear_key?: boolean;
}

export interface UsageRecordDto {
  id: number;
  app: "audit" | "generation" | "fix" | "chat";
  model: string;
  tokens_in: number;
  tokens_out: number;
  created_at: string;
}

export async function getLLMConfig(): Promise<LLMConfigResponse> {
  const { data } = await http.get<LLMConfigResponse>("/iam/llm-config/");
  return data;
}

export async function updateLLMConfig(payload: LLMConfigUpdatePayload): Promise<LLMConfigDto> {
  const { data } = await http.patch<LLMConfigDto>("/iam/llm-config/", payload);
  return data;
}

export async function clearLLMConfig(): Promise<LLMConfigDto> {
  const { data } = await http.delete<LLMConfigDto>("/iam/llm-config/");
  return data;
}

export async function getUsageRecords(): Promise<UsageRecordDto[]> {
  const { data } = await http.get<UsageRecordDto[]>("/iam/usage/");
  return data;
}

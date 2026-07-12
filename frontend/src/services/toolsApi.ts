import { http } from "@/services/http";

export interface ToolDefinitionDto {
  id: number;
  name: string;
  display_name: string;
  description: string;
  schema_json: Record<string, unknown>;
  handler_path: string;
  category: string;
  is_active: boolean;
  created_at: string;
}

export async function listTools(category?: string): Promise<ToolDefinitionDto[]> {
  const { data } = await http.get<ToolDefinitionDto[]>("/tools/", { params: category ? { category } : undefined });
  return data;
}

export async function getTool(name: string): Promise<ToolDefinitionDto> {
  const { data } = await http.get<ToolDefinitionDto>(`/tools/${name}/`);
  return data;
}

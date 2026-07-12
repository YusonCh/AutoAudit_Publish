import { http } from "@/services/http";
import type { AgentDispatchPayload, AgentDispatchResponse } from "@/services/agentApi";

export type ChatContextType = "none" | "audit" | "generation" | "fix";
export type ChatRole = "user" | "assistant" | "system";

export interface ChatSessionDto {
  id: number;
  title: string;
  context_type: ChatContextType;
  context_id: number | null;
  created_at: string;
  updated_at: string;
  message_count: number;
  last_message: string | null;
}

export interface ChatMessageDto {
  id: number;
  role: ChatRole;
  content: string;
  metadata_json: Record<string, unknown>;
  tokens: number | null;
  created_at: string;
}

export interface ChatSendResponse {
  user_message: ChatMessageDto;
  assistant_message: ChatMessageDto;
}

export async function createChatSession(payload?: {
  title?: string;
  context_type?: ChatContextType;
  context_id?: number | null;
}): Promise<ChatSessionDto> {
  const { data } = await http.post<ChatSessionDto>("/chat/sessions/", payload ?? {});
  return data;
}

export async function listChatSessions(): Promise<ChatSessionDto[]> {
  const { data } = await http.get<ChatSessionDto[]>("/chat/sessions/list/");
  return data;
}

export async function getChatMessages(sessionId: number): Promise<ChatMessageDto[]> {
  const { data } = await http.get<ChatMessageDto[]>(`/chat/sessions/${sessionId}/messages/`);
  return data;
}

export async function sendChatMessage(sessionId: number, content: string): Promise<ChatSendResponse> {
  const { data } = await http.post<ChatSendResponse>(`/chat/sessions/${sessionId}/send/`, { content });
  return data;
}

export interface ChatActionPayload extends AgentDispatchPayload {
  action: "audit" | "fix" | "generation";
}

export interface ChatActionResponse {
  user_message: ChatMessageDto;
  assistant_message: ChatMessageDto;
  dispatch: AgentDispatchResponse;
}

export async function runChatAction(sessionId: number, payload: ChatActionPayload): Promise<ChatActionResponse> {
  const { data } = await http.post<ChatActionResponse>(`/chat/sessions/${sessionId}/actions/`, payload);
  return data;
}

export async function updateChatSession(sessionId: number, title: string): Promise<ChatSessionDto> {
  const { data } = await http.patch<ChatSessionDto>(`/chat/sessions/${sessionId}/update/`, { title });
  return data;
}

export async function deleteChatSession(sessionId: number): Promise<void> {
  await http.delete(`/chat/sessions/${sessionId}/`);
}

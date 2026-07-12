import { http } from "@/services/http";
import type { DebateRoomDto } from "@/types";

export async function getAuditDebate(auditJobId: number): Promise<DebateRoomDto> {
  const { data } = await http.get<DebateRoomDto>(`/debates/audit/${auditJobId}/`);
  return data;
}

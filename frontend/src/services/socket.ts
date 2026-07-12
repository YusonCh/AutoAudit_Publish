import type { AuditLog } from "@/types";

export function connectAuditLogStream(onMessage: (log: AuditLog) => void): WebSocket | null {
  const wsUrl = import.meta.env.VITE_WS_URL;
  if (!wsUrl) return null;
  const socket = new WebSocket(wsUrl);
  socket.onmessage = (event) => {
    try {
      onMessage(JSON.parse(event.data) as AuditLog);
    } catch {
      /* ignore */
    }
  };
  return socket;
}

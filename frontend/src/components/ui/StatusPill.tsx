import { Badge } from "@/components/ui/Badge";
import type { Severity } from "@/types";

const statusMap: Record<string, { text: string; severity: Severity }> = {
  queued: { text: "Queued", severity: "info" },
  running: { text: "Running", severity: "warning" },
  succeeded: { text: "Success", severity: "success" },
  failed: { text: "Failed", severity: "danger" },
  cancelled: { text: "Cancelled", severity: "warning" },
  needs_review: { text: "Needs Review", severity: "warning" },
  passed: { text: "Passed", severity: "success" }
};

export function StatusPill({ status }: { status: string }) {
  const item = statusMap[status] ?? { text: status, severity: "info" as Severity };
  return <Badge severity={item.severity} text={item.text} />;
}

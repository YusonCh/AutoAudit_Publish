import { useMemo, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { useAuditStore } from "@/stores/auditStore";

export function RealtimeLogPanel() {
  const { logs } = useAuditStore();
  const [keyword, setKeyword] = useState("");

  const filtered = useMemo(
    () => logs.filter((log) => `${log.level} ${log.message}`.toLowerCase().includes(keyword.toLowerCase())),
    [logs, keyword]
  );

  return (
    <Card className="col-span-12 md:col-span-6 xl:col-span-3">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-base font-semibold">Realtime Log</h2>
        <span className="text-xs text-text-muted-light dark:text-text-muted-dark">{filtered.length} entries</span>
      </div>
      <Input placeholder="Search logs..." value={keyword} onChange={(e) => setKeyword(e.target.value)} />
      <div className="mt-3 h-[430px] overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs shadow-sm font-code">
        {filtered.map((log) => (
          <p
            key={log.id}
            className={
              log.level === "ERROR" ? "text-red-700" : log.level === "WARN" ? "text-amber-700" : "text-emerald-700"
            }
          >
            [{log.level}] {log.message}
          </p>
        ))}
      </div>
    </Card>
  );
}

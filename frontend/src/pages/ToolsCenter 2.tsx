import { Wrench } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { listTools, type ToolDefinitionDto } from "@/services/toolsApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { extractJsonSummary, formatDateTime } from "@/utils/format";

export default function ToolsCenter() {
  const [tools, setTools] = useState<ToolDefinitionDto[]>([]);
  const [selected, setSelected] = useState<ToolDefinitionDto | null>(null);
  const [category, setCategory] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function load(nextCategory = category) {
    setLoading(true);
    try {
      const rows = await listTools(nextCategory || undefined);
      setTools(rows);
      setSelected((current) => current ?? rows[0] ?? null);
      setError(null);
    } catch (e) {
      setError(getApiErrorMessage(e, "Tool load failed"));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const categories = useMemo(() => Array.from(new Set(tools.map((tool) => tool.category))).sort(), [tools]);

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-4">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">Tool Registry</h2>
            <Wrench size={18} className="text-brand-dark" />
          </div>
          <select
            className="mb-4 h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm"
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              void load(e.target.value);
            }}
          >
            <option value="">All Categories</option>
            {categories.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
          {loading ? (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
          ) : (
            <div className="space-y-2">
              {tools.map((tool) => (
                <button
                  key={tool.id}
                  type="button"
                  onClick={() => setSelected(tool)}
                  className={`w-full rounded-app-md border p-3 text-left text-sm ${
                    selected?.id === tool.id
                      ? "border-brand-dark bg-brand-dark text-white"
                      : "border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">{tool.display_name || tool.name}</span>
                    <span className="text-xs opacity-80">{tool.category}</span>
                  </div>
                  <p className="mt-2 truncate text-xs opacity-80">{tool.name}</p>
                </button>
              ))}
              {tools.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No tools.</p>}
            </div>
          )}
        </Card>

        <Card className="col-span-12 xl:col-span-8">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">Tool Details</h2>
            {selected && <Badge severity={selected.is_active ? "success" : "warning"} text={selected.is_active ? "active" : "inactive"} />}
          </div>
          {selected ? (
            <div className="space-y-4">
              <div>
                <h3 className="text-base font-semibold">{selected.display_name || selected.name}</h3>
                <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">{selected.description || "No description"}</p>
              </div>
              <div className="grid gap-3 md:grid-cols-3">
                <div className="rounded-app-sm bg-slate-100 p-3 text-sm dark:bg-slate-900">
                  <p className="text-text-muted-light dark:text-text-muted-dark">Name</p>
                  <p className="mt-1 truncate font-medium">{selected.name}</p>
                </div>
                <div className="rounded-app-sm bg-slate-100 p-3 text-sm dark:bg-slate-900">
                  <p className="text-text-muted-light dark:text-text-muted-dark">Category</p>
                  <p className="mt-1 font-medium">{selected.category}</p>
                </div>
                <div className="rounded-app-sm bg-slate-100 p-3 text-sm dark:bg-slate-900">
                  <p className="text-text-muted-light dark:text-text-muted-dark">Created</p>
                  <p className="mt-1 font-medium">{formatDateTime(selected.created_at)}</p>
                </div>
              </div>
              <div className="max-h-[460px] overflow-auto rounded-app-sm bg-slate-100 p-3 text-xs dark:bg-slate-900">
                {extractJsonSummary(selected.schema_json)}
              </div>
            </div>
          ) : (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Select a tool to view details.</p>
          )}
        </Card>
      </div>
    </section>
  );
}

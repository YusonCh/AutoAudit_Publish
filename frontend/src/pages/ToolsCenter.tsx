import { CheckCircle2, FileCode2, FileSearch, FlaskConical, FolderOpen, Wrench } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { listTools, type ToolDefinitionDto } from "@/services/toolsApi";
import { getApiErrorMessage } from "@/utils/apiError";

interface Capability {
  key: string;
  title: string;
  description: string;
  icon: typeof Wrench;
  toolNames: string[];
  workflows: string[];
}

const CAPABILITIES: Capability[] = [
  {
    key: "contract",
    title: "Contract Workspace",
    description: "Read, list, and save smart contract artifacts for audit, fix, generation, and chat workflows.",
    icon: FileCode2,
    toolNames: ["read_contract", "list_contracts", "save_contract"],
    workflows: ["Audit", "Fix", "Generate", "Chat"],
  },
  {
    key: "multimodal",
    title: "Multi-Modal Extraction",
    description: "Extract Solidity or requirements from uploaded .sol, text, Markdown, PDF, Word, and image files.",
    icon: FileSearch,
    toolNames: [
      "extract_from_file",
      "extract_solidity_from_file",
      "extract_requirements_from_file",
      "extract_contracts_from_repo",
      "batch_extract_contracts",
    ],
    workflows: ["New Audit", "Generate"],
  },
  {
    key: "sandbox",
    title: "Foundry Sandbox Verification",
    description: "Run generated PoC or test code in an isolated Foundry sandbox and return verification evidence.",
    icon: FlaskConical,
    toolNames: ["run_forge_test", "run_foundry_test"],
    workflows: ["Audit", "Generate"],
  },
  {
    key: "files",
    title: "Controlled File Operations",
    description: "Read, write, list, and delete files inside the managed workspace when a workflow needs local artifacts.",
    icon: FolderOpen,
    toolNames: ["read_file", "write_file", "list_files", "delete_file"],
    workflows: ["Agent", "Ops"],
  },
];

function capabilityStatus(capability: Capability, tools: ToolDefinitionDto[]) {
  const names = new Set(tools.map((tool) => tool.name));
  const matched = capability.toolNames.filter((name) => names.has(name));
  return {
    available: matched.length > 0,
    matched,
  };
}

export default function ToolsCenter() {
  const [tools, setTools] = useState<ToolDefinitionDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      setLoading(true);
      try {
        setTools(await listTools());
        setError(null);
      } catch (e) {
        setError(getApiErrorMessage(e, "Capability status load failed"));
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  const activeToolCount = tools.length;
  const categories = useMemo(() => Array.from(new Set(tools.map((tool) => tool.category))).sort(), [tools]);

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">System Capabilities</h3>
            <Wrench size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{CAPABILITIES.length}</p>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">User-facing workflow abilities</p>
        </Card>
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Active Tool Backends</h3>
            <CheckCircle2 size={18} className="text-success" />
          </div>
          <p className="mt-2 text-2xl font-bold">{loading ? "-" : activeToolCount}</p>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">Registered runtime tools</p>
        </Card>
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Backend Categories</h3>
            <FolderOpen size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{loading ? "-" : categories.length}</p>
          <p className="mt-1 truncate text-sm text-text-muted-light dark:text-text-muted-dark">
            {categories.length > 0 ? categories.join(", ") : "Waiting for registry"}
          </p>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {CAPABILITIES.map((capability) => {
          const status = capabilityStatus(capability, tools);
          const Icon = capability.icon;
          return (
            <Card key={capability.key}>
              <div className="mb-4 flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  <div className="rounded-app-md bg-brand-dark/10 p-2 text-brand-dark">
                    <Icon size={20} />
                  </div>
                  <div>
                    <h2 className="text-base font-semibold">{capability.title}</h2>
                    <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">{capability.description}</p>
                  </div>
                </div>
                <Badge
                  severity={loading ? "info" : status.available ? "success" : "warning"}
                  text={loading ? "Checking" : status.available ? "Available" : "Unavailable"}
                />
              </div>

              <div className="mb-4 flex flex-wrap gap-2">
                {capability.workflows.map((workflow) => (
                  <span
                    key={workflow}
                    className="rounded-app-sm bg-slate-100 px-2 py-1 text-xs text-text-muted-light dark:bg-slate-800 dark:text-text-muted-dark"
                  >
                    {workflow}
                  </span>
                ))}
              </div>

              <div className="rounded-app-sm border border-slate-300 bg-white p-3 text-sm text-slate-900 shadow-sm">
                <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">Enabled by</p>
                {status.matched.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {status.matched.map((name) => (
                      <span key={name} className="rounded bg-slate-100 px-2 py-1 font-mono text-xs">
                        {name}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-sm text-slate-500">No matching backend tool is active right now.</p>
                )}
              </div>
            </Card>
          );
        })}
      </div>
    </section>
  );
}

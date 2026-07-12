import { FileCode2, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import {
  createArtifact,
  deleteArtifact,
  listArtifacts,
  type ArtifactDto,
  type ArtifactType
} from "@/services/artifactsApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { formatDateTime, truncateText } from "@/utils/format";

const artifactTypes: ArtifactType[] = ["contract", "poc", "report", "package", "other"];

export default function Artifacts() {
  const [artifacts, setArtifacts] = useState<ArtifactDto[]>([]);
  const [name, setName] = useState("");
  const [artifactType, setArtifactType] = useState<ArtifactType>("contract");
  const [content, setContent] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [selected, setSelected] = useState<ArtifactDto | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    try {
      const rows = await listArtifacts();
      setArtifacts(rows);
      setSelected((current) => current ?? rows[0] ?? null);
      setError(null);
    } catch (e) {
      setError(getApiErrorMessage(e, "Artifact load failed"));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function submit() {
    if (!name.trim()) return;
    setSaving(true);
    try {
      const next = await createArtifact({
        name: name.trim(),
        artifact_type: artifactType,
        content,
        source_type: "manual"
      });
      setName("");
      setContent("");
      setSelected(next);
      await load();
    } catch (e) {
      setError(getApiErrorMessage(e, "Artifact creation failed"));
    } finally {
      setSaving(false);
    }
  }

  async function remove(artifactId: number) {
    setSaving(true);
    try {
      await deleteArtifact(artifactId);
      setSelected(null);
      await load();
    } catch (e) {
      setError(getApiErrorMessage(e, "Artifact delete failed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-4">
          <h2 className="mb-4 text-lg font-semibold">Save Artifact</h2>
          <div className="space-y-3">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name, e.g. Token.sol" />
            <select
              className="h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm"
              value={artifactType}
              onChange={(e) => setArtifactType(e.target.value as ArtifactType)}
            >
              {artifactTypes.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
            <textarea
              className="min-h-52 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 py-2 font-mono text-sm"
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Paste contract, PoC, or report content"
            />
            <Button className="w-full" onClick={submit} disabled={saving || !name.trim()}>
              <Plus size={16} /> Save
            </Button>
          </div>
        </Card>

        <Card className="col-span-12 xl:col-span-4">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">Artifact List</h2>
            <span className="text-sm text-text-muted-light dark:text-text-muted-dark">{artifacts.length} entries</span>
          </div>
          {loading ? (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
          ) : (
            <div className="space-y-2">
              {artifacts.map((artifact) => (
                <button
                  key={artifact.id}
                  type="button"
                  onClick={() => setSelected(artifact)}
                  className={`w-full rounded-app-md border p-3 text-left transition-all ${
                    selected?.id === artifact.id
                      ? "border-brand-dark bg-brand-dark text-white"
                      : "border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">{artifact.name}</span>
                    <FileCode2 size={16} />
                  </div>
                  <div className="mt-2 flex items-center justify-between text-xs opacity-80">
                    <span>{artifact.artifact_type}</span>
                    <span>{artifact.size_bytes} bytes</span>
                  </div>
                </button>
              ))}
              {artifacts.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No artifacts.</p>}
            </div>
          )}
        </Card>

        <Card className="col-span-12 xl:col-span-4">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">Details</h2>
            {selected && <Badge severity="info" text={selected.artifact_type} />}
          </div>
          {selected ? (
            <div className="space-y-3">
              <div>
                <h3 className="font-semibold">{selected.name}</h3>
                <p className="mt-1 text-xs text-text-muted-light dark:text-text-muted-dark">
                  Created: {formatDateTime(selected.created_at)}
                </p>
              </div>
              <pre className="max-h-[360px] overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm">
                {truncateText(selected.content || selected.file_path || "No content", 3000)}
              </pre>
              <Button variant="danger" size="sm" onClick={() => remove(selected.id)} disabled={saving}>
                <Trash2 size={14} /> Delete Artifact
              </Button>
            </div>
          ) : (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Select an artifact to view details.</p>
          )}
        </Card>
      </div>
    </section>
  );
}

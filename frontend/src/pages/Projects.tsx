import { Plus, Trash2, Users } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { createProject, deleteProject, listProjects, type ProjectDto } from "@/services/projectsApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { formatDateTime } from "@/utils/format";

export default function Projects() {
  const [projects, setProjects] = useState<ProjectDto[]>([]);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    try {
      setProjects(await listProjects());
      setError(null);
    } catch (e) {
      setError(getApiErrorMessage(e, "ProjectLoad failed"));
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
      await createProject({ name: name.trim(), description: description.trim() });
      setName("");
      setDescription("");
      await load();
    } catch (e) {
      setError(getApiErrorMessage(e, "ProjectCreatedFailed"));
    } finally {
      setSaving(false);
    }
  }

  async function remove(projectId: number) {
    setSaving(true);
    try {
      await deleteProject(projectId);
      await load();
    } catch (e) {
      setError(getApiErrorMessage(e, "ProjectDelete failed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-4">
          <h2 className="mb-4 text-lg font-semibold">New Project</h2>
          <div className="space-y-3">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Project Name" />
            <textarea
              className="min-h-28 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 py-2 text-sm"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Project Description"
            />
            <Button className="w-full" onClick={submit} disabled={saving || !name.trim()}>
              <Plus size={16} /> CreatedProject
            </Button>
          </div>
        </Card>

        <Card className="col-span-12 xl:col-span-8">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">Project List</h2>
            <span className="text-sm text-text-muted-light dark:text-text-muted-dark">{projects.length} projects</span>
          </div>
          {loading ? (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
          ) : (
            <div className="space-y-3">
              {projects.map((project) => (
                <div key={project.id} className="rounded-app-md border border-slate-300 p-4 dark:border-slate-700">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h3 className="font-semibold">{project.name}</h3>
                      <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
                        {project.description || "No description"}
                      </p>
                    </div>
                    <Button variant="danger" size="sm" onClick={() => remove(project.id)} disabled={saving}>
                      <Trash2 size={14} /> Delete
                    </Button>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-4 text-xs text-text-muted-light dark:text-text-muted-dark">
                    <span>Owner: {project.owner_name}</span>
                    <span className="inline-flex items-center gap-1">
                      <Users size={14} /> {project.member_count} members
                    </span>
                    <span>Updated：{formatDateTime(project.updated_at)}</span>
                  </div>
                </div>
              ))}
              {projects.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No Project。</p>}
            </div>
          )}
        </Card>
      </div>
    </section>
  );
}

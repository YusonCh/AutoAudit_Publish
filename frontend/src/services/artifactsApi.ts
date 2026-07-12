import { http } from "@/services/http";

export type ArtifactType = "poc" | "report" | "contract" | "package" | "other";

export interface ArtifactDto {
  id: number;
  owner: number | null;
  project: number | null;
  name: string;
  artifact_type: ArtifactType;
  content: string;
  file_path: string;
  size_bytes: number;
  source_type: string;
  source_id: number | null;
  created_at: string;
}

export interface ArtifactCreatePayload {
  name: string;
  artifact_type: ArtifactType;
  content?: string;
  source_type?: string;
  source_id?: number | null;
  project_id?: number | null;
}

export async function listArtifacts(): Promise<ArtifactDto[]> {
  const { data } = await http.get<ArtifactDto[]>("/artifacts/");
  return data;
}

export async function createArtifact(payload: ArtifactCreatePayload): Promise<ArtifactDto> {
  const { data } = await http.post<ArtifactDto>("/artifacts/", payload);
  return data;
}

export async function getArtifact(artifactId: number): Promise<ArtifactDto> {
  const { data } = await http.get<ArtifactDto>(`/artifacts/${artifactId}/`);
  return data;
}

export async function deleteArtifact(artifactId: number): Promise<void> {
  await http.delete(`/artifacts/${artifactId}/`);
}

import { http } from "@/services/http";

export interface ProjectMemberDto {
  id: number;
  user_id: number;
  username: string;
  email: string;
  role: "owner" | "admin" | "member";
  joined_at: string;
}

export interface ProjectDto {
  id: number;
  name: string;
  description: string;
  owner: number;
  owner_name: string;
  member_count: number;
  members: ProjectMemberDto[];
  created_at: string;
  updated_at: string;
}

export async function listProjects(): Promise<ProjectDto[]> {
  const { data } = await http.get<ProjectDto[]>("/projects/");
  return data;
}

export async function createProject(payload: { name: string; description?: string }): Promise<ProjectDto> {
  const { data } = await http.post<ProjectDto>("/projects/create/", payload);
  return data;
}

export async function updateProject(projectId: number, payload: { name: string; description?: string }): Promise<ProjectDto> {
  const { data } = await http.put<ProjectDto>(`/projects/${projectId}/`, payload);
  return data;
}

export async function deleteProject(projectId: number): Promise<void> {
  await http.delete(`/projects/${projectId}/`);
}

export async function addProjectMember(projectId: number, payload: { user_id: number; role: "admin" | "member" }): Promise<ProjectMemberDto> {
  const { data } = await http.post<ProjectMemberDto>(`/projects/${projectId}/members/add/`, payload);
  return data;
}

export async function removeProjectMember(projectId: number, userId: number): Promise<void> {
  await http.delete(`/projects/${projectId}/members/${userId}/remove/`);
}

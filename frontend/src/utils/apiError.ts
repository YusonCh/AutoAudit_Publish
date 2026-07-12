import type { AxiosError } from "axios";

/**
 * Parse common Django REST Framework error bodies for UI display.
 */
export function getApiErrorMessage(error: unknown, fallback = "Request failed"): string {
  if (error && typeof error === "object" && "isAxiosError" in error && (error as AxiosError).isAxiosError) {
    const ax = error as AxiosError<Record<string, unknown>>;
    const status = ax.response?.status;
    const data = ax.response?.data;
    if (data && typeof data === "object") {
      const fromFields = stringifyDrfFields(data);
      if (fromFields) return fromFields;
    }
    if (status === 404) return "Resource not found or access denied. Please log in or provide X-Guest-Id.";
    if (!ax.response && ax.message) return `Network error: ${ax.message}`;
  }
  if (error instanceof Error && error.message) return error.message;
  return fallback;
}

function stringifyDrfFields(data: Record<string, unknown>): string | null {
  const detail = data.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length > 0) return String(detail[0]);

  const parts: string[] = [];
  for (const [key, val] of Object.entries(data)) {
    if (key === "detail") continue;
    if (Array.isArray(val) && val.length > 0) {
      parts.push(`${key}: ${val[0]}`);
    } else if (typeof val === "string") {
      parts.push(`${key}: ${val}`);
    }
  }
  if (parts.length > 0) return parts.join("; ");
  return null;
}

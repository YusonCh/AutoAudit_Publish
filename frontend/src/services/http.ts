import axios, { type AxiosError, type InternalAxiosRequestConfig } from "axios";
import { API_ROOT } from "@/config";
import { useAuthStore } from "@/stores/authStore";

const KEY_GUEST_ID = "autoaudit_guest_id";

function ensureGuestId(): string {
  const existing = localStorage.getItem(KEY_GUEST_ID);
  if (existing) return existing;

  const generated =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `guest_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
  localStorage.setItem(KEY_GUEST_ID, generated);
  return generated;
}

export const http = axios.create({
  baseURL: `${API_ROOT}/api`,
  timeout: 120000
});

http.interceptors.request.use((config) => {
  const token = useAuthStore.getState().accessToken;
  config.headers["X-Guest-Id"] = ensureGuestId();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let refreshing = false;
let queue: Array<(token: string | null) => void> = [];

http.interceptors.response.use(
  (res) => res,
  async (error: AxiosError) => {
    const original = error.config as InternalAxiosRequestConfig & { _retry?: boolean };
    if (error.response?.status !== 401 || original._retry) {
      return Promise.reject(error);
    }
    original._retry = true;
    const refresh = useAuthStore.getState().refreshToken;
    if (!refresh) {
      useAuthStore.getState().logout();
      return Promise.reject(error);
    }

    if (refreshing) {
      return new Promise((resolve, reject) => {
        queue.push((token) => {
          if (!token) {
            reject(error);
            return;
          }
          original.headers.Authorization = `Bearer ${token}`;
          resolve(http(original));
        });
      });
    }

    refreshing = true;
    try {
      const { data } = await axios.post<{ access: string; refresh?: string }>(`${API_ROOT}/api/auth/refresh/`, {
        refresh
      });
      useAuthStore.getState().setTokens(data.access, data.refresh);
      queue.forEach((cb) => cb(data.access));
      queue = [];
      original.headers.Authorization = `Bearer ${data.access}`;
      return http(original);
    } catch {
      useAuthStore.getState().logout();
      queue.forEach((cb) => cb(null));
      queue = [];
      return Promise.reject(error);
    } finally {
      refreshing = false;
    }
  }
);

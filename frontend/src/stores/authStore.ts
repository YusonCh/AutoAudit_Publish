import axios from "axios";
import { create } from "zustand";
import { API_ROOT } from "@/config";
import { getApiErrorMessage } from "@/utils/apiError";

const KEY_ACCESS = "autoaudit_access";
const KEY_REFRESH = "autoaudit_refresh";
const KEY_USER = "autoaudit_username";

interface AuthState {
  accessToken: string | null;
  refreshToken: string | null;
  username: string | null;
  setTokens: (access: string, refresh?: string) => void;
  login: (username: string, password: string) => Promise<void>;
  /** Registration requires a later login, either here or by the caller. */
  register: (username: string, password: string, email?: string) => Promise<void>;
  logout: () => void;
  hydrateFromStorage: () => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  accessToken: null,
  refreshToken: null,
  username: null,

  setTokens: (access, refresh) => {
    localStorage.setItem(KEY_ACCESS, access);
    if (refresh) {
      localStorage.setItem(KEY_REFRESH, refresh);
    }
    set((s) => ({
      accessToken: access,
      refreshToken: refresh ?? s.refreshToken
    }));
  },

  hydrateFromStorage: () => {
    set({
      accessToken: localStorage.getItem(KEY_ACCESS),
      refreshToken: localStorage.getItem(KEY_REFRESH),
      username: localStorage.getItem(KEY_USER)
    });
  },

  login: async (username, password) => {
    try {
      const { data } = await axios.post<{ access: string; refresh: string }>(`${API_ROOT}/api/auth/login/`, {
        username,
        password
      });
      localStorage.setItem(KEY_ACCESS, data.access);
      localStorage.setItem(KEY_REFRESH, data.refresh);
      localStorage.setItem(KEY_USER, username);
      set({
        accessToken: data.access,
        refreshToken: data.refresh,
        username
      });
    } catch (e) {
      throw new Error(getApiErrorMessage(e, "Login failed"));
    }
  },

  register: async (username, password, email) => {
    try {
      await axios.post(`${API_ROOT}/api/auth/register/`, {
        username: username.trim(),
        password,
        email: email?.trim() || ""
      });
    } catch (e) {
      throw new Error(getApiErrorMessage(e, "Register failed"));
    }
  },

  logout: () => {
    localStorage.removeItem(KEY_ACCESS);
    localStorage.removeItem(KEY_REFRESH);
    localStorage.removeItem(KEY_USER);
    set({ accessToken: null, refreshToken: null, username: null });
  }
}));

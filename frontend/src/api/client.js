import axios from "axios";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api";

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 60000,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("netsentinel_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const isLoginRequest = error.config?.url?.endsWith("/auth/login");
    if (error.response?.status === 401 && !isLoginRequest && window.location.pathname !== "/login") {
      localStorage.removeItem("netsentinel_token");
      window.location.assign("/login");
    }
    return Promise.reject(error);
  },
);

export function extractApiError(err, fallback = "Request failed") {
  if (err?.response?.data?.detail) {
    const detail = err.response.data.detail;
    return typeof detail === "string" ? detail : JSON.stringify(detail);
  }
  return err?.message || fallback;
}

export function artifactUrl(category, filename) {
  return `${API_BASE}/artifacts/${category}/${encodeURIComponent(filename)}`;
}

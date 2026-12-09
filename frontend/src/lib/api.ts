const DEFAULT_API =
  import.meta.env.PROD && typeof window !== "undefined"
    ? window.location.origin
    : "http://127.0.0.1:8000";
const API_BASE = (import.meta.env.VITE_API_URL || DEFAULT_API).replace(/\/$/, "");
const WS_BASE = (
  import.meta.env.VITE_WS_URL ||
  API_BASE.replace(/^https:\/\//, "wss://").replace(/^http:\/\//, "ws://")
).replace(/\/$/, "");

const TOKEN_KEY = "sentinelx_token";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export function getWebSocketUrl(token: string): string {
  return `${WS_BASE}/ws/alerts?token=${encodeURIComponent(token)}`;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  onUnauthorized?: () => void
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (resp.status === 401) {
    if (onUnauthorized) onUnauthorized();
    const body = await resp.json().catch(() => ({}));
    throw new ApiError(body.detail || "Session expired or unauthorized.", 401);
  }

  if (!resp.ok) {
    const body = await resp.json().catch(() => ({}));
    throw new ApiError(body.detail || `Request failed with status ${resp.status}`, resp.status);
  }

  return (await resp.json()) as T;
}

export async function downloadReportFile(path: string, filename: string): Promise<void> {
  const token = getStoredToken();
  const resp = await fetch(`${API_BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!resp.ok) {
    throw new ApiError(`Failed to export report (${resp.status})`, resp.status);
  }
  const blob = await resp.blob();
  const url = window.URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.URL.revokeObjectURL(url);
}

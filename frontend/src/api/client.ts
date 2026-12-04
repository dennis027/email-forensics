// Fetch wrapper: bearer sign-in token (sessionStorage), JSON errors, authenticated downloads.
const API_BASE = (import.meta.env.VITE_API_BASE ?? "").replace(/\/+$/, "");
const TOKEN_KEY = "ef.signin";

export class ApiError extends Error {
  constructor(public status: number, message: string, public details: unknown = null) {
    super(message);
  }
}

export const token = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (v: string | null) => (v ? sessionStorage.setItem(TOKEN_KEY, v) : sessionStorage.removeItem(TOKEN_KEY)),
};

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

function message(status: number, body: unknown): string {
  if (body && typeof body === "object") {
    for (const [field, value] of Object.entries(body as Record<string, unknown>)) {
      const msg = Array.isArray(value) ? value[0] : value;
      if (typeof msg === "string") return field === "detail" || field === "non_field_errors" ? msg : `${field}: ${msg}`;
    }
  }
  if (status === 0) return "Cannot reach the server. On the free hosting plan it may be waking up: try again in a minute.";
  if (status === 429) return "Too many requests. Wait a moment and try again.";
  return `Request failed (${status}).`;
}

async function raw(method: string, path: string, body?: BodyInit | object, query?: Record<string, unknown>): Promise<Response> {
  const url = new URL(API_BASE + path, window.location.origin);
  for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
  const headers: Record<string, string> = { Accept: "application/json" };
  const t = token.get();
  if (t) headers.Authorization = `Bearer ${t}`;
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetch(url, { method, headers, body: payload, credentials: "omit" });
  } catch {
    throw new ApiError(0, message(0, null));
  }
  if (res.status === 401 && t) {
    token.set(null);
    onUnauthorized?.();
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    throw new ApiError(res.status, message(res.status, data), data);
  }
  return res;
}

async function json<T>(method: string, path: string, body?: BodyInit | object, query?: Record<string, unknown>): Promise<T> {
  const res = await raw(method, path, body, query);
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export const api = {
  get: <T>(path: string, query?: Record<string, unknown>) => json<T>("GET", path, undefined, query),
  post: <T>(path: string, body?: BodyInit | object) => json<T>("POST", path, body ?? {}),
  patch: <T>(path: string, body: object) => json<T>("PATCH", path, body),
  del: (path: string) => json<void>("DELETE", path),
  text: async (path: string, query?: Record<string, unknown>) => (await raw("GET", path, undefined, query)).text(),
  /** Authenticated download: fetch with the token, then save the blob under the server's filename. */
  async download(path: string, query: Record<string, unknown>, fallbackName: string) {
    const res = await raw("GET", path, undefined, query);
    const cd = res.headers.get("Content-Disposition") ?? "";
    const name = /filename="?([^";]+)"?/.exec(cd)?.[1] ?? fallbackName;
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
  },
};

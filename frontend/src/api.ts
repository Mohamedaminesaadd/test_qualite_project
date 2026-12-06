// Minimal client for the FastAPI backend (same origin). The bearer token lives in
// sessionStorage only: it is gone when the tab closes and is never put in a URL.

const TOKEN_KEY = "aisec.token";

export const auth = {
  get: (): string | null => sessionStorage.getItem(TOKEN_KEY),
  set: (token: string) => sessionStorage.setItem(TOKEN_KEY, token.trim()),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

type Options = { method?: string; json?: unknown; signal?: AbortSignal };

const listeners = new Set<() => void>();
export const onUnauthorized = (fn: () => void) => {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
};

async function request(path: string, opts: Options = {}): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = auth.get();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (opts.json !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: opts.method ?? (opts.json !== undefined ? "POST" : "GET"),
    headers,
    body: opts.json !== undefined ? JSON.stringify(opts.json) : undefined,
    signal: opts.signal,
    credentials: "omit",
    cache: "no-store",
    referrerPolicy: "no-referrer",
  });
  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = response.statusText || "request failed";
    let requestId: string | undefined;
    try {
      const body = await response.json();
      code = body.error ?? code;
      message = body.message ?? (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? body));
      requestId = body.request_id;
    } catch {
      /* not JSON */
    }
    if (response.status === 401) listeners.forEach((fn) => fn());
    throw new ApiError(response.status, code, message, requestId);
  }
  return response;
}

export async function api<T>(path: string, opts: Options = {}): Promise<T> {
  const response = await request(path, opts);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** Download an authenticated file (report PDF/JSON) without exposing the token in a URL. */
export async function download(path: string, fallbackName: string): Promise<void> {
  const response = await request(path, {});
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = match?.[1] ?? fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export const enc = encodeURIComponent;

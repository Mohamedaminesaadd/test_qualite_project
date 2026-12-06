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

type Options = { method?: string; json?: unknown; signal?: AbortSignal; accept?: string };

const listeners = new Set<() => void>();
export const onUnauthorized = (fn: () => void) => {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
};

/** FastAPI validation errors ({detail: [{loc, msg}]}) as one readable line per field. */
function describeDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((d) => {
        const item = d as { loc?: unknown[]; msg?: string };
        const field = (item.loc ?? []).filter((p) => p !== "body").join(".");
        return field ? `${field}: ${item.msg ?? "invalid"}` : item.msg ?? "invalid value";
      })
      .join("; ");
  }
  return JSON.stringify(detail);
}

async function request(path: string, opts: Options = {}): Promise<Response> {
  const headers: Record<string, string> = { Accept: opts.accept ?? "application/json" };
  const token = auth.get();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (opts.json !== undefined) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(path, {
      method: opts.method ?? (opts.json !== undefined ? "POST" : "GET"),
      headers,
      body: opts.json !== undefined ? JSON.stringify(opts.json) : undefined,
      signal: opts.signal,
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError(0, "network_error", "The AISec API could not be reached. Check your connection and that the platform is running.");
  }
  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = response.statusText || "request failed";
    let requestId: string | undefined;
    try {
      const body = await response.json();
      code = body.error ?? (response.status === 422 ? "validation_error" : code);
      message = body.message ?? describeDetail(body.detail ?? body);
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

/** GET a text resource (e.g. the Markdown rendition of a report). */
export async function apiText(path: string, opts: Options = {}): Promise<string> {
  const response = await request(path, { ...opts, accept: opts.accept ?? "text/markdown, text/plain" });
  return response.text();
}

/**
 * Unauthenticated probe of /health or /ready. Unlike ``api`` it keeps the JSON body of a
 * non-2xx answer: /ready answers 503 with the failing checks.
 */
export async function probe<T>(path: string, signal?: AbortSignal): Promise<{ status: number; body: T | null; ms: number }> {
  const started = performance.now();
  let response: Response;
  try {
    response = await fetch(path, { headers: { Accept: "application/json" }, credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", signal });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    return { status: 0, body: null, ms: performance.now() - started };
  }
  let body: T | null = null;
  try {
    body = (await response.json()) as T;
  } catch {
    body = null;
  }
  return { status: response.status, body, ms: performance.now() - started };
}

/** Download an authenticated file (report PDF/JSON) without exposing the token in a URL. */
export async function download(path: string, fallbackName: string): Promise<void> {
  const response = await request(path, { accept: "*/*" });
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  saveBlob(await response.blob(), match?.[1] ?? fallbackName);
}

/** Save content produced in the browser (e.g. the Markdown report) as a file. */
export function saveBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export const enc = encodeURIComponent;

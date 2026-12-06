import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { api } from "./api";

export interface Loaded<T> {
  data: T | undefined;
  error: Error | undefined;
  /** a request is in flight (first load or a refresh) */
  loading: boolean;
  /** when the data was last received (ms epoch) */
  updatedAt: number | null;
  reload: () => void;
}

/**
 * GET ``path`` (null = skip). ``poll`` (ms) refreshes while the tab is visible, so long
 * CrewAI runs are followed without blocking anything; ``false`` stops polling (e.g. once a
 * scan is finished). The last good data is kept when a refresh fails. ``fetcher`` replaces
 * the JSON client (e.g. ``apiText`` for a Markdown body).
 */
export function useApi<T>(
  path: string | null,
  poll?: number | false,
  fetcher?: (path: string, opts: { signal: AbortSignal }) => Promise<T>,
): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<Error>();
  const [loading, setLoading] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [tick, setTick] = useState(0);
  const current = useRef(path);
  current.current = path;
  const fetchRef = useRef(fetcher);
  fetchRef.current = fetcher;

  useEffect(() => {
    setData(undefined);
    setError(undefined);
    setUpdatedAt(null);
  }, [path]);

  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    setLoading(true);
    (fetchRef.current ?? api<T>)(path, { signal: controller.signal })
      .then((value) => {
        if (current.current === path) {
          setData(value);
          setError(undefined);
          setUpdatedAt(Date.now());
        }
      })
      .catch((e: Error) => {
        if (e.name !== "AbortError" && current.current === path) setError(e);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [path, tick]);

  useEffect(() => {
    if (!path || !poll) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") setTick((n) => n + 1);
    }, poll);
    // catch up immediately when the tab becomes visible again
    const onVisible = () => {
      if (document.visibilityState === "visible") setTick((n) => n + 1);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [path, poll]);

  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { data, error, loading, updatedAt, reload };
}

/** Run an action (POST) with a busy flag and an error message. */
export function useAction<A extends unknown[], R>(fn: (...args: A) => Promise<R>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const run = useCallback(
    async (...args: A): Promise<R | undefined> => {
      setBusy(true);
      setError(undefined);
      try {
        return await fn(...args);
      } catch (e) {
        setError(e as Error);
        return undefined;
      } finally {
        setBusy(false);
      }
    },
    [fn],
  );
  return { run, busy, error, clearError: () => setError(undefined) };
}

/** A value persisted in localStorage (UI preferences only: never tokens or data). */
export function useStoredState<T extends string>(key: string, initial: T): [T, (value: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      return (localStorage.getItem(key) as T | null) ?? initial;
    } catch {
      return initial;
    }
  });
  const set = useCallback(
    (next: T) => {
      setValue(next);
      try {
        localStorage.setItem(key, next);
      } catch {
        /* storage unavailable: keep it for this session only */
      }
    },
    [key],
  );
  return [value, set];
}

export function useMediaQuery(query: string): boolean {
  return useSyncExternalStore(
    (notify) => {
      const mq = window.matchMedia(query);
      mq.addEventListener("change", notify);
      return () => mq.removeEventListener("change", notify);
    },
    () => window.matchMedia(query).matches,
    () => false,
  );
}

/** Re-render every ``ms`` (live durations, relative times). */
export function useNow(ms = 1000, enabled = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!enabled) return;
    const id = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(id);
  }, [ms, enabled]);
  return now;
}

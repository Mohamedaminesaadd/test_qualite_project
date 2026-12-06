// Session-wide data shared by the shell, the dashboard and the navigation badges:
// the signed-in identity, platform readiness and the number of plans awaiting a decision.
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { probe } from "./api";
import { useApi } from "./hooks";
import type { Me, Readiness, ScanList } from "./types";

export const MeContext = createContext<Me | null>(null);
/** The signed-in user (only rendered inside the authenticated shell). */
export const useMe = (): Me => useContext(MeContext)!;

export type Health = "healthy" | "degraded" | "unavailable" | "unknown";

export interface SystemState {
  /** /health answered 200 (the API process is alive) — null until the first probe */
  live: boolean | null;
  readiness: Readiness | null;
  health: Health;
  checkedAt: number | null;
  latencyMs: number | null;
  refresh: () => void;
}

/**
 * Map the real /health and /ready answers to a display state:
 * unavailable = the API does not answer; degraded = alive but /ready is false, or Ollama
 * (needed by the agents, not part of readiness) did not answer; healthy = everything answered.
 */
export function healthOf(live: boolean | null, r: Readiness | null): Health {
  if (live === null) return "unknown";
  if (!live) return "unavailable";
  if (!r) return "unknown";
  if (!r.ready) return "degraded";
  return r.checks.ollama ? "healthy" : "degraded";
}

const SystemContext = createContext<SystemState>({ live: null, readiness: null, health: "unknown", checkedAt: null, latencyMs: null, refresh: () => undefined });
export const useSystem = () => useContext(SystemContext);

const PendingContext = createContext<{ count: number | null; reload: () => void }>({ count: null, reload: () => undefined });
export const usePendingApprovals = () => useContext(PendingContext);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<Omit<SystemState, "refresh" | "health">>({ live: null, readiness: null, checkedAt: null, latencyMs: null });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    (async () => {
      try {
        const [live, ready] = await Promise.all([probe<{ status: string }>("/health", controller.signal), probe<Readiness>("/ready", controller.signal)]);
        setState({
          live: live.status === 200,
          readiness: ready.body && typeof ready.body === "object" && "ready" in ready.body ? ready.body : null,
          checkedAt: Date.now(),
          latencyMs: Math.round(live.ms),
        });
      } catch {
        /* aborted */
      }
    })();
    return () => controller.abort();
  }, [tick]);

  useEffect(() => {
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") setTick((n) => n + 1);
    }, 30_000);
    return () => window.clearInterval(id);
  }, []);

  const pending = useApi<ScanList>("/api/v1/scans?status=WAITING_FOR_APPROVAL&limit=1", 20_000);
  const system: SystemState = { ...state, health: healthOf(state.live, state.readiness), refresh: () => setTick((n) => n + 1) };

  return (
    <SystemContext.Provider value={system}>
      <PendingContext.Provider value={{ count: pending.data?.total ?? null, reload: pending.reload }}>
        {children}
      </PendingContext.Provider>
    </SystemContext.Provider>
  );
}

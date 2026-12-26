"use client";

import * as React from "react";

// useCockpitPolling — 3s silent polling for the cockpit dashboard. Keeps the
// previous snapshot while refetching (no layout shift), tolerates transient
// errors (keeps stale data + last error), and pauses when the tab is hidden.
export type CockpitState = {
  task_status: string;
  elapsed_seconds: number;
  goals: { title: string; met: boolean }[];
  findings: {
    id: number;
    vulnclass: string;
    name: string;
    severity: string;
    status: string;
    verified: string;
  }[];
  assets_count: number;
  recent_events: {
    id: number;
    worker: string;
    kind: string;
    tool: string;
    summary: string;
    is_error: boolean;
    created_at: string;
  }[];
  timeline: { created_at: string; text: string; worker: string; is_error: boolean }[];
};

export function useCockpitPolling(taskID: string, intervalMs = 3000) {
  const [data, setData] = React.useState<CockpitState | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const inFlight = React.useRef(false);

  React.useEffect(() => {
    if (!taskID) return;
    let alive = true;

    const tick = async () => {
      if (inFlight.current || document.hidden) return;
      inFlight.current = true;
      try {
        const token = localStorage.getItem("artex_token");
        const r = await fetch(`/api/cockpit/${encodeURIComponent(taskID)}`, {
          headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        });
        if (!r.ok) throw new Error(`cockpit ${r.status}`);
        const payload = (await r.json()) as CockpitState;
        if (alive) {
          setData(payload);
          setError(null);
        }
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      } finally {
        inFlight.current = false;
        if (alive) setLoading(false);
      }
    };

    tick();
    const iv = window.setInterval(tick, intervalMs);
    const onVisible = () => {
      if (!document.hidden) tick();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      alive = false;
      window.clearInterval(iv);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [taskID, intervalMs]);

  return { data, error, loading };
}

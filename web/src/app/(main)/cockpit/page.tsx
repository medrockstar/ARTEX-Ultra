"use client";

import * as React from "react";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useCockpitPolling, type CockpitState } from "@/hooks/use-cockpit-polling";
import { cn } from "@/lib/utils";

import { CockpitFindingsPanel } from "./_components/cockpit-findings";
import { CockpitGoalsPanel } from "./_components/cockpit-goals";
import { CockpitTimeline } from "./_components/cockpit-timeline";
import type { CockpitFinding, CockpitTimelinePoint } from "./_components/types";

function fmtElapsed(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return h > 0 ? `${h}h ${String(m).padStart(2, "0")}m` : m > 0 ? `${m}m ${String(r).padStart(2, "0")}s` : `${r}s`;
}

function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return "<1m";
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

export function CockpitInner() {
  const [taskID, setTaskID] = React.useState<string | null>(null);
  React.useEffect(() => {
    setTaskID(new URLSearchParams(window.location.search).get("id"));
  }, []);
  const { data, error, loading } = useCockpitPolling(taskID ?? "");

  if (!taskID) return <div className="p-6 text-sm text-muted-foreground">missing ?id=</div>;
  if (loading && !data) return <div className="p-6 text-sm text-muted-foreground">loading cockpit…</div>;
  if (!data) return <div className="p-6 text-sm text-red-500">{error ?? "unavailable"}</div>;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 p-4">
      {/* Header: task name, live status badge, elapsed timer, asset counter */}
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-lg font-semibold">Cockpit</h1>
        <StatusBadge domain="task" value={data.task_status} dot />
        <span className="font-mono text-sm text-muted-foreground">{fmtElapsed(data.elapsed_seconds)}</span>
        <Badge variant="outline" className="ml-auto">
          {data.assets_count} assets
        </Badge>
      </div>

      <div className="grid min-h-0 flex-1 gap-4 lg:grid-cols-[280px_1fr_360px]">
        <Card size="sm" className="min-h-0">
          <CardHeader>
            <CardTitle className="text-sm">Goals</CardTitle>
          </CardHeader>
          <CardContent className="min-h-0">
            <CockpitGoalsPanel goals={data.goals} />
          </CardContent>
        </Card>

        <Card size="sm" className="min-h-0">
          <CardHeader>
            <CardTitle className="text-sm">Live timeline</CardTitle>
          </CardHeader>
          <CardContent className="min-h-0">
            {error && data.recent_events.length === 0 ? (
              <p className="text-xs text-red-500">{error}</p>
            ) : (
              <CockpitTimeline events={data.timeline as CockpitTimelinePoint[]} />
            )}
          </CardContent>
        </Card>

        <Card size="sm" className="min-h-0">
          <CardHeader>
            <CardTitle className="text-sm">Findings</CardTitle>
          </CardHeader>
          <CardContent className="min-h-0">
            <CockpitFindingsPanel findings={data.findings as CockpitFinding[]} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function CockpitPage() {
  return (
    <React.Suspense fallback={null}>
      <CockpitInner />
    </React.Suspense>
  );
}

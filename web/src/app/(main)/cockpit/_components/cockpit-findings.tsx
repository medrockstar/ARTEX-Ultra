"use client";

import { StatusBadge } from "@/components/status-badge";
import { ScrollArea } from "@/components/ui/scroll-area";

import type { CockpitFinding } from "./types";

export function CockpitFindingsPanel({ findings }: { findings: CockpitFinding[] }) {
  if (findings.length === 0) return <p className="text-xs text-muted-foreground">No findings yet.</p>;
  return (
    <ScrollArea className="h-full min-h-0 pr-2">
      <ul className="space-y-2">
        {findings.map((f) => (
          <li key={f.id} className="rounded-lg border p-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <StatusBadge domain="severity" value={f.severity || "low"} />
              <StatusBadge domain="task" value={f.verified === "verified" ? "done" : f.verified === "disputed" ? "failed" : "queued"} />
              <span className="ml-auto font-mono text-[10px] text-muted-foreground">#{f.id}</span>
            </div>
            <p className="mt-1.5 text-sm font-medium">{f.name || f.vulnclass}</p>
            {f.vulnclass && f.name && <p className="text-xs text-muted-foreground">{f.vulnclass}</p>}
          </li>
        ))}
      </ul>
    </ScrollArea>
  );
}

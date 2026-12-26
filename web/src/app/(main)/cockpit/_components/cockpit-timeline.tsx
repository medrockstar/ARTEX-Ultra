"use client";

import { cn } from "@/lib/utils";
import { ScrollArea } from "@/components/ui/scroll-area";

import type { CockpitTimelinePoint } from "./types";

function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return "<1m";
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

export function CockpitTimeline({ events }: { events: CockpitTimelinePoint[] }) {
  if (events.length === 0)
    return <p className="text-xs text-muted-foreground">Waiting for the first activity…</p>;
  return (
    <ScrollArea className="h-full min-h-0 pr-2">
      <ol className="relative space-y-3 border-l pl-4">
        {events.map((e, i) => (
          <li key={i} className="relative">
            <span
              className={cn(
                "absolute -left-[21px] top-1 size-2 rounded-full",
                e.is_error ? "bg-red-500" : "bg-blue-500",
              )}
            />
            <div className="flex items-baseline gap-2">
              <p className={cn("text-sm", e.is_error && "text-red-500")}>{e.text}</p>
              <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground">
                {timeAgo(e.created_at)}
              </span>
            </div>
            {e.worker && <p className="text-xs text-muted-foreground">{e.worker}</p>}
          </li>
        ))}
      </ol>
    </ScrollArea>
  );
}

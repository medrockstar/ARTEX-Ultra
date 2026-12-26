"use client";

import { CheckCircle2Icon, CircleDashedIcon } from "lucide-react";

import { ScrollArea } from "@/components/ui/scroll-area";

export function CockpitGoalsPanel({ goals }: { goals: { title: string; met: boolean }[] }) {
  if (goals.length === 0) return <p className="text-xs text-muted-foreground">No goals yet.</p>;
  const met = goals.filter((g) => g.met).length;
  return (
    <div className="flex h-full min-h-0 flex-col gap-2">
      <p className="text-xs text-muted-foreground">
        {met}/{goals.length} met
      </p>
      <ScrollArea className="min-h-0 flex-1 pr-2">
        <ul className="space-y-1.5">
          {goals.map((g, i) => (
            <li key={i} className="flex items-start gap-2 text-sm">
              {g.met ? (
                <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-emerald-500" />
              ) : (
                <CircleDashedIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              )}
              <span className={g.met ? "text-muted-foreground line-through" : ""}>{g.title}</span>
            </li>
          ))}
        </ul>
      </ScrollArea>
    </div>
  );
}

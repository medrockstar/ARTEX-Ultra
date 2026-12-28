"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { RefreshCwIcon } from "lucide-react";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";

// Shape of GET /api/system/roadmap. `available` is false when the build does not
// ship the backlog document (the endpoint answers 404 in that case).
interface RoadmapPayload {
  markdown: string;
  modified: string;
  available: boolean;
}

type LoadState = "loading" | "ready" | "missing" | "error";

export default function RoadmapPage() {
  const t = useTranslations("roadmap");
  const [state, setState] = React.useState<LoadState>("loading");
  const [data, setData] = React.useState<RoadmapPayload | null>(null);

  const load = React.useCallback(async () => {
    setState("loading");
    try {
      const res = await fetch("/api/system/roadmap", { cache: "no-store" });
      if (res.status === 404) {
        setState("missing");
        setData(null);
        return;
      }
      if (!res.ok) {
        setState("error");
        return;
      }
      const body = (await res.json()) as RoadmapPayload;
      setData(body);
      setState(body?.available ? "ready" : "missing");
    } catch {
      setState("error");
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const modified = data?.modified ? new Date(data.modified) : null;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-3">
        <div className="flex min-w-0 flex-col gap-0.5">
          <h1 className="text-lg font-semibold tracking-tight">{t("title")}</h1>
          <p className="text-muted-foreground text-xs">
            {state === "ready" && modified
              ? t("subtitleUpdated", { when: modified.toLocaleString() })
              : t("subtitle")}
          </p>
        </div>
        <Button
          size="sm"
          variant="outline"
          className="ml-auto shrink-0"
          disabled={state === "loading"}
          onClick={() => void load()}
        >
          <RefreshCwIcon
            className={
              state === "loading" ? "size-3.5 animate-spin" : "size-3.5"
            }
          />
          {t("refresh")}
        </Button>
      </div>
      <div className="min-w-0">
        {state === "loading" && !data ? (
          <p className="text-muted-foreground text-sm">{t("loading")}</p>
        ) : state === "missing" ? (
          <div className="max-w-prose space-y-1.5 rounded-xl border border-dashed p-4">
            <p className="text-sm font-medium">{t("missingTitle")}</p>
            <p className="text-muted-foreground text-sm">{t("missingHint")}</p>
          </div>
        ) : state === "error" ? (
          <p className="text-destructive text-sm">{t("error")}</p>
        ) : data ? (
          <div className="mx-auto max-w-4xl rounded-xl border bg-card p-4 shadow-sm md:p-6">
            <Markdown text={data.markdown} />
          </div>
        ) : null}
      </div>
    </div>
  );
}

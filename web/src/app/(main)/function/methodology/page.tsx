"use client";

import * as React from "react";

import { ListChecksIcon, Loader2Icon, RefreshCwIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { ApiError, api } from "@/lib/api";
import type { Task, TaskPhase, TaskPhaseStatus } from "@/lib/types";

// METHODOLOGY_PHASES mirrors the backend's canonical PTES pipeline order. The
// server returns rows already ordered; this list is used only for the localized
// label lookup of each phase_key.
const METHODOLOGY_PHASES = [
  "preengagement",
  "recon",
  "enum",
  "vuln-analysis",
  "exploitation",
  "post-exploit",
  "privesc",
  "lateral",
  "looting",
  "reporting",
] as const;

// PHASE_STATUS_TONE picks a badge tone per methodology status.
const PHASE_STATUS_TONE: Record<string, string> = {
  pending: "bg-muted text-muted-foreground",
  active: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  done: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  skipped: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
};

// fmtTs renders an ISO timestamp as YYYY-MM-DD HH:MM:SS, local time; "—" when absent.
function fmtTs(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "—";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export default function MethodologyPage() {
  const t = useTranslations("methodologyPage");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState<string>("");
  const [phases, setPhases] = React.useState<TaskPhase[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [transitioning, setTransitioning] = React.useState(false);

  // Phase close dialog: target phase + exit note; done requires a note.
  const [closePhase, setClosePhase] = React.useState<TaskPhase | null>(null);
  const [exitNote, setExitNote] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .tasks()
      .then((r) => {
        if (!alive) return;
        setTasks(r.tasks);
        if (!taskId && r.tasks.length > 0) setTaskId(r.tasks[0].id);
      })
      .catch(() => {
        /* list failures leave the selector empty; the empty state explains why */
      });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadPhases = React.useCallback(
    async (id: string) => {
      if (!id) {
        setPhases([]);
        return;
      }
      setLoading(true);
      try {
        const r = await api.methodologyPhases(id);
        setPhases(r.phases ?? []);
      } catch (e) {
        setPhases([]);
        toast.error((e as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  React.useEffect(() => {
    void loadPhases(taskId);
  }, [taskId, loadPhases]);

  async function transition(phaseKey: string, status: TaskPhaseStatus, note = "") {
    if (!taskId) return;
    setTransitioning(true);
    try {
      const r = await api.methodologyPhaseStatus(taskId, phaseKey, status, note);
      setPhases(r.phases ?? []);
      toast.success(t("statusUpdated"));
    } catch (e) {
      // API validation errors (sequence / exit-note) surface inline via toast.
      const msg = e instanceof ApiError ? e.message : (e as Error).message;
      toast.error(msg);
    } finally {
      setTransitioning(false);
    }
  }

  function openCloseDialog(p: TaskPhase) {
    setClosePhase(p);
    setExitNote("");
  }

  async function confirmClose() {
    if (!closePhase) return;
    const note = exitNote.trim();
    if (!note) return; // dialog disables confirm; guard kept for safety
    const phaseKey = closePhase.phase_key;
    setClosePhase(null);
    await transition(phaseKey, "done", note);
  }

  const canSubmit = exitNote.trim().length > 0;

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center gap-2.5">
        <ListChecksIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="text-lg font-semibold leading-tight">{t("title")}</h1>
          <p className="text-sm text-muted-foreground mt-0.5">{t("subtitle")}</p>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <Select value={taskId} onValueChange={(v) => setTaskId(v)}>
          <SelectTrigger className="w-[340px]">
            <SelectValue placeholder={t("taskPlaceholder")} />
          </SelectTrigger>
          <SelectContent>
            {tasks.map((tk) => (
              <SelectItem key={tk.id} value={tk.id}>
                {tk.name || tk.description || tk.id}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button size="sm" variant="outline" onClick={() => void loadPhases(taskId)} disabled={!taskId || loading}>
          {loading ? <Loader2Icon className="h-4 w-4 animate-spin" /> : <RefreshCwIcon className="h-4 w-4" />}
          {t("refresh")}
        </Button>
      </div>

      {!taskId ? (
        <Card>
          <CardContent className="p-8 text-sm text-muted-foreground">{t("noTasks")}</CardContent>
        </Card>
      ) : (
        <Card>
          <CardContent className="p-0">
            {loading && phases.length === 0 ? (
              <p className="p-6 text-sm text-muted-foreground">{t("loading")}</p>
            ) : phases.length === 0 ? (
              <p className="p-6 text-sm text-muted-foreground">{t("empty")}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="w-[60px]">#</TableHead>
                    <TableHead>{t("colPhase")}</TableHead>
                    <TableHead className="w-[110px]">{t("colStatus")}</TableHead>
                    <TableHead className="w-[180px]">{t("colEntered")}</TableHead>
                    <TableHead className="w-[180px]">{t("colExited")}</TableHead>
                    <TableHead>{t("colExitNote")}</TableHead>
                    <TableHead className="w-[150px]" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {phases.map((p) => {
                    const label = t.has(`phase.${p.phase_key}`) ? t(`phase.${p.phase_key}`) : p.phase_key;
                    const isDone = p.status === "done";
                    const isSkipped = p.status === "skipped";
                    const closed = isDone || isSkipped;
                    return (
                      <TableRow key={p.phase_key}>
                        <TableCell className="text-muted-foreground">{p.position}</TableCell>
                        <TableCell className="font-medium">{label}</TableCell>
                        <TableCell>
                          <Badge variant="secondary" className={PHASE_STATUS_TONE[p.status] ?? ""}>
                            {t.has(`status.${p.status}`) ? t(`status.${p.status}`) : p.status}
                          </Badge>
                          {transitioning && p.status === "active" ? (
                            <Loader2Icon className="ml-2 h-3 w-3 animate-spin text-muted-foreground" />
                          ) : null}
                        </TableCell>
                        <TableCell className="text-muted-foreground">{fmtTs(p.entered_at)}</TableCell>
                        <TableCell className="text-muted-foreground">{fmtTs(p.exited_at)}</TableCell>
                        <TableCell className="max-w-[340px]">
                          <span className="block truncate" title={p.exit_note || undefined}>
                            {p.exit_note || "—"}
                          </span>
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            {p.status === "pending" ? (
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={transitioning}
                                onClick={() => void transition(p.phase_key, "active")}
                              >
                                {t("start")}
                              </Button>
                            ) : null}
                            {isDone ? (
                              <Button size="sm" variant="outline" disabled={transitioning} onClick={() => openCloseDialog(p)}>
                                {t("editNote")}
                              </Button>
                            ) : null}
                            {!closed ? (
                              <Button
                                size="sm"
                                disabled={transitioning}
                                onClick={() => openCloseDialog(p)}
                              >
                                {t("close")}
                              </Button>
                            ) : null}
                            {p.status === "pending" ? (
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={transitioning}
                                onClick={() => void transition(p.phase_key, "skipped")}
                              >
                                {t("skip")}
                              </Button>
                            ) : null}
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}

      <Dialog open={closePhase !== null} onOpenChange={(open) => (open ? null : setClosePhase(null))}>
        <DialogContent className="sm:max-w-[520px]">
          <DialogHeader>
            <DialogTitle>
              {closePhase && t.has(`phase.${closePhase.phase_key}`)
                ? t("closeTitle", { phase: t(`phase.${closePhase.phase_key}`) })
                : t("closeTitleFallback")}
            </DialogTitle>
            <DialogDescription>{t("closeDescription")}</DialogDescription>
          </DialogHeader>
          <Textarea
            value={exitNote}
            onChange={(e) => setExitNote(e.target.value)}
            placeholder={t("notePlaceholder")}
            rows={4}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setClosePhase(null)}>
              {t("cancel")}
            </Button>
            <Button disabled={!canSubmit || transitioning} onClick={() => void confirmClose()}>
              {t("confirmClose")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

import { useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { Grid3X3, Waypoints } from "lucide-react";
import { useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  getAttackMatrix,
  getEngagement,
  getKillchainCoverage,
  listKillchainEvents,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";
import { useEventStream } from "@/lib/use-event-stream";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function KillchainPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/killchain" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [selectedTactic, setSelectedTactic] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const coverage = useQuery({
    queryKey: ["engagement", engagementId, "killchain"],
    queryFn: () => getKillchainCoverage(engagementId),
  });
  const events = useQuery({
    queryKey: ["engagement", engagementId, "killchain-events", statusFilter],
    queryFn: () =>
      listKillchainEvents(engagementId, {
        ...(statusFilter ? { status: statusFilter } : {}),
      }),
  });
  const matrix = useQuery({
    queryKey: ["engagement", engagementId, "attack-matrix"],
    queryFn: () => getAttackMatrix(engagementId),
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  };
  const streamStatus = useEventStream(
    `/api/v1/engagements/${engagementId}/stream?types=killchain.updated,objective.updated`,
    {
      onUnauthorized: () => {
        void navigate({ to: "/login", replace: true });
      },
      events: {
        "killchain.updated": refresh,
        "objective.updated": refresh,
      },
    },
  );

  const tactics = matrix.data?.tactics ?? [];
  useEffect(() => {
    if (selectedTactic) {
      return;
    }
    const active = tactics.find((tactic) => tactic.tested_count > 0) ?? tactics[0];
    if (active) {
      setSelectedTactic(active.tactic);
    }
  }, [selectedTactic, tactics]);

  const activeTactic = tactics.find((tactic) => tactic.tactic === selectedTactic) ?? null;
  const stages = coverage.data?.stages ?? [];
  const eventList = events.data ?? [];

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-7xl space-y-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Phase 4 · kill chain &amp; ATT&amp;CK
            </p>
            <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Adaptive Kill Chain &amp; ATT&amp;CK Coverage
            </h1>
            <p className="text-sm text-muted-foreground">
              {engagement.data?.name ?? "Engagement"} · 14 canonical stages, persisted
              transitions, and catalog-wide technique coverage.
            </p>
            <p className="text-xs text-muted-foreground">Live stream: {streamStatus}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/graph" params={{ engagementId }}>
                Attack Graph
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId" params={{ engagementId }}>
                Engagement overview
              </Link>
            </Button>
          </div>
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Waypoints className="size-4" aria-hidden="true" />
              Adaptive board
            </CardTitle>
            <CardDescription>
              Stage cards show objective targets and kill-chain event outcomes. Transitions can
              skip, loop, or replan; every transition is recorded.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ol className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {stages.map((stage) => (
                <li
                  key={stage.stage}
                  className={`rounded-lg border p-3 ${
                    stage.event_count > 0
                      ? "border-cyan-700/70 bg-cyan-950/20"
                      : "border-border bg-background/40"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="text-[10px] uppercase tracking-wide text-muted-foreground">
                        {stage.order}. {stage.tactic}
                      </p>
                      <p className="text-sm font-medium">{stage.stage}</p>
                    </div>
                    {stage.requires_critical_approval ? (
                      <Badge variant="warning">approval</Badge>
                    ) : null}
                  </div>
                  <p className="mt-2 text-xs text-muted-foreground">
                    {stage.objective_count} objective(s) · {stage.event_count} event(s)
                  </p>
                  <div className="mt-2 flex flex-wrap gap-1 text-[10px]">
                    <Badge variant="outline">ok {stage.succeeded}</Badge>
                    <Badge variant="outline">fail {stage.failed}</Badge>
                    <Badge variant="outline">plan {stage.planned}</Badge>
                  </div>
                  {stage.latest_event_at ? (
                    <p className="mt-2 text-[10px] text-muted-foreground">
                      latest {new Date(stage.latest_event_at).toLocaleString()}
                    </p>
                  ) : null}
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>

        <div className="grid gap-6 xl:grid-cols-[360px_1fr]">
          <Card>
            <CardHeader>
              <CardTitle>Kill-chain events</CardTitle>
              <CardDescription>Newest transitions first.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <select
                aria-label="Filter events by status"
                className={selectClass}
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value)}
              >
                <option value="">Any status</option>
                {["planned", "running", "succeeded", "failed", "skipped", "blocked"].map(
                  (status) => (
                    <option key={status} value={status}>
                      {status}
                    </option>
                  ),
                )}
              </select>
              <ul className="space-y-2">
                {eventList.map((event) => (
                  <li
                    key={event.id}
                    className="rounded-md border border-border bg-background/40 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium">
                        {event.from_stage} → {event.to_stage}
                      </span>
                      <Badge variant={event.status === "succeeded" ? "success" : "outline"}>
                        {event.status}
                      </Badge>
                    </div>
                    <p className="mt-1 text-muted-foreground">
                      {event.tactic}
                      {event.technique ? ` · ${event.technique}` : ""} ·{" "}
                      {new Date(event.created_at).toLocaleString()}
                    </p>
                    {typeof event.evidence.reason === "string" ? (
                      <p className="mt-1 break-words text-muted-foreground">
                        {event.evidence.reason}
                      </p>
                    ) : null}
                  </li>
                ))}
                {eventList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No kill-chain events yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Grid3X3 className="size-4" aria-hidden="true" />
                ATT&amp;CK coverage matrix
              </CardTitle>
              <CardDescription>
                Complete catalog coverage. {matrix.data?.totals.tested ?? 0} of{" "}
                {matrix.data?.totals.techniques ?? 0} techniques have activity.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap gap-2">
                {tactics.map((tactic) => (
                  <button
                    key={tactic.tactic}
                    type="button"
                    className={`rounded-md border px-2 py-1 text-left text-[11px] ${
                      tactic.tactic === selectedTactic
                        ? "border-cyan-400 bg-cyan-950/40"
                        : "border-border bg-background/40"
                    }`}
                    onClick={() => setSelectedTactic(tactic.tactic)}
                  >
                    <span className="block font-medium">{tactic.tactic_name}</span>
                    <span className="text-muted-foreground">
                      {tactic.tested_count}/{tactic.technique_count} tested
                    </span>
                  </button>
                ))}
              </div>

              {activeTactic ? (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-border text-left text-muted-foreground">
                        <th className="p-2">Technique</th>
                        <th className="p-2">Name</th>
                        <th className="p-2">Objectives</th>
                        <th className="p-2">Findings</th>
                        <th className="p-2">Events</th>
                        <th className="p-2">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeTactic.techniques.map((technique) => (
                        <tr key={technique.technique} className="border-b border-border/60">
                          <td className="p-2 font-mono">{technique.technique}</td>
                          <td className="p-2">
                            {technique.parent ? <span className="text-muted-foreground">└ </span> : null}
                            {technique.name}
                          </td>
                          <td className="p-2">{technique.objective_count}</td>
                          <td className="p-2">{technique.finding_count}</td>
                          <td className="p-2">
                            {technique.succeeded} ok / {technique.failed} fail /{" "}
                            {technique.planned} planned
                          </td>
                          <td className="p-2">
                            <Badge
                              variant={
                                technique.not_tested
                                  ? "outline"
                                  : technique.failed > 0
                                    ? "warning"
                                    : "success"
                              }
                            >
                              {technique.not_tested ? "not tested" : "tested"}
                            </Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">No ATT&amp;CK matrix data.</p>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </AppShell>
  );
}
import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { Activity, BookOpen, Play, Square } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  cancelPlaybookRun,
  cancelRun,
  errorMessage,
  getEngagement,
  listEngagementRuns,
  listPlaybookRuns,
  listPlaybooks,
  runPlaybook,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function RunsPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/runs" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedSlug, setSelectedSlug] = useState("");
  const [inputsText, setInputsText] = useState("{}");

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const runs = useQuery({
    queryKey: ["engagement", engagementId, "runs"],
    queryFn: () => listEngagementRuns(engagementId),
  });
  const playbookRuns = useQuery({
    queryKey: ["engagement", engagementId, "playbook-runs"],
    queryFn: () => listPlaybookRuns(engagementId),
  });
  const playbooks = useQuery({ queryKey: ["playbooks"], queryFn: listPlaybooks });

  const playbookList = playbooks.data ?? [];
  useEffect(() => {
    if (playbookList[0] && !selectedSlug) {
      setSelectedSlug(playbookList[0].slug);
    }
  }, [playbookList, selectedSlug]);

  useEffect(() => {
    const source = new EventSource(
      `/api/v1/engagements/${engagementId}/stream?types=run.started,run.finished,playbook.run.updated,playbook.step.updated`,
      { withCredentials: true },
    );
    const refresh = () => {
      void queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
    };
    for (const type of [
      "run.started",
      "run.finished",
      "playbook.run.updated",
      "playbook.step.updated",
    ]) {
      source.addEventListener(type, refresh);
    }
    return () => {
      for (const type of [
        "run.started",
        "run.finished",
        "playbook.run.updated",
        "playbook.step.updated",
      ]) {
        source.removeEventListener(type, refresh);
      }
      source.close();
    };
  }, [engagementId, queryClient]);

  const canWrite =
    engagement.data !== undefined &&
    (user.roles.includes("admin") ||
      (user.roles.includes("operator") && engagement.data.membership_role !== "viewer"));

  async function refresh(): Promise<void> {
    await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  }

  const runMutation = useMutation({
    mutationFn: () => {
      let parsed: Record<string, unknown> = {};
      if (inputsText.trim()) {
        const candidate = JSON.parse(inputsText) as unknown;
        if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
          throw new Error("inputs must be a JSON object");
        }
        parsed = candidate as Record<string, unknown>;
      }
      return runPlaybook(engagementId, selectedSlug, { inputs: parsed });
    },
    onSuccess: async (run) => {
      setNotice(`Playbook run ${run.id.slice(0, 8)} ${run.status}.`);
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const cancelPlaybookMutation = useMutation({
    mutationFn: (runId: string) => cancelPlaybookRun(runId),
    onSuccess: async () => {
      setNotice("Playbook run cancelled.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const cancelRunMutation = useMutation({
    mutationFn: (runId: string) => cancelRun(runId),
    onSuccess: async () => {
      setNotice("Agent run cancelled.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  const runList = runs.data ?? [];
  const playbookRunList = playbookRuns.data ?? [];

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Phase 3 · runs &amp; playbooks
            </p>
            <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Runs &amp; Playbooks
            </h1>
            <p className="text-sm text-muted-foreground">
              {engagement.data?.name ?? "Engagement"} · agent runs and playbook executions with
              step-level status and approval gates.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/chat" params={{ engagementId }}>
                Chat &amp; Findings
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/traffic" params={{ engagementId }}>
                Traffic &amp; Evidence
              </Link>
            </Button>
          </div>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Activity className="size-4" aria-hidden="true" />
                Agent runs
              </CardTitle>
              <CardDescription>Planner/executor runs for this engagement.</CardDescription>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2">
                {runList.map((run) => (
                  <li
                    key={run.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/40 px-3 py-2 text-sm"
                  >
                    <div>
                      <p className="font-mono text-xs">{run.id}</p>
                      <p className="text-xs text-muted-foreground">
                        {run.status} · stage {run.stage ?? "—"}
                        {run.error ? ` · ${run.error}` : ""}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="outline">{run.status}</Badge>
                      {canWrite && (run.status === "queued" || run.status === "running") ? (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={cancelRunMutation.isPending}
                          onClick={() => cancelRunMutation.mutate(run.id)}
                        >
                          <Square className="size-3.5" aria-hidden="true" />
                          Cancel
                        </Button>
                      ) : null}
                    </div>
                  </li>
                ))}
                {runList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No agent runs yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          {canWrite ? (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BookOpen className="size-4" aria-hidden="true" />
                  Start playbook
                </CardTitle>
                <CardDescription>
                  Runs execute steps in dependency order and pause at approval gates.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-3"
                  onSubmit={(event) => submit(event, () => runMutation.mutate())}
                >
                  <div className="space-y-1">
                    <Label htmlFor="playbook-slug">Playbook</Label>
                    <select
                      id="playbook-slug"
                      className={selectClass}
                      value={selectedSlug}
                      onChange={(event) => setSelectedSlug(event.target.value)}
                      required
                    >
                      <option value="">Select a playbook…</option>
                      {playbookList.map((playbook) => (
                        <option key={playbook.id} value={playbook.slug}>
                          {playbook.slug} (v{playbook.version})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="playbook-inputs">Inputs (JSON object)</Label>
                    <Input
                      id="playbook-inputs"
                      value={inputsText}
                      onChange={(event) => setInputsText(event.target.value)}
                    />
                  </div>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={runMutation.isPending || !selectedSlug}
                  >
                    <Play className="size-3.5" aria-hidden="true" />
                    Run playbook
                  </Button>
                </form>
              </CardContent>
            </Card>
          ) : null}
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Playbook runs</CardTitle>
            <CardDescription>
              Step statuses update live over SSE; approval-gated steps wait for operator
              decisions in Chat &amp; Approvals.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <ul className="space-y-2">
              {playbookRunList.map((run) => (
                <li
                  key={run.id}
                  className="rounded-md border border-border bg-background/40 px-3 py-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-sm font-medium">
                        {run.playbook_slug ?? run.playbook_id}{" "}
                        <span className="font-mono text-xs text-muted-foreground">
                          {run.id.slice(0, 8)}
                        </span>
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {run.status}
                        {run.error ? ` · ${run.error}` : ""}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge
                        variant={
                          run.status === "succeeded"
                            ? "outline"
                            : run.status === "failed"
                              ? "warning"
                              : "secondary"
                        }
                      >
                        {run.status}
                      </Badge>
                      {canWrite &&
                      (run.status === "pending" ||
                        run.status === "running" ||
                        run.status === "waiting_approval") ? (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={cancelPlaybookMutation.isPending}
                          onClick={() => cancelPlaybookMutation.mutate(run.id)}
                        >
                          Cancel
                        </Button>
                      ) : null}
                    </div>
                  </div>
                  <ol className="mt-2 space-y-1 text-xs">
                    {run.steps.map((step) => (
                      <li
                        key={step.id}
                        className="flex flex-wrap items-center justify-between gap-2 font-mono text-muted-foreground"
                      >
                        <span>
                          {step.step_key} · attempt {step.attempt}
                          {step.approval_id ? ` · approval ${step.approval_id.slice(0, 8)}` : ""}
                        </span>
                        <span>
                          {step.status}
                          {step.error ? ` (${step.error})` : ""}
                        </span>
                      </li>
                    ))}
                  </ol>
                </li>
              ))}
              {playbookRunList.length === 0 ? (
                <li className="text-xs text-muted-foreground">No playbook runs yet.</li>
              ) : null}
            </ul>
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}

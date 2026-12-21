import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import {
  Activity,
  BookOpen,
  FileText,
  Globe,
  MessageSquare,
  Network,
  Play,
  Plus,
  RadioTower,
  ShieldAlert,
  Square,
  Terminal,
  Waypoints,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  cancelObjective,
  createCompany,
  createObjective,
  createScopeRule,
  createTarget,
  errorMessage,
  executeObjective,
  getEngagement,
  getEngagementLogs,
  getEngagementStats,
  killEngagement,
  listC2Sessions,
  listCompanies,
  listObjectives,
  listScopeRules,
  listTargets,
  resetEngagementKillswitch,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const STAGES = [
  "reconnaissance",
  "resource_development",
  "initial_access",
  "execution",
  "persistence",
  "privilege_escalation",
  "defense_evasion",
  "credential_access",
  "discovery",
  "lateral_movement",
  "collection",
  "command_and_control",
  "exfiltration",
  "impact",
] as const;

interface LiveLogLine {
  key: string;
  level: string;
  source: string;
  message: string;
  created_at: string;
}

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function EngagementDetailPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<string | null>(null);

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const companies = useQuery({
    queryKey: ["engagement", engagementId, "companies"],
    queryFn: () => listCompanies(engagementId),
  });
  const targets = useQuery({
    queryKey: ["engagement", engagementId, "targets"],
    queryFn: () => listTargets(engagementId),
  });
  const scopeRules = useQuery({
    queryKey: ["engagement", engagementId, "scope-rules"],
    queryFn: () => listScopeRules(engagementId),
  });
  const objectives = useQuery({
    queryKey: ["engagement", engagementId, "objectives"],
    queryFn: () => listObjectives(engagementId),
  });
  const c2Sessions = useQuery({
    queryKey: ["engagement", engagementId, "c2-sessions"],
    queryFn: () => listC2Sessions(engagementId),
  });
  const stats = useQuery({
    queryKey: ["engagement", engagementId, "stats"],
    queryFn: () => getEngagementStats(engagementId),
  });
  const logs = useQuery({
    queryKey: ["engagement", engagementId, "logs"],
    queryFn: () => getEngagementLogs(engagementId, 50),
  });

  const [liveLogs, setLiveLogs] = useState<LiveLogLine[]>([]);
  useEffect(() => {
    if (!logs.data) {
      return;
    }
    setLiveLogs(
      logs.data.items.map((item) => ({
        key: `history-${item.id}`,
        level: item.level,
        source: item.source,
        message: item.message,
        created_at: item.created_at,
      })),
    );
  }, [logs.data]);

  useEffect(() => {
    const source = new EventSource(
      `/api/v1/engagements/${engagementId}/stream?types=log,run.started,run.finished,objective.updated`,
      { withCredentials: true },
    );
    const onLog = (event: MessageEvent<string>) => {
      try {
        const envelope = JSON.parse(event.data) as {
          engagement_id?: string | null;
          data?: { level?: string; source?: string; message?: string };
        };
        if (envelope.engagement_id !== engagementId || !envelope.data?.message) {
          return;
        }
        const line: LiveLogLine = {
          key: `live-${event.lastEventId}-${Date.now()}`,
          level: envelope.data.level ?? "info",
          source: envelope.data.source ?? "sekira",
          message: envelope.data.message,
          created_at: new Date().toISOString(),
        };
        setLiveLogs((current) => [line, ...current].slice(0, 100));
      } catch {
        // Ignore malformed frames; the server sends versioned JSON envelopes.
      }
    };
    const onLifecycle = (event: MessageEvent<string>) => {
      try {
        const envelope = JSON.parse(event.data) as { engagement_id?: string | null };
        if (envelope.engagement_id !== engagementId) {
          return;
        }
        // Refresh objective and run-derived queries as the worker advances.
        void queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
      } catch {
        // Ignore malformed lifecycle frames.
      }
    };
    source.addEventListener("log", onLog as EventListener);
    source.addEventListener("run.started", onLifecycle as EventListener);
    source.addEventListener("run.finished", onLifecycle as EventListener);
    source.addEventListener("objective.updated", onLifecycle as EventListener);
    return () => {
      source.removeEventListener("log", onLog as EventListener);
      source.removeEventListener("run.started", onLifecycle as EventListener);
      source.removeEventListener("run.finished", onLifecycle as EventListener);
      source.removeEventListener("objective.updated", onLifecycle as EventListener);
      source.close();
    };
  }, [engagementId, queryClient]);

  const [companyName, setCompanyName] = useState("");
  const [targetCompany, setTargetCompany] = useState("");
  const [targetKind, setTargetKind] = useState("host");
  const [targetValue, setTargetValue] = useState("");
  const [ruleAction, setRuleAction] = useState("allow");
  const [rulePattern, setRulePattern] = useState("");
  const [rulePorts, setRulePorts] = useState("");
  const [objectiveTitle, setObjectiveTitle] = useState("");
  const [objectiveStage, setObjectiveStage] = useState<string>("reconnaissance");
  const [objectiveTechnique, setObjectiveTechnique] = useState("");
  const [objectiveRisk, setObjectiveRisk] = useState("medium");
  const [objectiveC2Session, setObjectiveC2Session] = useState("");

  useEffect(() => {
    const firstCompany = companies.data?.[0];
    if (firstCompany && !targetCompany) {
      setTargetCompany(firstCompany.id);
    }
  }, [companies.data, targetCompany]);

  async function refreshEngagement(): Promise<void> {
    await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  }

  const companyMutation = useMutation({
    mutationFn: () => createCompany(engagementId, { name: companyName.trim() }),
    onSuccess: async () => {
      setCompanyName("");
      await refreshEngagement();
    },
  });

  const targetMutation = useMutation({
    mutationFn: () =>
      createTarget(engagementId, {
        company_id: targetCompany,
        kind: targetKind,
        value: targetValue.trim(),
      }),
    onSuccess: async () => {
      setTargetValue("");
      await refreshEngagement();
    },
  });

  const ruleMutation = useMutation({
    mutationFn: () => {
      const ports = rulePorts
        .split(",")
        .map((part) => Number.parseInt(part.trim(), 10))
        .filter((value) => Number.isFinite(value));
      return createScopeRule(engagementId, {
        action: ruleAction,
        target_pattern: rulePattern.trim(),
        ...(ports.length > 0 ? { ports } : {}),
      });
    },
    onSuccess: async () => {
      setRulePattern("");
      setRulePorts("");
      await refreshEngagement();
    },
  });

  const objectiveMutation = useMutation({
    mutationFn: () =>
      createObjective(engagementId, {
        title: objectiveTitle.trim(),
        target_stage: objectiveStage,
        risk_level: objectiveRisk,
        ...(objectiveTechnique.trim()
          ? { attack_technique: objectiveTechnique.trim() }
          : {}),
        ...(objectiveC2Session ? { c2_session_id: objectiveC2Session } : {}),
      }),
    onSuccess: async () => {
      setObjectiveTitle("");
      setObjectiveTechnique("");
      setObjectiveC2Session("");
      await refreshEngagement();
    },
  });

  const executeMutation = useMutation({
    mutationFn: (objectiveId: string) => executeObjective(objectiveId),
    onSuccess: async (run) => {
      // Worker mode returns a queued run; only inline mode has already
      // finished. Live run/objective SSE events refresh the page afterwards.
      setNotice(
        run.status === "queued"
          ? `Run ${run.id.slice(0, 8)} queued.`
          : `Run ${run.id.slice(0, 8)} finished with status ${run.status}.`,
      );
      await refreshEngagement();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const cancelMutation = useMutation({
    mutationFn: (objectiveId: string) => cancelObjective(objectiveId),
    onSuccess: async () => {
      setNotice("Objective cancelled.");
      await refreshEngagement();
    },
  });

  const killSwitchMutation = useMutation({
    mutationFn: () => killEngagement(engagementId),
    onSuccess: async (result) => {
      setNotice(
        `Kill switch engaged: ${result.cancelled_runs} runs, ${result.killed_shell_sessions} shells, ${result.killed_c2_sessions} C2 sessions stopped.`,
      );
      await refreshEngagement();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const resetKillSwitchMutation = useMutation({
    mutationFn: () => resetEngagementKillswitch(engagementId),
    onSuccess: async () => {
      setNotice("Kill switch reset.");
      await refreshEngagement();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const canWrite =
    engagement.data !== undefined &&
    user.roles.some((role) => role === "admin" || role === "operator") &&
    engagement.data.membership_role !== "viewer";

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  const companyList = companies.data ?? [];
  const targetList = targets.data ?? [];
  const ruleList = scopeRules.data ?? [];
  const objectiveList = objectives.data ?? [];
  const activeC2Sessions = (c2Sessions.data ?? []).filter(
    (session) => session.status !== "stopped" && session.status !== "killed",
  );
  const statsTotals = stats.data?.totals;

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Engagement overview
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
            {engagement.data?.name ?? "Engagement"}
          </h1>
          <p className="text-sm text-muted-foreground">
            {engagement.data?.client_name ?? "No client name"} · status{" "}
            {engagement.data?.status ?? "…"} · membership{" "}
            {engagement.data?.membership_role ?? "admin"}
          </p>
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/sessions" params={{ engagementId }}>
                <RadioTower className="size-4" aria-hidden="true" />
                Sessions &amp; C2
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/terminal" params={{ engagementId }}>
                <Terminal className="size-4" aria-hidden="true" />
                Terminal
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/chat" params={{ engagementId }}>
                <MessageSquare className="size-4" aria-hidden="true" />
                Chat &amp; Findings
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/runs" params={{ engagementId }}>
                <BookOpen className="size-4" aria-hidden="true" />
                Runs &amp; Playbooks
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/traffic" params={{ engagementId }}>
                <Globe className="size-4" aria-hidden="true" />
                Traffic &amp; Evidence
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/killchain" params={{ engagementId }}>
                <Waypoints className="size-4" aria-hidden="true" />
                Kill Chain &amp; ATT&amp;CK
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/graph" params={{ engagementId }}>
                <Network className="size-4" aria-hidden="true" />
                Attack Graph
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/reports" params={{ engagementId }}>
                <FileText className="size-4" aria-hidden="true" />
                Reports
              </Link>
            </Button>
            {canWrite && engagement.data?.kill_switched_at ? (
              <Button
                size="sm"
                variant="outline"
                disabled={resetKillSwitchMutation.isPending}
                onClick={() => resetKillSwitchMutation.mutate()}
              >
                Reset kill switch
              </Button>
            ) : null}
            {canWrite && !engagement.data?.kill_switched_at ? (
              <Button
                size="sm"
                variant="destructive"
                disabled={killSwitchMutation.isPending}
                onClick={() => killSwitchMutation.mutate()}
              >
                <ShieldAlert className="size-4" aria-hidden="true" />
                Kill switch
              </Button>
            ) : null}
          </div>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <SummaryCard
            label="LLM requests"
            value={String(statsTotals?.request_count ?? 0)}
            detail={`${statsTotals?.successes ?? 0} succeeded / ${statsTotals?.failures ?? 0} failed`}
          />
          <SummaryCard
            label="Tokens"
            value={String(statsTotals?.total_tokens ?? 0)}
            detail={`${statsTotals?.cache_tokens ?? 0} cached`}
          />
          <SummaryCard
            label="p95 latency"
            value={`${statsTotals?.p95_latency_ms ?? 0} ms`}
            detail={`avg first token ${statsTotals?.avg_first_token_ms ?? 0} ms`}
          />
          <SummaryCard
            label="Agent runs"
            value={String(stats.data?.runs.total_runs ?? 0)}
            detail={`${stats.data?.runs.tool_calls_total ?? 0} tool calls`}
          />
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Companies & targets</CardTitle>
              <CardDescription>Assets used for coverage and scope modelling.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite ? (
                <form
                  onSubmit={(event) => submit(event, () => companyMutation.mutate())}
                  className="flex gap-2"
                >
                  <Input
                    aria-label="Company name"
                    placeholder="Company name"
                    value={companyName}
                    onChange={(event) => setCompanyName(event.target.value)}
                  />
                  <Button type="submit" size="sm" disabled={!companyName.trim()}>
                    <Plus className="size-4" aria-hidden="true" />
                    Company
                  </Button>
                </form>
              ) : null}
              {companyMutation.error ? (
                <p role="alert" className="text-sm text-red-300">
                  {errorMessage(companyMutation.error)}
                </p>
              ) : null}
              <ul className="space-y-1 text-sm">
                {companyList.map((company) => (
                  <li
                    key={company.id}
                    className="flex items-center justify-between rounded-md bg-secondary/40 px-3 py-2"
                  >
                    <span>{company.name}</span>
                    <span className="text-xs text-muted-foreground">
                      {targetList.filter((asset) => asset.company_id === company.id).length}{" "}
                      assets
                    </span>
                  </li>
                ))}
                {companyList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No companies yet.</li>
                ) : null}
              </ul>

              {canWrite && companyList.length > 0 ? (
                <form
                  onSubmit={(event) => submit(event, () => targetMutation.mutate())}
                  className="grid gap-2 sm:grid-cols-[1fr_120px_1fr_auto]"
                >
                  <select
                    aria-label="Target company"
                    className={selectClass}
                    value={targetCompany || companyList[0]?.id || ""}
                    onChange={(event) => setTargetCompany(event.target.value)}
                  >
                    {companyList.map((company) => (
                      <option key={company.id} value={company.id}>
                        {company.name}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Target kind"
                    className={selectClass}
                    value={targetKind}
                    onChange={(event) => setTargetKind(event.target.value)}
                  >
                    {["host", "domain", "ip", "cidr", "url", "service", "other"].map(
                      (kind) => (
                        <option key={kind} value={kind}>
                          {kind}
                        </option>
                      ),
                    )}
                  </select>
                  <Input
                    aria-label="Target value"
                    placeholder="dummy.lab.test"
                    value={targetValue}
                    onChange={(event) => setTargetValue(event.target.value)}
                  />
                  <Button
                    type="submit"
                    size="sm"
                    disabled={!targetValue.trim() || targetCompany === ""}
                  >
                    <Plus className="size-4" aria-hidden="true" />
                    Target
                  </Button>
                </form>
              ) : null}
              {targetMutation.error ? (
                <p role="alert" className="text-sm text-red-300">
                  {errorMessage(targetMutation.error)}
                </p>
              ) : null}
              <ul className="space-y-1 text-sm">
                {targetList.map((asset) => (
                  <li
                    key={asset.id}
                    className="flex items-center justify-between rounded-md bg-background/40 px-3 py-2"
                  >
                    <span className="font-mono text-xs">
                      {asset.kind}:{asset.value}
                    </span>
                    <Badge variant="outline">{asset.status}</Badge>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Scope rules</CardTitle>
              <CardDescription>
                Default is deny. Allow rules authorize patterns; deny rules always win.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite ? (
                <form
                  onSubmit={(event) => submit(event, () => ruleMutation.mutate())}
                  className="grid gap-2 sm:grid-cols-[110px_1fr_100px_auto]"
                >
                  <select
                    aria-label="Scope action"
                    className={selectClass}
                    value={ruleAction}
                    onChange={(event) => setRuleAction(event.target.value)}
                  >
                    <option value="allow">allow</option>
                    <option value="deny">deny</option>
                  </select>
                  <Input
                    aria-label="Scope target pattern"
                    placeholder="10.10.0.0/24"
                    value={rulePattern}
                    onChange={(event) => setRulePattern(event.target.value)}
                  />
                  <Input
                    aria-label="Scope ports"
                    placeholder="80,443"
                    value={rulePorts}
                    onChange={(event) => setRulePorts(event.target.value)}
                  />
                  <Button type="submit" size="sm" disabled={!rulePattern.trim()}>
                    <Plus className="size-4" aria-hidden="true" />
                    Rule
                  </Button>
                </form>
              ) : null}
              {ruleMutation.error ? (
                <p role="alert" className="text-sm text-red-300">
                  {errorMessage(ruleMutation.error)}
                </p>
              ) : null}
              <ul className="space-y-1 text-sm">
                {ruleList.map((rule) => (
                  <li
                    key={rule.id}
                    className="flex items-center justify-between gap-2 rounded-md bg-background/40 px-3 py-2"
                  >
                    <span className="min-w-0 truncate font-mono text-xs">
                      {rule.target_pattern}
                      {rule.ports.length > 0 ? ` : ${rule.ports.join(",")}` : ""}
                    </span>
                    <Badge variant={rule.action === "allow" ? "success" : "warning"}>
                      {rule.action}
                    </Badge>
                  </li>
                ))}
                {ruleList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">
                    No scope rules yet (deny by default).
                  </li>
                ) : null}
              </ul>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Objectives</CardTitle>
            <CardDescription>
              The final kill-chain step to prove. Execution uses read-only Phase 1 tools.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {canWrite ? (
              <form
                onSubmit={(event) => submit(event, () => objectiveMutation.mutate())}
                className="grid gap-2 md:grid-cols-[1fr_180px_140px_140px_180px_auto]"
              >
                <Input
                  aria-label="Objective title"
                  placeholder="Prove read access to dummy data"
                  value={objectiveTitle}
                  onChange={(event) => setObjectiveTitle(event.target.value)}
                />
                <select
                  aria-label="Objective target stage"
                  className={selectClass}
                  value={objectiveStage}
                  onChange={(event) => setObjectiveStage(event.target.value)}
                >
                  {STAGES.map((stage) => (
                    <option key={stage} value={stage}>
                      {stage}
                    </option>
                  ))}
                </select>
                <Input
                  aria-label="Objective technique"
                  placeholder="T1595 (optional)"
                  value={objectiveTechnique}
                  onChange={(event) => setObjectiveTechnique(event.target.value)}
                />
                <select
                  aria-label="Objective risk"
                  className={selectClass}
                  value={objectiveRisk}
                  onChange={(event) => setObjectiveRisk(event.target.value)}
                >
                  {["low", "medium", "high", "critical"].map((level) => (
                    <option key={level} value={level}>
                      {level}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Objective C2 session"
                  className={selectClass}
                  value={objectiveC2Session}
                  onChange={(event) => setObjectiveC2Session(event.target.value)}
                >
                  <option value="">No C2 session</option>
                  {activeC2Sessions.map((session) => (
                    <option key={session.id} value={session.id}>
                      {session.protocol} · {session.status} · {session.id.slice(0, 8)}
                    </option>
                  ))}
                </select>
                <Button type="submit" size="sm" disabled={!objectiveTitle.trim()}>
                  <Plus className="size-4" aria-hidden="true" />
                  Objective
                </Button>
              </form>
            ) : null}
            {objectiveMutation.error ? (
              <p role="alert" className="text-sm text-red-300">
                {errorMessage(objectiveMutation.error)}
              </p>
            ) : null}
            <ul className="space-y-2">
              {objectiveList.map((objective) => (
                <li
                  key={objective.id}
                  className="rounded-lg border border-border bg-background/40 p-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{objective.title}</p>
                      <p className="mt-1 text-xs text-muted-foreground">
                        {objective.target_stage} · {objective.attack_tactic}
                        {objective.attack_technique
                          ? ` · ${objective.attack_technique}`
                          : ""}{" "}
                        · risk {objective.risk_level}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="outline">{objective.status}</Badge>
                      {canWrite ? (
                        <>
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={executeMutation.isPending}
                            onClick={() => executeMutation.mutate(objective.id)}
                          >
                            <Play className="size-3.5" aria-hidden="true" />
                            Execute
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={cancelMutation.isPending}
                            onClick={() => cancelMutation.mutate(objective.id)}
                          >
                            <Square className="size-3.5" aria-hidden="true" />
                            Cancel
                          </Button>
                        </>
                      ) : null}
                    </div>
                  </div>
                </li>
              ))}
              {objectiveList.length === 0 ? (
                <li className="text-xs text-muted-foreground">
                  No objectives yet. Define the final outcome to prove.
                </li>
              ) : null}
            </ul>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-3">
              <div>
                <CardTitle>Live logs</CardTitle>
                <CardDescription>
                  Operational logs streamed over the engagement SSE channel.
                </CardDescription>
              </div>
              <Badge variant="outline">
                <Activity className="mr-1 size-3" aria-hidden="true" />
                {liveLogs.length}
              </Badge>
            </div>
          </CardHeader>
          <CardContent>
            <div className="max-h-80 space-y-1 overflow-y-auto rounded-lg border border-border bg-slate-950/60 p-3 font-mono text-xs">
              {liveLogs.length === 0 ? (
                <p className="text-muted-foreground">
                  <Terminal className="mr-1 inline size-3" aria-hidden="true" />
                  Waiting for log events…
                </p>
              ) : null}
              {liveLogs.map((line) => (
                <div key={line.key} className="flex gap-2">
                  <span className="shrink-0 text-muted-foreground">
                    {line.created_at.slice(11, 19)}
                  </span>
                  <span
                    className={
                      line.level === "error"
                        ? "shrink-0 text-red-400"
                        : line.level === "warning"
                          ? "shrink-0 text-amber-300"
                          : "shrink-0 text-cyan-300"
                    }
                  >
                    {line.level}
                  </span>
                  <span className="shrink-0 text-violet-300">{line.source}</span>
                  <span className="min-w-0 break-words">{line.message}</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}

function SummaryCard({
  label,
  value,
  detail,
}: {
  label: string;
  value: string;
  detail: string;
}) {
  return (
    <Card>
      <CardContent className="p-5">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
          {label}
        </p>
        <p className="mt-2 text-2xl font-semibold">{value}</p>
        <p className="mt-1 text-xs text-muted-foreground">{detail}</p>
      </CardContent>
    </Card>
  );
}
import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { Activity, Play, Plus, RadioTower, ShieldAlert, Square, Terminal } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  checkinC2Session,
  createC2Session,
  createShellSession,
  deleteShellSession,
  errorMessage,
  getEngagement,
  killC2Session,
  killEngagement,
  killShellSession,
  listC2Sessions,
  listShellSessions,
  listTargets,
  resetEngagementKillswitch,
  spawnC2Shell,
  stopC2Session,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function SessionsPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/sessions" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [notice, setNotice] = useState<string | null>(null);
  const [c2Target, setC2Target] = useState("");
  const [c2Protocol, setC2Protocol] = useState("tcp");

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const targets = useQuery({
    queryKey: ["engagement", engagementId, "targets"],
    queryFn: () => listTargets(engagementId),
  });
  const c2Sessions = useQuery({
    queryKey: ["engagement", engagementId, "c2-sessions"],
    queryFn: () => listC2Sessions(engagementId),
  });
  const shellSessions = useQuery({
    queryKey: ["engagement", engagementId, "shell-sessions"],
    queryFn: () => listShellSessions(engagementId),
  });

  useEffect(() => {
    const first = targets.data?.[0];
    if (first && !c2Target) {
      setC2Target(first.id);
    }
  }, [targets.data, c2Target]);

  useEffect(() => {
    const source = new EventSource(
      `/api/v1/engagements/${engagementId}/stream?types=c2.session.updated,system.killswitch,log`,
      { withCredentials: true },
    );
    const refresh = () => {
      void queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
    };
    source.addEventListener("c2.session.updated", refresh);
    source.addEventListener("system.killswitch", refresh);
    source.addEventListener("log", refresh);
    return () => {
      source.removeEventListener("c2.session.updated", refresh);
      source.removeEventListener("system.killswitch", refresh);
      source.removeEventListener("log", refresh);
      source.close();
    };
  }, [engagementId, queryClient]);

  async function refresh(): Promise<void> {
    await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  }

  const shellMutation = useMutation({
    mutationFn: () => createShellSession(engagementId, { mode: "interactive" }),
    onSuccess: async (shell) => {
      setNotice(`Shell session ${shell.id.slice(0, 8)} ready.`);
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const c2Mutation = useMutation({
    mutationFn: () =>
      createC2Session(engagementId, {
        target_asset_id: c2Target,
        protocol: c2Protocol,
      }),
    onSuccess: async (session) => {
      setNotice(`C2 simulated session ${session.id.slice(0, 8)} ${session.status}.`);
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const checkinMutation = useMutation({
    mutationFn: (id: string) => checkinC2Session(id),
    onSuccess: async () => {
      setNotice("Simulated check-in recorded.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const stopMutation = useMutation({
    mutationFn: (id: string) => stopC2Session(id),
    onSuccess: async () => {
      setNotice("C2 session stopped.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const killC2Mutation = useMutation({
    mutationFn: (id: string) => killC2Session(id),
    onSuccess: async () => {
      setNotice("C2 session killed.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const spawnMutation = useMutation({
    mutationFn: (id: string) => spawnC2Shell(id),
    onSuccess: async (shell) => {
      await refresh();
      await navigate({
        to: "/engagements/$engagementId/terminal",
        params: { engagementId },
        search: { session: shell.id },
      });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const killShellMutation = useMutation({
    mutationFn: (id: string) => killShellSession(id),
    onSuccess: async () => {
      setNotice("Shell session killed.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const closeShellMutation = useMutation({
    mutationFn: (id: string) => deleteShellSession(id),
    onSuccess: async () => {
      setNotice("Shell session closed.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const killEngagementMutation = useMutation({
    mutationFn: () => killEngagement(engagementId),
    onSuccess: async (result) => {
      setNotice(
        `Kill switch engaged: ${result.cancelled_runs} runs cancelled, ${result.killed_shell_sessions} shells killed, ${result.killed_c2_sessions} C2 sessions killed.`,
      );
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const resetKillswitchMutation = useMutation({
    mutationFn: () => resetEngagementKillswitch(engagementId),
    onSuccess: async () => {
      setNotice("Engagement kill switch reset.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  // Mirror backend access.can_write: admins bypass membership; operators also
  // need a non-viewer engagement membership role.
  const canWrite =
    engagement.data !== undefined &&
    (user.roles.includes("admin") ||
      (user.roles.includes("operator") && engagement.data.membership_role !== "viewer"));
  const canKill =
    canWrite && (user.roles.includes("admin") || user.roles.includes("operator"));
  const c2List = c2Sessions.data ?? [];
  const shellList = shellSessions.data ?? [];
  const targetList = targets.data ?? [];
  const killSwitchActive = Boolean(engagement.data?.kill_switched_at);

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Phase 2 · execution plane
            </p>
            <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Sessions &amp; C2
            </h1>
            <p className="text-sm text-muted-foreground">
              Ephemeral gVisor shell sessions and the lab-only C2 listener/implant simulator.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button asChild variant="outline" size="sm">
              <Link to="/engagements/$engagementId/terminal" params={{ engagementId }}>
                <Terminal className="size-4" aria-hidden="true" />
                Terminal
              </Link>
            </Button>
            {canKill && !killSwitchActive ? (
              <Button
                size="sm"
                variant="destructive"
                disabled={killEngagementMutation.isPending}
                onClick={() => killEngagementMutation.mutate()}
              >
                <ShieldAlert className="size-4" aria-hidden="true" />
                Engagement kill switch
              </Button>
            ) : null}
            {canKill && killSwitchActive ? (
              <Button
                size="sm"
                variant="outline"
                disabled={resetKillswitchMutation.isPending}
                onClick={() => resetKillswitchMutation.mutate()}
              >
                Reset kill switch
              </Button>
            ) : null}
          </div>
        </div>

        {killSwitchActive ? (
          <p className="rounded-md border border-red-500/40 bg-red-950/30 px-3 py-2 text-sm text-red-200">
            Engagement kill switch is active. Execution tools, new shells, C2 sessions, and MCP
            calls are blocked until reset.
          </p>
        ) : null}
        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Terminal className="size-4" aria-hidden="true" />
                Shell sessions
              </CardTitle>
              <CardDescription>
                Allowlisted commands run in an ephemeral read-only container with dropped
                capabilities. Policy denials are audited.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite ? (
                <Button
                  size="sm"
                  disabled={shellMutation.isPending || killSwitchActive}
                  onClick={() => shellMutation.mutate()}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  Open shell session
                </Button>
              ) : null}
              {shellMutation.error ? (
                <p role="alert" className="text-sm text-red-300">
                  {errorMessage(shellMutation.error)}
                </p>
              ) : null}
              <ul className="space-y-2">
                {shellList.map((shell) => (
                  <li
                    key={shell.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/40 px-3 py-2 text-sm"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-xs">{shell.id}</p>
                      <p className="text-xs text-muted-foreground">
                        {shell.mode} · {shell.status}
                        {shell.c2_session_id ? " · from C2" : ""}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="outline">{shell.status}</Badge>
                      {shell.status === "active" || shell.status === "starting" ? (
                        <>
                          <Button asChild size="sm" variant="secondary">
                            <Link
                              to="/engagements/$engagementId/terminal"
                              params={{ engagementId }}
                              search={{ session: shell.id }}
                            >
                              <Play className="size-3.5" aria-hidden="true" />
                              Attach
                            </Link>
                          </Button>
                          {canKill ? (
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={killSwitchActive}
                              onClick={() => killShellMutation.mutate(shell.id)}
                            >
                              <Square className="size-3.5" aria-hidden="true" />
                              Kill
                            </Button>
                          ) : null}
                          {canWrite ? (
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={killSwitchActive}
                              onClick={() => closeShellMutation.mutate(shell.id)}
                            >
                              Close
                            </Button>
                          ) : null}
                        </>
                      ) : null}
                    </div>
                  </li>
                ))}
                {shellList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No shell sessions yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <RadioTower className="size-4" aria-hidden="true" />
                C2 simulator
              </CardTitle>
              <CardDescription>
                Synthetic listener/implant sessions on the internal sandbox network. No public
                egress and no production implants.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite ? (
                <form
                  onSubmit={(event) => submit(event, () => c2Mutation.mutate())}
                  className="grid gap-2 sm:grid-cols-[1fr_120px_auto]"
                >
                  <select
                    aria-label="C2 target asset"
                    className={selectClass}
                    value={c2Target || targetList[0]?.id || ""}
                    onChange={(event) => setC2Target(event.target.value)}
                  >
                    {targetList.map((asset) => (
                      <option key={asset.id} value={asset.id}>
                        {asset.kind}:{asset.value}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="C2 protocol"
                    className={selectClass}
                    value={c2Protocol}
                    onChange={(event) => setC2Protocol(event.target.value)}
                  >
                    {["tcp", "http", "https", "dns"].map((protocol) => (
                      <option key={protocol} value={protocol}>
                        {protocol}
                      </option>
                    ))}
                  </select>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={!c2Target || c2Mutation.isPending || killSwitchActive}
                  >
                    <Plus className="size-4" aria-hidden="true" />
                    Start listener
                  </Button>
                </form>
              ) : null}
              <ul className="space-y-2">
                {c2List.map((session) => (
                  <li
                    key={session.id}
                    className="rounded-md border border-border bg-background/40 p-3 text-sm"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="font-mono text-xs">{session.id}</p>
                        <p className="text-xs text-muted-foreground">
                          {session.protocol} · {session.status} · last check-in{" "}
                          {session.last_checkin_at?.slice(11, 19) ?? "never"}
                        </p>
                      </div>
                      <Badge
                        variant={
                          session.status === "stopped" || session.status === "killed"
                            ? "outline"
                            : "success"
                        }
                      >
                        {session.status}
                      </Badge>
                    </div>
                    {canWrite ? (
                      <div className="mt-3 flex flex-wrap gap-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={
                            session.status === "stopped" ||
                            session.status === "killed" ||
                            killSwitchActive
                          }
                          onClick={() => spawnMutation.mutate(session.id)}
                        >
                          <Activity className="size-3.5" aria-hidden="true" />
                          Spawn shell
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={
                            session.status === "stopped" ||
                            session.status === "killed" ||
                            killSwitchActive
                          }
                          onClick={() => checkinMutation.mutate(session.id)}
                        >
                          Simulate check-in
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={
                            session.status === "stopped" ||
                            session.status === "killed" ||
                            killSwitchActive
                          }
                          onClick={() => stopMutation.mutate(session.id)}
                        >
                          Stop
                        </Button>
                        {canKill ? (
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={
                              session.status === "stopped" ||
                              session.status === "killed" ||
                              killSwitchActive
                            }
                            onClick={() => killC2Mutation.mutate(session.id)}
                          >
                            Kill
                          </Button>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                ))}
                {c2List.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No C2 sessions yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>
        </div>
      </div>
    </AppShell>
  );
}

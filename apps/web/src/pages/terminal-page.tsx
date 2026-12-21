import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { useParams, useSearch } from "@tanstack/react-router";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Plus, Square, Terminal as TerminalIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  createShellSession,
  deleteShellSession,
  errorMessage,
  getEngagement,
  killShellSession,
  listShellSessions,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function TerminalPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/terminal" });
  const search = useSearch({ from: "/engagements/$engagementId/terminal" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const sessions = useQuery({
    queryKey: ["engagement", engagementId, "shell-sessions"],
    queryFn: () => listShellSessions(engagementId),
  });
  const [selectedId, setSelectedId] = useState<string>(search.session ?? "");
  const [status, setStatus] = useState<string>("detached");
  const [notice, setNotice] = useState<string | null>(null);
  const terminalContainer = useRef<HTMLDivElement | null>(null);
  const socketRef = useRef<WebSocket | null>(null);

  // Mirror backend access.can_write: admins bypass membership; operators also
  // need a non-viewer engagement membership role.
  const canWrite =
    user.roles.includes("admin") ||
    (engagement.data !== undefined &&
      user.roles.includes("operator") &&
      engagement.data.membership_role !== "viewer");
  const killSwitchActive = Boolean(engagement.data?.kill_switched_at);
  const sessionList = sessions.data ?? [];
  const activeSessions = sessionList.filter(
    (item) => item.status === "active" || item.status === "starting",
  );

  useEffect(() => {
    if (!selectedId && activeSessions[0]) {
      setSelectedId(activeSessions[0].id);
    }
  }, [activeSessions, selectedId]);

  useEffect(() => {
    const container = terminalContainer.current;
    const selected = sessionList.find((item) => item.id === selectedId);
    if (!container || !selected || selected.status !== "active") {
      return;
    }
    const terminal = new Terminal({
      cursorBlink: true,
      convertEol: true,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
      fontSize: 13,
      theme: { background: "#020617", foreground: "#e2e8f0" },
    });
    const fitAddon = new FitAddon();
    terminal.loadAddon(fitAddon);
    terminal.open(container);
    fitAddon.fit();
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(
      `${protocol}//${window.location.host}/api/v1/sessions/${selected.id}/pty`,
    );
    socketRef.current = socket;
    setStatus("connecting");
    const sendResize = () => {
      if (socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: "resize", cols: terminal.cols, rows: terminal.rows }));
      }
    };
    socket.onopen = () => {
      setStatus("attached");
      fitAddon.fit();
      sendResize();
    };
    socket.onmessage = (event) => {
      try {
        const message = JSON.parse(String(event.data)) as {
          type?: string;
          data?: string;
          code?: string;
          message?: string;
          reason?: string;
        };
        if (message.type === "output" && typeof message.data === "string") {
          terminal.write(message.data);
        } else if (message.type === "error") {
          terminal.write(`\r\n[${message.code ?? "error"}] ${message.message ?? ""}\r\n`);
        } else if (message.type === "exit") {
          terminal.write(`\r\n[session ${message.reason ?? "closed"}]\r\n`);
          setStatus("closed");
        }
      } catch {
        terminal.write(String(event.data));
      }
    };
    socket.onclose = () => {
      setStatus("detached");
      socketRef.current = null;
    };
    socket.onerror = () => {
      setStatus("error");
      setNotice("PTY WebSocket connection failed.");
    };
    const disposable = terminal.onData((data) => {
      if (socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: "input", data }));
      }
    });
    const observer = new ResizeObserver(() => {
      fitAddon.fit();
      sendResize();
    });
    observer.observe(container);
    return () => {
      observer.disconnect();
      disposable.dispose();
      socket.close();
      socketRef.current = null;
      terminal.dispose();
      setStatus("detached");
    };
  }, [selectedId, sessionList]);

  const createMutation = useMutation({
    mutationFn: () => createShellSession(engagementId, { mode: "interactive" }),
    onSuccess: async (shell) => {
      setSelectedId(shell.id);
      setNotice(`Shell session ${shell.id.slice(0, 8)} opened.`);
      await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const killMutation = useMutation({
    mutationFn: (id: string) => killShellSession(id),
    onSuccess: async () => {
      setNotice("Shell session killed.");
      await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const closeMutation = useMutation({
    mutationFn: (id: string) => deleteShellSession(id),
    onSuccess: async () => {
      setNotice("Shell session closed.");
      await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const selectedSession = sessionList.find((item) => item.id === selectedId);
  const selectedSessionActive =
    selectedSession !== undefined &&
    (selectedSession.status === "active" || selectedSession.status === "starting");

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Phase 2 · PTY terminal
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Sandbox terminal</h1>
          <p className="text-sm text-muted-foreground">
            xterm.js attached over WebSocket `/api/v1/sessions/&#123;id&#125;/pty`. Every input
            line passes the shell policy guard and is audited.
          </p>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <TerminalIcon className="size-4" aria-hidden="true" />
                  Attach
                </CardTitle>
                <CardDescription>
                  Detach by closing this page; sessions remain active until closed or killed.
                </CardDescription>
              </div>
              <Badge variant={status === "attached" ? "success" : "outline"}>{status}</Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Shell session"
                className={`${selectClass} max-w-md`}
                value={selectedId}
                onChange={(event) => setSelectedId(event.target.value)}
              >
                <option value="">Select a shell session…</option>
                {sessionList.map((session) => (
                  <option key={session.id} value={session.id} disabled={session.status !== "active"}>
                    {session.id.slice(0, 8)} · {session.mode} · {session.status}
                  </option>
                ))}
              </select>
              {canWrite ? (
                <Button
                  size="sm"
                  disabled={createMutation.isPending || killSwitchActive}
                  onClick={() => createMutation.mutate()}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  New shell session
                </Button>
              ) : null}
              {canWrite && selectedSession && selectedSessionActive ? (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={closeMutation.isPending || killSwitchActive}
                    onClick={() => closeMutation.mutate(selectedSession.id)}
                  >
                    Close session
                  </Button>
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={killMutation.isPending || killSwitchActive}
                    onClick={() => killMutation.mutate(selectedSession.id)}
                  >
                    <Square className="size-3.5" aria-hidden="true" />
                    Kill session
                  </Button>
                </>
              ) : null}
            </div>
            <div
              ref={terminalContainer}
              aria-label="PTY terminal"
              className="h-[420px] overflow-hidden rounded-lg border border-border bg-slate-950 p-2"
            >
              {!selectedSession || selectedSession.status !== "active" ? (
                <p className="p-3 font-mono text-xs text-muted-foreground">
                  Select or create an active shell session to attach.
                </p>
              ) : null}
            </div>
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}

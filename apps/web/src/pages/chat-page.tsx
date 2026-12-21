import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { Check, MessageSquare, Plus, ShieldCheck, Trash2, X } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  createFinding,
  createThread,
  decideApproval,
  deleteThread,
  errorMessage,
  getEngagement,
  listApprovals,
  listArtifacts,
  listFindings,
  listThreadMessages,
  listThreads,
  postThreadMessage,
  updateFinding,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";
import { useEventStream } from "@/lib/use-event-stream";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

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

export function ChatPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/chat" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedThreadId, setSelectedThreadId] = useState<string | null>(null);
  const [threadTitle, setThreadTitle] = useState("");
  const [messageContent, setMessageContent] = useState("");
  const [findingTitle, setFindingTitle] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("medium");
  const [findingStage, setFindingStage] = useState("reconnaissance");
  const [findingDescription, setFindingDescription] = useState("");
  const [findingEvidence, setFindingEvidence] = useState("");
  const [findingCvss, setFindingCvss] = useState("");
  const [findingTactic, setFindingTactic] = useState("");
  const [findingTechnique, setFindingTechnique] = useState("");
  const [findingCategory, setFindingCategory] = useState("");
  const [findingCwe, setFindingCwe] = useState("");
  const [findingOwasp, setFindingOwasp] = useState("");
  const [findingImpact, setFindingImpact] = useState("");
  const [findingRemediation, setFindingRemediation] = useState("");
  const [findingReproduction, setFindingReproduction] = useState("");
  const [findingArtifactId, setFindingArtifactId] = useState("");
  const [denyReasons, setDenyReasons] = useState<Record<string, string>>({});
  const [falsePositiveReasons, setFalsePositiveReasons] = useState<Record<string, string>>({});

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const threads = useQuery({
    queryKey: ["engagement", engagementId, "threads"],
    queryFn: () => listThreads(engagementId),
  });
  const threadList = threads.data ?? [];
  const activeThreadId =
    selectedThreadId && threadList.some((thread) => thread.id === selectedThreadId)
      ? selectedThreadId
      : (threadList[0]?.id ?? null);
  const messages = useQuery({
    queryKey: ["engagement", engagementId, "threads", activeThreadId, "messages"],
    queryFn: () => listThreadMessages(activeThreadId ?? ""),
    enabled: Boolean(activeThreadId),
  });
  const approvals = useQuery({
    queryKey: ["engagement", engagementId, "approvals"],
    queryFn: () => listApprovals(engagementId),
  });
  const findings = useQuery({
    queryKey: ["engagement", engagementId, "findings"],
    queryFn: () => listFindings(engagementId),
  });
  const artifacts = useQuery({
    queryKey: ["engagement", engagementId, "artifacts"],
    queryFn: () => listArtifacts(engagementId),
  });
  const refreshStream = () => {
    void queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  };
  const streamStatus = useEventStream(
    `/api/v1/engagements/${engagementId}/stream?types=agent.chat.message,approval.requested,approval.decided,finding.updated`,
    {
      onUnauthorized: () => {
        void navigate({ to: "/login", replace: true });
      },
      events: {
        "agent.chat.message": refreshStream,
        "approval.requested": refreshStream,
        "approval.decided": refreshStream,
        "finding.updated": refreshStream,
      },
    },
  );

  const canWrite =
    engagement.data !== undefined &&
    (user.roles.includes("admin") ||
      (user.roles.includes("operator") && engagement.data.membership_role !== "viewer"));

  async function refresh(): Promise<void> {
    await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  }

  const threadMutation = useMutation({
    mutationFn: () => createThread(engagementId, threadTitle.trim()),
    onSuccess: async (thread) => {
      setThreadTitle("");
      setSelectedThreadId(thread.id);
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const deleteThreadMutation = useMutation({
    mutationFn: (threadId: string) => deleteThread(threadId),
    onSuccess: async () => {
      setNotice("Thread deleted.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const messageMutation = useMutation({
    mutationFn: () =>
      postThreadMessage(activeThreadId ?? "", { role: "user", content: messageContent.trim() }),
    onSuccess: async () => {
      setMessageContent("");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const decisionMutation = useMutation({
    mutationFn: (input: { id: string; decision: "approved" | "denied"; reason?: string }) =>
      decideApproval(input.id, {
        decision: input.decision,
        ...(input.reason ? { reason: input.reason } : {}),
      }),
    onSuccess: async (approval) => {
      setNotice(`Approval ${approval.id.slice(0, 8)} ${approval.status}.`);
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const findingMutation = useMutation({
    mutationFn: () => {
      const note = findingEvidence.trim();
      const evidence: Array<Record<string, unknown>> = [];
      if (findingArtifactId || note) {
        evidence.push({
          ...(findingArtifactId ? { artifact_id: findingArtifactId } : {}),
          ...(note ? { note } : {}),
        });
      }
      const cvssValue = findingCvss.trim() ? Number(findingCvss) : undefined;
      return createFinding(engagementId, {
        title: findingTitle.trim(),
        severity: findingSeverity,
        killchain_stage: findingStage,
        ...(cvssValue !== undefined && Number.isFinite(cvssValue) ? { cvss: cvssValue } : {}),
        ...(findingTactic.trim() ? { attack_tactic: findingTactic.trim() } : {}),
        ...(findingTechnique.trim() ? { attack_technique: findingTechnique.trim() } : {}),
        ...(findingCategory.trim() ? { category: findingCategory.trim() } : {}),
        ...(findingCwe.trim() ? { cwe: findingCwe.trim() } : {}),
        ...(findingOwasp.trim() ? { owasp: findingOwasp.trim() } : {}),
        ...(findingDescription.trim() ? { description: findingDescription.trim() } : {}),
        ...(findingImpact.trim() ? { impact: findingImpact.trim() } : {}),
        ...(findingRemediation.trim() ? { remediation: findingRemediation.trim() } : {}),
        ...(findingReproduction.trim()
          ? { reproduction_steps: findingReproduction.trim() }
          : {}),
        ...(evidence.length > 0 ? { evidence } : {}),
      });
    },
    onSuccess: async () => {
      setFindingTitle("");
      setFindingDescription("");
      setFindingEvidence("");
      setFindingCvss("");
      setFindingTactic("");
      setFindingTechnique("");
      setFindingCategory("");
      setFindingCwe("");
      setFindingOwasp("");
      setFindingImpact("");
      setFindingRemediation("");
      setFindingReproduction("");
      setFindingArtifactId("");
      setNotice("Finding recorded.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const findingUpdateMutation = useMutation({
    mutationFn: (input: { id: string; body: Record<string, unknown> }) =>
      updateFinding(input.id, input.body),
    onSuccess: async () => {
      setNotice("Finding updated.");
      await refresh();
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  const approvalList = approvals.data ?? [];
  const findingList = findings.data ?? [];
  const messageList = messages.data ?? [];

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Phase 3 · agent chat
            </p>
            <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Chat, Approvals &amp; Findings
            </h1>
            <p className="text-sm text-muted-foreground">
              {engagement.data?.name ?? "Engagement"} · persisted threads, human-in-the-loop
              approvals, and validated findings.
            </p>
            <p className="text-xs text-muted-foreground">Live stream: {streamStatus}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/runs" params={{ engagementId }}>
                Runs &amp; Playbooks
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
                <MessageSquare className="size-4" aria-hidden="true" />
                Threads
              </CardTitle>
              <CardDescription>
                Messages are persisted and redacted before storage and SSE delivery.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite ? (
                <form
                  className="flex gap-2"
                  onSubmit={(event) => submit(event, () => threadMutation.mutate())}
                >
                  <Input
                    aria-label="New thread title"
                    value={threadTitle}
                    onChange={(event) => setThreadTitle(event.target.value)}
                    placeholder="New thread title"
                    required
                  />
                  <Button type="submit" size="sm" disabled={threadMutation.isPending}>
                    <Plus className="size-4" aria-hidden="true" />
                    New
                  </Button>
                </form>
              ) : null}
              <ul className="space-y-2">
                {threadList.map((thread) => (
                  <li
                    key={thread.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/40 px-3 py-2"
                  >
                    <button
                      type="button"
                      className="text-left text-sm font-medium"
                      onClick={() => setSelectedThreadId(thread.id)}
                    >
                      {thread.title}
                      {thread.id === activeThreadId ? (
                        <Badge variant="secondary" className="ml-2">
                          active
                        </Badge>
                      ) : null}
                    </button>
                    {canWrite ? (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => deleteThreadMutation.mutate(thread.id)}
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                      </Button>
                    ) : null}
                  </li>
                ))}
                {threadList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No chat threads yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Messages</CardTitle>
              <CardDescription>
                {activeThreadId
                  ? "Assistant/tool messages arrive through SSE as runs progress."
                  : "Select or create a thread to begin."}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <ul className="space-y-2">
                {messageList.map((message) => (
                  <li
                    key={message.id}
                    className="rounded-md border border-border bg-background/40 px-3 py-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant={message.role === "user" ? "secondary" : "outline"}>
                        {message.role}
                      </Badge>
                      <span className="text-[10px] text-muted-foreground">
                        {new Date(message.created_at).toLocaleString()}
                      </span>
                    </div>
                    <pre className="mt-1 whitespace-pre-wrap text-sm">{message.content}</pre>
                  </li>
                ))}
                {messageList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No messages yet.</li>
                ) : null}
              </ul>
              {canWrite && activeThreadId ? (
                <form
                  className="flex gap-2"
                  onSubmit={(event) => submit(event, () => messageMutation.mutate())}
                >
                  <Input
                    aria-label="Message"
                    value={messageContent}
                    onChange={(event) => setMessageContent(event.target.value)}
                    placeholder="Message the agent…"
                    required
                  />
                  <Button type="submit" size="sm" disabled={messageMutation.isPending}>
                    Send
                  </Button>
                </form>
              ) : null}
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="size-4" aria-hidden="true" />
              Approvals
            </CardTitle>
            <CardDescription>
              High-impact actions and approval-gated playbook steps pause until an operator
              decides. Approvals are single-use and bound to the exact action.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <ul className="space-y-2">
              {approvalList.map((approval) => (
                <li
                  key={approval.id}
                  className="rounded-md border border-border bg-background/40 px-3 py-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-sm font-medium">
                        {approval.action}{" "}
                        <span className="font-mono text-xs text-muted-foreground">
                          {approval.subject_type}:{approval.subject_id}
                        </span>
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {approval.rationale ?? "No rationale"} · risk {approval.risk_level} ·
                        expires {new Date(approval.expires_at).toLocaleString()}
                      </p>
                    </div>
                    <Badge
                      variant={
                        approval.status === "pending"
                          ? "secondary"
                          : approval.status === "approved"
                            ? "outline"
                            : "warning"
                      }
                    >
                      {approval.status}
                    </Badge>
                  </div>
                  {approval.target ? (
                    <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                      {approval.target}
                    </p>
                  ) : null}
                  {canWrite && approval.status === "pending" ? (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      <Button
                        size="sm"
                        disabled={decisionMutation.isPending}
                        onClick={() =>
                          decisionMutation.mutate({ id: approval.id, decision: "approved" })
                        }
                      >
                        <Check className="size-3.5" aria-hidden="true" />
                        Approve
                      </Button>
                      <Input
                        aria-label={`Deny reason for ${approval.id}`}
                        className="max-w-xs"
                        placeholder="Deny reason (required)"
                        value={denyReasons[approval.id] ?? ""}
                        onChange={(event) =>
                          setDenyReasons((current) => ({
                            ...current,
                            [approval.id]: event.target.value,
                          }))
                        }
                      />
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={
                          decisionMutation.isPending || !(denyReasons[approval.id] ?? "").trim()
                        }
                        onClick={() =>
                          decisionMutation.mutate({
                            id: approval.id,
                            decision: "denied",
                            reason: (denyReasons[approval.id] ?? "").trim(),
                          })
                        }
                      >
                        <X className="size-3.5" aria-hidden="true" />
                        Deny
                      </Button>
                    </div>
                  ) : null}
                </li>
              ))}
              {approvalList.length === 0 ? (
                <li className="text-xs text-muted-foreground">No approval requests yet.</li>
              ) : null}
            </ul>
          </CardContent>
        </Card>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Findings</CardTitle>
              <CardDescription>
                Confirmed findings require evidence; false positives require a reason.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <ul className="space-y-2">
                {findingList.map((finding) => (
                  <li
                    key={finding.id}
                    className="rounded-md border border-border bg-background/40 px-3 py-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-medium">{finding.title}</span>
                      <span className="flex items-center gap-1">
                        <Badge variant="outline">{finding.severity}</Badge>
                        <Badge variant="secondary">{finding.status}</Badge>
                      </span>
                    </div>
                    {finding.description ? (
                      <p className="mt-1 text-xs text-muted-foreground">{finding.description}</p>
                    ) : null}
                    {finding.killchain_stage ? (
                      <p className="mt-1 text-[11px] text-muted-foreground">
                        stage {finding.killchain_stage}
                        {finding.attack_tactic ? ` · ${finding.attack_tactic}` : ""}
                        {finding.attack_technique ? ` · ${finding.attack_technique}` : ""}
                        {finding.cvss !== null ? ` · CVSS ${finding.cvss}` : ""}
                      </p>
                    ) : null}
                    {finding.category || finding.cwe || finding.owasp ? (
                      <p className="mt-1 text-[11px] text-muted-foreground">
                        {[finding.category, finding.cwe, finding.owasp]
                          .filter(Boolean)
                          .join(" · ")}
                      </p>
                    ) : null}
                    {finding.evidence.length > 0 ? (
                      <ul className="mt-1 space-y-1 text-[11px] text-muted-foreground">
                        {finding.evidence.map((item, index) => (
                          <li key={index} className="font-mono">
                            {typeof item.artifact_id === "string"
                              ? `artifact ${item.artifact_id.slice(0, 8)}`
                              : "evidence"}
                            {typeof item.note === "string" ? `: ${item.note}` : ""}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                    {canWrite && finding.status !== "false_positive" ? (
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        {finding.evidence.length > 0 ? (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={findingUpdateMutation.isPending}
                            onClick={() =>
                              findingUpdateMutation.mutate({
                                id: finding.id,
                                body: { status: "confirmed" },
                              })
                            }
                          >
                            Confirm
                          </Button>
                        ) : null}
                        <Input
                          aria-label={`False positive reason for ${finding.id}`}
                          className="max-w-xs"
                          placeholder="False positive reason"
                          value={falsePositiveReasons[finding.id] ?? ""}
                          onChange={(event) =>
                            setFalsePositiveReasons((current) => ({
                              ...current,
                              [finding.id]: event.target.value,
                            }))
                          }
                        />
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={
                            findingUpdateMutation.isPending ||
                            !(falsePositiveReasons[finding.id] ?? "").trim()
                          }
                          onClick={() =>
                            findingUpdateMutation.mutate({
                              id: finding.id,
                              body: {
                                status: "false_positive",
                                false_positive_reason: (
                                  falsePositiveReasons[finding.id] ?? ""
                                ).trim(),
                              },
                            })
                          }
                        >
                          False positive
                        </Button>
                      </div>
                    ) : null}
                  </li>
                ))}
                {findingList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No findings recorded yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          {canWrite ? (
            <Card>
              <CardHeader>
                <CardTitle>Record finding</CardTitle>
                <CardDescription>Findings are scoped to this engagement.</CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-3"
                  onSubmit={(event) => submit(event, () => findingMutation.mutate())}
                >
                  <div className="space-y-1">
                    <Label htmlFor="finding-title">Title</Label>
                    <Input
                      id="finding-title"
                      value={findingTitle}
                      onChange={(event) => setFindingTitle(event.target.value)}
                      required
                    />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="finding-severity">Severity</Label>
                      <select
                        id="finding-severity"
                        className={selectClass}
                        value={findingSeverity}
                        onChange={(event) => setFindingSeverity(event.target.value)}
                      >
                        {["info", "low", "medium", "high", "critical"].map((severity) => (
                          <option key={severity} value={severity}>
                            {severity}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="finding-stage">Kill-chain stage</Label>
                      <select
                        id="finding-stage"
                        className={selectClass}
                        value={findingStage}
                        onChange={(event) => setFindingStage(event.target.value)}
                      >
                        {STAGES.map((stage) => (
                          <option key={stage} value={stage}>
                            {stage}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="finding-description">Description</Label>
                    <Input
                      id="finding-description"
                      value={findingDescription}
                      onChange={(event) => setFindingDescription(event.target.value)}
                    />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1">
                      <Label htmlFor="finding-cvss">CVSS</Label>
                      <Input
                        id="finding-cvss"
                        type="number"
                        min={0}
                        max={10}
                        step={0.1}
                        value={findingCvss}
                        onChange={(event) => setFindingCvss(event.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="finding-tactic">ATT&CK tactic</Label>
                      <Input
                        id="finding-tactic"
                        value={findingTactic}
                        onChange={(event) => setFindingTactic(event.target.value)}
                        placeholder="TA0043"
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="finding-technique">ATT&CK technique</Label>
                      <Input
                        id="finding-technique"
                        value={findingTechnique}
                        onChange={(event) => setFindingTechnique(event.target.value)}
                        placeholder="T1595"
                      />
                    </div>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1">
                      <Label htmlFor="finding-category">Category</Label>
                      <Input
                        id="finding-category"
                        value={findingCategory}
                        onChange={(event) => setFindingCategory(event.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="finding-cwe">CWE</Label>
                      <Input
                        id="finding-cwe"
                        value={findingCwe}
                        onChange={(event) => setFindingCwe(event.target.value)}
                        placeholder="CWE-79"
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="finding-owasp">OWASP</Label>
                      <Input
                        id="finding-owasp"
                        value={findingOwasp}
                        onChange={(event) => setFindingOwasp(event.target.value)}
                      />
                    </div>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="finding-impact">Impact</Label>
                      <Input
                        id="finding-impact"
                        value={findingImpact}
                        onChange={(event) => setFindingImpact(event.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="finding-remediation">Remediation</Label>
                      <Input
                        id="finding-remediation"
                        value={findingRemediation}
                        onChange={(event) => setFindingRemediation(event.target.value)}
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="finding-reproduction">Reproduction steps</Label>
                    <Input
                      id="finding-reproduction"
                      value={findingReproduction}
                      onChange={(event) => setFindingReproduction(event.target.value)}
                      placeholder="Redacted steps to reproduce"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="finding-artifact">Evidence artifact</Label>
                    <select
                      id="finding-artifact"
                      className={selectClass}
                      value={findingArtifactId}
                      onChange={(event) => setFindingArtifactId(event.target.value)}
                    >
                      <option value="">No artifact</option>
                      {(artifacts.data ?? []).map((artifact) => (
                        <option key={artifact.id} value={artifact.id}>
                          {artifact.filename} ({artifact.size_bytes}B)
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="finding-evidence">Evidence note</Label>
                    <Input
                      id="finding-evidence"
                      value={findingEvidence}
                      onChange={(event) => setFindingEvidence(event.target.value)}
                      placeholder="Command output, artifact reference, or observation"
                    />
                  </div>
                  <Button type="submit" size="sm" disabled={findingMutation.isPending}>
                    Record finding
                  </Button>
                </form>
              </CardContent>
            </Card>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}

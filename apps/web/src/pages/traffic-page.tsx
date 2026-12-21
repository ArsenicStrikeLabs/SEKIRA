import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { Download, Globe, Upload } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  artifactDownloadPath,
  errorMessage,
  getEngagement,
  getTrafficRecord,
  listArtifacts,
  listTraffic,
  uploadArtifact,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";
import { useEventStream } from "@/lib/use-event-stream";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

function encodeBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function TrafficPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/traffic" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedTrafficId, setSelectedTrafficId] = useState<number | null>(null);
  const [hostFilter, setHostFilter] = useState("");
  const [methodFilter, setMethodFilter] = useState("");
  const [kindFilter, setKindFilter] = useState("");
  const [filename, setFilename] = useState("evidence.txt");
  const [contentType, setContentType] = useState("text/plain");
  const [artifactContent, setArtifactContent] = useState("");

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const traffic = useQuery({
    queryKey: [
      "engagement",
      engagementId,
      "traffic",
      hostFilter,
      methodFilter,
      kindFilter,
    ],
    queryFn: () =>
      listTraffic(engagementId, {
        ...(hostFilter.trim() ? { host: hostFilter.trim() } : {}),
        ...(methodFilter ? { method: methodFilter } : {}),
        ...(kindFilter ? { kind: kindFilter } : {}),
      }),
  });
  const artifacts = useQuery({
    queryKey: ["engagement", engagementId, "artifacts"],
    queryFn: () => listArtifacts(engagementId),
  });
  const trafficDetail = useQuery({
    queryKey: ["engagement", engagementId, "traffic-record", selectedTrafficId],
    queryFn: () => getTrafficRecord(selectedTrafficId ?? 0),
    enabled: Boolean(selectedTrafficId),
  });
  const refreshStream = () => {
    void queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
  };
  const streamStatus = useEventStream(
    `/api/v1/engagements/${engagementId}/stream?types=traffic.record`,
    {
      onUnauthorized: () => {
        void navigate({ to: "/login", replace: true });
      },
      events: { "traffic.record": refreshStream },
    },
  );

  const canWrite =
    engagement.data !== undefined &&
    (user.roles.includes("admin") ||
      (user.roles.includes("operator") && engagement.data.membership_role !== "viewer"));

  const uploadMutation = useMutation({
    mutationFn: () =>
      uploadArtifact(engagementId, {
        filename: filename.trim(),
        content_type: contentType.trim() || "application/octet-stream",
        content_base64: encodeBase64(artifactContent),
      }),
    onSuccess: async (artifact) => {
      setArtifactContent("");
      setNotice(
        `Artifact ${artifact.filename} stored (sha256 ${artifact.sha256.slice(0, 12)}…).`,
      );
      await queryClient.invalidateQueries({ queryKey: ["engagement", engagementId] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  const trafficList = traffic.data ?? [];
  const artifactList = artifacts.data ?? [];
  const detail = trafficDetail.data;

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Phase 3 · traffic &amp; evidence
            </p>
            <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Traffic &amp; Evidence
            </h1>
            <p className="text-sm text-muted-foreground">
              {engagement.data?.name ?? "Engagement"} · append-only redacted traffic metadata
              and SHA-256 verified evidence artifacts.
            </p>
            <p className="text-xs text-muted-foreground">Live stream: {streamStatus}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/chat" params={{ engagementId }}>
                Chat &amp; Findings
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/runs" params={{ engagementId }}>
                Runs &amp; Playbooks
              </Link>
            </Button>
          </div>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Globe className="size-4" aria-hidden="true" />
              Traffic records
            </CardTitle>
            <CardDescription>
              Captured HTTP(S), DNS, and PCAP metadata. Headers and previews are redacted before
              storage; records are append-only.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <Input
                aria-label="Filter by host"
                value={hostFilter}
                onChange={(event) => setHostFilter(event.target.value)}
                placeholder="host (e.g. dummy.lab.test)"
              />
              <select
                aria-label="Filter by method"
                className={selectClass}
                value={methodFilter}
                onChange={(event) => setMethodFilter(event.target.value)}
              >
                <option value="">Any method</option>
                {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((method) => (
                  <option key={method} value={method}>
                    {method}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filter by kind"
                className={selectClass}
                value={kindFilter}
                onChange={(event) => setKindFilter(event.target.value)}
              >
                <option value="">Any kind</option>
                {["http", "https", "dns", "pcap", "other"].map((kind) => (
                  <option key={kind} value={kind}>
                    {kind}
                  </option>
                ))}
              </select>
            </div>
            {detail ? (
              <div className="space-y-2 rounded-md border border-border bg-background/60 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-mono text-xs">
                    #{detail.id} {detail.method ?? "—"} {detail.host ?? "—"}
                    {detail.path ?? ""}
                  </p>
                  <Badge variant="outline">{detail.kind}</Badge>
                </div>
                <div className="grid gap-2 text-[11px] text-muted-foreground sm:grid-cols-2">
                  <p>started: {new Date(detail.started_at).toLocaleString()}</p>
                  <p>
                    size: {detail.request_size}B req / {detail.response_size}B resp ·{" "}
                    {detail.duration_ms}ms
                  </p>
                  <p>run: {detail.run_id ?? "—"}</p>
                  <p>finding: {detail.finding_id ?? "—"}</p>
                  <p>c2 session: {detail.c2_session_id ?? "—"}</p>
                  <p>tool call: {detail.tool_call_id ?? "—"}</p>
                  <p>request artifact: {detail.req_artifact_id ?? "—"}</p>
                  <p>response artifact: {detail.resp_artifact_id ?? "—"}</p>
                  <p>pcap artifact: {detail.pcap_artifact_id ?? "—"}</p>
                </div>
                <div className="grid gap-2 lg:grid-cols-2">
                  <div>
                    <p className="text-[11px] font-medium uppercase text-muted-foreground">
                      Request headers
                    </p>
                    <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap text-[11px] text-muted-foreground">
                      {JSON.stringify(detail.request_headers, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <p className="text-[11px] font-medium uppercase text-muted-foreground">
                      Response headers
                    </p>
                    <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap text-[11px] text-muted-foreground">
                      {JSON.stringify(detail.response_headers, null, 2)}
                    </pre>
                  </div>
                </div>
                {typeof detail.metadata.request_preview === "string" ? (
                  <pre className="whitespace-pre-wrap text-xs text-muted-foreground">
                    request preview: {detail.metadata.request_preview}
                  </pre>
                ) : null}
                {typeof detail.metadata.response_preview === "string" ? (
                  <pre className="whitespace-pre-wrap text-xs text-muted-foreground">
                    response preview: {detail.metadata.response_preview}
                  </pre>
                ) : null}
              </div>
            ) : null}
            <ul className="space-y-2">
              {trafficList.map((record) => (
                <li
                  key={record.id}
                  className="rounded-md border border-border bg-background/40 px-3 py-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs">
                      {record.method ?? "—"} {record.host ?? "—"}
                      {record.path ?? ""}
                    </span>
                    <span className="flex items-center gap-1">
                      <Badge variant="outline">{record.kind}</Badge>
                      {record.status_code ? (
                        <Badge variant="secondary">{record.status_code}</Badge>
                      ) : null}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-muted-foreground">
                    {new Date(record.started_at).toLocaleString()} · {record.request_size}B req /{" "}
                    {record.response_size}B resp · {record.duration_ms}ms
                    {record.run_id ? ` · run ${record.run_id.slice(0, 8)}` : ""}
                    {record.finding_id ? ` · finding ${record.finding_id.slice(0, 8)}` : ""}
                    {record.c2_session_id ? ` · c2 ${record.c2_session_id.slice(0, 8)}` : ""}
                  </p>
                  <Button
                    size="sm"
                    variant="outline"
                    className="mt-2"
                    onClick={() => setSelectedTrafficId(record.id)}
                  >
                    Details
                  </Button>
                  {typeof record.metadata.request_preview === "string" ? (
                    <pre className="mt-1 whitespace-pre-wrap text-xs text-muted-foreground">
                      {record.metadata.request_preview}
                    </pre>
                  ) : null}
                </li>
              ))}
              {trafficList.length === 0 ? (
                <li className="text-xs text-muted-foreground">No traffic records match.</li>
              ) : null}
            </ul>
          </CardContent>
        </Card>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Evidence artifacts</CardTitle>
              <CardDescription>
                Objects live in the S3-compatible store; PostgreSQL keeps immutable hashes.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2">
                {artifactList.map((artifact) => (
                  <li
                    key={artifact.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/40 px-3 py-2"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium">{artifact.filename}</p>
                      <p className="font-mono text-[10px] text-muted-foreground">
                        {artifact.content_type} · {artifact.size_bytes}B ·{" "}
                        {artifact.sha256.slice(0, 16)}…
                      </p>
                    </div>
                    <Button asChild size="sm" variant="outline">
                      <a href={artifactDownloadPath(artifact.id)}>
                        <Download className="size-3.5" aria-hidden="true" />
                        Download
                      </a>
                    </Button>
                  </li>
                ))}
                {artifactList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No artifacts uploaded yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          {canWrite ? (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Upload className="size-4" aria-hidden="true" />
                  Upload evidence
                </CardTitle>
                <CardDescription>
                  Content is base64-encoded by the browser and bounded by the API size limit.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-3"
                  onSubmit={(event) => submit(event, () => uploadMutation.mutate())}
                >
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="artifact-filename">Filename</Label>
                      <Input
                        id="artifact-filename"
                        value={filename}
                        onChange={(event) => setFilename(event.target.value)}
                        required
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="artifact-content-type">Content type</Label>
                      <Input
                        id="artifact-content-type"
                        value={contentType}
                        onChange={(event) => setContentType(event.target.value)}
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="artifact-content">Content</Label>
                    <textarea
                      id="artifact-content"
                      className="min-h-28 w-full rounded-md border border-input bg-background/60 px-3 py-2 font-mono text-xs shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      value={artifactContent}
                      onChange={(event) => setArtifactContent(event.target.value)}
                      required
                    />
                  </div>
                  <Button type="submit" size="sm" disabled={uploadMutation.isPending}>
                    Store artifact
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

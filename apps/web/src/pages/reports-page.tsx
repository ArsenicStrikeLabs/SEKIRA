import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { useNavigate, useParams } from "@tanstack/react-router";
import { Download, FileText } from "lucide-react";
import { useState, type FormEvent } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  createReport,
  errorMessage,
  getEngagement,
  listReports,
  reportDownloadPath,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";
import { useEventStream } from "@/lib/use-event-stream";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function ReportsPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/reports" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [title, setTitle] = useState("Engagement report");
  const [format, setFormat] = useState("markdown");
  const [notice, setNotice] = useState<string | null>(null);

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const reports = useQuery({
    queryKey: ["engagement", engagementId, "reports"],
    queryFn: () => listReports(engagementId),
  });

  const refreshStream = () => {
    void queryClient.invalidateQueries({
      queryKey: ["engagement", engagementId, "reports"],
    });
  };
  const streamStatus = useEventStream(
    `/api/v1/engagements/${engagementId}/stream?types=report.ready`,
    {
      onUnauthorized: () => {
        void navigate({ to: "/login", replace: true });
      },
      events: { "report.ready": refreshStream },
    },
  );

  const canWrite =
    engagement.data !== undefined &&
    (user.roles.includes("admin") ||
      (user.roles.includes("operator") && engagement.data.membership_role !== "viewer"));

  const createMutation = useMutation({
    mutationFn: () => createReport(engagementId, { title: title.trim(), format }),
    onSuccess: async (report) => {
      setNotice(`${report.title} generated in ${report.format} format.`);
      await queryClient.invalidateQueries({
        queryKey: ["engagement", engagementId, "reports"],
      });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!title.trim()) {
      setNotice("Report title is required.");
      return;
    }
    createMutation.mutate();
  }

  const reportList = reports.data ?? [];
  const formatCounts = Object.entries(
    reportList.reduce<Record<string, number>>((counts, report) => {
      counts[report.format] = (counts[report.format] ?? 0) + 1;
      return counts;
    }, {}),
  ).map(([name, count]) => ({ name, count }));

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Reports
            </p>
            <h1 className="text-2xl font-semibold tracking-tight">Engagement Reports</h1>
            <p className="text-sm text-muted-foreground">
              Markdown, PDF, and JSON reports with redacted scope, findings, attack path,
              and ATT&amp;CK coverage. Every report is a SHA-256 verified artifact.
            </p>
          </div>
          <Badge variant={streamStatus === "live" ? "success" : "warning"}>
            {streamStatus === "live" ? "Live" : "Reconnecting"}
          </Badge>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <div className="grid gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Generate report</CardTitle>
              <CardDescription>
                Generation is synchronous and writes an audited <code>report.ready</code> event.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form className="grid gap-4 sm:grid-cols-[1fr_180px_auto]" onSubmit={submit}>
                <div className="space-y-1.5">
                  <Label htmlFor="report-title">Title</Label>
                  <Input
                    id="report-title"
                    value={title}
                    onChange={(event) => setTitle(event.target.value)}
                    maxLength={500}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="report-format">Format</Label>
                  <select
                    id="report-format"
                    className={selectClass}
                    value={format}
                    onChange={(event) => setFormat(event.target.value)}
                  >
                    <option value="markdown">Markdown</option>
                    <option value="pdf">PDF</option>
                    <option value="json">JSON</option>
                  </select>
                </div>
                <div className="flex items-end">
                  <Button type="submit" disabled={!canWrite || createMutation.isPending}>
                    <FileText className="size-4" aria-hidden="true" />
                    Generate
                  </Button>
                </div>
              </form>
              {!canWrite ? (
                <p className="mt-3 text-xs text-muted-foreground">
                  Viewer accounts can download reports but cannot generate them.
                </p>
              ) : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Reports by format</CardTitle>
              <CardDescription>Generated artifacts in this engagement</CardDescription>
            </CardHeader>
            <CardContent>
              {formatCounts.length ? (
                <BarChart width={300} height={180} data={formatCounts}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="name" />
                  <YAxis allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#22c55e" />
                </BarChart>
              ) : (
                <p className="text-sm text-muted-foreground">No reports generated yet.</p>
              )}
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Stored reports</CardTitle>
            <CardDescription>Newest first. Downloads are audited.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {reports.isLoading ? (
              <p className="text-sm text-muted-foreground">Loading reports…</p>
            ) : reports.isError ? (
              <p className="text-sm text-destructive">{errorMessage(reports.error)}</p>
            ) : reportList.length ? (
              reportList.map((report) => (
                <div
                  key={report.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border px-4 py-3"
                >
                  <div>
                    <p className="text-sm font-medium">{report.title}</p>
                    <p className="text-xs text-muted-foreground">
                      {report.format.toUpperCase()} · template {report.template_version} ·{" "}
                      {new Date(report.created_at).toLocaleString()}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant="outline">{report.status}</Badge>
                    <Button asChild variant="outline" size="sm">
                      <a href={reportDownloadPath(report.id)}>
                        <Download className="size-4" aria-hidden="true" />
                        Download
                      </a>
                    </Button>
                  </div>
                </div>
              ))
            ) : (
              <p className="text-sm text-muted-foreground">No reports generated yet.</p>
            )}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}
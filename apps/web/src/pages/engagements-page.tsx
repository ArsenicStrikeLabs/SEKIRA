import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { FolderKanban, Plus } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { createEngagement, errorMessage, listEngagements } from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

export function EngagementsPage() {
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [clientName, setClientName] = useState("");
  const engagements = useQuery({ queryKey: ["engagements"], queryFn: listEngagements });
  const createMutation = useMutation({
    mutationFn: () =>
      createEngagement({
        name: name.trim(),
        ...(clientName.trim() ? { client_name: clientName.trim() } : {}),
      }),
    onSuccess: async () => {
      setName("");
      setClientName("");
      await queryClient.invalidateQueries({ queryKey: ["engagements"] });
    },
  });
  const canCreate = user.roles.some((role) => role === "admin" || role === "operator");

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim()) {
      return;
    }
    createMutation.mutate();
  }

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Engagements
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
            Authorized simulation scopes
          </h1>
          <p className="text-sm text-muted-foreground">
            Each engagement owns its companies, target assets, allow/deny scope rules,
            objectives, and LLM runs.
          </p>
        </div>

        {canCreate ? (
          <Card>
            <CardHeader>
              <CardTitle>Create engagement</CardTitle>
              <CardDescription>
                You are enrolled as the engagement owner automatically.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSubmit} className="grid gap-4 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                <div className="space-y-2">
                  <Label htmlFor="engagement-name">Name</Label>
                  <Input
                    id="engagement-name"
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="Lab range validation"
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="engagement-client">Client name</Label>
                  <Input
                    id="engagement-client"
                    value={clientName}
                    onChange={(event) => setClientName(event.target.value)}
                    placeholder="Acme Lab"
                  />
                </div>
                <Button type="submit" disabled={createMutation.isPending || !name.trim()}>
                  <Plus className="size-4" aria-hidden="true" />
                  Create
                </Button>
              </form>
              {createMutation.error ? (
                <p role="alert" className="mt-3 text-sm text-red-300">
                  {errorMessage(createMutation.error)}
                </p>
              ) : null}
            </CardContent>
          </Card>
        ) : null}

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-3">
              <div>
                <CardTitle>Engagements</CardTitle>
                <CardDescription>Scopes visible to your account membership.</CardDescription>
              </div>
              <Badge variant="outline">
                {engagements.data ? engagements.data.length : 0}
              </Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {engagements.isLoading ? (
              <p className="text-sm text-muted-foreground">Loading engagements…</p>
            ) : null}
            {engagements.error ? (
              <p role="alert" className="text-sm text-red-300">
                {errorMessage(engagements.error)}
              </p>
            ) : null}
            {engagements.data && engagements.data.length === 0 ? (
              <div className="rounded-lg border border-dashed border-border px-6 py-10 text-center">
                <FolderKanban className="mx-auto size-6 text-primary" aria-hidden="true" />
                <p className="mt-3 text-sm font-medium">No engagements yet</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Create an engagement to define the authorized scope before any simulation.
                </p>
              </div>
            ) : null}
            <ul className="space-y-3">
              {engagements.data?.map((engagement) => (
                <li key={engagement.id}>
                  <Link
                    to="/engagements/$engagementId"
                    params={{ engagementId: engagement.id }}
                    className="flex items-center justify-between gap-4 rounded-lg border border-border bg-background/40 px-4 py-3 transition-colors hover:bg-accent"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium">{engagement.name}</p>
                      <p className="truncate text-xs text-muted-foreground">
                        {engagement.client_name ?? "No client name"} ·{" "}
                        {engagement.membership_role ?? "admin access"}
                      </p>
                    </div>
                    <Badge variant={engagement.status === "active" ? "success" : "outline"}>
                      {engagement.status}
                    </Badge>
                  </Link>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}

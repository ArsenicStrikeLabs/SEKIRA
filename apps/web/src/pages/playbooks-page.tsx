import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { BookOpen } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { createPlaybook, errorMessage, listPlaybooks, type Playbook } from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const EXAMPLE_YAML = `id: recon-playbook
version: 1
name: Recon Playbook
inputs: [target]
steps:
  - id: record-finding
    uses: internal:create_finding
    with:
      title: "Recon complete for {{ inputs.target }}"
      severity: low
`;

function stepList(playbook: Playbook): Array<Record<string, unknown>> {
  const steps = playbook.definition.steps;
  return Array.isArray(steps)
    ? steps.filter((step): step is Record<string, unknown> => typeof step === "object" && step !== null)
    : [];
}

export function PlaybooksPage() {
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<string | null>(null);
  const [yaml, setYaml] = useState(EXAMPLE_YAML);
  const [replace, setReplace] = useState(false);

  const canManage = user.roles.includes("admin") || user.roles.includes("operator");
  const playbooks = useQuery({ queryKey: ["playbooks"], queryFn: listPlaybooks });
  const playbookList = playbooks.data ?? [];

  const createMutation = useMutation({
    mutationFn: () => createPlaybook({ yaml, replace }),
    onSuccess: async (playbook) => {
      setNotice(`Playbook ${playbook.slug} v${playbook.version} saved.`);
      await queryClient.invalidateQueries({ queryKey: ["playbooks"] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Phase 3 · playbook engine
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Playbooks</h1>
          <p className="text-sm text-muted-foreground">
            Validated YAML step DAGs with input variables, dependency ordering, and approval
            gates. Runs start from an engagement workspace.
          </p>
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
                <BookOpen className="size-4" aria-hidden="true" />
                Playbook library
              </CardTitle>
              <CardDescription>{playbookList.length} playbook(s) registered.</CardDescription>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2">
                {playbookList.map((playbook) => {
                  const steps = stepList(playbook);
                  return (
                    <li
                      key={playbook.id}
                      className="rounded-md border border-border bg-background/40 px-3 py-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span>
                          <span className="text-sm font-medium">{playbook.name}</span>
                          <span className="ml-2 font-mono text-xs text-muted-foreground">
                            {playbook.slug}
                          </span>
                        </span>
                        <Badge variant="secondary">v{playbook.version}</Badge>
                      </div>
                      {playbook.description ? (
                        <p className="mt-1 text-xs text-muted-foreground">{playbook.description}</p>
                      ) : null}
                      <ol className="mt-2 space-y-1 text-xs text-muted-foreground">
                        {steps.map((step, index) => (
                          <li key={String(step.id ?? index)} className="font-mono">
                            {index + 1}. {String(step.id ?? "?")} · {String(step.uses ?? "?")}
                            {step.approval_gate ? " · approval gate" : ""}
                          </li>
                        ))}
                      </ol>
                    </li>
                  );
                })}
                {playbookList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No playbooks registered yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          {canManage ? (
            <Card>
              <CardHeader>
                <CardTitle>Upload playbook YAML</CardTitle>
                <CardDescription>
                  YAML is parsed with safe_load and validated before storage.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-3"
                  onSubmit={(event) => submit(event, () => createMutation.mutate())}
                >
                  <div className="space-y-1">
                    <Label htmlFor="playbook-yaml">YAML definition</Label>
                    <textarea
                      id="playbook-yaml"
                      className="min-h-64 w-full rounded-md border border-input bg-background/60 px-3 py-2 font-mono text-xs shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      value={yaml}
                      onChange={(event) => setYaml(event.target.value)}
                    />
                  </div>
                  <label className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={replace}
                      onChange={(event) => setReplace(event.target.checked)}
                    />
                    Replace existing playbook with the same id
                  </label>
                  <Button type="submit" size="sm" disabled={createMutation.isPending}>
                    Save playbook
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

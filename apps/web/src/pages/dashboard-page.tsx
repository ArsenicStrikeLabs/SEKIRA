import { useSuspenseQuery } from "@tanstack/react-query";
import {
  Activity,
  Database,
  FolderKanban,
  KeyRound,
  RadioTower,
  ShieldCheck,
} from "lucide-react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { meQueryOptions } from "@/lib/queries";

const FOUNDATION_ITEMS = [
  {
    icon: KeyRound,
    title: "Local auth & RBAC",
    detail: "Argon2id, TOTP, HttpOnly session cookie; roles admin, operator, viewer, auditor.",
  },
  {
    icon: RadioTower,
    title: "SSE event hub",
    detail: "PostgreSQL LISTEN/NOTIFY, Last-Event-ID replay, 15s heartbeat, resync on overflow.",
  },
  {
    icon: Database,
    title: "Data foundations",
    detail: "PostgreSQL 16 + Alembic, monthly partitioned events, append-only trigger, ATT&CK catalog.",
  },
  {
    icon: ShieldCheck,
    title: "Execution boundary",
    detail: "Rootless Podman compose scaffold with isolated sandbox-runner network.",
  },
];

export function DashboardPage() {
  const { data: user } = useSuspenseQuery(meQueryOptions);

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Dashboard
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
            Welcome, {user.email.split("@")[0]}
          </h1>
          <p className="text-sm text-muted-foreground">
            The control plane is ready. Manage engagements, scope, objectives, and LLM
            profiles from the navigation.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard
            label="Engagements"
            value="→"
            detail="Open the Engagements page"
            icon={FolderKanban}
          />
          <MetricCard
            label="Active runs"
            value="0"
            detail="Agent runtime in Phase 1"
            icon={Activity}
          />
          <MetricCard
            label="Findings"
            value="0"
            detail="Evidence workflow in Phase 3"
            icon={ShieldCheck}
          />
          <MetricCard
            label="Kill-chain stages"
            value="14"
            detail="Canonical enum installed"
            icon={RadioTower}
          />
        </div>

        <div className="grid gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader>
              <div className="flex items-center justify-between gap-3">
                <div>
                  <CardTitle>Engagement workspace</CardTitle>
                  <CardDescription>
                    Create a scoped engagement, define its objectives, and configure
                    LLM profiles for planner/executor roles.
                  </CardDescription>
                </div>
                <Badge variant="outline">Phase 1</Badge>
              </div>
            </CardHeader>
            <CardContent>
              <div className="rounded-lg border border-dashed border-border bg-background/40 px-6 py-12 text-center">
                <div className="mx-auto flex size-12 items-center justify-center rounded-full border border-primary/30 bg-primary/10">
                  <FolderKanban className="size-5 text-primary" aria-hidden="true" />
                </div>
                <p className="mt-4 text-sm font-medium">Start from Engagements</p>
                <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-muted-foreground">
                  Companies, target assets, allow/deny scope rules, objectives, and LLM
                  profiles are managed inside an engagement. Nothing can be executed
                  outside an engagement scope by design.
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Foundation status</CardTitle>
              <CardDescription>Installed from Phase 0 — Foundations</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {FOUNDATION_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <div key={item.title} className="flex gap-3">
                    <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md bg-secondary">
                      <Icon className="size-4 text-primary" aria-hidden="true" />
                    </div>
                    <div>
                      <p className="text-sm font-medium">{item.title}</p>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {item.detail}
                      </p>
                    </div>
                  </div>
                );
              })}
            </CardContent>
          </Card>
        </div>
      </div>
    </AppShell>
  );
}

function MetricCard({
  label,
  value,
  detail,
  icon: Icon,
}: {
  label: string;
  value: string;
  detail: string;
  icon: typeof Activity;
}) {
  return (
    <Card>
      <CardContent className="flex items-start justify-between p-5">
        <div>
          <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            {label}
          </p>
          <p className="mt-2 text-2xl font-semibold">{value}</p>
          <p className="mt-1 text-xs text-muted-foreground">{detail}</p>
        </div>
        <div className="flex size-9 items-center justify-center rounded-lg bg-secondary">
          <Icon className="size-4 text-primary" aria-hidden="true" />
        </div>
      </CardContent>
    </Card>
  );
}
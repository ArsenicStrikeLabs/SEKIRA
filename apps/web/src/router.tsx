import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  isRedirect,
  Link,
  Outlet,
  redirect,
} from "@tanstack/react-router";
import type { QueryClient } from "@tanstack/react-query";
import { lazy, Suspense, type ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { meQueryOptions } from "@/lib/queries";
import { ChatPage } from "@/pages/chat-page";
import { DashboardPage } from "@/pages/dashboard-page";
import { EngagementDetailPage } from "@/pages/engagement-detail-page";
import { EngagementsPage } from "@/pages/engagements-page";
import { LLMSettingsPage } from "@/pages/llm-settings-page";
import { LoginPage } from "@/pages/login-page";
import { McpSettingsPage } from "@/pages/mcp-settings-page";
import { NotFoundPage } from "@/pages/not-found-page";
import { PlaybooksPage } from "@/pages/playbooks-page";
import { ReportsPage } from "@/pages/reports-page";
import { RunsPage } from "@/pages/runs-page";
import { SessionsPage } from "@/pages/sessions-page";
import { SkillsPage } from "@/pages/skills-page";
import { TerminalPage } from "@/pages/terminal-page";
import { TrafficPage } from "@/pages/traffic-page";

const GraphPage = lazy(() =>
  import("@/pages/graph-page").then((module) => ({ default: module.GraphPage })),
);
const KillchainPage = lazy(() =>
  import("@/pages/killchain-page").then((module) => ({ default: module.KillchainPage })),
);

function LazyPage({ children }: { children: ReactNode }) {
  return (
    <Suspense
      fallback={<p className="p-6 text-sm text-muted-foreground">Loading…</p>}
    >
      {children}
    </Suspense>
  );
}

export interface RouterContext {
  queryClient: QueryClient;
}

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: () => <Outlet />,
  notFoundComponent: NotFoundPage,
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  beforeLoad: async ({ context }) => {
    try {
      await context.queryClient.ensureQueryData(meQueryOptions);
    } catch {
      return;
    }
    throw redirect({ to: "/" });
  },
  component: LoginPage,
});

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: async ({ context }) => {
    try {
      await context.queryClient.ensureQueryData(meQueryOptions);
    } catch (error) {
      if (isRedirect(error)) {
        throw error;
      }
      throw redirect({ to: "/login" });
    }
  },
  component: DashboardPage,
});

async function requireSession(context: RouterContext): Promise<void> {
  try {
    await context.queryClient.ensureQueryData(meQueryOptions);
  } catch (error) {
    if (isRedirect(error)) {
      throw error;
    }
    throw redirect({ to: "/login" });
  }
}

const engagementsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: EngagementsPage,
});

const engagementDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: EngagementDetailPage,
});

const llmSettingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings/llm",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: LLMSettingsPage,
});

const mcpSettingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings/mcp",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: McpSettingsPage,
});

const skillsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/skills",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: SkillsPage,
});

const playbooksRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/playbooks",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: PlaybooksPage,
});

const chatRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/chat",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: ChatPage,
});

const graphRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/graph",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: () => (
    <LazyPage>
      <GraphPage />
    </LazyPage>
  ),
});

const killchainRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/killchain",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: () => (
    <LazyPage>
      <KillchainPage />
    </LazyPage>
  ),
});

const trafficRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/traffic",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: TrafficPage,
});

const reportsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/reports",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: ReportsPage,
});

const runsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/runs",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: RunsPage,
});

const sessionsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/sessions",
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: SessionsPage,
});

const terminalRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/terminal",
  validateSearch: (search: Record<string, unknown>): { session?: string } =>
    typeof search.session === "string" && search.session ? { session: search.session } : {},
  beforeLoad: async ({ context }) => {
    await requireSession(context);
  },
  component: TerminalPage,
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  dashboardRoute,
  engagementsRoute,
  engagementDetailRoute,
  llmSettingsRoute,
  mcpSettingsRoute,
  skillsRoute,
  playbooksRoute,
  chatRoute,
  graphRoute,
  killchainRoute,
  trafficRoute,
  reportsRoute,
  runsRoute,
  sessionsRoute,
  terminalRoute,
]);

function ErrorPage({ error }: { error: unknown }) {
  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="max-w-md space-y-4 text-center">
        <p className="text-xs font-medium uppercase tracking-[0.25em] text-destructive">
          Error
        </p>
        <h1 className="text-2xl font-semibold tracking-tight">Something went wrong</h1>
        <p className="text-sm text-muted-foreground">
          {error instanceof Error ? error.message : "Unexpected application error."}
        </p>
        <Button asChild>
          <Link to="/">Try again</Link>
        </Button>
      </div>
    </main>
  );
}

export function createAppRouter(queryClient: QueryClient) {
  return createRouter({
    routeTree,
    context: { queryClient },
    defaultErrorComponent: ErrorPage,
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}


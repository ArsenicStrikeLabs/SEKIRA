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

import { Button } from "@/components/ui/button";
import { meQueryOptions } from "@/lib/queries";
import { DashboardPage } from "@/pages/dashboard-page";
import { EngagementDetailPage } from "@/pages/engagement-detail-page";
import { EngagementsPage } from "@/pages/engagements-page";
import { LLMSettingsPage } from "@/pages/llm-settings-page";
import { LoginPage } from "@/pages/login-page";
import { NotFoundPage } from "@/pages/not-found-page";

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

const routeTree = rootRoute.addChildren([
  loginRoute,
  dashboardRoute,
  engagementsRoute,
  engagementDetailRoute,
  llmSettingsRoute,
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


import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  isRedirect,
  Link,
  Outlet,
  redirect,
} from "@tanstack/react-router";

import { Button } from "@/components/ui/button";
import { meQueryOptions } from "@/lib/queries";
import { LoginPage } from "@/pages/login-page";
import { NotFoundPage } from "@/pages/not-found-page";

export interface RouterContext {
  queryClient: QueryClient;
}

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

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: () => <Outlet />,
  notFoundComponent: NotFoundPage,
  beforeLoad: async ({ context, location }) => {
    if (location.pathname === "/login" || location.pathname === "/login/") {
      return;
    }
    await requireSession(context);
  },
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

const routeTree = rootRoute.addChildren([loginRoute]);

function ErrorPage({ error }: { error: unknown }) {
  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="max-w-md space-y-4 text-center">
        <p className="text-[11px] font-semibold uppercase tracking-[0.25em] text-[var(--red-text)]">
          Error
        </p>
        <h1 className="text-[22px] font-semibold tracking-tight text-[var(--text)]">
          Something went wrong
        </h1>
        <p className="text-[12px] text-[var(--sub)]">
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

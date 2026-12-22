import { Link } from "@tanstack/react-router";

import { Button } from "@/components/ui/button";

export function NotFoundPage() {
  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="max-w-md space-y-4 text-center">
        <p className="text-xs font-medium uppercase tracking-[0.25em] text-primary">
          404
        </p>
        <h1 className="text-2xl font-semibold tracking-tight">Page not found</h1>
        <p className="text-sm text-muted-foreground">
          The requested route is not part of the application shell.
        </p>
        <Button asChild>
          <Link to="/">Return to dashboard</Link>
        </Button>
      </div>
    </main>
  );
}
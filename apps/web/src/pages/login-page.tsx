import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { Activity, Network, ShieldAlert } from "lucide-react";

import { LoginForm, type LoginFormValues } from "@/components/login-form";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { errorMessage, login } from "@/lib/api";
import { meQueryKey } from "@/lib/queries";

export function LoginPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const mutation = useMutation({
    mutationFn: (values: LoginFormValues) => login(values),
    onSuccess: (data) => {
      queryClient.setQueryData(meQueryKey, data.user);
      void router.navigate({ to: "/" });
    },
  });

  async function handleSubmit(values: LoginFormValues): Promise<void> {
    await mutation.mutateAsync(values);
  }

  return (
    <main className="grid min-h-screen lg:grid-cols-2">
      <section className="relative hidden overflow-hidden border-r border-border bg-gradient-to-br from-slate-950 via-slate-900 to-cyan-950/70 p-12 lg:flex lg:flex-col lg:justify-between">
        <div
          className="pointer-events-none absolute inset-0 opacity-30"
          style={{
            backgroundImage:
              "radial-gradient(circle at 20% 20%, rgba(56,189,248,0.35), transparent 40%), radial-gradient(circle at 80% 70%, rgba(45,212,191,0.2), transparent 45%)",
          }}
          aria-hidden="true"
        />
        <div className="relative">
          <div className="flex items-center gap-3">
            <div className="flex size-10 items-center justify-center rounded-xl border border-primary/40 bg-primary/10">
              <ShieldAlert className="size-5 text-primary" aria-hidden="true" />
            </div>
            <div>
              <p className="text-lg font-semibold tracking-[0.2em]">SEKIRA</p>
              <p className="text-xs text-muted-foreground">
                Synthetic Entity for Kill-chain Reasoning &amp; Attack
              </p>
            </div>
          </div>

          <h1 className="mt-16 max-w-xl text-4xl font-semibold leading-tight tracking-tight">
            Authorized adversary simulation,
            <span className="text-primary"> reasoned backward from the objective.</span>
          </h1>
          <p className="mt-4 max-w-lg text-sm leading-relaxed text-muted-foreground">
            Self-hosted control plane for MITRE ATT&amp;CK-mapped kill-chain
            planning, scoped execution, and evidence-driven reporting.
          </p>
        </div>

        <ul className="relative grid gap-4 text-sm text-muted-foreground">
          <li className="flex items-center gap-3">
            <Activity className="size-4 text-primary" aria-hidden="true" />
            Real-time SSE event stream with replay and resync
          </li>
          <li className="flex items-center gap-3">
            <Network className="size-4 text-primary" aria-hidden="true" />
            Engagement scope guard, sandbox isolation, and audit foundations
          </li>
        </ul>
      </section>

      <section className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-md space-y-6">
          <div className="space-y-1 text-center lg:hidden">
            <p className="text-xl font-semibold tracking-[0.2em]">SEKIRA</p>
            <p className="text-sm text-muted-foreground">
              Authorized adversary simulation control plane
            </p>
          </div>

          <Card className="border-border/80 bg-card/80 backdrop-blur">
            <CardHeader>
              <CardTitle>Operator sign in</CardTitle>
              <CardDescription>
                Use your local account and the 6-digit code from your authenticator app.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <LoginForm
                onSubmit={handleSubmit}
                pending={mutation.isPending}
                error={mutation.error ? errorMessage(mutation.error) : null}
              />
            </CardContent>
          </Card>

          <p className="text-center text-xs leading-relaxed text-muted-foreground">
            SEKIRA is for authorized adversary simulation only. All sessions are bound
            to an engagement scope and recorded.
          </p>
        </div>
      </section>
    </main>
  );
}
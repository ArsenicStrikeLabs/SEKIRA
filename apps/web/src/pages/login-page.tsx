import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { KeyRound, LockKeyhole, Network, ScrollText } from "lucide-react";

import { LoginForm, type LoginFormValues } from "@/components/login-form";
import { SekiraIcon } from "@/components/sekira-icon";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { errorMessage, login } from "@/lib/api";
import { meQueryKey } from "@/lib/queries";

const ACCESS_POINTS = [
  {
    icon: KeyRound,
    title: "Identity verification",
    detail: "Email, password, and a single-use TOTP code are required for every new session.",
  },
  {
    icon: Network,
    title: "Governed operations",
    detail: "Default-deny scope, sandbox isolation, and approval gates for sensitive actions.",
  },
  {
    icon: ScrollText,
    title: "Audit-ready access",
    detail: "Sign-in failures are throttled and authentication activity is recorded in the audit log.",
  },
] as const;

export function LoginPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const mutation = useMutation({
    mutationFn: (values: LoginFormValues) => login(values),
    onSuccess: (data) => {
      queryClient.setQueryData(meQueryKey, data.user);
      try {
        window.sessionStorage.setItem("sekira:login-welcome", "1");
      } catch {
        // Session storage can be unavailable in restricted browser contexts.
      }
      void router.navigate({ to: "/" });
    },
  });

  async function handleSubmit(values: LoginFormValues): Promise<void> {
    mutation.reset();
    await mutation.mutateAsync(values);
  }

  return (
    <main className="grid h-full min-h-screen overflow-y-auto bg-[var(--bg)] lg:grid-cols-2">
      <section className="relative hidden overflow-hidden border-r border-[var(--line)] bg-[var(--panel)] p-10 lg:flex lg:flex-col lg:justify-between xl:p-14">
        <div
          className="pointer-events-none absolute inset-0 opacity-80"
          style={{
            background:
              "radial-gradient(circle at 12% 12%, color-mix(in srgb, var(--red) 18%, transparent), transparent 36%), radial-gradient(circle at 88% 82%, color-mix(in srgb, var(--blue) 10%, transparent), transparent 40%)",
          }}
          aria-hidden="true"
        />
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.18]"
          style={{
            backgroundImage:
              "linear-gradient(var(--line) 1px, transparent 1px), linear-gradient(90deg, var(--line) 1px, transparent 1px)",
            backgroundSize: "42px 42px",
            maskImage: "linear-gradient(to bottom, black, transparent 88%)",
          }}
          aria-hidden="true"
        />

        <div className="relative">
          <div className="flex items-center gap-3">
            <SekiraIcon className="size-10" />
            <div>
              <p className="text-[17px] font-bold tracking-[0.18em] text-[var(--text)]">SEKIRA</p>
              <p className="text-[11px] text-[var(--sub)]">
                Synthetic Entity for Kill-Chain Reasoning &amp; Attack
              </p>
            </div>
          </div>

          <div className="mt-16 max-w-xl">
            <h1 className="text-[34px] font-bold leading-tight tracking-tight text-[var(--text)] xl:text-[42px]">
              Agentic offensive security framework
              <span className="text-[var(--red-text)]"> for adversary simulation.</span>
            </h1>
            <p className="mt-4 max-w-lg text-[13px] leading-relaxed text-[var(--sub)]">
              Plan and execute authorized adversary simulations with backward kill-chain reasoning,
              default-deny scope, evidence-backed findings, and approval-gated operations.
            </p>
          </div>
        </div>

        <div className="relative grid gap-3">
          {ACCESS_POINTS.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="flex items-start gap-3 px-1 py-1.5">
                <Icon
                  className="mt-0.5 size-4 shrink-0 text-[var(--red-text)]"
                  aria-hidden="true"
                />
                <div>
                  <p className="text-[12px] font-semibold text-[var(--text)]">{item.title}</p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-[var(--sub)]">
                    {item.detail}
                  </p>
                </div>
              </div>
            );
          })}
        </div>

        <div className="relative flex items-center gap-2 text-[10.5px] text-[var(--faint)]">
          <LockKeyhole className="size-3" aria-hidden="true" />
          Server-side session controls · HttpOnly cookie · TOTP replay protection
        </div>
      </section>

      <section className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-[420px] space-y-5">
          <div className="space-y-1 text-center lg:hidden">
            <SekiraIcon className="mx-auto mb-3 size-14" />
            <p className="text-[20px] font-bold tracking-[0.18em] text-[var(--text)]">SEKIRA</p>
            <p className="text-[12px] text-[var(--sub)]">
              Synthetic Entity for Kill-Chain Reasoning &amp; Attack
            </p>
          </div>

          <Card className="shadow-2xl shadow-black/20">
            <CardHeader className="space-y-1.5">
              <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-[var(--red-text)]">
                Secure access
              </p>
              <CardTitle className="text-[17px]">Sign in to SEKIRA</CardTitle>
              <CardDescription>
                Use your SEKIRA account credentials and the 6-digit code from your authenticator
                app to access the adversary simulation control plane.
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

          <div className="space-y-1.5 text-center text-[11px] leading-relaxed text-[var(--faint)]">
            <p>
              Access is limited to provisioned accounts. Contact your SEKIRA administrator if
              you need access.
            </p>
            <p>Sign-in failures are throttled, and authentication events are recorded for audit purposes.</p>
          </div>
        </div>
      </section>
    </main>
  );
}
import { LockKeyhole, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export interface LoginFormValues {
  email: string;
  password: string;
  totpCode: string;
}

interface LoginFormProps {
  onSubmit: (values: LoginFormValues) => Promise<void>;
  error?: string | null;
  pending?: boolean;
}

export function LoginForm({ onSubmit, error, pending = false }: LoginFormProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const normalizedTotp = totpCode.replace(/\s+/g, "");
    if (!email.trim() || !password || !normalizedTotp) {
      setLocalError("Email, password, and TOTP code are required.");
      return;
    }
    if (!/^\d{6}$/.test(normalizedTotp)) {
      setLocalError("TOTP code must be 6 digits.");
      return;
    }
    setLocalError(null);
    try {
      await onSubmit({ email: email.trim(), password, totpCode: normalizedTotp });
    } catch {
      // Mutation state renders the server error; keep the password field usable.
    }
  }

  const displayedError = localError ?? error;

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-5" aria-label="Sign in">
      <div className="space-y-2">
        <Label htmlFor="email">Email</Label>
        <Input
          id="email"
          name="email"
          type="email"
          autoComplete="username"
          placeholder="operator@example.com"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          disabled={pending}
          required
        />
      </div>

      <div className="space-y-2">
        <Label htmlFor="password">Password</Label>
        <Input
          id="password"
          name="password"
          type="password"
          autoComplete="current-password"
          placeholder="••••••••••••"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          disabled={pending}
          required
        />
      </div>

      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <Label htmlFor="totp">Authenticator code</Label>
          <span className="flex items-center gap-1 text-xs text-muted-foreground">
            <LockKeyhole className="size-3" aria-hidden="true" />
            TOTP
          </span>
        </div>
        <Input
          id="totp"
          name="totp"
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="[0-9]{6}"
          maxLength={6}
          placeholder="000000"
          className="font-mono tracking-[0.35em]"
          value={totpCode}
          onChange={(event) => setTotpCode(event.target.value.replace(/\D/g, ""))}
          disabled={pending}
          required
        />
      </div>

      {displayedError ? (
        <p
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-red-300"
        >
          {displayedError}
        </p>
      ) : null}

      <Button type="submit" className="w-full" size="lg" disabled={pending}>
        <ShieldCheck className="size-4" aria-hidden="true" />
        {pending ? "Authenticating…" : "Sign in"}
      </Button>
    </form>
  );
}
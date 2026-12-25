import { AlertCircle, Eye, EyeOff, KeyRound, ShieldCheck, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";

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
  const [showPassword, setShowPassword] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [toastError, setToastError] = useState<string | null>(null);
  const toastTimer = useRef<number | null>(null);
  const formRef = useRef<HTMLFormElement | null>(null);
  const emailInputRef = useRef<HTMLInputElement | null>(null);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);
  const totpInputRef = useRef<HTMLInputElement | null>(null);
  const emailValueRef = useRef(email);
  const passwordValueRef = useRef(password);
  const totpValueRef = useRef(totpCode);
  const pendingRef = useRef(pending);
  emailValueRef.current = email;
  passwordValueRef.current = password;
  totpValueRef.current = totpCode;
  pendingRef.current = pending;

  function presentToast(message: string) {
    if (toastTimer.current !== null) {
      window.clearTimeout(toastTimer.current);
    }
    setToastError(message);
    toastTimer.current = window.setTimeout(() => {
      setToastError(null);
      toastTimer.current = null;
    }, 6000);
  }

  useEffect(() => {
    if (!error) {
      return;
    }
    presentToast(error);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [error]);

  useEffect(
    () => () => {
      if (toastTimer.current !== null) {
        window.clearTimeout(toastTimer.current);
      }
    },
    [],
  );

  useEffect(() => {
    function handleEnterKey(event: KeyboardEvent) {
      if (
        event.key !== "Enter" ||
        event.defaultPrevented ||
        event.isComposing ||
        event.repeat ||
        pendingRef.current
      ) {
        return;
      }
      const target = event.target;
      if (
        target instanceof HTMLElement &&
        target.closest("button, a, textarea, [contenteditable='true']")
      ) {
        return;
      }
      event.preventDefault();
      if (!emailValueRef.current.trim()) {
        emailInputRef.current?.focus();
        return;
      }
      if (!passwordValueRef.current) {
        passwordInputRef.current?.focus();
        return;
      }
      if (!totpValueRef.current.replace(/\s+/g, "")) {
        totpInputRef.current?.focus();
        return;
      }
      formRef.current?.requestSubmit();
    }

    window.addEventListener("keydown", handleEnterKey);
    return () => window.removeEventListener("keydown", handleEnterKey);
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const normalizedTotp = totpCode.replace(/\s+/g, "");
    if (!email.trim() || !password || !normalizedTotp) {
      presentToast("Email, password, and authenticator code are required.");
      return;
    }
    if (!/^\d{6}$/.test(normalizedTotp)) {
      presentToast("TOTP code must be 6 digits.");
      return;
    }
    setToastError(null);
    try {
      await onSubmit({ email: email.trim(), password, totpCode: normalizedTotp });
    } catch {
      // Server error is rendered by the parent mutation state.
    }
  }

  return (
    <>
      <form
        ref={formRef}
        onSubmit={handleSubmit}
        noValidate
        className="space-y-4"
        aria-label="Sign in"
      >
      <div className="space-y-1.5">
        <Label htmlFor="email">Email</Label>
        <Input
          ref={emailInputRef}
          id="email"
          name="email"
          type="email"
          autoComplete="username"
          placeholder="name@company.com"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          disabled={pending}
          required
        />
      </div>

      <div className="space-y-1.5">
        <Label htmlFor="password">Password</Label>
        <div className="relative">
          <Input
            ref={passwordInputRef}
            id="password"
            name="password"
            type={showPassword ? "text" : "password"}
            autoComplete="current-password"
            placeholder="Enter your password"
            className="pr-9"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            disabled={pending}
            required
          />
          <button
            type="button"
            aria-label={showPassword ? "Hide password" : "Show password"}
            aria-pressed={showPassword}
            className="absolute right-1 top-1/2 flex size-6 -translate-y-1/2 items-center justify-center rounded-[5px] text-[var(--sub)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-50"
            disabled={pending}
            onClick={() => setShowPassword((current) => !current)}
          >
            {showPassword ? (
              <EyeOff className="size-3.5" aria-hidden="true" />
            ) : (
              <Eye className="size-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      <div className="space-y-1.5">
        <div className="flex items-center justify-between">
          <Label htmlFor="totp">Authenticator code</Label>
          <span className="flex items-center gap-1 text-[10.5px] text-[var(--faint)]">
            <KeyRound className="size-3" aria-hidden="true" />
            TOTP · 6 digits
          </span>
        </div>
        <Input
          ref={totpInputRef}
          id="totp"
          name="totp"
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="[0-9]{6}"
          maxLength={6}
          placeholder="000000"
          aria-describedby="totp-help"
          className="font-mono tracking-[0.35em]"
          value={totpCode}
          onChange={(event) => setTotpCode(event.target.value.replace(/\D/g, ""))}
          disabled={pending}
          required
        />
        <p id="totp-help" className="text-[10.5px] text-[var(--faint)]">
          Enter the current 6-digit code from your authenticator app. Each code is single-use.
        </p>
      </div>

        <Button type="submit" className="w-full" size="lg" disabled={pending}>
          <ShieldCheck className="size-4" aria-hidden="true" />
          {pending ? "Authenticating…" : "Sign in"}
        </Button>
      </form>
      {toastError ? (
        <div
          role="alert"
          className="sekira-toast fixed right-4 top-4 z-[100] flex w-[min(360px,calc(100vw-2rem))] items-start gap-2.5 rounded-[10px] border border-[var(--red-border)] bg-[var(--red-dim)] px-3.5 py-3 text-[12px] leading-relaxed text-[var(--red-text)] shadow-2xl shadow-black/50"
        >
          <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1">{toastError}</span>
          <button
            type="button"
            aria-label="Dismiss error"
            className="flex size-5 shrink-0 items-center justify-center rounded-[4px] text-[var(--red-text)]/70 transition-colors hover:bg-black/20 hover:text-[var(--red-text)]"
            onClick={() => {
              if (toastTimer.current !== null) {
                window.clearTimeout(toastTimer.current);
                toastTimer.current = null;
              }
              setToastError(null);
            }}
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      ) : null}
    </>
  );
}

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import {
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  MonitorSmartphone,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserRound,
  X,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  changePassword,
  errorMessage,
  listSessions,
  revokeSession,
  rotateTotp,
  type TotpRotateResponse,
  type User,
  type UserSession,
} from "@/lib/api";
import { sessionsQueryKey } from "@/lib/queries";
import { cn } from "@/lib/utils";

interface AccountSecurityDialogProps {
  open: boolean;
  user: User;
  onClose: () => void;
}

type SecurityTab = "profile" | "password" | "totp" | "sessions";

const TABS: ReadonlyArray<{ id: SecurityTab; label: string; icon: LucideIcon }> = [
  { id: "profile", label: "Profile", icon: UserRound },
  { id: "password", label: "Password", icon: Lock },
  { id: "totp", label: "Two-factor", icon: KeyRound },
  { id: "sessions", label: "Sessions", icon: MonitorSmartphone },
];

function formatDateTime(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function formatRoles(roles: string[]): string {
  if (roles.length === 0) {
    return "No role";
  }
  return roles.join(" · ");
}

function initialsFor(nickname: string, email: string): string {
  const source = nickname.trim() || email;
  const compact = source.replace(/\s+/g, "");
  return compact.slice(0, 2).toUpperCase() || "?";
}

function Notice({
  tone = "info",
  children,
}: {
  tone?: "info" | "success" | "error" | "warning";
  children: ReactNode;
}) {
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={cn(
        "rounded-[7px] border px-3 py-2.5 text-[11.5px] leading-relaxed",
        tone === "success" &&
          "border-[var(--green)]/30 bg-[var(--status-ok-bg)] text-[var(--status-ok-fg)]",
        tone === "error" &&
          "border-[var(--red-border)] bg-[var(--red-dim)] text-[var(--red-text)]",
        tone === "warning" &&
          "border-[var(--amber)]/40 bg-[var(--status-warn-bg)] text-[var(--status-warn-fg)]",
        tone === "info" && "border-[var(--line)] bg-[var(--panel2)] text-[var(--sub)]",
      )}
    >
      {children}
    </div>
  );
}

function PasswordField({
  id,
  label,
  value,
  onChange,
  autoComplete,
  disabled,
  placeholder,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
  disabled: boolean;
  placeholder: string;
}) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      <div className="relative">
        <Input
          id={id}
          type={visible ? "text" : "password"}
          autoComplete={autoComplete}
          placeholder={placeholder}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          disabled={disabled}
          className="pr-9"
          required
        />
        <button
          type="button"
          aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={visible}
          disabled={disabled}
          onClick={() => setVisible((current) => !current)}
          className="absolute right-1 top-1/2 flex size-6 -translate-y-1/2 items-center justify-center rounded-[5px] text-[var(--sub)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-50"
        >
          {visible ? (
            <EyeOff className="size-3.5" aria-hidden="true" />
          ) : (
            <Eye className="size-3.5" aria-hidden="true" />
          )}
        </button>
      </div>
    </div>
  );
}

function CopyField({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  async function handleCopy() {
    try {
      if (!navigator.clipboard?.writeText) {
        return;
      }
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }
  return (
    <div className="space-y-1.5">
      <label className="block text-[11px] font-medium text-[var(--sub)]">{label}</label>
      <div className="flex items-start gap-2 rounded-[7px] border border-[var(--line)] bg-[var(--panel2)] p-2">
        <code className="mono min-w-0 flex-1 break-all text-[11px] leading-relaxed text-[var(--text)]">
          {value}
        </code>
        <button
          type="button"
          aria-label={`Copy ${label.toLowerCase()}`}
          onClick={() => void handleCopy()}
          className="flex h-7 shrink-0 items-center gap-1 rounded-[5px] border border-[var(--line)] bg-[var(--panel)] px-2 text-[10.5px] text-[var(--sub)] transition-colors hover:border-[var(--line-strong)] hover:text-[var(--text)]"
        >
          {copied ? (
            <CheckCircle2 className="size-3 text-[var(--green)]" aria-hidden="true" />
          ) : (
            <Copy className="size-3" aria-hidden="true" />
          )}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
    </div>
  );
}

function ProfileSection({ user }: { user: User }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3 rounded-[9px] border border-[var(--line)] bg-[var(--panel2)] px-3.5 py-3">
        <div className="flex size-11 shrink-0 items-center justify-center rounded-[9px] border border-[var(--red-border)] bg-[var(--red-dim)] text-[13px] font-bold text-[var(--red-text)]">
          {initialsFor(user.nickname, user.email)}
        </div>
        <div className="min-w-0">
          <p className="truncate text-[14px] font-semibold text-[var(--text)]">{user.nickname}</p>
          <p className="mt-0.5 truncate text-[11.5px] text-[var(--sub)]">{user.email}</p>
        </div>
      </div>

      <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div className="rounded-[8px] border border-[var(--line)] bg-[var(--panel)] px-3 py-2.5">
          <dt className="text-[10.5px] text-[var(--faint)]">Nickname</dt>
          <dd className="mt-1 truncate text-[12px] font-medium text-[var(--text)]">
            {user.nickname}
          </dd>
        </div>
        <div className="rounded-[8px] border border-[var(--line)] bg-[var(--panel)] px-3 py-2.5">
          <dt className="text-[10.5px] text-[var(--faint)]">Email</dt>
          <dd className="mt-1 truncate text-[12px] font-medium text-[var(--text)]">{user.email}</dd>
        </div>
        <div className="rounded-[8px] border border-[var(--line)] bg-[var(--panel)] px-3 py-2.5">
          <dt className="text-[10.5px] text-[var(--faint)]">Roles</dt>
          <dd className="mt-1 flex flex-wrap gap-1">
            {user.roles.length > 0 ? (
              user.roles.map((role) => (
                <span
                  key={role}
                  className="mono rounded-[4px] border border-[var(--red-border)] bg-[var(--red-dim)] px-1.5 py-0.5 text-[9.5px] uppercase tracking-[0.1em] text-[var(--red-text)]"
                >
                  {role}
                </span>
              ))
            ) : (
              <span className="text-[12px] text-[var(--faint)]">No role</span>
            )}
          </dd>
        </div>
        <div className="rounded-[8px] border border-[var(--line)] bg-[var(--panel)] px-3 py-2.5">
          <dt className="text-[10.5px] text-[var(--faint)]">Account status</dt>
          <dd className="mt-1 flex items-center gap-1.5 text-[12px] font-medium">
            <span
              className={cn(
                "size-1.5 rounded-full",
                user.is_active ? "bg-[var(--green)]" : "bg-[var(--red)]",
              )}
              aria-hidden="true"
            />
            <span className={user.is_active ? "text-[var(--text)]" : "text-[var(--red-text)]"}>
              {user.is_active ? "Active" : "Inactive"}
            </span>
          </dd>
        </div>
      </dl>

      <Notice>
        Nicknames are unique and cannot contain spaces. Profile details are managed by your
        administrator; your email is used for sign-in and is not displayed in the topbar by
        default.
      </Notice>
    </div>
  );
}

function PasswordSection() {
  const queryClient = useQueryClient();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: changePassword,
    onSuccess: async () => {
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setLocalError(null);
      setSuccess("Password updated. Other active sessions have been revoked.");
      await queryClient.invalidateQueries({ queryKey: sessionsQueryKey });
    },
  });

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSuccess(null);
    setLocalError(null);
    if (!currentPassword || !newPassword || !confirmPassword) {
      setLocalError("All password fields are required.");
      return;
    }
    if (newPassword.length < 12) {
      setLocalError("New password must be at least 12 characters.");
      return;
    }
    if (newPassword === currentPassword) {
      setLocalError("New password must differ from the current password.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setLocalError("New password confirmation does not match.");
      return;
    }
    mutation.mutate({ currentPassword, newPassword });
  }

  const error = localError ?? (mutation.error ? errorMessage(mutation.error) : null);

  return (
    <form onSubmit={handleSubmit} className="space-y-3.5" noValidate>
      <p className="text-[12px] leading-relaxed text-[var(--sub)]">
        Update your account password. You will stay signed in on this device; all other sessions
        will be revoked.
      </p>
      <PasswordField
        id="account-current-password"
        label="Current password"
        value={currentPassword}
        onChange={setCurrentPassword}
        autoComplete="current-password"
        disabled={mutation.isPending}
        placeholder="Enter current password"
      />
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <PasswordField
          id="account-new-password"
          label="New password"
          value={newPassword}
          onChange={setNewPassword}
          autoComplete="new-password"
          disabled={mutation.isPending}
          placeholder="At least 12 characters"
        />
        <PasswordField
          id="account-confirm-password"
          label="Confirm new password"
          value={confirmPassword}
          onChange={setConfirmPassword}
          autoComplete="new-password"
          disabled={mutation.isPending}
          placeholder="Repeat new password"
        />
      </div>
      <p className="text-[10.5px] leading-relaxed text-[var(--faint)]">
        Password policy: 12–128 characters. The new password must differ from the current one.
      </p>

      {success ? <Notice tone="success">{success}</Notice> : null}
      {error ? <Notice tone="error">{error}</Notice> : null}

      <div className="flex justify-end">
        <Button type="submit" disabled={mutation.isPending}>
          {mutation.isPending ? (
            <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Lock className="size-3.5" aria-hidden="true" />
          )}
          {mutation.isPending ? "Updating…" : "Update password"}
        </Button>
      </div>
    </form>
  );
}

function TotpSection() {
  const queryClient = useQueryClient();
  const [code, setCode] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const [rotated, setRotated] = useState<TotpRotateResponse | null>(null);

  const mutation = useMutation({
    mutationFn: rotateTotp,
    onSuccess: async (result) => {
      setRotated(result);
      setCode("");
      setLocalError(null);
      await queryClient.invalidateQueries({ queryKey: sessionsQueryKey });
    },
  });

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLocalError(null);
    if (!/^\d{6}$/.test(code)) {
      setLocalError("Enter the current 6-digit authenticator code.");
      return;
    }
    mutation.mutate(code);
  }

  if (rotated) {
    return (
      <div className="space-y-3.5">
        <Notice tone="success">
          <span className="flex items-start gap-2">
            <CheckCircle2 className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <span>
              Authenticator rotated. Other sessions have been revoked. Save the new secret now —
              it will not be shown again.
            </span>
          </span>
        </Notice>
        <CopyField label="New TOTP secret" value={rotated.totp_secret} />
        <CopyField label="Otpauth URI" value={rotated.otpauth_uri} />
        <Notice tone="warning">
          The previous authenticator entry will no longer work. Add the new secret to your
          authenticator app before signing out.
        </Notice>
        <div className="flex justify-end">
          <Button type="button" variant="outline" onClick={() => setRotated(null)}>
            Rotate again
          </Button>
        </div>
      </div>
    );
  }

  const error = localError ?? (mutation.error ? errorMessage(mutation.error) : null);

  return (
    <form onSubmit={handleSubmit} className="space-y-3.5" noValidate>
      <p className="text-[12px] leading-relaxed text-[var(--sub)]">
        Re-enroll your authenticator app. Confirm with your current 6-digit code; SEKIRA will
        generate a new secret immediately and revoke your other sessions.
      </p>
      <Notice tone="warning">
        Your current authenticator entry will stop working as soon as rotation succeeds.
      </Notice>
      <div className="space-y-1.5">
        <div className="flex items-center justify-between">
          <Label htmlFor="account-totp-code">Current authenticator code</Label>
          <span className="flex items-center gap-1 text-[10.5px] text-[var(--faint)]">
            <KeyRound className="size-3" aria-hidden="true" />
            TOTP · 6 digits
          </span>
        </div>
        <Input
          id="account-totp-code"
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          placeholder="000000"
          className="mono max-w-[200px] tracking-[0.35em]"
          value={code}
          onChange={(event) => setCode(event.target.value.replace(/\D/g, ""))}
          disabled={mutation.isPending}
          required
        />
      </div>
      {error ? <Notice tone="error">{error}</Notice> : null}
      <div className="flex justify-end">
        <Button type="submit" disabled={mutation.isPending}>
          {mutation.isPending ? (
            <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <KeyRound className="size-3.5" aria-hidden="true" />
          )}
          {mutation.isPending ? "Rotating…" : "Rotate authenticator"}
        </Button>
      </div>
    </form>
  );
}

function SessionsSection() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const sessionsQuery = useQuery({
    queryKey: sessionsQueryKey,
    queryFn: listSessions,
    staleTime: 0,
    retry: false,
  });

  const revokeMutation = useMutation({
    mutationFn: (session: UserSession) => revokeSession(session.id),
    onSuccess: async (_result, session) => {
      if (session.is_current) {
        queryClient.clear();
        await router.navigate({ to: "/login" });
        return;
      }
      await queryClient.invalidateQueries({ queryKey: sessionsQueryKey });
    },
  });

  const sessions = sessionsQuery.data ?? [];

  return (
    <div className="space-y-3">
      <div className="flex items-start justify-between gap-3">
        <p className="text-[12px] leading-relaxed text-[var(--sub)]">
          Sessions are signed-in devices for your account. Revoking the current session will sign
          you out.
        </p>
        <button
          type="button"
          aria-label="Refresh sessions"
          onClick={() => void sessionsQuery.refetch()}
          disabled={sessionsQuery.isFetching}
          className="flex h-7 shrink-0 items-center gap-1.5 rounded-[6px] border border-[var(--line)] bg-[var(--panel2)] px-2 text-[10.5px] text-[var(--sub)] transition-colors hover:text-[var(--text)] disabled:opacity-50"
        >
          <RefreshCw
            className={cn("size-3", sessionsQuery.isFetching && "animate-spin")}
            aria-hidden="true"
          />
          Refresh
        </button>
      </div>

      {revokeMutation.error ? (
        <Notice tone="error">{errorMessage(revokeMutation.error)}</Notice>
      ) : null}
      {sessionsQuery.error ? (
        <Notice tone="error">{errorMessage(sessionsQuery.error)}</Notice>
      ) : null}

      {sessionsQuery.isLoading ? (
        <div className="flex items-center gap-2 rounded-[8px] border border-[var(--line)] bg-[var(--panel2)] px-3 py-4 text-[11.5px] text-[var(--sub)]">
          <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
          Loading sessions…
        </div>
      ) : sessions.length === 0 ? (
        <Notice>No active sessions found.</Notice>
      ) : (
        <div className="space-y-2">
          {sessions.map((session) => {
            const isRevoking =
              revokeMutation.isPending && revokeMutation.variables?.id === session.id;
            return (
              <div
                key={session.id}
                className={cn(
                  "rounded-[8px] border px-3 py-2.5",
                  session.is_current
                    ? "border-[var(--green)]/30 bg-[var(--panel2)]"
                    : "border-[var(--line)] bg-[var(--panel)]",
                )}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-2.5">
                    <div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-[6px] border border-[var(--line)] bg-[var(--panel2)]">
                      <MonitorSmartphone
                        className="size-3.5 text-[var(--faint)]"
                        aria-hidden="true"
                      />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <p
                          className="max-w-[390px] truncate text-[11.5px] font-medium text-[var(--text)]"
                          title={session.user_agent ?? "Unknown device"}
                        >
                          {session.user_agent ?? "Unknown device"}
                        </p>
                        {session.is_current ? (
                          <span className="mono rounded-[4px] border border-[var(--green)]/30 bg-[var(--status-ok-bg)] px-1.5 py-0.5 text-[9px] uppercase tracking-[0.1em] text-[var(--green)]">
                            current
                          </span>
                        ) : null}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10.5px] text-[var(--faint)]">
                        <span className="flex items-center gap-1">
                          <MonitorSmartphone className="size-3" aria-hidden="true" />
                          {session.ip ?? "Unknown IP"}
                        </span>
                        <span className="flex items-center gap-1">
                          <Clock className="size-3" aria-hidden="true" />
                          Created {formatDateTime(session.created_at)}
                        </span>
                        <span className="flex items-center gap-1">
                          <Clock className="size-3" aria-hidden="true" />
                          Expires {formatDateTime(session.expires_at)}
                        </span>
                      </div>
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={isRevoking}
                    onClick={() => revokeMutation.mutate(session)}
                    className="shrink-0 hover:border-[var(--red-border)] hover:bg-[var(--red-dim)] hover:text-[var(--red-text)]"
                  >
                    {isRevoking ? (
                      <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                    ) : session.is_current ? (
                      <LogOut className="size-3" aria-hidden="true" />
                    ) : (
                      <Trash2 className="size-3" aria-hidden="true" />
                    )}
                    {session.is_current ? "Sign out" : "Revoke"}
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function AccountSecurityDialog({ open, user, onClose }: AccountSecurityDialogProps) {
  const [activeTab, setActiveTab] = useState<SecurityTab>("profile");
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!open) {
      return;
    }
    setActiveTab("profile");
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButtonRef.current?.focus();

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>(
        'button:not([disabled]), input:not([disabled]), [href], select:not([disabled]), textarea:not([disabled])',
      );
      if (!focusable || focusable.length === 0) {
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        return;
      }
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      previousFocus?.focus?.();
    };
  }, [open]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onCloseRef.current();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="account-security-title"
        className="flex max-h-[min(720px,calc(100vh-32px))] w-full max-w-[740px] flex-col overflow-hidden rounded-[12px] border border-[var(--line-strong)] bg-[var(--panel)] shadow-2xl shadow-black/60"
      >
        <div className="flex shrink-0 items-start justify-between gap-3 border-b border-[var(--line)] px-4 py-3.5">
          <div className="flex items-start gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-[8px] border border-[var(--red-border)] bg-[var(--red-dim)]">
              <ShieldCheck className="size-4 text-[var(--red-text)]" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <p className="mono text-[9.5px] uppercase tracking-[0.18em] text-[var(--red-text)]">
                Account
              </p>
              <h2
                id="account-security-title"
                className="mt-0.5 text-[15px] font-semibold tracking-tight"
              >
                Account security
              </h2>
              <p className="mt-0.5 truncate text-[11px] text-[var(--sub)]">
                {user.nickname} · {user.email} · {formatRoles(user.roles)}
              </p>
            </div>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            aria-label="Close account security dialog"
            onClick={() => onCloseRef.current()}
            className="flex size-7 shrink-0 items-center justify-center rounded-[6px] text-[var(--faint)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)]"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>

        <div
          role="tablist"
          aria-label="Account security sections"
          className="flex shrink-0 gap-1 overflow-x-auto border-b border-[var(--line)] bg-[var(--panel2)]/40 px-3 py-2"
        >
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = tab.id === activeTab;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`account-tab-${tab.id}`}
                aria-selected={active}
                aria-controls={`account-panel-${tab.id}`}
                onClick={() => setActiveTab(tab.id)}
                className={cn(
                  "flex h-7 shrink-0 items-center gap-1.5 rounded-[6px] px-2.5 text-[11.5px] font-medium transition-colors",
                  active
                    ? "bg-[var(--red-dim)] text-[var(--red-text)] ring-1 ring-inset ring-[var(--red-border)]"
                    : "text-[var(--sub)] hover:bg-[var(--panel3)] hover:text-[var(--text)]",
                )}
              >
                <Icon className="size-3.5" aria-hidden="true" />
                {tab.label}
              </button>
            );
          })}
        </div>

        <div
          id={`account-panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`account-tab-${activeTab}`}
          className="min-h-0 flex-1 overflow-y-auto px-4 py-4"
        >
          {activeTab === "profile" ? <ProfileSection user={user} /> : null}
          {activeTab === "password" ? <PasswordSection /> : null}
          {activeTab === "totp" ? <TotpSection /> : null}
          {activeTab === "sessions" ? <SessionsSection /> : null}
        </div>
      </div>
    </div>
  );
}

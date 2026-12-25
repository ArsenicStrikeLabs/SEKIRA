import { apiFetch } from "./client";

export interface User {
  id: string;
  email: string;
  nickname: string;
  roles: string[];
  is_active: boolean;
  created_at: string;
}

export interface LoginResponse {
  user: User;
}

export async function login(input: {
  email: string;
  password: string;
  totpCode: string;
}): Promise<LoginResponse> {
  return apiFetch<LoginResponse>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({
      email: input.email,
      password: input.password,
      totp_code: input.totpCode,
    }),
  });
}

export async function getMe(): Promise<User> {
  return apiFetch<User>("/api/v1/me");
}

export async function logout(): Promise<void> {
  await apiFetch<void>("/api/v1/auth/logout", { method: "POST" });
}

export interface UserSession {
  id: string;
  created_at: string;
  expires_at: string;
  ip: string | null;
  user_agent: string | null;
  is_current: boolean;
}

export interface TotpRotateResponse {
  totp_secret: string;
  otpauth_uri: string;
}

export async function changePassword(input: {
  currentPassword: string;
  newPassword: string;
}): Promise<User> {
  return apiFetch<User>("/api/v1/me/password", {
    method: "PATCH",
    body: JSON.stringify({
      current_password: input.currentPassword,
      new_password: input.newPassword,
    }),
  });
}

export async function rotateTotp(code: string): Promise<TotpRotateResponse> {
  return apiFetch<TotpRotateResponse>("/api/v1/me/totp/rotate", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export async function listSessions(): Promise<UserSession[]> {
  return apiFetch<UserSession[]>("/api/v1/me/sessions");
}

export async function revokeSession(sessionId: string): Promise<void> {
  await apiFetch<void>(`/api/v1/me/sessions/${encodeURIComponent(sessionId)}`, {
    method: "DELETE",
  });
}

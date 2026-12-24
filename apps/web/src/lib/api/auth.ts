import { apiFetch } from "./client";

export interface User {
  id: string;
  email: string;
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

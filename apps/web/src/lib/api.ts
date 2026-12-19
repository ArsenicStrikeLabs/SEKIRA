export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details: unknown;
  };
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details: unknown = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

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

async function parseError(response: Response): Promise<ApiError> {
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // Non-JSON proxy/gateway error.
  }
  if (
    typeof body === "object" &&
    body !== null &&
    "error" in body &&
    typeof (body as ApiErrorBody).error === "object"
  ) {
    const error = (body as ApiErrorBody).error;
    if (typeof error.code === "string" && typeof error.message === "string") {
      return new ApiError(response.status, error.code, error.message, error.details);
    }
  }
  return new ApiError(
    response.status,
    "http_error",
    response.statusText || "request failed",
    null,
  );
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(path, {
    ...init,
    headers,
    credentials: "include",
  });
  if (!response.ok) {
    throw await parseError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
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

export async function logout(): Promise<void> {
  await apiFetch<void>("/api/v1/auth/logout", { method: "POST" });
}

export async function getMe(): Promise<User> {
  return apiFetch<User>("/api/v1/me");
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return "Unexpected error";
}
// ---------------------------------------------------------------------------
// Phase 1: engagements, scope, objectives, LLM profiles, stats, logs
// ---------------------------------------------------------------------------

export interface Engagement {
  id: string;
  name: string;
  client_name: string | null;
  status: string;
  starts_at: string | null;
  ends_at: string | null;
  roe_artifact_id: string | null;
  created_by: string | null;
  settings: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  membership_role: string | null;
}

export interface Company {
  id: string;
  engagement_id: string;
  name: string;
  notes: string | null;
  created_at: string;
  updated_at: string;
}

export interface TargetAsset {
  id: string;
  engagement_id: string;
  company_id: string;
  kind: string;
  value: string;
  status: string;
  discovered_at: string | null;
  tested_at: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ScopeRule {
  id: string;
  engagement_id: string;
  action: string;
  target_pattern: string;
  ports: number[];
  protocols: string[];
  note: string | null;
  created_at: string;
  updated_at: string;
}

export interface Objective {
  id: string;
  engagement_id: string;
  company_id: string | null;
  finding_id: string | null;
  c2_session_id: string | null;
  title: string;
  description: string | null;
  target_stage: string;
  attack_tactic: string;
  attack_technique: string | null;
  success_criteria: string[];
  constraints: string[];
  risk_level: string;
  status: string;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface AgentRun {
  id: string;
  engagement_id: string;
  objective_id: string | null;
  status: string;
  stage: string | null;
  budget: Record<string, unknown>;
  usage: Record<string, unknown>;
  error: string | null;
  started_at: string | null;
  ended_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface LLMProfile {
  id: string;
  engagement_id: string | null;
  name: string;
  model: string;
  provider: string;
  base_url: string | null;
  configured: boolean;
  params: Record<string, unknown>;
  fallback: string[];
  roles: string[];
  is_default: boolean;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface LLMTestResult {
  ok: boolean;
  status: string;
  model: string;
  provider: string | null;
  latency_ms: number;
  first_token_ms: number | null;
  call_id: number | null;
  message: string;
  error: string | null;
}

export interface LLMMetrics {
  request_count: number;
  successes: number;
  failures: number;
  fallbacks: number;
  input_tokens: number;
  output_tokens: number;
  cache_tokens: number;
  total_tokens: number;
  cost_usd: number;
  avg_latency_ms: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  avg_first_token_ms: number;
  p50_first_token_ms: number;
  p95_first_token_ms: number;
  error_rate: number;
  retry_rate: number;
  success_rate: number;
}

export interface LLMStats {
  totals: LLMMetrics;
  by_model: Array<LLMMetrics & { model: string; provider: string }>;
  by_role: Array<LLMMetrics & { role: string }>;
  runs: {
    total_runs: number;
    active_runs: number;
    by_status: Record<string, number>;
    stop_reasons: Record<string, number>;
    tool_calls_total: number;
    tool_calls_per_run: number;
    llm_calls_total: number;
    avg_iterations: number;
    total_tokens: number;
    cost_usd: number;
  };
  daily: Array<{
    day: string;
    llm_calls: number;
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
  }>;
}

export interface LogItem {
  id: number;
  engagement_id: string | null;
  run_id: string | null;
  source: string;
  level: string;
  message: string;
  attrs: Record<string, unknown>;
  created_at: string;
}

export interface LogsPage {
  items: LogItem[];
  next_cursor: number | null;
}

export async function listEngagements(): Promise<Engagement[]> {
  return apiFetch<Engagement[]>("/api/v1/engagements");
}

export async function createEngagement(input: {
  name: string;
  client_name?: string;
}): Promise<Engagement> {
  return apiFetch<Engagement>("/api/v1/engagements", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function getEngagement(id: string): Promise<Engagement> {
  return apiFetch<Engagement>(`/api/v1/engagements/${id}`);
}

export async function listCompanies(engagementId: string): Promise<Company[]> {
  return apiFetch<Company[]>(`/api/v1/engagements/${engagementId}/companies`);
}

export async function createCompany(
  engagementId: string,
  input: { name: string; notes?: string },
): Promise<Company> {
  return apiFetch<Company>(`/api/v1/engagements/${engagementId}/companies`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listTargets(engagementId: string): Promise<TargetAsset[]> {
  return apiFetch<TargetAsset[]>(`/api/v1/engagements/${engagementId}/targets`);
}

export async function createTarget(
  engagementId: string,
  input: {
    company_id: string;
    kind: string;
    value: string;
    status?: string;
  },
): Promise<TargetAsset> {
  return apiFetch<TargetAsset>(`/api/v1/engagements/${engagementId}/targets`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listScopeRules(engagementId: string): Promise<ScopeRule[]> {
  return apiFetch<ScopeRule[]>(`/api/v1/engagements/${engagementId}/scope-rules`);
}

export async function createScopeRule(
  engagementId: string,
  input: {
    action: string;
    target_pattern: string;
    ports?: number[];
    protocols?: string[];
    note?: string;
  },
): Promise<ScopeRule> {
  return apiFetch<ScopeRule>(`/api/v1/engagements/${engagementId}/scope-rules`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listObjectives(engagementId: string): Promise<Objective[]> {
  return apiFetch<Objective[]>(`/api/v1/engagements/${engagementId}/objectives`);
}

export async function createObjective(
  engagementId: string,
  input: {
    title: string;
    description?: string;
    target_stage: string;
    attack_technique?: string;
    success_criteria?: string[];
    constraints?: string[];
    risk_level?: string;
    company_id?: string;
  },
): Promise<Objective> {
  return apiFetch<Objective>(`/api/v1/engagements/${engagementId}/objectives`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function executeObjective(objectiveId: string): Promise<AgentRun> {
  return apiFetch<AgentRun>(`/api/v1/objectives/${objectiveId}/execute`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function cancelObjective(objectiveId: string): Promise<Objective> {
  return apiFetch<Objective>(`/api/v1/objectives/${objectiveId}/cancel`, {
    method: "POST",
  });
}

export async function getEngagementStats(engagementId: string): Promise<LLMStats> {
  return apiFetch<LLMStats>(`/api/v1/engagements/${engagementId}/stats`);
}

export async function getEngagementLogs(
  engagementId: string,
  limit = 50,
): Promise<LogsPage> {
  return apiFetch<LogsPage>(
    `/api/v1/engagements/${engagementId}/logs?limit=${limit}`,
  );
}

export async function listLLMProfiles(): Promise<LLMProfile[]> {
  return apiFetch<LLMProfile[]>("/api/v1/llm-profiles");
}

export async function createLLMProfile(input: {
  name: string;
  model: string;
  base_url?: string;
  api_key?: string;
  fallback?: string[];
  roles?: string[];
  is_default?: boolean;
  params?: Record<string, unknown>;
}): Promise<LLMProfile> {
  return apiFetch<LLMProfile>("/api/v1/llm-profiles", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteLLMProfile(profileId: string): Promise<void> {
  await apiFetch<void>(`/api/v1/llm-profiles/${profileId}`, { method: "DELETE" });
}

export async function testLLMProfile(profileId: string): Promise<LLMTestResult> {
  return apiFetch<LLMTestResult>(`/api/v1/llm-profiles/${profileId}/test`, {
    method: "POST",
  });
}

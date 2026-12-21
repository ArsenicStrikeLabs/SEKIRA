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
  kill_switched_at?: string | null;
  kill_switched_by?: string | null;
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
    c2_session_id?: string;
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

// ---------------------------------------------------------------------------
// Phase 2: MCP registry, shell sessions, C2 simulator, kill switch, audit
// ---------------------------------------------------------------------------

export interface McpToolPermission {
  tool_name: string;
  permissions: string[];
  requires_approval: boolean;
  target_allowlist: string[];
}

export interface McpServer {
  id: string;
  engagement_id: string | null;
  name: string;
  transport: string;
  config: Record<string, unknown>;
  image: string | null;
  status: string;
  last_health_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  tool_permissions: McpToolPermission[];
}

export interface McpHealth {
  ok: boolean;
  status: string;
  server_id: string;
  checked_at: string;
  error: string | null;
}

export interface ShellSession {
  id: string;
  engagement_id: string;
  run_id: string | null;
  c2_session_id: string | null;
  container_id: string | null;
  mode: string;
  status: string;
  created_by: string | null;
  started_at: string | null;
  ended_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ShellCommandLog {
  id: number;
  engagement_id: string;
  shell_session_id: string;
  run_id: string | null;
  actor_type: string;
  actor_id: string | null;
  command: string;
  cwd: string;
  exit_code: number | null;
  duration_ms: number;
  stdout: string;
  stderr: string;
  redacted: boolean;
  created_at: string;
}

export interface ShellExecResult {
  session_id: string;
  command_log_id: number;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  duration_ms: number;
  truncated: boolean;
}

export interface C2Session {
  id: string;
  engagement_id: string;
  target_asset_id: string;
  protocol: string;
  status: string;
  last_checkin_at: string | null;
  metadata: Record<string, unknown>;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface C2Event {
  id: number;
  c2_session_id: string;
  kind: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface KillSwitchResult {
  scope: string;
  target_id: string;
  cancelled_runs: number;
  cancelled_objectives: number;
  killed_shell_sessions: number;
  killed_c2_sessions: number;
}

export interface AuditLogItem {
  id: number;
  engagement_id: string | null;
  actor_type: string;
  actor_id: string | null;
  action: string;
  subject_type: string | null;
  subject_id: string | null;
  attrs: Record<string, unknown>;
  ip: string | null;
  created_at: string;
  prev_hash: string;
  hash: string;
}

export interface AuditLogsPage {
  items: AuditLogItem[];
  next_cursor: number | null;
}

export interface AuditVerification {
  valid: boolean;
  rows_checked: number;
  first_invalid_id: number | null;
  reason: string | null;
}

export async function listMcpServers(): Promise<McpServer[]> {
  return apiFetch<McpServer[]>("/api/v1/mcp-servers");
}

export async function createMcpServer(input: {
  name: string;
  transport: string;
  config: Record<string, unknown>;
  image?: string;
  tool_permissions?: McpToolPermission[];
}): Promise<McpServer> {
  return apiFetch<McpServer>("/api/v1/mcp-servers", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteMcpServer(serverId: string): Promise<void> {
  await apiFetch<void>(`/api/v1/mcp-servers/${serverId}`, { method: "DELETE" });
}

export async function checkMcpServerHealth(serverId: string): Promise<McpHealth> {
  return apiFetch<McpHealth>(`/api/v1/mcp-servers/${serverId}/health`, {
    method: "POST",
  });
}

export async function listMcpServerTools(serverId: string): Promise<Array<Record<string, unknown>>> {
  return apiFetch<Array<Record<string, unknown>>>(`/api/v1/mcp-servers/${serverId}/tools`);
}

export async function listShellSessions(engagementId: string): Promise<ShellSession[]> {
  return apiFetch<ShellSession[]>(`/api/v1/engagements/${engagementId}/shell-sessions`);
}

export async function createShellSession(
  engagementId: string,
  input: {
    mode?: string;
    c2_session_id?: string;
    target_asset_id?: string;
  } = {},
): Promise<ShellSession> {
  return apiFetch<ShellSession>(`/api/v1/engagements/${engagementId}/shell-sessions`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteShellSession(sessionId: string): Promise<void> {
  await apiFetch<void>(`/api/v1/shell-sessions/${sessionId}`, { method: "DELETE" });
}

export async function killShellSession(sessionId: string): Promise<ShellSession> {
  return apiFetch<ShellSession>(`/api/v1/shell-sessions/${sessionId}/killswitch`, {
    method: "POST",
  });
}

export async function execShellCommand(
  sessionId: string,
  input: { command: string; cwd?: string; timeout_seconds?: number },
): Promise<ShellExecResult> {
  return apiFetch<ShellExecResult>(`/api/v1/shell-sessions/${sessionId}/exec`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listShellCommands(sessionId: string): Promise<ShellCommandLog[]> {
  return apiFetch<ShellCommandLog[]>(`/api/v1/shell-sessions/${sessionId}/commands`);
}

export async function listC2Sessions(engagementId: string): Promise<C2Session[]> {
  return apiFetch<C2Session[]>(`/api/v1/engagements/${engagementId}/c2-sessions`);
}

export async function createC2Session(
  engagementId: string,
  input: {
    target_asset_id: string;
    protocol: string;
    metadata?: Record<string, unknown>;
    auto_checkin?: boolean;
  },
): Promise<C2Session> {
  return apiFetch<C2Session>(`/api/v1/engagements/${engagementId}/c2-sessions`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function checkinC2Session(sessionId: string): Promise<C2Session> {
  return apiFetch<C2Session>(`/api/v1/c2-sessions/${sessionId}/checkin`, {
    method: "POST",
  });
}

export async function stopC2Session(sessionId: string): Promise<C2Session> {
  return apiFetch<C2Session>(`/api/v1/c2-sessions/${sessionId}/stop`, {
    method: "POST",
  });
}

export async function killC2Session(sessionId: string): Promise<C2Session> {
  return apiFetch<C2Session>(`/api/v1/c2-sessions/${sessionId}/killswitch`, {
    method: "POST",
  });
}

export async function spawnC2Shell(sessionId: string): Promise<ShellSession> {
  return apiFetch<ShellSession>(`/api/v1/c2-sessions/${sessionId}/shell`, {
    method: "POST",
  });
}

export async function getC2Events(
  engagementId: string,
  sessionId: string,
): Promise<C2Event[]> {
  return apiFetch<C2Event[]>(
    `/api/v1/engagements/${engagementId}/c2-sessions/${sessionId}/events`,
  );
}

export async function killEngagement(engagementId: string): Promise<KillSwitchResult> {
  return apiFetch<KillSwitchResult>(`/api/v1/engagements/${engagementId}/killswitch`, {
    method: "POST",
  });
}

export async function resetEngagementKillswitch(engagementId: string): Promise<Engagement> {
  return apiFetch<Engagement>(`/api/v1/engagements/${engagementId}/killswitch/reset`, {
    method: "POST",
  });
}

export async function listAuditLogs(
  engagementId: string,
  limit = 100,
): Promise<AuditLogsPage> {
  return apiFetch<AuditLogsPage>(
    `/api/v1/engagements/${engagementId}/audit-logs?limit=${limit}`,
  );
}

export async function verifyAuditLogs(engagementId: string): Promise<AuditVerification> {
  return apiFetch<AuditVerification>(
    `/api/v1/engagements/${engagementId}/audit-logs/verify`,
  );
}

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

// ---------------------------------------------------------------------------
// Phase 3: chat, skills, playbooks, approvals, findings, traffic, artifacts
// ---------------------------------------------------------------------------

export interface AgentThread {
  id: string;
  engagement_id: string;
  title: string;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface ChatMessage {
  id: number;
  thread_id: string;
  role: string;
  content: string;
  tool_call_id: string | null;
  token_count: number;
  created_at: string;
}

export interface SkillVersion {
  id: string;
  skill_id: string;
  version: string;
  manifest: Record<string, unknown>;
  content: string;
  checksum: string;
  created_at: string;
}

export interface Skill {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  risk_level: string;
  tags: string[];
  created_by: string | null;
  created_at: string;
  updated_at: string;
  latest_version: SkillVersion | null;
}

export interface Playbook {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  version: number;
  definition: Record<string, unknown>;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface PlaybookStep {
  id: string;
  playbook_run_id: string;
  step_key: string;
  status: string;
  attempt: number;
  stage: string | null;
  attack_technique: string | null;
  output: Record<string, unknown>;
  approval_id: string | null;
  error: string | null;
  started_at: string | null;
  ended_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface PlaybookRun {
  id: string;
  engagement_id: string;
  playbook_id: string;
  playbook_slug: string | null;
  objective_id: string | null;
  status: string;
  inputs: Record<string, unknown>;
  outputs: Record<string, unknown>;
  error: string | null;
  created_by: string | null;
  started_at: string | null;
  ended_at: string | null;
  created_at: string;
  updated_at: string;
  steps: PlaybookStep[];
}

export interface Approval {
  id: string;
  engagement_id: string;
  subject_type: string;
  subject_id: string;
  action: string;
  target: string | null;
  arguments: Record<string, unknown>;
  rationale: string | null;
  impact: string | null;
  risk_level: string;
  status: string;
  fingerprint: string;
  requested_by: string | null;
  requested_by_actor: string | null;
  decided_by: string | null;
  decided_at: string | null;
  consumed_at: string | null;
  expires_at: string;
  reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface Finding {
  id: string;
  engagement_id: string;
  objective_id: string | null;
  company_id: string | null;
  target_asset_id: string | null;
  title: string;
  severity: string;
  cvss: number | null;
  status: string;
  category: string | null;
  cwe: string | null;
  owasp: string | null;
  killchain_stage: string | null;
  attack_tactic: string | null;
  attack_technique: string | null;
  description: string | null;
  impact: string | null;
  remediation: string | null;
  reproduction_steps: string | null;
  evidence: Array<Record<string, unknown>>;
  node_id: string | null;
  owner_id: string | null;
  verified_by: string | null;
  verified_at: string | null;
  false_positive_reason: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface TrafficRecord {
  id: number;
  engagement_id: string;
  run_id: string | null;
  tool_call_id: string | null;
  c2_session_id: string | null;
  finding_id: string | null;
  kind: string;
  method: string | null;
  host: string | null;
  path: string | null;
  status_code: number | null;
  request_size: number;
  response_size: number;
  duration_ms: number;
  started_at: string;
  request_headers: Record<string, unknown>;
  response_headers: Record<string, unknown>;
  req_artifact_id: string | null;
  resp_artifact_id: string | null;
  pcap_artifact_id: string | null;
  metadata: Record<string, unknown>;
}

export interface Artifact {
  id: string;
  engagement_id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  created_by: string | null;
  created_at: string;
}

export async function listThreads(engagementId: string): Promise<AgentThread[]> {
  return apiFetch<AgentThread[]>(`/api/v1/engagements/${engagementId}/threads`);
}

export async function createThread(engagementId: string, title: string): Promise<AgentThread> {
  return apiFetch<AgentThread>(`/api/v1/engagements/${engagementId}/threads`, {
    method: "POST",
    body: JSON.stringify({ title }),
  });
}

export async function deleteThread(threadId: string): Promise<void> {
  await apiFetch<void>(`/api/v1/threads/${threadId}`, { method: "DELETE" });
}

export async function listThreadMessages(threadId: string): Promise<ChatMessage[]> {
  return apiFetch<ChatMessage[]>(`/api/v1/threads/${threadId}/messages`);
}

export async function postThreadMessage(
  threadId: string,
  input: { role?: string; content: string },
): Promise<ChatMessage> {
  return apiFetch<ChatMessage>(`/api/v1/threads/${threadId}/messages`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listSkills(): Promise<Skill[]> {
  return apiFetch<Skill[]>("/api/v1/skills");
}

export async function createSkill(input: {
  slug: string;
  name: string;
  description?: string;
  risk_level?: string;
  tags?: string[];
  version?: string;
  manifest?: Record<string, unknown>;
  content?: string;
}): Promise<Skill> {
  return apiFetch<Skill>("/api/v1/skills", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listSkillVersions(skillId: string): Promise<SkillVersion[]> {
  return apiFetch<SkillVersion[]>(`/api/v1/skills/${skillId}/versions`);
}

export async function createSkillVersion(
  skillId: string,
  input: { version: string; manifest?: Record<string, unknown>; content?: string },
): Promise<SkillVersion> {
  return apiFetch<SkillVersion>(`/api/v1/skills/${skillId}/versions`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listPlaybooks(): Promise<Playbook[]> {
  return apiFetch<Playbook[]>("/api/v1/playbooks");
}

export async function createPlaybook(input: {
  yaml?: string;
  definition?: Record<string, unknown>;
  replace?: boolean;
}): Promise<Playbook> {
  return apiFetch<Playbook>("/api/v1/playbooks", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function runPlaybook(
  engagementId: string,
  slug: string,
  input: { inputs?: Record<string, unknown>; objective_id?: string } = {},
): Promise<PlaybookRun> {
  return apiFetch<PlaybookRun>(`/api/v1/engagements/${engagementId}/playbooks/${slug}/run`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listPlaybookRuns(engagementId: string): Promise<PlaybookRun[]> {
  return apiFetch<PlaybookRun[]>(`/api/v1/engagements/${engagementId}/playbook-runs`);
}

export async function getPlaybookRun(runId: string): Promise<PlaybookRun> {
  return apiFetch<PlaybookRun>(`/api/v1/playbook-runs/${runId}`);
}

export async function cancelPlaybookRun(runId: string): Promise<PlaybookRun> {
  return apiFetch<PlaybookRun>(`/api/v1/playbook-runs/${runId}/cancel`, {
    method: "POST",
  });
}

export async function listApprovals(
  engagementId: string,
  status?: string,
): Promise<Approval[]> {
  const suffix = status ? `?status=${encodeURIComponent(status)}` : "";
  return apiFetch<Approval[]>(`/api/v1/engagements/${engagementId}/approvals${suffix}`);
}

export async function decideApproval(
  approvalId: string,
  input: { decision: "approved" | "denied"; reason?: string },
): Promise<Approval> {
  return apiFetch<Approval>(`/api/v1/approvals/${approvalId}/decide`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listFindings(engagementId: string): Promise<Finding[]> {
  return apiFetch<Finding[]>(`/api/v1/engagements/${engagementId}/findings`);
}

export async function createFinding(
  engagementId: string,
  input: {
    title: string;
    severity?: string;
    status?: string;
    cvss?: number;
    killchain_stage?: string;
    attack_tactic?: string;
    attack_technique?: string;
    category?: string;
    cwe?: string;
    owasp?: string;
    description?: string;
    impact?: string;
    remediation?: string;
    reproduction_steps?: string;
    evidence?: Array<Record<string, unknown>>;
    owner_id?: string;
    false_positive_reason?: string;
  },
): Promise<Finding> {
  return apiFetch<Finding>(`/api/v1/engagements/${engagementId}/findings`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteFinding(findingId: string): Promise<void> {
  await apiFetch<void>(`/api/v1/findings/${findingId}`, { method: "DELETE" });
}

export async function updateFinding(
  findingId: string,
  input: Record<string, unknown>,
): Promise<Finding> {
  return apiFetch<Finding>(`/api/v1/findings/${findingId}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export async function listTraffic(
  engagementId: string,
  filters: { run_id?: string; host?: string; method?: string; kind?: string } = {},
): Promise<TrafficRecord[]> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value) {
      params.set(key, value);
    }
  }
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return apiFetch<TrafficRecord[]>(`/api/v1/engagements/${engagementId}/traffic${suffix}`);
}

export async function getTrafficRecord(id: number): Promise<TrafficRecord> {
  return apiFetch<TrafficRecord>(`/api/v1/traffic/${id}`);
}

export async function listArtifacts(engagementId: string): Promise<Artifact[]> {
  return apiFetch<Artifact[]>(`/api/v1/engagements/${engagementId}/artifacts`);
}

export async function uploadArtifact(
  engagementId: string,
  input: { filename: string; content_type?: string; content_base64: string },
): Promise<Artifact> {
  return apiFetch<Artifact>(`/api/v1/engagements/${engagementId}/artifacts`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function artifactDownloadPath(artifactId: string): string {
  return `/api/v1/artifacts/${artifactId}/download`;
}

export async function listEngagementRuns(engagementId: string): Promise<AgentRun[]> {
  return apiFetch<AgentRun[]>(`/api/v1/engagements/${engagementId}/runs`);
}

export async function cancelRun(runId: string): Promise<AgentRun> {
  return apiFetch<AgentRun>(`/api/v1/runs/${runId}/cancel`, { method: "POST" });
}

// ---------------------------------------------------------------------------
// Phase 4: attack graph, attack paths, kill-chain events, ATT&CK matrix
// ---------------------------------------------------------------------------

export interface GraphNode {
  id: string;
  engagement_id: string;
  company_id: string | null;
  kind: string;
  label: string;
  properties: Record<string, unknown>;
  confidence: number;
  source: string;
  evidence_artifact_id: string | null;
  first_seen: string;
  last_seen: string;
}

export interface GraphEdge {
  id: string;
  engagement_id: string;
  src_node_id: string;
  dst_node_id: string;
  kind: string;
  properties: Record<string, unknown>;
  confidence: number;
  source: string;
  evidence_artifact_id: string | null;
  first_seen: string;
  last_seen: string;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: { nodes: number; edges: number };
  total_nodes: number;
  truncated: boolean;
}

export interface GraphPath {
  start_node_id: string;
  objective_node_id: string;
  node_ids: string[];
  edge_ids: string[];
  depth: number;
  confidence: number;
  score: number;
  stages: string[];
  techniques: string[];
  hypothesis: boolean;
}

export interface GraphPaths {
  paths: GraphPath[];
  max_depth: number;
  start_node_id: string | null;
  objective_node_id: string | null;
  company_id: string | null;
}

export interface GraphSnapshot {
  id: string;
  engagement_id: string;
  reason: string;
  stats: Record<string, unknown>;
  created_by: string | null;
  created_at: string;
}

export interface GraphSnapshotDiff {
  snapshot_id: string;
  against_snapshot_id: string | null;
  nodes: {
    added: GraphNode[];
    removed: GraphNode[];
    changed: string[];
  };
  edges: {
    added: GraphEdge[];
    removed: GraphEdge[];
    changed: string[];
  };
  stats: {
    nodes: { base: number; target: number };
    edges: { base: number; target: number };
  };
}

export interface KillchainStageCoverage {
  order: number;
  stage: string;
  tactic: string;
  tactic_name: string;
  requires_critical_approval: boolean;
  objective_count: number;
  event_count: number;
  succeeded: number;
  failed: number;
  planned: number;
  running: number;
  blocked: number;
  skipped: number;
  latest_event_at: string | null;
}

export interface KillchainCoverage {
  stages: KillchainStageCoverage[];
}

export interface KillchainEvent {
  id: string;
  engagement_id: string;
  run_id: string | null;
  objective_id: string | null;
  stage: string;
  from_stage: string;
  to_stage: string;
  tactic: string;
  technique: string | null;
  status: string;
  evidence: Record<string, unknown>;
  created_at: string;
}

export interface AttackMatrixTechnique {
  tactic: string;
  technique: string;
  name: string;
  parent: string | null;
  url: string;
  objective_count: number;
  finding_count: number;
  planned: number;
  running: number;
  succeeded: number;
  failed: number;
  blocked: number;
  skipped: number;
  tested: number;
  not_tested: boolean;
}

export interface AttackMatrixTactic {
  order: number;
  stage: string;
  tactic: string;
  tactic_name: string;
  requires_critical_approval: boolean;
  technique_count: number;
  tested_count: number;
  succeeded: number;
  failed: number;
  objective_count: number;
  techniques: AttackMatrixTechnique[];
}

export interface AttackMatrix {
  tactics: AttackMatrixTactic[];
  totals: {
    techniques: number;
    tested: number;
    succeeded: number;
    failed: number;
  };
}

export async function getGraph(
  engagementId: string,
  filters: {
    kind?: string;
    source?: string;
    min_confidence?: number;
    stage?: string;
    technique?: string;
    company_id?: string;
  } = {},
): Promise<GraphData> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== "") {
      params.set(key, String(value));
    }
  }
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return apiFetch<GraphData>(`/api/v1/engagements/${engagementId}/graph${suffix}`);
}

export async function getGraphPaths(
  engagementId: string,
  input: {
    start?: string;
    objective?: string;
    company_id?: string;
    max_depth?: number;
  } = {},
): Promise<GraphPaths> {
  const params = new URLSearchParams();
  if (input.start) {
    params.set("start", input.start);
  }
  if (input.objective) {
    params.set("objective", input.objective);
  }
  if (input.company_id) {
    params.set("company_id", input.company_id);
  }
  if (input.max_depth !== undefined) {
    params.set("max_depth", String(input.max_depth));
  }
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return apiFetch<GraphPaths>(
    `/api/v1/engagements/${engagementId}/graph/paths${suffix}`,
  );
}

export async function listGraphSnapshots(
  engagementId: string,
  limit = 50,
): Promise<GraphSnapshot[]> {
  return apiFetch<GraphSnapshot[]>(
    `/api/v1/engagements/${engagementId}/graph/snapshots?limit=${limit}`,
  );
}

export async function createGraphSnapshot(
  engagementId: string,
  reason: string,
): Promise<GraphSnapshot> {
  return apiFetch<GraphSnapshot>(
    `/api/v1/engagements/${engagementId}/graph/snapshots`,
    {
      method: "POST",
      body: JSON.stringify({ reason }),
    },
  );
}

export async function getGraphSnapshotDiff(
  engagementId: string,
  snapshotId: string,
  against?: string,
): Promise<GraphSnapshotDiff> {
  const suffix = against ? `?against=${encodeURIComponent(against)}` : "";
  return apiFetch<GraphSnapshotDiff>(
    `/api/v1/engagements/${engagementId}/graph/snapshots/${snapshotId}/diff${suffix}`,
  );
}

export async function getKillchainCoverage(
  engagementId: string,
): Promise<KillchainCoverage> {
  return apiFetch<KillchainCoverage>(
    `/api/v1/engagements/${engagementId}/killchain`,
  );
}

export async function listKillchainEvents(
  engagementId: string,
  input: { objective_id?: string; status?: string; limit?: number } = {},
): Promise<KillchainEvent[]> {
  const params = new URLSearchParams();
  if (input.objective_id) {
    params.set("objective_id", input.objective_id);
  }
  if (input.status) {
    params.set("status", input.status);
  }
  if (input.limit !== undefined) {
    params.set("limit", String(input.limit));
  }
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return apiFetch<KillchainEvent[]>(
    `/api/v1/engagements/${engagementId}/killchain/events${suffix}`,
  );
}

export async function getAttackMatrix(engagementId: string): Promise<AttackMatrix> {
  return apiFetch<AttackMatrix>(
    `/api/v1/engagements/${engagementId}/attack-matrix`,
  );
}


export interface Report {
  id: string;
  engagement_id: string;
  objective_id: string | null;
  title: string;
  format: string;
  status: string;
  artifact_id: string;
  template_version: string;
  generated_by: string | null;
  created_at: string;
}

export async function listReports(
  engagementId: string,
  limit = 100,
): Promise<Report[]> {
  return apiFetch<Report[]>(
    `/api/v1/engagements/${engagementId}/reports?limit=${limit}`,
  );
}

export async function createReport(
  engagementId: string,
  input: { title: string; format: string; objective_id?: string },
): Promise<Report> {
  return apiFetch<Report>(`/api/v1/engagements/${engagementId}/reports`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function reportDownloadPath(reportId: string): string {
  return `/api/v1/reports/${reportId}/download`;
}

export async function transitionKillchain(
  engagementId: string,
  input: {
    objective_id: string;
    to_stage: string;
    attack_technique?: string;
    reason?: string;
    approval_id?: string;
  },
): Promise<KillchainEvent> {
  return apiFetch<KillchainEvent>(
    `/api/v1/engagements/${engagementId}/killchain/transition`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

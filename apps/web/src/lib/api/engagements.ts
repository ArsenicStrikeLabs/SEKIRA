import { apiFetch } from "./client";

export interface Engagement {
  id: string;
  name: string;
  client_name: string | null;
  status: string;
  kill_switched_at: string | null;
  membership_role: string | null;
  effective_role: string | null;
  can_write: boolean;
}

export interface KillSwitchResult {
  scope: string;
  target_id: string;
  cancelled_runs: number;
  cancelled_objectives: number;
  killed_shell_sessions: number;
  killed_c2_sessions: number;
}

export async function listEngagements(): Promise<Engagement[]> {
  return apiFetch<Engagement[]>("/api/v1/engagements");
}

export async function activateKillSwitch(engagementId: string): Promise<KillSwitchResult> {
  return apiFetch<KillSwitchResult>(`/api/v1/engagements/${engagementId}/killswitch`, {
    method: "POST",
  });
}

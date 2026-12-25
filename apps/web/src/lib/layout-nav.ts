import {
  Activity,
  BarChart3,
  BookOpen,
  BookOpenCheck,
  Brain,
  Briefcase,
  Bug,
  ClipboardCheck,
  Crosshair,
  FileText,
  Gauge,
  Grid3x3,
  Inbox,
  LayoutDashboard,
  MessageSquare,
  Paperclip,
  Play,
  Power,
  RadioTower,
  ScrollText,
  Server,
  Settings,
  Share2,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Users,
  type LucideIcon,
} from "lucide-react";

import { hasAnyRole, type Role } from "./permissions";

export interface NavItem {
  id: string;
  label: string;
  icon: LucideIcon;
  roles?: readonly Role[];
}

export interface NavGroup {
  label?: string;
  items: readonly NavItem[];
}

export interface NavSection {
  id: string;
  label: string;
  groups: readonly NavGroup[];
  roles?: readonly Role[];
  requiresEngagement?: boolean;
}

export const NAV_SECTIONS: readonly NavSection[] = [
  {
    id: "workspace",
    label: "Workspace",
    groups: [
      {
        items: [
          { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
          { id: "engagements", label: "Engagements", icon: Briefcase },
          { id: "approval-inbox", label: "Approval Inbox", icon: Inbox },
        ],
      },
    ],
  },
  {
    id: "engagement",
    label: "Engagement",
    requiresEngagement: true,
    groups: [
      {
        label: "Overview",
        items: [{ id: "overview", label: "Overview", icon: Gauge }],
      },
      {
        label: "Plan & Scope",
        items: [
          { id: "scope", label: "Scope & Targets", icon: Crosshair },
          { id: "objectives", label: "Objectives", icon: Target },
          { id: "runs", label: "Runs", icon: Play },
          { id: "chat", label: "Chat", icon: MessageSquare },
        ],
      },
      {
        label: "Review",
        items: [
          { id: "approvals", label: "Approvals", icon: ClipboardCheck },
          { id: "findings", label: "Findings", icon: Bug },
        ],
      },
      {
        label: "Attack & Intel",
        items: [
          { id: "graph", label: "Attack Graph", icon: Share2 },
          { id: "killchain", label: "Kill Chain & ATT&CK", icon: Grid3x3 },
          { id: "analytics", label: "Analytics", icon: BarChart3 },
        ],
      },
      {
        label: "Operations",
        items: [
          { id: "shell", label: "Shell", icon: Terminal },
          { id: "c2", label: "C2", icon: RadioTower },
          { id: "playbook-runs", label: "Playbook Runs", icon: BookOpenCheck },
        ],
      },
      {
        label: "Evidence",
        items: [
          { id: "traffic", label: "Traffic", icon: Activity },
          { id: "artifacts", label: "Artifacts", icon: Paperclip },
          { id: "reports", label: "Reports", icon: FileText },
          { id: "logs", label: "Logs", icon: ScrollText },
        ],
      },
      {
        label: "Governance",
        items: [
          {
            id: "audit",
            label: "Audit Log",
            icon: ShieldCheck,
            roles: ["admin", "auditor"],
          },
          { id: "settings", label: "Settings", icon: Settings },
        ],
      },
    ],
  },
  {
    id: "library",
    label: "Library",
    groups: [
      {
        items: [
          { id: "playbooks", label: "Playbooks", icon: BookOpen },
          { id: "skills", label: "Skills", icon: Sparkles },
        ],
      },
    ],
  },
  {
    id: "administration",
    label: "Administration",
    roles: ["admin"],
    groups: [
      {
        items: [
          { id: "users", label: "Users", icon: Users },
          { id: "llm-profiles", label: "LLM Profiles", icon: Brain },
          { id: "mcp-servers", label: "MCP Servers", icon: Server },
        ],
      },
    ],
  },
];

export function visibleNavSections(roles: readonly string[]): NavSection[] {
  const sections: NavSection[] = [];
  for (const section of NAV_SECTIONS) {
    if (!hasAnyRole(roles, section.roles)) {
      continue;
    }
    const groups: NavGroup[] = [];
    for (const group of section.groups) {
      const items = group.items.filter((item) => hasAnyRole(roles, item.roles));
      if (items.length === 0) {
        continue;
      }
      const filtered = group.label === undefined ? { items } : { label: group.label, items };
      groups.push(filtered);
    }
    if (groups.length > 0) {
      sections.push({ ...section, groups });
    }
  }
  return sections;
}

export function findNavItem(id: string): NavItem | undefined {
  for (const section of NAV_SECTIONS) {
    for (const group of section.groups) {
      const item = group.items.find((candidate) => candidate.id === id);
      if (item) {
        return item;
      }
    }
  }
  return undefined;
}

export interface QuickAction {
  id: string;
  label: string;
  icon: LucideIcon;
  roles: readonly Role[];
  tone?: "danger";
}

export const QUICK_ACTIONS: readonly QuickAction[] = [
  { id: "new-objective", label: "New Objective", icon: Target, roles: ["admin", "operator"] },
  { id: "execute-objective", label: "Execute Objective", icon: Play, roles: ["admin", "operator"] },
  { id: "new-finding", label: "New Finding", icon: Bug, roles: ["admin", "operator"] },
  { id: "new-shell", label: "New Shell Session", icon: Terminal, roles: ["admin", "operator"] },
  { id: "new-c2", label: "New C2 Session", icon: RadioTower, roles: ["admin", "operator"] },
  { id: "run-playbook", label: "Run Playbook", icon: BookOpenCheck, roles: ["admin", "operator"] },
  { id: "upload-artifact", label: "Upload Artifact", icon: Paperclip, roles: ["admin", "operator"] },
  { id: "generate-report", label: "Generate Report", icon: FileText, roles: ["admin", "operator"] },
  {
    id: "kill-switch",
    label: "Kill Switch",
    icon: Power,
    roles: ["admin", "operator"],
    tone: "danger",
  },
];

export function visibleQuickActions(roles: readonly string[]): QuickAction[] {
  return QUICK_ACTIONS.filter((action) => hasAnyRole(roles, action.roles));
}

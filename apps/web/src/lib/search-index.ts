import { Briefcase, type LucideIcon } from "lucide-react";

import { type Engagement } from "./api";
import { visibleNavSections } from "./layout-nav";

export interface PageSearchResult {
  kind: "page";
  key: string;
  itemId: string;
  label: string;
  path: string;
  icon: LucideIcon;
  score: number;
}

export interface EngagementSearchResult {
  kind: "engagement";
  key: string;
  engagementId: string;
  label: string;
  subtitle: string;
  icon: LucideIcon;
  score: number;
}

export type SearchResult = PageSearchResult | EngagementSearchResult;

function normalizeSearch(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, " ");
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function scoreMatch(label: string, context: string, query: string): number | null {
  const normalizedQuery = normalizeSearch(query);
  if (!normalizedQuery) {
    return 0;
  }
  const normalizedLabel = normalizeSearch(label);
  const haystack = `${normalizedLabel} ${normalizeSearch(context)}`;
  const tokens = normalizedQuery.split(" ").filter(Boolean);
  if (!tokens.every((token) => haystack.includes(token))) {
    return null;
  }
  if (normalizedLabel === normalizedQuery) {
    return 0;
  }
  if (normalizedLabel.startsWith(normalizedQuery)) {
    return 1;
  }
  if (new RegExp(`(^|[\\s·&/-])${escapeRegExp(normalizedQuery)}`).test(normalizedLabel)) {
    return 2;
  }
  if (normalizedLabel.includes(normalizedQuery)) {
    return 3;
  }
  return 4;
}

export function buildSearchResults(
  roles: readonly string[],
  engagements: readonly Engagement[],
  query: string,
): SearchResult[] {
  const normalizedQuery = normalizeSearch(query);

  const pageCandidates = visibleNavSections(roles).flatMap((section, sectionIndex) =>
    section.groups.flatMap((group, groupIndex) =>
      group.items.map((item, itemIndex) => {
        const path = group.label ? `${section.label} · ${group.label}` : section.label;
        return {
          result: {
            kind: "page" as const,
            key: `page:${item.id}`,
            itemId: item.id,
            label: item.label,
            path,
            icon: item.icon,
            score: scoreMatch(item.label, path, normalizedQuery) ?? Number.POSITIVE_INFINITY,
          },
          order: sectionIndex * 10_000 + groupIndex * 100 + itemIndex,
        };
      }),
    ),
  );
  const pageResults = pageCandidates
    .filter((candidate) => Number.isFinite(candidate.result.score))
    .sort((left, right) => {
      if (normalizedQuery) {
        return left.result.score - right.result.score || left.order - right.order;
      }
      return left.order - right.order;
    })
    .map((candidate) => candidate.result);

  const engagementResults = engagements
    .map((engagement, index) => {
      const client = engagement.client_name?.trim();
      const subtitle = client ? `${client} · ${engagement.status}` : engagement.status;
      return {
        result: {
          kind: "engagement" as const,
          key: `engagement:${engagement.id}`,
          engagementId: engagement.id,
          label: engagement.name,
          subtitle,
          icon: Briefcase,
          score:
            scoreMatch(engagement.name, `${client ?? ""} ${engagement.status}`, normalizedQuery) ??
            Number.POSITIVE_INFINITY,
        },
        order: index,
      };
    })
    .filter((candidate) => Number.isFinite(candidate.result.score))
    .sort((left, right) => left.result.score - right.result.score || left.order - right.order)
    .map((candidate) => candidate.result);

  return [...pageResults, ...engagementResults];
}

import { queryOptions } from "@tanstack/react-query";

import { getMe, listEngagements, type Engagement, type User } from "@/lib/api";

export const meQueryKey = ["me"] as const;

export const meQueryOptions = queryOptions<User>({
  queryKey: meQueryKey,
  queryFn: getMe,
  staleTime: 30_000,
  retry: false,
});

export const sessionsQueryKey = ["me", "sessions"] as const;

export const engagementsQueryKey = ["engagements"] as const;

export const engagementsQueryOptions = queryOptions<Engagement[]>({
  queryKey: engagementsQueryKey,
  queryFn: listEngagements,
  staleTime: 60_000,
  retry: false,
});
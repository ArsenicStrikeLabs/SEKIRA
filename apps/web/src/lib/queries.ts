import { queryOptions } from "@tanstack/react-query";

import { getMe, type User } from "@/lib/api";

export const meQueryKey = ["me"] as const;

export const meQueryOptions = queryOptions<User>({
  queryKey: meQueryKey,
  queryFn: getMe,
  staleTime: 30_000,
  retry: false,
});
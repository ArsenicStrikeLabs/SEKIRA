import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { ApiError, getMe } from "@/lib/api";
import { meQueryKey } from "@/lib/queries";

export type StreamStatus = "connecting" | "live" | "reconnecting" | "unauthorized";

export interface EventStreamOptions {
  onUnauthorized?: () => void | Promise<void>;
}

/**
 * Subscribe to an authenticated SSE endpoint. EventSource sends the HttpOnly
 * session cookie automatically for same-origin requests.
 */
export function useEventStream(path: string, options?: EventStreamOptions): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const queryClient = useQueryClient();
  const onUnauthorized = useRef(options?.onUnauthorized);
  onUnauthorized.current = options?.onUnauthorized;

  useEffect(() => {
    let disposed = false;
    let checkingAuth = false;
    const source = new EventSource(path, { withCredentials: true });
    source.onopen = () => {
      if (!disposed) {
        setStatus("live");
      }
    };
    source.onerror = () => {
      if (disposed || checkingAuth) {
        return;
      }
      checkingAuth = true;
      setStatus("reconnecting");
      void getMe()
        .then(() => {
          if (!disposed) {
            setStatus("reconnecting");
          }
        })
        .catch(async (error: unknown) => {
          if (disposed) {
            return;
          }
          if (error instanceof ApiError && error.status === 401) {
            source.close();
            setStatus("unauthorized");
            queryClient.removeQueries({ queryKey: meQueryKey });
            await onUnauthorized.current?.();
            return;
          }
          setStatus("reconnecting");
        })
        .finally(() => {
          checkingAuth = false;
        });
    };
    const onResync = () => {
      // REST snapshots are the source of truth; a resync means refetch active queries.
      setStatus("live");
      void queryClient.invalidateQueries();
    };
    source.addEventListener("resync", onResync);
    return () => {
      disposed = true;
      source.removeEventListener("resync", onResync);
      source.close();
    };
  }, [path, queryClient]);

  return status;
}

import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { ApiError, getMe } from "@/lib/api";
import { meQueryKey } from "@/lib/queries";

export type StreamStatus = "connecting" | "live" | "reconnecting" | "unauthorized";

export interface EventStreamOptions {
  onUnauthorized?: () => void | Promise<void>;
  /** Named SSE event handlers; the hook owns resync, 401, and cleanup. */
  events?: Record<string, (event: MessageEvent<string>) => void>;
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
  const eventHandlers = useRef(options?.events);
  eventHandlers.current = options?.events;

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
    const registered: Array<[string, EventListener]> = [];
    for (const type of Object.keys(eventHandlers.current ?? {})) {
      const listener: EventListener = (event) => {
        if (!disposed) {
          eventHandlers.current?.[type]?.(event as MessageEvent<string>);
        }
      };
      registered.push([type, listener]);
      source.addEventListener(type, listener);
    }
    return () => {
      disposed = true;
      source.removeEventListener("resync", onResync);
      for (const [type, listener] of registered) {
        source.removeEventListener(type, listener);
      }
      source.close();
    };
  }, [path, queryClient]);

  return status;
}

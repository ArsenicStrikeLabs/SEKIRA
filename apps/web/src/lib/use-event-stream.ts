import { useEffect, useState } from "react";

export type StreamStatus = "connecting" | "live" | "reconnecting";

/**
 * Subscribe to an authenticated SSE endpoint. EventSource sends the HttpOnly
 * session cookie automatically for same-origin requests.
 */
export function useEventStream(path: string): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>("connecting");

  useEffect(() => {
    const source = new EventSource(path, { withCredentials: true });
    source.onopen = () => setStatus("live");
    source.onerror = () => setStatus("reconnecting");
    const onResync = () => {
      // REST snapshots are the source of truth; a resync means refetch.
      setStatus("live");
    };
    source.addEventListener("resync", onResync);
    return () => {
      source.removeEventListener("resync", onResync);
      source.close();
    };
  }, [path]);

  return status;
}
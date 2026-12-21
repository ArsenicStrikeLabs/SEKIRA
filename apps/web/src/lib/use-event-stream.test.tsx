import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { act, render, renderHook, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { useEventStream } from "@/lib/use-event-stream";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  readonly url: string;
  readonly withCredentials: boolean;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  private listeners = new Map<string, Set<(event: Event) => void>>();

  constructor(url: string, init?: { withCredentials?: boolean }) {
    this.url = url;
    this.withCredentials = init?.withCredentials ?? false;
    FakeEventSource.instances.push(this);
  }

  addEventListener(type: string, callback: (event: Event) => void): void {
    const set = this.listeners.get(type) ?? new Set();
    set.add(callback);
    this.listeners.set(type, set);
  }

  removeEventListener(type: string, callback: (event: Event) => void): void {
    this.listeners.get(type)?.delete(callback);
  }

  emit(type: string): void {
    for (const callback of this.listeners.get(type) ?? []) {
      callback(new Event(type));
    }
  }

  close(): void {
    this.closed = true;
  }
}

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function wrapperFor(queryClient: QueryClient) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>;
  };
}

describe("useEventStream", () => {
  afterEach(() => {
    FakeEventSource.instances = [];
    vi.unstubAllGlobals();
  });

  it("refetches active queries on resync", async () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const queryFn = vi.fn().mockResolvedValue("snapshot");

    function Probe() {
      const status = useEventStream("/api/v1/me/stream");
      const query = useQuery({ queryKey: ["probe"], queryFn, staleTime: Infinity });
      return <div data-testid="probe">{`${status}:${String(query.data)}`}</div>;
    }

    render(
      <QueryClientProvider client={queryClient}>
        <Probe />
      </QueryClientProvider>,
    );
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(1));
    const source = FakeEventSource.instances[0];
    expect(source).toBeDefined();
    act(() => {
      source?.onopen?.();
    });
    expect(screen.getByTestId("probe").textContent).toBe("live:snapshot");

    act(() => {
      source?.emit("resync");
    });
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(2));
  });

  it("closes the stream and reports unauthorized on 401", async () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(
          { error: { code: "unauthenticated", message: "expired", details: null } },
          401,
        ),
      ),
    );
    const queryClient = new QueryClient();
    const onUnauthorized = vi.fn();
    const { result } = renderHook(
      () => useEventStream("/api/v1/me/stream", { onUnauthorized }),
      { wrapper: wrapperFor(queryClient) },
    );
    const source = FakeEventSource.instances[0];
    expect(source).toBeDefined();
    act(() => {
      source?.onerror?.();
    });
    await waitFor(() => expect(result.current).toBe("unauthorized"));
    expect(source?.closed).toBe(true);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("dispatches named event handlers", async () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    const queryClient = new QueryClient();
    const handler = vi.fn();
    renderHook(
      () =>
        useEventStream("/api/v1/engagements/e1/stream?types=traffic.record", {
          events: { "traffic.record": handler },
        }),
      { wrapper: wrapperFor(queryClient) },
    );
    const source = FakeEventSource.instances[0];
    expect(source).toBeDefined();
    act(() => {
      source?.emit("traffic.record");
    });
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("keeps reconnecting on transient network errors", async () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network down")));
    const queryClient = new QueryClient();
    const { result } = renderHook(() => useEventStream("/api/v1/me/stream"), {
      wrapper: wrapperFor(queryClient),
    });
    const source = FakeEventSource.instances[0];
    expect(source).toBeDefined();
    act(() => {
      source?.onerror?.();
    });
    await waitFor(() => expect(result.current).toBe("reconnecting"));
    expect(source?.closed).toBe(false);
  });
});

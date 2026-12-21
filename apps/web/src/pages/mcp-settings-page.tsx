import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { HeartPulse, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  checkMcpServerHealth,
  createMcpServer,
  deleteMcpServer,
  errorMessage,
  listMcpServerTools,
  listMcpServers,
  type McpHealth,
  type McpServer,
  type McpToolPermission,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function McpSettingsPage() {
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const servers = useQuery({ queryKey: ["mcp-servers"], queryFn: listMcpServers });
  const isAdmin = user.roles.includes("admin");

  const [name, setName] = useState("");
  const [transport, setTransport] = useState("stdio");
  const [image, setImage] = useState("");
  const [configText, setConfigText] = useState(
    JSON.stringify({ command: ["mcp-server"] }, null, 2),
  );
  const [permissionsText, setPermissionsText] = useState(
    JSON.stringify(
      [
        {
          tool_name: "echo",
          permissions: ["read"],
          requires_approval: false,
          target_allowlist: [],
        },
      ],
      null,
      2,
    ),
  );
  const [formError, setFormError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [healthResults, setHealthResults] = useState<Record<string, McpHealth>>({});
  const [toolsByServer, setToolsByServer] = useState<Record<string, string[]>>({});

  const createMutation = useMutation({
    mutationFn: (input: {
      name: string;
      transport: string;
      image?: string;
      config: Record<string, unknown>;
      tool_permissions: McpToolPermission[];
    }) => createMcpServer(input),
    onSuccess: async () => {
      setName("");
      setImage("");
      setFormError(null);
      await queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
    },
    onError: (error) => setFormError(errorMessage(error)),
  });

  const deleteMutation = useMutation({
    mutationFn: (serverId: string) => deleteMcpServer(serverId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
    },
    onError: (error) => setFormError(errorMessage(error)),
  });

  const healthMutation = useMutation({
    mutationFn: (serverId: string) => checkMcpServerHealth(serverId),
    onSuccess: (result, serverId) => {
      setActionError(null);
      setHealthResults((current) => ({ ...current, [serverId]: result }));
      void queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
    },
    onError: (error) => setActionError(errorMessage(error)),
  });

  const toolsMutation = useMutation({
    mutationFn: (serverId: string) => listMcpServerTools(serverId),
    onSuccess: (tools, serverId) => {
      setActionError(null);
      setToolsByServer((current) => ({
        ...current,
        [serverId]: tools.map((tool) => String(tool.name ?? "unknown")),
      }));
    },
    onError: (error) => setActionError(errorMessage(error)),
  });

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim()) {
      return;
    }
    try {
      const parsedConfig = JSON.parse(configText) as Record<string, unknown>;
      const parsedPermissions = JSON.parse(permissionsText) as McpToolPermission[];
      if (typeof parsedConfig !== "object" || parsedConfig === null || Array.isArray(parsedConfig)) {
        throw new Error("config must be a JSON object");
      }
      if (!Array.isArray(parsedPermissions)) {
        throw new Error("tool permissions must be a JSON array");
      }
      createMutation.mutate({
        name: name.trim(),
        transport,
        config: parsedConfig,
        tool_permissions: parsedPermissions,
        ...(image.trim() ? { image: image.trim() } : {}),
      });
    } catch (error) {
      setFormError(error instanceof Error ? error.message : "invalid JSON");
    }
  }

  const serverList: McpServer[] = servers.data ?? [];

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">Settings</p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">MCP servers</h1>
          <p className="text-sm text-muted-foreground">
            Registry for stdio and streamable HTTP MCP servers. Each server runs in a separate
            sandbox container; credentials are OpenBao refs under{" "}
            <code>openbao://kv/sekira/mcp/</code> and never stored in PostgreSQL.
          </p>
        </div>

        {isAdmin ? (
          <Card>
            <CardHeader>
              <CardTitle>Register server</CardTitle>
              <CardDescription>
                Per-tool permissions are default-deny: read, execute, network, write_artifact.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSubmit} className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="mcp-name">Name</Label>
                  <Input
                    id="mcp-name"
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="lab-mcp"
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mcp-transport">Transport</Label>
                  <select
                    id="mcp-transport"
                    className={selectClass}
                    value={transport}
                    onChange={(event) => {
                      const next = event.target.value;
                      setTransport(next);
                      setConfigText(
                        next === "stdio"
                          ? JSON.stringify({ command: ["mcp-server"] }, null, 2)
                          : JSON.stringify({ url: "http://mcp-server:8080/mcp" }, null, 2),
                      );
                    }}
                  >
                    <option value="stdio">stdio</option>
                    <option value="streamable_http">streamable_http</option>
                  </select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mcp-image">Container image (optional)</Label>
                  <Input
                    id="mcp-image"
                    value={image}
                    onChange={(event) => setImage(event.target.value)}
                    placeholder="sekira-sandbox:local"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mcp-config">Config JSON</Label>
                  <textarea
                    id="mcp-config"
                    className="min-h-28 w-full rounded-md border border-input bg-background/60 p-2 font-mono text-xs"
                    value={configText}
                    onChange={(event) => setConfigText(event.target.value)}
                  />
                </div>
                <div className="space-y-2 md:col-span-2">
                  <Label htmlFor="mcp-permissions">Tool permissions JSON</Label>
                  <textarea
                    id="mcp-permissions"
                    className="min-h-28 w-full rounded-md border border-input bg-background/60 p-2 font-mono text-xs"
                    value={permissionsText}
                    onChange={(event) => setPermissionsText(event.target.value)}
                  />
                </div>
                <div className="md:col-span-2">
                  <Button type="submit" disabled={createMutation.isPending}>
                    <Plus className="size-4" aria-hidden="true" />
                    Register server
                  </Button>
                  {formError ? (
                    <p role="alert" className="mt-3 text-sm text-red-300">
                      {formError}
                    </p>
                  ) : null}
                </div>
              </form>
            </CardContent>
          </Card>
        ) : (
          <p className="rounded-md border border-border bg-secondary/40 px-3 py-2 text-sm text-muted-foreground">
            Only admins can register, test, or delete MCP servers.
          </p>
        )}

        <Card>
          <CardHeader>
            <CardTitle>Registered servers</CardTitle>
            <CardDescription>Global and engagement-scoped MCP registry entries.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {actionError ? (
              <p
                role="alert"
                className="rounded-md border border-red-500/40 bg-red-950/30 px-3 py-2 text-sm text-red-200"
              >
                {actionError}
              </p>
            ) : null}
            {serverList.map((server) => {
              const health = healthResults[server.id];
              return (
                <div
                  key={server.id}
                  className="rounded-lg border border-border bg-background/40 p-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <p className="text-sm font-medium">{server.name}</p>
                      <p className="text-xs text-muted-foreground">
                        {server.transport} · {server.engagement_id ? "engagement-scoped" : "global"}
                        {server.image ? ` · ${server.image}` : ""}
                      </p>
                      <div className="flex flex-wrap gap-1">
                        {server.tool_permissions.map((permission) => (
                          <Badge key={permission.tool_name} variant="outline">
                            {permission.tool_name}: {permission.permissions.join(",") || "none"}
                            {permission.requires_approval ? " · approval" : ""}
                          </Badge>
                        ))}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant={server.status === "healthy" ? "success" : "outline"}>
                        {server.status}
                      </Badge>
                      {isAdmin ? (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={healthMutation.isPending}
                            onClick={() => healthMutation.mutate(server.id)}
                          >
                            <HeartPulse className="size-3.5" aria-hidden="true" />
                            Health
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={toolsMutation.isPending}
                            onClick={() => toolsMutation.mutate(server.id)}
                          >
                            List tools
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={deleteMutation.isPending}
                            onClick={() => deleteMutation.mutate(server.id)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            Delete
                          </Button>
                        </>
                      ) : null}
                    </div>
                  </div>
                  {health ? (
                    <p className="mt-2 text-xs text-muted-foreground">
                      Health: {health.status}
                      {health.error ? ` · ${health.error}` : ""}
                    </p>
                  ) : null}
                  {toolsByServer[server.id] ? (
                    <p className="mt-1 font-mono text-xs text-muted-foreground">
                      tools: {toolsByServer[server.id]?.join(", ")}
                    </p>
                  ) : null}
                  <pre className="mt-2 overflow-x-auto rounded bg-slate-950/60 p-2 font-mono text-xs">
                    {JSON.stringify(server.config, null, 2)}
                  </pre>
                </div>
              );
            })}
            {serverList.length === 0 ? (
              <p className="text-xs text-muted-foreground">No MCP servers registered.</p>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}

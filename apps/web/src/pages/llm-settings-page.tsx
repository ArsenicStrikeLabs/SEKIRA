import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { KeyRound, Plus, Trash2, Zap } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  createLLMProfile,
  deleteLLMProfile,
  errorMessage,
  listLLMProfiles,
  testLLMProfile,
  type LLMTestResult,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const ROLES = ["planner", "executor", "reporter", "judge"] as const;

export function LLMSettingsPage() {
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const profiles = useQuery({ queryKey: ["llm-profiles"], queryFn: listLLMProfiles });
  const isAdmin = user.roles.includes("admin");

  const [name, setName] = useState("");
  const [model, setModel] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [fallback, setFallback] = useState("");
  const [roles, setRoles] = useState<string[]>(["planner", "executor"]);
  const [isDefault, setIsDefault] = useState(false);
  const [testResults, setTestResults] = useState<Record<string, LLMTestResult>>({});

  const createMutation = useMutation({
    mutationFn: () => {
      const fallbackModels = fallback
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean);
      return createLLMProfile({
        name: name.trim(),
        model: model.trim(),
        roles,
        is_default: isDefault,
        params: {},
        ...(baseUrl.trim() ? { base_url: baseUrl.trim() } : {}),
        ...(apiKey ? { api_key: apiKey } : {}),
        ...(fallbackModels.length > 0 ? { fallback: fallbackModels } : {}),
      });
    },
    onSuccess: async () => {
      setName("");
      setModel("");
      setBaseUrl("");
      setApiKey("");
      setFallback("");
      setRoles(["planner", "executor"]);
      setIsDefault(false);
      await queryClient.invalidateQueries({ queryKey: ["llm-profiles"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (profileId: string) => deleteLLMProfile(profileId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["llm-profiles"] });
    },
  });

  const testMutation = useMutation({
    mutationFn: (profileId: string) => testLLMProfile(profileId),
    onSuccess: (result, profileId) => {
      setTestResults((current) => ({ ...current, [profileId]: result }));
    },
  });

  function toggleRole(role: string, checked: boolean) {
    setRoles((current) =>
      checked ? [...new Set([...current, role])] : current.filter((item) => item !== role),
    );
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim() || !model.trim()) {
      return;
    }
    createMutation.mutate();
  }

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Settings
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
            LLM profiles
          </h1>
          <p className="text-sm text-muted-foreground">
            Model-agnostic <code>&lt;provider&gt;/&lt;model&gt;</code> profiles with
            ordered fallbacks. API keys are stored in OpenBao and never returned.
          </p>
        </div>

        {isAdmin ? (
          <Card>
            <CardHeader>
              <CardTitle>Create profile</CardTitle>
              <CardDescription>
                Assign roles to select planner/executor profiles per engagement.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSubmit} className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="llm-name">Name</Label>
                  <Input
                    id="llm-name"
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="default-reasoner"
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="llm-model">Model</Label>
                  <Input
                    id="llm-model"
                    value={model}
                    onChange={(event) => setModel(event.target.value)}
                    placeholder="anthropic/claude-sonnet-4-5"
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="llm-base-url">Base URL (optional)</Label>
                  <Input
                    id="llm-base-url"
                    value={baseUrl}
                    onChange={(event) => setBaseUrl(event.target.value)}
                    placeholder="https://api.example.test/v1"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="llm-api-key">API key (write-only)</Label>
                  <Input
                    id="llm-api-key"
                    type="password"
                    autoComplete="off"
                    value={apiKey}
                    onChange={(event) => setApiKey(event.target.value)}
                    placeholder="Stored in OpenBao"
                  />
                </div>
                <div className="space-y-2 md:col-span-2">
                  <Label htmlFor="llm-fallback">Fallbacks (comma separated)</Label>
                  <Input
                    id="llm-fallback"
                    value={fallback}
                    onChange={(event) => setFallback(event.target.value)}
                    placeholder="openrouter/openai/gpt-4.1, ollama/qwen3:14b"
                  />
                </div>
                <fieldset className="space-y-2 md:col-span-2">
                  <legend className="text-sm font-medium">Roles</legend>
                  <div className="flex flex-wrap gap-4">
                    {ROLES.map((role) => (
                      <label key={role} className="flex items-center gap-2 text-sm">
                        <input
                          type="checkbox"
                          checked={roles.includes(role)}
                          onChange={(event) => toggleRole(role, event.target.checked)}
                        />
                        {role}
                      </label>
                    ))}
                  </div>
                </fieldset>
                <label className="flex items-center gap-2 text-sm md:col-span-2">
                  <input
                    type="checkbox"
                    checked={isDefault}
                    onChange={(event) => setIsDefault(event.target.checked)}
                  />
                  Use as default profile in this scope
                </label>
                <div className="md:col-span-2">
                  <Button type="submit" disabled={createMutation.isPending}>
                    <Plus className="size-4" aria-hidden="true" />
                    Create profile
                  </Button>
                  {createMutation.error ? (
                    <p role="alert" className="mt-3 text-sm text-red-300">
                      {errorMessage(createMutation.error)}
                    </p>
                  ) : null}
                </div>
              </form>
            </CardContent>
          </Card>
        ) : (
          <p className="rounded-md border border-border bg-secondary/40 px-3 py-2 text-sm text-muted-foreground">
            Only admins can create or test LLM profiles.
          </p>
        )}

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-3">
              <div>
                <CardTitle>Profiles</CardTitle>
                <CardDescription>
                  Configured profiles available to planner, executor, reporter, and judge.
                </CardDescription>
              </div>
              <Badge variant="outline">{profiles.data?.length ?? 0}</Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {profiles.error ? (
              <p role="alert" className="text-sm text-red-300">
                {errorMessage(profiles.error)}
              </p>
            ) : null}
            {profiles.data?.length === 0 ? (
              <p className="text-sm text-muted-foreground">No LLM profiles configured.</p>
            ) : null}
            <ul className="space-y-3">
              {profiles.data?.map((profile) => {
                const result = testResults[profile.id];
                return (
                  <li
                    key={profile.id}
                    className="rounded-lg border border-border bg-background/40 p-4"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium">
                          {profile.name}{" "}
                          {profile.is_default ? (
                            <Badge variant="success" className="ml-1">
                              default
                            </Badge>
                          ) : null}
                        </p>
                        <p className="mt-1 font-mono text-xs text-muted-foreground">
                          {profile.model}
                        </p>
                        <div className="mt-2 flex flex-wrap gap-1">
                          {profile.roles.map((role) => (
                            <Badge key={role} variant="secondary">
                              {role}
                            </Badge>
                          ))}
                          <Badge variant={profile.configured ? "success" : "outline"}>
                            <KeyRound className="mr-1 size-3" aria-hidden="true" />
                            {profile.configured ? "key configured" : "no key"}
                          </Badge>
                        </div>
                        {profile.fallback.length > 0 ? (
                          <p className="mt-2 text-xs text-muted-foreground">
                            Fallbacks: {profile.fallback.join(" → ")}
                          </p>
                        ) : null}
                        {result ? (
                          <p
                            className={
                              result.ok
                                ? "mt-2 text-xs text-emerald-300"
                                : "mt-2 text-xs text-red-300"
                            }
                          >
                            {result.message}
                            {result.ok
                              ? ` · ${result.latency_ms} ms`
                              : result.error
                                ? ` · ${result.error}`
                                : ""}
                          </p>
                        ) : null}
                      </div>
                      {isAdmin ? (
                        <div className="flex items-center gap-2">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={testMutation.isPending}
                            onClick={() => testMutation.mutate(profile.id)}
                          >
                            <Zap className="size-3.5" aria-hidden="true" />
                            Test
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={deleteMutation.isPending}
                            onClick={() => deleteMutation.mutate(profile.id)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            Delete
                          </Button>
                        </div>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
            {deleteMutation.error ? (
              <p role="alert" className="text-sm text-red-300">
                {errorMessage(deleteMutation.error)}
              </p>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}
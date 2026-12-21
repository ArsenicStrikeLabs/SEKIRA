import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Wrench } from "lucide-react";
import { useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  createSkill,
  createSkillVersion,
  errorMessage,
  listSkillVersions,
  listSkills,
  type Skill,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function SkillsPage() {
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [riskLevel, setRiskLevel] = useState("low");
  const [tags, setTags] = useState("");
  const [version, setVersion] = useState("1.0.0");
  const [content, setContent] = useState("");
  const [nextVersion, setNextVersion] = useState("1.1.0");
  const [nextContent, setNextContent] = useState("");

  const canManage = user.roles.includes("admin") || user.roles.includes("operator");
  const skills = useQuery({ queryKey: ["skills"], queryFn: listSkills });
  const skillList = skills.data ?? [];
  const selected: Skill | undefined =
    skillList.find((item) => item.id === selectedId) ?? skillList[0];
  const activeSkillId = selected?.id ?? null;
  const versions = useQuery({
    queryKey: ["skills", activeSkillId, "versions"],
    queryFn: () => listSkillVersions(activeSkillId ?? ""),
    enabled: Boolean(activeSkillId),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      createSkill({
        slug: slug.trim(),
        name: name.trim(),
        ...(description.trim() ? { description: description.trim() } : {}),
        risk_level: riskLevel,
        tags: tags
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
        version: version.trim() || "1.0.0",
        content,
      }),
    onSuccess: async (skill) => {
      setNotice(`Skill ${skill.slug} created.`);
      setSlug("");
      setName("");
      setDescription("");
      setTags("");
      setContent("");
      setSelectedId(skill.id);
      await queryClient.invalidateQueries({ queryKey: ["skills"] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const versionMutation = useMutation({
    mutationFn: () =>
      createSkillVersion(selected?.id ?? "", {
        version: nextVersion.trim(),
        content: nextContent,
      }),
    onSuccess: async (row) => {
      setNotice(`Version ${row.version} added (checksum ${row.checksum.slice(0, 12)}…).`);
      setNextContent("");
      await queryClient.invalidateQueries({ queryKey: ["skills"] });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  function submit(event: FormEvent<HTMLFormElement>, mutate: () => void): void {
    event.preventDefault();
    mutate();
  }

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-6xl space-y-8">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
            Phase 3 · skill library
          </p>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Skills</h1>
          <p className="text-sm text-muted-foreground">
            Reusable capability manifests and immutable guidance versions. Skills inform the
            agent; execution still uses policy-guarded tools.
          </p>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Wrench className="size-4" aria-hidden="true" />
                Registered skills
              </CardTitle>
              <CardDescription>
                {skillList.length} skill{skillList.length === 1 ? "" : "s"} in the library.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <ul className="space-y-2">
                {skillList.map((skill) => (
                  <li
                    key={skill.id}
                    className="rounded-md border border-border bg-background/40 px-3 py-2"
                  >
                    <button
                      type="button"
                      className="flex w-full flex-wrap items-center justify-between gap-2 text-left"
                      onClick={() => setSelectedId(skill.id)}
                    >
                      <span>
                        <span className="text-sm font-medium">{skill.name}</span>
                        <span className="ml-2 font-mono text-xs text-muted-foreground">
                          {skill.slug}
                        </span>
                      </span>
                      <span className="flex items-center gap-1">
                        <Badge variant="outline">{skill.risk_level}</Badge>
                        <Badge variant="secondary">
                          {skill.latest_version?.version ?? "—"}
                        </Badge>
                      </span>
                    </button>
                    {skill.description ? (
                      <p className="mt-1 text-xs text-muted-foreground">{skill.description}</p>
                    ) : null}
                    {skill.tags.length > 0 ? (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {skill.tags.map((tag) => (
                          <Badge key={tag} variant="outline" className="text-[10px]">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                    ) : null}
                  </li>
                ))}
                {skillList.length === 0 ? (
                  <li className="text-xs text-muted-foreground">No skills registered yet.</li>
                ) : null}
              </ul>
            </CardContent>
          </Card>

          {canManage ? (
            <Card>
              <CardHeader>
                <CardTitle>Register skill</CardTitle>
                <CardDescription>
                  Creates the skill and its initial immutable version (operator/admin).
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-3"
                  onSubmit={(event) => submit(event, () => createMutation.mutate())}
                >
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="skill-slug">Slug</Label>
                      <Input
                        id="skill-slug"
                        value={slug}
                        onChange={(event) => setSlug(event.target.value)}
                        placeholder="web-recon"
                        required
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="skill-name">Name</Label>
                      <Input
                        id="skill-name"
                        value={name}
                        onChange={(event) => setName(event.target.value)}
                        placeholder="Web Recon"
                        required
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="skill-description">Description</Label>
                    <Input
                      id="skill-description"
                      value={description}
                      onChange={(event) => setDescription(event.target.value)}
                    />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1">
                      <Label htmlFor="skill-risk">Risk level</Label>
                      <select
                        id="skill-risk"
                        className={selectClass}
                        value={riskLevel}
                        onChange={(event) => setRiskLevel(event.target.value)}
                      >
                        <option value="low">low</option>
                        <option value="medium">medium</option>
                        <option value="high">high</option>
                        <option value="critical">critical</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="skill-version">Version</Label>
                      <Input
                        id="skill-version"
                        value={version}
                        onChange={(event) => setVersion(event.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="skill-tags">Tags</Label>
                      <Input
                        id="skill-tags"
                        value={tags}
                        onChange={(event) => setTags(event.target.value)}
                        placeholder="recon, web"
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="skill-content">SKILL.md content</Label>
                    <textarea
                      id="skill-content"
                      className="min-h-24 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      value={content}
                      onChange={(event) => setContent(event.target.value)}
                    />
                  </div>
                  <Button type="submit" size="sm" disabled={createMutation.isPending}>
                    Register skill
                  </Button>
                </form>
              </CardContent>
            </Card>
          ) : null}
        </div>

        {selected ? (
          <Card>
            <CardHeader>
              <CardTitle>
                {selected.name}{" "}
                <span className="font-mono text-sm text-muted-foreground">{selected.slug}</span>
              </CardTitle>
              <CardDescription>
                Latest version {selected.latest_version?.version ?? "—"} · checksum{" "}
                <span className="font-mono">
                  {selected.latest_version?.checksum.slice(0, 16) ?? "—"}…
                </span>
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                  Versions
                </p>
                <ul className="space-y-2">
                  {(versions.data ?? []).map((item) => (
                    <li
                      key={item.id}
                      className="rounded-md border border-border bg-background/40 px-3 py-2 text-sm"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs">{item.version}</span>
                        <span className="font-mono text-[10px] text-muted-foreground">
                          {item.checksum}
                        </span>
                      </div>
                      {item.content ? (
                        <pre className="mt-2 whitespace-pre-wrap text-xs text-muted-foreground">
                          {item.content}
                        </pre>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>
              {canManage ? (
                <form
                  className="space-y-3 border-t border-border pt-4"
                  onSubmit={(event) => submit(event, () => versionMutation.mutate())}
                >
                  <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                    Add immutable version
                  </p>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1">
                      <Label htmlFor="next-version">Version</Label>
                      <Input
                        id="next-version"
                        value={nextVersion}
                        onChange={(event) => setNextVersion(event.target.value)}
                      />
                    </div>
                  </div>
                  <textarea
                    aria-label="New version content"
                    className="min-h-20 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    value={nextContent}
                    onChange={(event) => setNextContent(event.target.value)}
                  />
                  <Button type="submit" size="sm" disabled={versionMutation.isPending}>
                    Add version
                  </Button>
                </form>
              ) : null}
            </CardContent>
          </Card>
        ) : null}
      </div>
    </AppShell>
  );
}

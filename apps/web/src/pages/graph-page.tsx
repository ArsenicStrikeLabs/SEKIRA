import { useMutation, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import dagre from "dagre";
import { Network, Route, UploadCloud } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";

import "@xyflow/react/dist/style.css";

import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  createGraphSnapshot,
  errorMessage,
  getEngagement,
  getGraph,
  getGraphPaths,
  getGraphSnapshotDiff,
  listGraphSnapshots,
  type GraphData,
  type GraphNode,
  type GraphPath,
  type GraphSnapshotDiff,
} from "@/lib/api";
import { meQueryOptions } from "@/lib/queries";
import { useEventStream } from "@/lib/use-event-stream";

const selectClass =
  "flex h-10 w-full rounded-md border border-input bg-background/60 px-3 py-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

const NODE_WIDTH = 200;
const NODE_HEIGHT = 70;

const STAGES = [
  "reconnaissance",
  "resource_development",
  "initial_access",
  "execution",
  "persistence",
  "privilege_escalation",
  "defense_evasion",
  "credential_access",
  "discovery",
  "lateral_movement",
  "collection",
  "command_and_control",
  "exfiltration",
  "impact",
] as const;

const NODE_COLORS: Record<string, string> = {
  entry_point: "#0e7490",
  target: "#1d4ed8",
  host: "#1e40af",
  service: "#4338ca",
  vulnerability: "#b91c1c",
  credential: "#a16207",
  access_session: "#7e22ce",
  action: "#0f766e",
  objective: "#047857",
};

interface GraphNodeData extends Record<string, unknown> {
  label: string;
  kind: string;
  stage: string | null;
  technique: string | null;
  confidence: number;
  highlighted: boolean;
}

function layoutGraph(data: GraphData, highlightedNodeIds: Set<string>): {
  nodes: Node<GraphNodeData>[];
  edges: Edge[];
} {
  const graph = new dagre.graphlib.Graph().setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: "LR", nodesep: 40, ranksep: 90 });
  for (const node of data.nodes) {
    graph.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  }
  const nodeIds = new Set(data.nodes.map((node) => node.id));
  const edges = data.edges.filter(
    (edge) => nodeIds.has(edge.src_node_id) && nodeIds.has(edge.dst_node_id),
  );
  for (const edge of edges) {
    graph.setEdge(edge.src_node_id, edge.dst_node_id);
  }
  dagre.layout(graph);
  return {
    nodes: data.nodes.map((node) => {
      const position = graph.node(node.id) as { x: number; y: number } | undefined;
      const stage =
        typeof node.properties.killchain_stage === "string"
          ? node.properties.killchain_stage
          : null;
      const technique =
        typeof node.properties.attack_technique === "string"
          ? node.properties.attack_technique
          : null;
      const highlighted = highlightedNodeIds.has(node.id);
      return {
        id: node.id,
        position: {
          x: (position?.x ?? 0) - NODE_WIDTH / 2,
          y: (position?.y ?? 0) - NODE_HEIGHT / 2,
        },
        data: {
          label: node.label,
          kind: node.kind,
          stage,
          technique,
          confidence: node.confidence,
          highlighted,
        },
        style: {
          width: NODE_WIDTH,
          minHeight: NODE_HEIGHT,
          borderRadius: 10,
          border: highlighted ? "2px solid #22d3ee" : "1px solid #334155",
          background: highlighted ? "#164e63" : (NODE_COLORS[node.kind] ?? "#1e293b"),
          color: "#f8fafc",
          padding: 8,
          fontSize: 12,
        },
      };
    }),
    edges: edges.map((edge) => ({
      id: edge.id,
      source: edge.src_node_id,
      target: edge.dst_node_id,
      label: edge.kind,
      style: { stroke: "#64748b", strokeWidth: 1.5 },
      labelStyle: { fill: "#cbd5e1", fontSize: 10 },
      animated: false,
    })),
  };
}

export function GraphPage() {
  const { engagementId } = useParams({ from: "/engagements/$engagementId/graph" });
  const { data: user } = useSuspenseQuery(meQueryOptions);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [notice, setNotice] = useState<string | null>(null);
  const [kindFilter, setKindFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [stageFilter, setStageFilter] = useState("");
  const [techniqueFilter, setTechniqueFilter] = useState("");
  const [minConfidence, setMinConfidence] = useState("0");
  const [startId, setStartId] = useState("");
  const [objectiveId, setObjectiveId] = useState("");
  const [paths, setPaths] = useState<GraphPath[]>([]);
  const [selectedPathIndex, setSelectedPathIndex] = useState<number | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [snapshotReason, setSnapshotReason] = useState("manual snapshot");
  const [againstSnapshotId, setAgainstSnapshotId] = useState("");
  const [diff, setDiff] = useState<GraphSnapshotDiff | null>(null);

  const engagement = useQuery({
    queryKey: ["engagement", engagementId],
    queryFn: () => getEngagement(engagementId),
  });
  const graph = useQuery({
    queryKey: [
      "engagement",
      engagementId,
      "graph",
      kindFilter,
      sourceFilter,
      stageFilter,
      techniqueFilter,
      minConfidence,
    ],
    queryFn: () =>
      getGraph(engagementId, {
        ...(kindFilter ? { kind: kindFilter } : {}),
        ...(sourceFilter ? { source: sourceFilter } : {}),
        ...(stageFilter ? { stage: stageFilter } : {}),
        ...(techniqueFilter.trim() ? { technique: techniqueFilter.trim() } : {}),
        ...(Number(minConfidence) > 0 ? { min_confidence: Number(minConfidence) } : {}),
      }),
  });
  const snapshots = useQuery({
    queryKey: ["engagement", engagementId, "graph-snapshots"],
    queryFn: () => listGraphSnapshots(engagementId),
  });
  const streamStatus = useEventStream(
    `/api/v1/engagements/${engagementId}/stream?types=graph.updated,killchain.updated`,
    {
      onUnauthorized: () => {
        void navigate({ to: "/login", replace: true });
      },
      events: {
        "graph.updated": () => {
          void queryClient.invalidateQueries({
            queryKey: ["engagement", engagementId, "graph"],
          });
        },
        "killchain.updated": () => {
          void queryClient.invalidateQueries({
            queryKey: ["engagement", engagementId, "graph"],
          });
        },
      },
    },
  );

  const pathMutation = useMutation({
    mutationFn: () =>
      getGraphPaths(engagementId, {
        ...(startId ? { start: startId } : {}),
        ...(objectiveId ? { objective: objectiveId } : {}),
      }),
    onSuccess: (result) => {
      setPaths(result.paths);
      setSelectedPathIndex(result.paths.length > 0 ? 0 : null);
      setNotice(`${result.paths.length} attack path(s) found.`);
    },
    onError: (error) => setNotice(errorMessage(error)),
  });
  const snapshotMutation = useMutation({
    mutationFn: () => createGraphSnapshot(engagementId, snapshotReason.trim()),
    onSuccess: async (snapshot) => {
      setNotice(`Snapshot ${snapshot.id.slice(0, 8)} stored.`);
      await queryClient.invalidateQueries({
        queryKey: ["engagement", engagementId, "graph-snapshots"],
      });
    },
    onError: (error) => setNotice(errorMessage(error)),
  });
  const diffMutation = useMutation({
    mutationFn: (snapshotId: string) =>
      getGraphSnapshotDiff(
        engagementId,
        snapshotId,
        againstSnapshotId || undefined,
      ),
    onSuccess: (result) => {
      setDiff(result);
      setNotice(
        result.against_snapshot_id
          ? "Snapshot diff computed against the selected snapshot."
          : "Snapshot diff computed against the current graph.",
      );
    },
    onError: (error) => setNotice(errorMessage(error)),
  });

  const graphData: GraphData = graph.data ?? {
    nodes: [],
    edges: [],
    stats: { nodes: 0, edges: 0 },
    total_nodes: 0,
    truncated: false,
  };
  const selectedPath =
    selectedPathIndex !== null ? (paths[selectedPathIndex] ?? null) : null;
  const highlightedNodeIds = useMemo(
    () => new Set(selectedPath?.node_ids ?? []),
    [selectedPath],
  );
  const highlightedEdgeIds = useMemo(
    () => new Set(selectedPath?.edge_ids ?? []),
    [selectedPath],
  );
  const layout = useMemo(
    () => layoutGraph(graphData, highlightedNodeIds),
    [graphData, highlightedNodeIds],
  );
  const reactFlowNodes = useMemo(
    () =>
      layout.nodes.map((node) => ({
        ...node,
        data: { ...node.data, highlighted: highlightedNodeIds.has(node.id) },
      })),
    [layout.nodes, highlightedNodeIds],
  );
  const reactFlowEdges = useMemo(
    () =>
      layout.edges.map((edge) => {
        const active = highlightedEdgeIds.has(edge.id);
        return {
          ...edge,
          animated: active,
          style: { stroke: active ? "#22d3ee" : "#64748b", strokeWidth: active ? 3 : 1.5 },
        };
      }),
    [layout.edges, highlightedEdgeIds],
  );
  const objectiveNodes = graphData.nodes.filter((node) => node.kind === "objective");
  const startNodes = graphData.nodes;
  const canWrite =
    engagement.data !== undefined &&
    (user.roles.includes("admin") ||
      (user.roles.includes("operator") && engagement.data.membership_role !== "viewer"));

  useEffect(() => {
    setPaths([]);
    setSelectedPathIndex(null);
  }, [kindFilter, sourceFilter, stageFilter, techniqueFilter, minConfidence]);

  useEffect(() => {
    setSelectedNode((current) =>
      current && graphData.nodes.some((node) => node.id === current.id) ? current : null,
    );
  }, [graphData]);

  function findPaths(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    pathMutation.mutate();
  }

  return (
    <AppShell user={user}>
      <div className="mx-auto max-w-7xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">
              Phase 4 · attack graph
            </p>
            <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Attack Graph</h1>
            <p className="text-sm text-muted-foreground">
              {engagement.data?.name ?? "Engagement"} · {graphData.stats.nodes} nodes ·{" "}
              {graphData.stats.edges} edges · provenance, confidence, and attack paths.
            </p>
            <p className="text-xs text-muted-foreground">Live stream: {streamStatus}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId/killchain" params={{ engagementId }}>
                Kill Chain &amp; ATT&amp;CK
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link to="/engagements/$engagementId" params={{ engagementId }}>
                Engagement overview
              </Link>
            </Button>
          </div>
        </div>

        {notice ? (
          <p className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
            {notice}
          </p>
        ) : null}
        {graph.error ? (
          <p role="alert" className="rounded-md border border-destructive/40 px-3 py-2 text-sm text-red-300">
            {errorMessage(graph.error)}
          </p>
        ) : null}
        {graphData.truncated ? (
          <p className="rounded-md border border-amber-500/40 bg-amber-950/20 px-3 py-2 text-xs">
            Showing the first {graphData.stats.nodes} of {graphData.total_nodes} nodes.
          </p>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Network className="size-4" aria-hidden="true" />
              Graph filters
            </CardTitle>
            <CardDescription>
              Filter by kind, source, confidence, stage, or technique. Paths are cycle-free and
              end at an objective node.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 md:grid-cols-2 xl:grid-cols-5">
            <select
              aria-label="Filter by node kind"
              className={selectClass}
              value={kindFilter}
              onChange={(event) => setKindFilter(event.target.value)}
            >
              <option value="">Any kind</option>
              {[
                "entry_point",
                "target",
                "host",
                "service",
                "vulnerability",
                "credential",
                "access_session",
                "action",
                "objective",
              ].map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by source"
              className={selectClass}
              value={sourceFilter}
              onChange={(event) => setSourceFilter(event.target.value)}
            >
              <option value="">Any source</option>
              {["agent", "playbook", "tool", "manual"].map((source) => (
                <option key={source} value={source}>
                  {source}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by stage"
              className={selectClass}
              value={stageFilter}
              onChange={(event) => setStageFilter(event.target.value)}
            >
              <option value="">Any stage</option>
              {STAGES.map((stage) => (
                <option key={stage} value={stage}>
                  {stage}
                </option>
              ))}
            </select>
            <Input
              aria-label="Filter by technique"
              placeholder="ATT&CK technique (e.g. T1595)"
              value={techniqueFilter}
              onChange={(event) => setTechniqueFilter(event.target.value)}
            />
            <Input
              aria-label="Minimum confidence"
              type="number"
              min={0}
              max={1}
              step={0.05}
              value={minConfidence}
              onChange={(event) => setMinConfidence(event.target.value)}
            />
          </CardContent>
        </Card>

        <div className="grid gap-6 xl:grid-cols-[1fr_320px]">
          <Card className="min-h-[540px]">
            <CardContent className="h-[540px] p-0">
              {graphData.nodes.length === 0 ? (
                <div className="flex h-full items-center justify-center p-8 text-center text-sm text-muted-foreground">
                  No graph nodes yet. Graph tools, objectives, findings, and C2 sessions populate
                  the graph as the simulation progresses.
                </div>
              ) : (
                <ReactFlow
                  nodes={reactFlowNodes}
                  edges={reactFlowEdges}
                  fitView
                  minZoom={0.2}
                  maxZoom={1.6}
                  nodesDraggable={false}
                  nodesConnectable={false}
                  onNodeClick={(_event, node) => {
                    const found = graphData.nodes.find((item) => item.id === node.id) ?? null;
                    setSelectedNode(found);
                  }}
                >
                  <Background />
                  <Controls />
                  <MiniMap />
                </ReactFlow>
              )}
            </CardContent>
          </Card>

          <div className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Route className="size-4" aria-hidden="true" />
                  Attack paths
                </CardTitle>
                <CardDescription>Select a start and objective node.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <form className="space-y-2" onSubmit={findPaths}>
                  <select
                    aria-label="Path start node"
                    className={selectClass}
                    value={startId}
                    onChange={(event) => setStartId(event.target.value)}
                  >
                    <option value="">Any entry point</option>
                    {startNodes.map((node) => (
                      <option key={node.id} value={node.id}>
                        {node.kind} · {node.label}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Path objective node"
                    className={selectClass}
                    value={objectiveId}
                    onChange={(event) => setObjectiveId(event.target.value)}
                  >
                    <option value="">Any objective</option>
                    {objectiveNodes.map((node) => (
                      <option key={node.id} value={node.id}>
                        {node.label}
                      </option>
                    ))}
                  </select>
                  <Button type="submit" size="sm" disabled={pathMutation.isPending}>
                    Find paths
                  </Button>
                </form>
                <ul className="space-y-2">
                  {paths.map((path, index) => (
                    <li key={`${path.start_node_id}:${path.objective_node_id}:${index}`}>
                      <button
                        type="button"
                        className={`w-full rounded-md border px-3 py-2 text-left text-xs ${
                          selectedPathIndex === index
                            ? "border-cyan-400 bg-cyan-950/40"
                            : "border-border bg-background/40"
                        }`}
                        onClick={() => setSelectedPathIndex(index)}
                      >
                        <span className="font-medium">
                          score {path.score.toFixed(3)} · depth {path.depth}
                        </span>
                        <span className="mt-1 block text-muted-foreground">
                          {path.stages.join(" → ") || "no stage metadata"}
                        </span>
                        <span className="mt-1 block font-mono text-[10px] text-muted-foreground">
                          {path.techniques.join(", ") || "no techniques"}
                          {path.hypothesis ? " · hypothesis" : ""}
                        </span>
                      </button>
                    </li>
                  ))}
                  {paths.length === 0 ? (
                    <li className="text-xs text-muted-foreground">No paths computed yet.</li>
                  ) : null}
                </ul>
              </CardContent>
            </Card>

            {selectedNode ? (
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{selectedNode.label}</CardTitle>
                  <CardDescription>
                    {selectedNode.kind} · {selectedNode.source} · confidence{" "}
                    {selectedNode.confidence}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <pre className="max-h-64 overflow-auto rounded-md bg-slate-950/60 p-3 text-[11px]">
                    {JSON.stringify(selectedNode.properties, null, 2)}
                  </pre>
                </CardContent>
              </Card>
            ) : null}

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <UploadCloud className="size-4" aria-hidden="true" />
                  Snapshots
                </CardTitle>
                <CardDescription>Capture the graph for later diffs.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {canWrite ? (
                  <form
                    className="flex gap-2"
                    onSubmit={(event) => {
                      event.preventDefault();
                      snapshotMutation.mutate();
                    }}
                  >
                    <Input
                      aria-label="Snapshot reason"
                      value={snapshotReason}
                      onChange={(event) => setSnapshotReason(event.target.value)}
                    />
                    <Button
                      type="submit"
                      size="sm"
                      disabled={snapshotMutation.isPending || !snapshotReason.trim()}
                    >
                      Capture
                    </Button>
                  </form>
                ) : null}
                <select
                  aria-label="Diff against snapshot"
                  className={selectClass}
                  value={againstSnapshotId}
                  onChange={(event) => setAgainstSnapshotId(event.target.value)}
                >
                  <option value="">Compare against current graph</option>
                  {(snapshots.data ?? []).map((snapshot) => (
                    <option key={snapshot.id} value={snapshot.id}>
                      Against: {snapshot.reason}
                    </option>
                  ))}
                </select>
                {snapshots.error ? (
                  <p role="alert" className="text-xs text-red-300">
                    {errorMessage(snapshots.error)}
                  </p>
                ) : null}
                <ul className="space-y-2">
                  {(snapshots.data ?? []).map((snapshot) => (
                    <li
                      key={snapshot.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/40 px-3 py-2 text-xs"
                    >
                      <span>
                        <span className="font-medium">{snapshot.reason}</span>
                        <span className="block text-muted-foreground">
                          {new Date(snapshot.created_at).toLocaleString()}
                        </span>
                      </span>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={diffMutation.isPending}
                        onClick={() => diffMutation.mutate(snapshot.id)}
                      >
                        Diff
                      </Button>
                    </li>
                  ))}
                  {(snapshots.data ?? []).length === 0 ? (
                    <li className="text-xs text-muted-foreground">No snapshots yet.</li>
                  ) : null}
                </ul>
                {diff ? (
                  <div className="rounded-md border border-border bg-background/40 p-3 text-xs">
                    <p>
                      Nodes {diff.stats.nodes.base} → {diff.stats.nodes.target} ·{" "}
                      {diff.nodes.added.length} added · {diff.nodes.removed.length} removed ·{" "}
                      {diff.nodes.changed.length} changed
                    </p>
                    <p className="mt-1">
                      Edges {diff.stats.edges.base} → {diff.stats.edges.target} ·{" "}
                      {diff.edges.added.length} added · {diff.edges.removed.length} removed ·{" "}
                      {diff.edges.changed.length} changed
                    </p>
                    {diff.nodes.changed.length > 0 ? (
                      <p className="mt-1 break-all font-mono text-[10px]">
                        changed nodes: {diff.nodes.changed.join(", ")}
                      </p>
                    ) : null}
                    {diff.edges.changed.length > 0 ? (
                      <p className="mt-1 break-all font-mono text-[10px]">
                        changed edges: {diff.edges.changed.join(", ")}
                      </p>
                    ) : null}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 text-xs text-muted-foreground">
          {Object.entries(NODE_COLORS).map(([kind, color]) => (
            <span key={kind} className="inline-flex items-center gap-1">
              <span
                className="inline-block size-2 rounded-full"
                style={{ backgroundColor: color }}
                aria-hidden="true"
              />
              {kind}
            </span>
          ))}
          <Badge variant="outline">render limit 500 nodes</Badge>
        </div>
      </div>
    </AppShell>
  );
}
import { useId, useMemo } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, ArrowUpRight, AudioLines, Download, Film, GitBranch, Library, ListFilter, Search, Workflow } from "lucide-react";
import type { MediaPipelineFlow, MediaPipelineNode } from "@/types/appops";
import { buildMediaPipelineFlowLayout } from "@/lib/mediaPipelineFlowLayout";
import { cn } from "@/lib/utils";

type FlowTone = "healthy" | "warning" | "broken" | "unknown";
const tones: Record<FlowTone, { label: string; color: string; dash?: string; chip: string; border: string }> = {
  healthy: { label: "Gezond", color: "#34d399", chip: "border-emerald-400/25 bg-emerald-400/10 text-emerald-300", border: "border-emerald-400/25" },
  warning: { label: "Waarschuwing", color: "#fbbf24", dash: "8 5", chip: "border-amber-400/25 bg-amber-400/10 text-amber-200", border: "border-amber-400/30" },
  broken: { label: "Onderbroken", color: "#fb7185", dash: "3 6", chip: "border-rose-400/25 bg-rose-400/10 text-rose-200", border: "border-rose-400/30" },
  unknown: { label: "Onbekend", color: "#94a3b8", dash: "2 7", chip: "border-slate-500/35 bg-slate-400/10 text-slate-300", border: "border-slate-700" },
};

const toneFor = (status: string): FlowTone => {
  if (["healthy", "connected", "running", "success"].includes(status)) return "healthy";
  if (["warning", "partial", "missing_config", "starting"].includes(status)) return "warning";
  if (["broken", "critical", "error", "auth_failed", "unreachable", "failed", "unhealthy"].includes(status)) return "broken";
  return "unknown";
};

const statusLabels: Record<string, string> = {
  connected: "Verbonden", missing_config: "Config ontbreekt", partial: "Gedeeltelijk",
  critical: "Kritiek", error: "Fout", auth_failed: "Authenticatie fout", unreachable: "Onbereikbaar",
  running: "Actief", starting: "Starten", stopped: "Gestopt", failed: "Gefaald", unhealthy: "Ongezond",
};
const nodeKinds: Record<string, { label: string; icon: typeof Workflow }> = {
  wanted: { label: "Gezochte media", icon: Film },
  indexers: { label: "Indexers & zoekopdrachten", icon: Search },
  downloads: { label: "Downloads", icon: Download },
  processing: { label: "Mediaverwerking", icon: Workflow },
  library: { label: "Bibliotheek & playback", icon: Library },
  analytics: { label: "Playback-analyses", icon: AudioLines },
};
const metricLabels: Record<string, string> = {
  wanted: "Gezocht", queue: "Wachtrij", indexers: "Indexers", failing: "Falende indexers", apps: "Apps",
  active: "Actief", stalled: "Vastgelopen", paused: "Gepauzeerd", failed: "Gefaald",
  libraries: "Bibliotheken", streams: "Streams", transcodes: "Transcodes", plays: "Afgespeeld",
};
const edgeLabels: Record<string, string> = {
  "indexer sync": "Indexer-sync", "release search": "Releases zoeken",
  "media processing": "Mediaverwerking", "playback analytics": "Playback-analyses",
};
const humanize = (value: string) => value.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_-]/g, " ");
const statusLabel = (status: string) => statusLabels[status] || (status in tones ? tones[status as FlowTone].label : humanize(status));
const edgeLabel = (label: string) => edgeLabels[label] || label || "Verbinding";
const metricValue = (value: number | string | boolean | null) => value === null ? "Onbekend" : typeof value === "boolean" ? (value ? "Ja" : "Nee") : typeof value === "number" ? value.toLocaleString("nl-BE") : value;

function FlowNode({ node, x, y, width, height }: { node: MediaPipelineNode; x: number; y: number; width: number; height: number }) {
  const tone = tones[toneFor(node.status)];
  const kind = nodeKinds[node.type] || { label: humanize(node.type), icon: GitBranch };
  const Icon = kind.icon;
  const metrics = Object.entries(node.metrics);
  return (
    <Link
      to={`/apps/${encodeURIComponent(node.id)}`}
      aria-label={`${node.label} openen — ${statusLabel(node.status)}`}
      className={cn("absolute flex flex-col rounded-xl border bg-slate-950 p-3 shadow-lg shadow-black/20 transition-colors hover:border-sky-400/70 hover:bg-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950", tone.border)}
      style={{ left: x, top: y, width, height }}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-sky-400/20 bg-sky-400/10 text-sky-300"><Icon className="h-4 w-4" aria-hidden="true" /></span>
        <span title={node.status} className={cn("max-w-[132px] rounded border px-2 py-1 text-[9px] font-semibold leading-3", tone.chip)}>{statusLabel(node.status)}</span>
      </div>
      <h3 className="mt-2 truncate text-sm font-bold text-slate-100" title={node.label}>{node.label}</h3>
      <p className="truncate text-[10px] text-slate-400" title={kind.label}>{kind.label}</p>
      <dl className="mt-3 space-y-1">
        {metrics.slice(0, 3).map(([key, value]) => (
          <div key={key} className="flex items-center justify-between gap-2 text-[10px] leading-3">
            <dt className="truncate text-slate-400" title={metricLabels[key] || humanize(key)}>{metricLabels[key] || humanize(key)}</dt>
            <dd className="max-w-[90px] truncate font-mono font-semibold tabular-nums text-slate-200" title={String(metricValue(value))}>{metricValue(value)}</dd>
          </div>
        ))}
      </dl>
      <span className="mt-auto flex items-center justify-between pt-2 text-[9px] text-sky-300">
        <span>{metrics.length > 3 ? `Open app · +${metrics.length - 3} signalen` : "Open app"}</span><ArrowUpRight className="h-3 w-3" aria-hidden="true" />
      </span>
    </Link>
  );
}

export function MediaPipelineFlowDiagram({ flow }: { flow: MediaPipelineFlow | null }) {
  const diagramId = useId().replace(/:/g, "");
  const nodes = flow?.nodes;
  const edges = flow?.edges;
  const layout = useMemo(() => buildMediaPipelineFlowLayout(nodes || [], edges || []), [nodes, edges]);
  const nodeById = new Map((nodes || []).map(node => [node.id, node]));
  const unresolved = new Set(layout.unresolvedEdges);
  const lanes = layout.lanes.map(lane => {
    const kinds = lane.nodeIds.map(id => nodeById.get(id)?.type);
    const label = lane.nodeIds.length === 1 ? "Losse connector" : kinds.includes("downloads") || kinds.includes("wanted") || kinds.includes("indexers") ? "Zoeken & downloaden" : kinds.includes("processing") || kinds.includes("library") || kinds.includes("analytics") ? "Verwerken & afspelen" : "Verbonden apps";
    return { ...lane, label };
  });

  return (
    <section aria-labelledby={`${diagramId}-title`} className="min-w-0 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 px-5 py-4">
        <div>
          <h2 id={`${diagramId}-title`} className="flex items-center gap-2 text-sm font-bold text-slate-100"><Workflow className="h-4 w-4 text-sky-300" aria-hidden="true" /> Pipeline-flow</h2>
          <p id={`${diagramId}-description`} className="mt-1 max-w-xl text-xs leading-5 text-slate-400">Volg de pijlen tussen de ingestelde connectors. De kleuren tonen hun bereikbaarheid en waarschuwingen. Bestandsverplaatsingen en actuele doorvoer worden hier niet gemeten.</p>
        </div>
        <span className="rounded-full border border-slate-700 bg-slate-950 px-3 py-1 text-[10px] text-slate-400">{layout.nodes.length} apps · {layout.edges.length} verbindingen</span>
      </div>

      {!layout.nodes.length ? (
        <div className="px-5 py-10 text-center text-xs leading-6 text-slate-400">{flow ? "De backend heeft geen pipeline-nodes aangeleverd." : "Pipeline-flow is nog niet beschikbaar. Vernieuw om opnieuw te laden."}</div>
      ) : (
        <>
          <p className="px-5 pt-3 text-[10px] text-slate-500">Open een app voor details. Op een smal scherm kun je horizontaal door het diagram scrollen.</p>
          <div tabIndex={0} role="region" aria-label="Pipeline-diagram, horizontaal scrollbaar" aria-describedby={`${diagramId}-description`} className="max-w-full overflow-x-auto overscroll-x-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-sky-400">
            <div className="relative mx-auto" style={{ width: layout.width, height: layout.height, backgroundImage: "radial-gradient(circle, rgb(51 65 85 / .4) 1px, transparent 1px)", backgroundSize: "18px 18px" }}>
              {lanes.map((lane, index) => (
                <div key={lane.nodeIds.join("|")} className="pointer-events-none absolute rounded-xl border border-slate-800/70 bg-slate-950/25" style={{ left: 10, top: lane.y, width: layout.width - 20, height: lane.height }}>
                  <div className="flex items-center gap-2 px-4 pt-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500"><span className="flex h-5 w-5 items-center justify-center rounded border border-slate-700 text-[9px]">{String(index + 1).padStart(2, "0")}</span>{lane.label}</div>
                </div>
              ))}
              <svg aria-hidden="true" focusable="false" className="pointer-events-none absolute inset-0" width={layout.width} height={layout.height} viewBox={`0 0 ${layout.width} ${layout.height}`}>
                <defs>
                  {(Object.entries(tones) as [FlowTone, typeof tones[FlowTone]][]).map(([key, tone]) => (
                    <marker key={key} id={`${diagramId}-${key}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 1 1 L 9 5 L 1 9 z" fill={tone.color} /></marker>
                  ))}
                </defs>
                {layout.edges.map(item => {
                  const tone = tones[toneFor(item.edge.status)];
                  return (
                    <g key={item.index}>
                      <path d={item.path} fill="none" stroke={tone.color} strokeWidth="8" strokeOpacity=".06" />
                      <path d={item.path} fill="none" stroke={tone.color} strokeWidth="2" strokeDasharray={tone.dash} strokeLinecap="round" markerEnd={`url(#${diagramId}-${toneFor(item.edge.status)})`} />
                    </g>
                  );
                })}
                {layout.edges.map(item => {
                  const tone = tones[toneFor(item.edge.status)];
                  const label = edgeLabel(item.edge.label);
                  return (
                    <g key={item.index} transform={`translate(${item.labelX}, ${item.labelY})`}>
                      <rect x="-65" y="-13" width="130" height="26" rx="6" fill="#020617" stroke={tone.color} strokeOpacity=".22" />
                      <text textAnchor="middle" dominantBaseline="central" fill={tone.color} fontSize="10" fontFamily="inherit">{label.length > 23 ? `${label.slice(0, 21)}…` : label}</text>
                    </g>
                  );
                })}
              </svg>
              {layout.nodes.map(item => <FlowNode key={item.node.id} {...item} width={layout.nodeWidth} height={layout.nodeHeight} />)}
            </div>
          </div>
        </>
      )}

      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-slate-800 bg-slate-950/40 px-5 py-3" aria-label="Legenda van verbindingsstatussen">
        {(Object.entries(tones) as [FlowTone, typeof tones[FlowTone]][]).map(([key, tone]) => (
          <span key={key} className="flex items-center gap-2 text-[10px] text-slate-400"><svg width="30" height="10" aria-hidden="true"><path d="M 0 5 H 30" stroke={tone.color} strokeWidth="2" strokeDasharray={tone.dash} /></svg>{tone.label}</span>
        ))}
      </div>

      {!!edges?.length && (
        <details className="border-t border-slate-800 px-5 py-3">
          <summary className="cursor-pointer text-xs font-semibold text-slate-300 focus-visible:rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"><span className="ml-1 inline-flex items-center gap-2"><ListFilter className="h-3.5 w-3.5" aria-hidden="true" /> Alle verbindingen als tekst{layout.unresolvedEdges.length > 0 && ` · ${layout.unresolvedEdges.length} zonder volledige nodes`}</span></summary>
          <ul className="mt-3 grid gap-2 md:grid-cols-2">
            {edges.map((edge, index) => (
              <li key={index} className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                <div className="flex flex-wrap items-center gap-2 font-semibold text-slate-200"><span>{nodeById.get(edge.from)?.label || edge.from}</span><ArrowRight className="h-3 w-3 text-slate-500" aria-hidden="true" /><span className="sr-only">naar</span><span>{nodeById.get(edge.to)?.label || edge.to}</span></div>
                <p className="mt-1 text-[11px] text-slate-400">{edgeLabel(edge.label)} · <span style={{ color: tones[toneFor(edge.status)].color }}>{statusLabel(edge.status)}</span></p>
                {unresolved.has(edge) && <p className="mt-1 text-[10px] text-amber-300">Een endpoint ontbreekt in de aangeleverde nodes. Deze relatie wordt alleen als tekst getoond.</p>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

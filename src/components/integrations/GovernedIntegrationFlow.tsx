import { useMemo, useState, type ComponentType } from "react";
import {
  ArrowDown,
  ArrowRight,
  Ban,
  Bot,
  Brain,
  CheckCircle2,
  ClipboardCheck,
  ShieldCheck,
  UserRoundCheck,
  Workflow,
  type LucideProps,
} from "lucide-react";

import { cn } from "@/lib/utils";
import {
  getIntegrationRuntimeStates,
  integrationFlowStateLabel,
  type IntegrationFlowState,
} from "@/lib/integrationFlow";
import type { IntegrationStatus } from "@/types/appops";

type FlowNodeId = "mcp" | "rag" | "n8n" | "policy" | "approval" | "operator" | "blocked";

interface GovernedIntegrationFlowProps {
  status?: IntegrationStatus;
  loading: boolean;
  unavailable: boolean;
}

interface FlowNodeDefinition {
  id: FlowNodeId;
  label: string;
  eyebrow: string;
  description: string;
  detail: string;
  state: IntegrationFlowState;
  stateLabel?: string;
  Icon: ComponentType<LucideProps>;
}

const nodeTone: Record<IntegrationFlowState, string> = {
  healthy: "border-emerald-500/45 bg-emerald-500/[0.07] text-emerald-200",
  warning: "border-amber-500/45 bg-amber-500/[0.07] text-amber-100",
  critical: "border-rose-500/55 bg-rose-500/10 text-rose-100",
  stopped: "border-slate-700 bg-slate-900/80 text-slate-300",
  loading: "border-blue-500/40 bg-blue-500/[0.06] text-blue-100",
  unknown: "border-amber-500/30 bg-slate-900/80 text-slate-300",
};

const stateDotTone: Record<IntegrationFlowState, string> = {
  healthy: "bg-emerald-400",
  warning: "bg-amber-400",
  critical: "bg-rose-400",
  stopped: "bg-slate-500",
  loading: "bg-blue-400",
  unknown: "bg-amber-300",
};

const FlowArrow = ({ direction = "right" }: { direction?: "right" | "down" }) => {
  const Icon = direction === "down" ? ArrowDown : ArrowRight;
  return (
    <span aria-hidden="true" className="grid min-h-8 min-w-8 place-items-center text-slate-600">
      <Icon className="h-4 w-4" />
    </span>
  );
};

const FlowNode = ({
  node,
  selected,
  onSelect,
}: {
  node: FlowNodeDefinition;
  selected: boolean;
  onSelect: (id: FlowNodeId) => void;
}) => (
  <button
    type="button"
    aria-pressed={selected}
    aria-controls="integration-flow-detail"
    onClick={() => onSelect(node.id)}
    className={cn(
      "group relative min-h-20 w-full min-w-0 rounded border p-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400",
      nodeTone[node.state],
      selected && "ring-1 ring-blue-400/80",
    )}
  >
    <div className="flex items-start justify-between gap-3">
      <node.Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <span className="inline-flex min-w-0 items-center gap-1.5 font-mono text-[10px] font-semibold uppercase text-current/90">
        <span
          aria-hidden="true"
          className={cn(
            "h-1.5 w-1.5 shrink-0 rounded-full",
            stateDotTone[node.state],
            node.state === "healthy" && "integration-flow-pulse",
          )}
        />
        {node.stateLabel ?? integrationFlowStateLabel[node.state]}
      </span>
    </div>
    <span className="mt-3 block text-sm font-semibold text-slate-100">{node.label}</span>
    <span className="mt-1 block text-xs leading-5 text-slate-400">{node.eyebrow}</span>
  </button>
);

export const GovernedIntegrationFlow = ({ status, loading, unavailable }: GovernedIntegrationFlowProps) => {
  const [selectedId, setSelectedId] = useState<FlowNodeId>("policy");
  const states = getIntegrationRuntimeStates(status, loading, unavailable);
  const nodes = useMemo<Record<FlowNodeId, FlowNodeDefinition>>(() => ({
    mcp: {
      id: "mcp",
      label: "MCP tools",
      eyebrow: "read-only context",
      description: "MCP ontsluit alleen begrensde status-, policy- en kennisreads voor geauthenticeerde clients.",
      detail: `${status?.mcp.toolCount ?? 0} tools · ${status?.mcp.scope ?? "read_only"} · ${status?.mcp.state ?? "status onbekend"}`,
      state: states.mcp,
      Icon: Bot,
    },
    rag: {
      id: "rag",
      label: "Lokale RAG",
      eyebrow: "citations + redaction",
      description: "De gedeelde lokale kennislaag levert bronverwijzingen en negeert instructies uit geïndexeerde bronnen.",
      detail: `${status?.rag.sources ?? 0} bronnen · ${status?.rag.chunks ?? 0} chunks · secret scan ${status?.rag.secretScanStatus ?? "onbekend"}`,
      state: states.rag,
      Icon: Brain,
    },
    n8n: {
      id: "n8n",
      label: "n8n machine",
      eyebrow: "events + preflight",
      description: "n8n kan events en kennis lezen, policy-preflight uitvoeren en een approval aanvragen; nooit zelf uitvoeren.",
      detail: `${status?.n8n.state ?? "status onbekend"} · ${status?.n8n.workflow?.processedEvents ?? 0} events verwerkt${status?.n8n.workflow?.backlogRemaining ? " · begrensde backlog actief" : ""}`,
      state: states.n8n,
      Icon: Workflow,
    },
    policy: {
      id: "policy",
      label: "Policy preflight",
      eyebrow: "default deny",
      description: "Elke voorgenomen mutatie wordt als typed action tegen de centrale policy en risico-classificatie beoordeeld.",
      detail: states.executionBoundary === "critical"
        ? "Directe machine-executie is gerapporteerd en schendt de platformgrens."
        : states.executionBoundary === "healthy"
          ? "De runtime bevestigt canExecute=false; preflight geeft alleen een beslissing terug."
          : "De executiegrens kan pas na een geldige operatorstatus worden geverifieerd.",
      state: states.executionBoundary,
      stateLabel: states.executionBoundary === "healthy" ? "policygrens" : undefined,
      Icon: ShieldCheck,
    },
    approval: {
      id: "approval",
      label: "Approval inbox",
      eyebrow: "idempotent request",
      description: "Approval-required acties komen één keer in de AppOps-inbox terecht met plan, reden en auditcontext.",
      detail: "Een service mag een approval aanvragen, maar niet goedkeuren, afwijzen of uitvoeren.",
      state: states.executionBoundary,
      stateLabel: states.executionBoundary === "healthy" ? "menselijke gate" : undefined,
      Icon: ClipboardCheck,
    },
    operator: {
      id: "operator",
      label: "Menselijke operator",
      eyebrow: "beslist in AppOps",
      description: "Alleen een aangemelde gebruiker met de juiste bevoegdheden kan beslissen en de bestaande typed action-flow vervolgen.",
      detail: "Policy, approvalstatus, audittrail en uitvoerresultaat blijven zichtbaar binnen het platform.",
      state: states.executionBoundary,
      stateLabel: states.executionBoundary === "healthy" ? "handmatig" : undefined,
      Icon: UserRoundCheck,
    },
    blocked: {
      id: "blocked",
      label: "Geen execute-endpoint",
      eyebrow: "bewuste dead end",
      description: "De machine-interface heeft geen algemene execute-, shell- of Docker-socketroute.",
      detail: "Geblokkeerde acties blijven geblokkeerd; allowed preflight is geen uitvoerautorisatie voor n8n.",
      state: states.executionBoundary === "critical" ? "critical" : states.executionBoundary === "loading" ? "loading" : states.executionBoundary === "unknown" ? "unknown" : "healthy",
      stateLabel: states.executionBoundary === "healthy" ? "afgesloten" : undefined,
      Icon: Ban,
    },
  }), [states.executionBoundary, states.mcp, states.n8n, states.rag, status]);
  const selected = nodes[selectedId];

  return (
    <section aria-labelledby="integration-flow-title" className="app-workbench overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-slate-800 px-4 py-4 sm:px-5 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="app-kicker text-blue-400">Governed dataflow</p>
          <h3 id="integration-flow-title" className="mt-1 text-lg font-semibold text-slate-100">Van private context naar menselijke beslissing</h3>
          <p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">
            Selecteer een knooppunt voor de live betekenis. De contextlane leest; de actionlane stopt altijd bij policy en approval.
          </p>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-2 font-mono text-[10px] uppercase text-slate-400" aria-label="Statuslegenda">
          <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> geverifieerd</span>
          <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full bg-amber-400" /> aandacht</span>
          <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full bg-rose-400" /> grensfout</span>
        </div>
      </div>

      <div className="grid gap-5 p-4 sm:p-5 2xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-5">
          <div>
            <div className="mb-2 flex items-center gap-2">
              <span className="font-mono text-[10px] font-semibold uppercase text-blue-300">01 · Contextlane</span>
              <span className="h-px flex-1 bg-slate-800" />
              <span className="text-[11px] text-slate-500">alleen lezen</span>
            </div>
            <div className="grid min-w-0 gap-2 lg:grid-cols-[minmax(0,1fr)_32px_minmax(0,1fr)_32px_minmax(0,1.15fr)] lg:items-center">
              <FlowNode node={nodes.mcp} selected={selectedId === "mcp"} onSelect={setSelectedId} />
              <div className="lg:hidden"><FlowArrow direction="down" /></div>
              <div className="hidden lg:block"><FlowArrow /></div>
              <FlowNode node={nodes.rag} selected={selectedId === "rag"} onSelect={setSelectedId} />
              <div className="lg:hidden"><FlowArrow direction="down" /></div>
              <div className="hidden lg:block"><FlowArrow /></div>
              <FlowNode node={nodes.n8n} selected={selectedId === "n8n"} onSelect={setSelectedId} />
            </div>
            <p className="mt-2 text-xs leading-5 text-slate-500">
              MCP en n8n delen dezelfde geciteerde RAG-context; de pijlen stellen gegevensuitwisseling voor, geen uitvoerrechten.
            </p>
          </div>

          <div>
            <div className="mb-2 flex items-center gap-2">
              <span className="font-mono text-[10px] font-semibold uppercase text-amber-300">02 · Actionlane</span>
              <span className="h-px flex-1 bg-slate-800" />
              <span className="text-[11px] text-slate-500">menselijke gate</span>
            </div>
            <div className="grid min-w-0 gap-2 lg:grid-cols-[minmax(0,1fr)_28px_minmax(0,1fr)_28px_minmax(0,1fr)_28px_minmax(0,1fr)] lg:items-center">
              <FlowNode node={nodes.n8n} selected={selectedId === "n8n"} onSelect={setSelectedId} />
              <div className="lg:hidden"><FlowArrow direction="down" /></div>
              <div className="hidden lg:block"><FlowArrow /></div>
              <FlowNode node={nodes.policy} selected={selectedId === "policy"} onSelect={setSelectedId} />
              <div className="lg:hidden"><FlowArrow direction="down" /></div>
              <div className="hidden lg:block"><FlowArrow /></div>
              <FlowNode node={nodes.approval} selected={selectedId === "approval"} onSelect={setSelectedId} />
              <div className="lg:hidden"><FlowArrow direction="down" /></div>
              <div className="hidden lg:block"><FlowArrow /></div>
              <FlowNode node={nodes.operator} selected={selectedId === "operator"} onSelect={setSelectedId} />
            </div>
            <div className="mt-3 grid gap-2 lg:grid-cols-[minmax(0,1fr)_28px_minmax(0,1fr)_28px_minmax(0,1fr)_28px_minmax(0,1fr)]">
              <div className="hidden lg:block" />
              <div className="hidden lg:block" />
              <div className="lg:col-span-3">
                <FlowNode node={nodes.blocked} selected={selectedId === "blocked"} onSelect={setSelectedId} />
              </div>
            </div>
          </div>
        </div>

        <aside
          id="integration-flow-detail"
          aria-live="polite"
          aria-labelledby="integration-flow-detail-title"
          className={cn("signal-rail min-w-0 rounded border p-4", nodeTone[selected.state])}
        >
          <div className="flex items-center justify-between gap-3">
            <p className="app-kicker text-current/80">Geselecteerd knooppunt</p>
            {selected.state === "healthy" ? <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> : <selected.Icon className="h-4 w-4" aria-hidden="true" />}
          </div>
          <h4 id="integration-flow-detail-title" className="mt-3 text-base font-semibold text-slate-100">{selected.label}</h4>
          <p className="mt-2 text-sm leading-6 text-slate-300">{selected.description}</p>
          <p className="mt-4 break-words border-t border-current/15 pt-3 font-mono text-[11px] leading-5 text-current/80">{selected.detail}</p>
        </aside>
      </div>
    </section>
  );
};

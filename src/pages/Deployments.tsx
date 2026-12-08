import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, CheckCircle2, ExternalLink, GitBranch, RefreshCw, ShieldAlert, Workflow, XCircle } from "lucide-react";

import { appopsClient } from "@/api/appopsClient";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { StatusChip } from "@/components/StatusChip";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { DeliveryStatus, DeploymentJob, Enrollment, EnrollmentCapabilities, WorkMeshPromotion } from "@/types/appops";
import { formatOperatorError } from "@/lib/operatorError";

const capabilityRows = [
  ["Plan contract", "Strict DeploymentPlanV1; no raw Compose, paths or secret values."],
  ["Preflight", "Exact policy, controller, Portainer, NPM, Authentik and appdata checks."],
  ["Apply", "Idempotent, receipt-bound request to the private deployment controller."],
  ["Exposure", "One managed hostname, certificate policy and bounded proxy timeouts."],
  ["OIDC", "One Authentik application template with existing role groups and secret references."],
  ["Evidence", "Durable job, preflight, controller request and audit evidence; no secret output."],
];

const deliveryStateLabel = (state: string) => ({
  awaiting_validation: "Wacht op validatie",
  validation_passed: "Validatie geslaagd",
  validation_failed: "Validatie gefaald",
  validation_timeout: "Validatie timeout",
  deploying: "Deployment bezig",
  deployed: "Gedeployed",
  superseded: "Vervangen door nieuwere revisie",
  rejected: "Geweigerd",
  failed: "Deployment gefaald",
}[state] || state.replace(/_/g, " "));

const timestamp = (value?: number | null) => value ? new Intl.DateTimeFormat("nl-BE", { dateStyle: "short", timeStyle: "medium" }).format(new Date(value * 1000)) : "—";

const promotionStatusLabel = (status: string) => ({
  approval_required: "Wacht op approval",
  submitting: "Controllerantwoord wordt bevestigd",
  applying: "Controller is aan het deployen",
  outcome_unknown: "Uitkomst onbekend · reconciliatie vereist",
  preflight_changed: "Approval vervallen door preflightwijziging",
  succeeded: "Receipt geverifieerd",
  failed: "Controller meldt deploymentfout",
}[status] || status.replace(/_/g, " "));

const Deployments = () => {
  const [jobs, setJobs] = useState<DeploymentJob[]>([]);
  const [enrollments, setEnrollments] = useState<Enrollment[]>([]);
  const [capabilities, setCapabilities] = useState<EnrollmentCapabilities | null>(null);
  const [delivery, setDelivery] = useState<DeliveryStatus | null>(null);
  const [workMeshPromotions, setWorkMeshPromotions] = useState<WorkMeshPromotion[]>([]);
  const [promotionLoading, setPromotionLoading] = useState(true);
  const [promotionLoadError, setPromotionLoadError] = useState<string | null>(null);
  const [promotionRevision, setPromotionRevision] = useState("");
  const [promotionSubmitting, setPromotionSubmitting] = useState(false);
  const [promotionError, setPromotionError] = useState<string | null>(null);
  const [reconcilingPromotionId, setReconcilingPromotionId] = useState<string | null>(null);
  const pendingPreflightKey = useRef<string | null>(null);
  const pendingPreflightRevision = useRef<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadWorkMeshPromotions = useCallback(async () => {
    setPromotionLoading(true);
    setPromotionLoadError(null);
    try {
      const result = await appopsClient.getWorkMeshPromotions();
      setWorkMeshPromotions(result.items || []);
    } catch (reason) {
      setPromotionLoadError(formatOperatorError(reason, "WorkMesh promotionstatus is niet beschikbaar."));
    } finally {
      setPromotionLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadWorkMeshPromotions();
  }, [loadWorkMeshPromotions]);

  const submitWorkMeshPreflight = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const revision = promotionRevision.trim();
    if (!/^[0-9a-f]{40}$/.test(revision)) {
      setPromotionError("Voer de volledige lowercase 40-character main SHA in.");
      return;
    }
    if (pendingPreflightRevision.current !== revision) {
      pendingPreflightRevision.current = revision;
      pendingPreflightKey.current = null;
    }
    pendingPreflightKey.current ||= crypto.randomUUID();
    setPromotionSubmitting(true);
    setPromotionError(null);
    try {
      const result = await appopsClient.requestWorkMeshPromotionPreflight(
        revision,
        pendingPreflightKey.current,
      );
      setWorkMeshPromotions(current => [
        result,
        ...current.filter(item => item.promotionId !== result.promotionId),
      ].slice(0, 20));
      pendingPreflightKey.current = null;
      pendingPreflightRevision.current = null;
      setPromotionRevision("");
      await loadWorkMeshPromotions();
    } catch (reason) {
      // Keep the idempotency key for a retry of this exact revision. A timed-out
      // preflight may already have created its durable approval.
      setPromotionError(formatOperatorError(reason, "WorkMesh preflight is niet bevestigd."));
    } finally {
      setPromotionSubmitting(false);
    }
  };

  const reconcileWorkMeshPromotion = async (promotionId: string) => {
    setReconcilingPromotionId(promotionId);
    setPromotionError(null);
    try {
      const result = await appopsClient.getWorkMeshPromotion(promotionId);
      setWorkMeshPromotions(current => current.map(item => item.promotionId === promotionId ? result : item));
    } catch (reason) {
      setPromotionError(formatOperatorError(reason, "Controllerstatus kon niet worden gereconcilieerd."));
    } finally {
      setReconcilingPromotionId(null);
    }
  };

  useEffect(() => {
    let mounted = true;
    Promise.all([
      appopsClient.getDeploymentJobs(),
      appopsClient.getEnrollments(),
      appopsClient.getEnrollmentCapabilities(),
      appopsClient.getDeliveryStatus().catch(() => null),
    ])
      .then(([deploymentResult, enrollmentResult, capabilityResult, deliveryResult]) => {
        if (!mounted) return;
        setJobs(deploymentResult.items || []);
        setEnrollments(enrollmentResult.items || []);
        setCapabilities(capabilityResult);
        setDelivery(deliveryResult);
      })
      .catch(reason => {
        if (mounted) setError(formatOperatorError(reason, "Deploymentstatus kon niet worden geladen."));
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => { mounted = false; };
  }, []);

  if (loading) {
    return <RouteLoadingCard state={{ title: "Deployment Control Plane laden", message: "Getypeerde deploymentstatus en bewijs worden veilig opgehaald.", facts: ["Policy", "Preflight", "Geen mutatie"] }} />;
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-blue-400">Governed delivery</p>
          <h2 className="mt-2 text-3xl font-bold tracking-tight text-white">Deployments</h2>
          <p className="mt-2 max-w-3xl text-sm text-slate-400">Alleen vooraf geregistreerde applicaties met een exact plan, policy en controllerbewijs kunnen worden uitgerold.</p>
        </div>
        <Button asChild variant="outline" className="border-slate-700 bg-slate-900 text-slate-100 hover:bg-slate-800">
          <Link to="/policies"><ShieldAlert className="mr-2 h-4 w-4" /> Deployment policies</Link>
        </Button>
      </div>

      <Card className="border-slate-800 bg-slate-950/70">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-slate-100"><GitBranch className="h-5 w-5 text-violet-400" /> WorkMesh product promotion</CardTitle>
          <CardDescription>Vaste target `jens/workmesh`. Preflight bindt de exacte main-revisie en backup-inputs aan de operatorapproval. Voor apply verifieert de controller PostgreSQL-herstel en een geïsoleerde n8n-start. Data wordt niet automatisch teruggezet na een mislukte deploy.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <form onSubmit={submitWorkMeshPreflight} className="flex flex-col gap-3 lg:flex-row lg:items-end">
            <div className="min-w-0 flex-1">
              <label htmlFor="workmesh-revision" className="mb-2 block text-xs font-semibold text-slate-300">Volledige main revision</label>
              <input
                id="workmesh-revision"
                name="revision"
                autoComplete="off"
                spellCheck={false}
                maxLength={40}
                pattern="[0-9a-f]{40}"
                required
                value={promotionRevision}
                onChange={event => setPromotionRevision(event.target.value)}
                placeholder="40 lowercase hex characters"
                className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
                aria-describedby="workmesh-promotion-help"
              />
              <p id="workmesh-promotion-help" className="mt-2 text-xs text-slate-500">Repository, Compose, path en secret zijn vastgelegd door de root-owned controller en kunnen hier niet worden gewijzigd.</p>
            </div>
            <Button type="submit" disabled={promotionSubmitting} className="bg-blue-600 text-white hover:bg-blue-500 disabled:opacity-60">
              {promotionSubmitting ? "Preflight controleren..." : "Start exact-SHA preflight"}
            </Button>
          </form>

          {promotionError && <div role="alert" className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-sm text-amber-100">{promotionError}</div>}
          {promotionLoadError && <div className="rounded-md border border-slate-700 bg-slate-900/70 p-3 text-sm text-slate-300">Promotionstatus is niet beschikbaar: {promotionLoadError}</div>}
          {promotionLoading ? (
            <p className="text-sm text-slate-400">WorkMesh promotionstatus laden...</p>
          ) : workMeshPromotions.length === 0 ? (
            <p className="rounded-md border border-slate-800 bg-slate-900/50 p-4 text-sm text-slate-400">Nog geen WorkMesh product promotions. Een preflight voert geen deployment uit.</p>
          ) : (
            <div className="space-y-3">
              {workMeshPromotions.map(promotion => {
                const approvalLabel = promotion.approvalStatus || "approvalstatus onbekend";
                const canReconcile = ["approval_required", "submitting", "applying", "outcome_unknown"].includes(promotion.status);
                const receipt = promotion.evidence?.receiptSha256;
                const backupReceipt = promotion.evidence?.backupReceiptSha256;
                return (
                  <div key={promotion.promotionId} className="rounded-md border border-slate-800 bg-slate-900/50 p-4">
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 space-y-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusChip status={promotion.status as never} />
                          <span className="text-sm font-medium text-slate-100">{promotionStatusLabel(promotion.status)}</span>
                        </div>
                        <p className="text-xs text-slate-400">Approval: <span className="font-semibold text-slate-200">{approvalLabel}</span>{promotion.approvalId && <> · <Link to="/approvals" className="text-blue-300 hover:text-blue-200">Open approval</Link></>}</p>
                        <p className="break-all font-mono text-xs text-slate-300">Revision: {promotion.revision}</p>
                        <p className="break-all font-mono text-xs text-slate-400">Preflight SHA-256: {promotion.preflight.preflightSha256 || "niet beschikbaar"}</p>
                        <p className="break-all font-mono text-xs text-slate-400">Backup-inputs SHA-256: {promotion.preflight.backupInputsSha256 || "niet beschikbaar"}</p>
                        {typeof receipt === "string" && <p className="break-all font-mono text-xs text-emerald-300">Receipt SHA-256: {receipt}</p>}
                        {typeof backupReceipt === "string" && <p className="break-all font-mono text-xs text-emerald-300">PostgreSQL+n8n backup receipt SHA-256: {backupReceipt}</p>}
                        {promotion.status === "outcome_unknown" && <p className="flex items-start gap-2 text-xs text-amber-200"><AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" /> Geen retry wordt uitgevoerd. Reconcile leest alleen de status van dezelfde controllerrequest.</p>}
                        {promotion.result && promotion.status !== "outcome_unknown" && <p className="text-xs text-slate-500">{promotion.result}</p>}
                      </div>
                      {canReconcile && <Button type="button" variant="outline" size="sm" disabled={reconcilingPromotionId === promotion.promotionId} onClick={() => void reconcileWorkMeshPromotion(promotion.promotionId)} className="shrink-0 border-slate-700 bg-slate-950 text-slate-200">
                        <RefreshCw className={`mr-2 h-3.5 w-3.5 ${reconcilingPromotionId === promotion.promotionId ? "animate-spin" : ""}`} />
                        {reconcilingPromotionId === promotion.promotionId ? "Status lezen..." : promotion.status === "approval_required" ? "Refresh approval status" : "Reconcile status"}
                      </Button>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <Card className="border-slate-800 bg-slate-950/70">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-slate-100"><Workflow className="h-5 w-5 text-emerald-400" /> Runnerless delivery reliability</CardTitle>
          <CardDescription>De controller wacht op de exact-SHA pushvalidatie voordat hij de bestaande production mutator aanroept. Statusgegevens bevatten geen webhook- of Gitea-credentials.</CardDescription>
        </CardHeader>
        <CardContent>
          {!delivery ? <p className="text-sm text-slate-400">Deliverystatus is nog niet beschikbaar via de controller.</p> : <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              {[
                ["Controller", delivery.status],
                ["Wacht validatie", String(delivery.summary?.pendingValidation ?? 0)],
                ["Deploying", String(delivery.summary?.deploying ?? 0)],
                ["Gefaalde deliveries", String(delivery.summary?.failed ?? 0)],
                ["Gedeployed", String(delivery.summary?.deployed ?? 0)],
              ].map(([label, value]) => <div key={label} className="rounded-md border border-slate-800 bg-slate-900/60 p-3"><p className="text-xs text-slate-400">{label}</p><p className="mt-1 text-sm font-semibold text-slate-100">{value}</p></div>)}
            </div>
            {delivery.health && <p className="text-xs text-slate-400">Inbox: {delivery.health.inbox} · worker: {delivery.health.worker} · Gitea-validatie: {delivery.health.giteaValidationApi} · artifact: {delivery.health.artifact}</p>}
            {delivery.items && delivery.items.length > 0 && <div className="overflow-hidden rounded-md border border-slate-800"><table className="w-full text-left text-sm"><thead className="bg-slate-900 text-xs uppercase tracking-wide text-slate-400"><tr><th className="px-3 py-2">Repository</th><th className="px-3 py-2">Revisie</th><th className="px-3 py-2">Fase</th><th className="hidden px-3 py-2 md:table-cell">Validatie</th><th className="hidden px-3 py-2 lg:table-cell">Bijgewerkt</th></tr></thead><tbody className="divide-y divide-slate-800 bg-slate-950/70">{delivery.items.slice(0, 12).map(item => <tr key={`${item.repository}-${item.revision}`}><td className="px-3 py-2 text-slate-100">{item.repository}</td><td className="px-3 py-2 font-mono text-xs text-slate-400">{item.revision.slice(0, 12)}</td><td className="px-3 py-2"><StatusChip status={item.state as never} /><span className="ml-2 text-xs text-slate-400">{deliveryStateLabel(item.state)}</span></td><td className="hidden px-3 py-2 text-xs text-slate-400 md:table-cell">{item.validation?.result || "—"}</td><td className="hidden px-3 py-2 text-xs text-slate-400 lg:table-cell">{timestamp(item.updatedAt)}</td></tr>)}</tbody></table></div>}
          </div>}
        </CardContent>
      </Card>

      <Card className="border-slate-800 bg-slate-950/70">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-slate-100"><Workflow className="h-5 w-5 text-blue-400" /> Capability matrix</CardTitle>
          <CardDescription>Deze interface accepteert geen vrije Compose of secrets. Gebruik de getypeerde operator/MCP-flow na review.</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-px overflow-hidden rounded-md border border-slate-800 bg-slate-800 md:grid-cols-2">
          {capabilityRows.map(([title, detail]) => (
            <div key={title} className="bg-slate-950 p-4">
              <p className="flex items-center gap-2 text-sm font-semibold text-slate-100"><CheckCircle2 className="h-4 w-4 text-emerald-400" />{title}</p>
              <p className="mt-1 text-xs leading-5 text-slate-400">{detail}</p>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card className="border-slate-800 bg-slate-950/70">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-slate-100"><Workflow className="h-5 w-5 text-violet-400" /> Autonomous deployment readiness</CardTitle>
          <CardDescription>Een app kan alleen autonoom worden enrolled wanneer elke noodzakelijke begrenzing werkelijk uitvoerbaar is.</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {capabilities ? Object.entries(capabilities)
            .filter(([, value]) => typeof value === "object" && value !== null && "status" in value)
            .map(([name, value]) => {
              const capability = value as { status: string; blockerCode?: string };
              const ready = capability.status === "ready";
              return <div key={name} className="rounded-md border border-slate-800 bg-slate-900/60 p-3">
                <p className="flex items-center gap-2 text-sm font-medium text-slate-100">{ready ? <CheckCircle2 className="h-4 w-4 text-emerald-400" /> : <XCircle className="h-4 w-4 text-amber-400" />}{name}</p>
                <p className="mt-1 text-xs text-slate-400">{ready ? "Ready" : capability.blockerCode || capability.status}</p>
              </div>;
            }) : <p className="text-sm text-slate-400">Readiness wordt geladen.</p>}
        </CardContent>
      </Card>

      <Card className="border-slate-800 bg-slate-950/70">
        <CardHeader><CardTitle className="text-slate-100">Managed applications</CardTitle><CardDescription>Enrollment legt de identiteit, grenzen en beleidsbewijs vast vóór een deployment.</CardDescription></CardHeader>
        <CardContent>{enrollments.length === 0 ? <p className="text-sm text-slate-400">Nog geen applications via de Enrollment Plane geregistreerd.</p> : <div className="space-y-3">{enrollments.map(enrollment => <div key={enrollment.id} className="flex flex-col gap-2 rounded-md border border-slate-800 bg-slate-900/50 p-3 md:flex-row md:items-center md:justify-between"><div><p className="font-medium text-slate-100">{enrollment.applicationId}</p><p className="text-xs text-slate-400">{enrollment.profile} · {enrollment.revision.slice(0, 12)} · {enrollment.authentication}</p></div><div className="text-xs text-slate-400">{enrollment.publicUrl || "Private service"} · <span className="text-slate-200">{enrollment.status}</span></div></div>)}</div>}</CardContent>
      </Card>

      {error ? (
        <Card className="border-amber-500/30 bg-amber-500/5"><CardContent className="p-4 text-sm text-amber-200">{error}</CardContent></Card>
      ) : jobs.length === 0 ? (
        <Card className="border-slate-800 bg-slate-950/70"><CardContent className="p-8 text-sm text-slate-400">Nog geen deploymentjobs. Een plan verschijnt hier pas nadat de preflight is vastgelegd.</CardContent></Card>
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900 text-xs uppercase tracking-wide text-slate-400"><tr><th className="px-4 py-3">Applicatie</th><th className="px-4 py-3">Status</th><th className="hidden px-4 py-3 lg:table-cell">Revisie</th><th className="hidden px-4 py-3 md:table-cell">Fase</th><th className="px-4 py-3">Bewijs</th></tr></thead>
            <tbody className="divide-y divide-slate-800 bg-slate-950/70">
              {jobs.map(job => <tr key={job.id} className="hover:bg-slate-900/70"><td className="px-4 py-3"><p className="font-medium text-slate-100">{job.applicationId}</p><p className="text-xs text-slate-500">{job.repository}</p></td><td className="px-4 py-3"><StatusChip status={job.status as never} /></td><td className="hidden px-4 py-3 font-mono text-xs text-slate-400 lg:table-cell">{job.revision.slice(0, 12)}</td><td className="hidden px-4 py-3 text-slate-400 md:table-cell">{job.stage}</td><td className="px-4 py-3 text-xs text-slate-400">{job.brokerRequestId ? <span className="inline-flex items-center gap-1">Controller request <ExternalLink className="h-3 w-3" /></span> : "Preflight/audit"}</td></tr>)}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default Deployments;

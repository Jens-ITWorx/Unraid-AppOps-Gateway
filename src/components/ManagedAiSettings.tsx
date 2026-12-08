import { useCallback, useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { useUserSession } from "@/hooks/useUserSession";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { formatOperatorError } from "@/lib/operatorError";
import { ManagedAiStatus, ManagedAiInference } from "@/types/appops";
import { RefreshCw, Sparkles } from "lucide-react";

const stateLabels: Record<ManagedAiStatus['state'], string> = {
  ready: "Capability beschikbaar",
  not_configured: "AI niet ingeschakeld of geconfigureerd",
  not_deployed: "Nog geen inzetbaar model in ModelForge",
  unverified: "Credential geldig; modelgereedheid niet bevestigd",
  unavailable: "ModelForge niet beschikbaar",
};

export function ManagedAiSettings() {
  const session = useUserSession();
  const admin = session.user?.role === "admin";
  const [status, setStatus] = useState<ManagedAiStatus | null>(null);
  const [gatewayUrl, setGatewayUrl] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [credential, setCredential] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [test, setTest] = useState<ManagedAiInference | null>(null);
  const load = useCallback(async () => {
    setError("");
    try {
      const result = await appopsClient.getManagedAiStatus();
      setStatus(result);
      setGatewayUrl(result.gatewayUrl);
      setEnabled(result.enabled);
    } catch (err) {
      setError(formatOperatorError(err, "AI-configuratie laden mislukt."));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const save = async () => {
    setBusy(true);
    setError("");
    setNotice("");
    setTest(null);
    try {
      await appopsClient.updateManagedAiConfig({ enabled, gatewayUrl: gatewayUrl.trim(), ...(credential ? { credential } : {}) });
      setCredential("");
      await load();
      setNotice("AI-configuratie opgeslagen.");
    } catch (err) {
      setError(formatOperatorError(err, "AI-configuratie opslaan mislukt."));
    } finally {
      setBusy(false);
    }
  };
  const testInference = async () => {
    setBusy(true);
    setError("");
    setTest(null);
    try {
      setTest(await appopsClient.testManagedAiInference());
      await load();
    } catch (err) {
      setError(formatOperatorError(err, "ModelForge-verbindingstest mislukt."));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-5 rounded-lg border border-slate-800 bg-slate-950 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 font-bold text-slate-200"><Sparkles className="h-4 w-4 text-blue-400" /> AI via ModelForge</h3>
          <p className="mt-1 max-w-3xl text-sm text-slate-400">ModelForge beheert modelversies, serving en upgrades. AppOps gebruikt de vaste capability assistant.ops@1 voor tekstadvies met geredigeerde evidence.</p>
        </div>
        <Button variant="outline" disabled={busy} onClick={() => void load()}><RefreshCw className="mr-2 h-4 w-4" /> Status vernieuwen</Button>
      </div>
      {status && <div className="space-y-1 rounded-md border border-slate-800 p-3 text-xs text-slate-400">
        <p className={status.ready ? "font-bold text-emerald-300" : "font-bold text-amber-300"}>{stateLabels[status.state]}</p>
        <p>Credential: {status.credentialConfigured ? "geconfigureerd" : "ontbreekt"}{status.projectKey ? ` · Project: ${status.projectKey}` : ""}</p>
        {status.model && <p className="break-words">Model in ModelForge: {status.model} · {status.revision}</p>}
        {status.errorCode && <p>Foutcode: {status.errorCode}{status.correlationId ? ` · Referentie: ${status.correlationId}` : ""}</p>}
        {status.lastInference && <p className="break-words">Laatste geslaagde inferentie: {status.lastInference.model} · {status.lastInference.revision} · {status.lastInference.observedAt ? new Date(status.lastInference.observedAt).toLocaleString("nl-BE") : "tijd onbekend"}</p>}
      </div>}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2"><Label htmlFor="managed-ai-url">ModelForge gateway</Label><Input id="managed-ai-url" value={gatewayUrl} disabled={!admin || busy || !status} onChange={event => setGatewayUrl(event.target.value)} placeholder="https://modelforge.example.internal" /></div>
        {admin && <div className="space-y-2"><Label htmlFor="managed-ai-credential">Servicecredential {status?.credentialConfigured ? "vervangen (optioneel)" : "instellen"}</Label><Input id="managed-ai-credential" type="password" autoComplete="new-password" value={credential} disabled={busy || !status} onChange={event => setCredential(event.target.value)} placeholder="Scoped credential uit ModelForge" /></div>}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3"><Switch id="managed-ai-enabled" checked={enabled} disabled={!admin || busy || !status} onCheckedChange={setEnabled} /><Label htmlFor="managed-ai-enabled">ModelForge-advies inschakelen</Label></div>
        {admin && <div className="flex flex-wrap gap-2"><Button disabled={busy || !status} onClick={() => void save()}>Opslaan</Button><Button variant="outline" disabled={busy || !status?.enabled} onClick={() => void testInference()}>Echte inferentie testen</Button></div>}
      </div>
      <p className="text-xs text-slate-500">Beheer projectbindings en het model in ModelForge. Chat en analyses blijven read-only. Security-aanbevelingen en remediationplannen zijn gebaseerd op vaste controles en het bestaande policybeleid.</p>
      {busy && <p role="status" className="text-sm text-slate-400">Bezig… een eerste modelstart kan langer duren.</p>}
      {notice && <p role="status" className="text-sm text-emerald-300">{notice}</p>}
      {test && <div role="status" className="space-y-1 rounded-md border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-200"><p className="font-bold">Model heeft geantwoord: {test.model}</p><p>{test.content}</p><p className="break-all">Revisie: {test.revision} · Request: {test.requestId}</p></div>}
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
    </div>
  );
}

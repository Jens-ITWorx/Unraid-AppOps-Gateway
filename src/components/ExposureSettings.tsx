import { useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { formatOperatorError } from "@/lib/operatorError";
import { useUserSession } from "@/hooks/useUserSession";
import type { ExposurePreferences } from "@/types/appops";

export function ExposureSettings() {
  const session = useUserSession();
  const [preferences, setPreferences] = useState<ExposurePreferences | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const load = () => {
    setError("");
    void appopsClient.getExposurePreferences().then(setPreferences).catch(err => setError(formatOperatorError(err, "Exposure-instellingen laden mislukt.")));
  };
  useEffect(load, []);
  const save = async (enabled: boolean) => {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      setPreferences(await appopsClient.updateExposurePreferences({ nginxAccessListChecksEnabled: enabled }));
      setNotice("Opgeslagen. Exposure Center en Safety Center gebruiken deze instelling bij hun volgende refresh.");
    } catch (err) {
      setError(formatOperatorError(err, "Exposure-instellingen opslaan mislukt."));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950 p-4">
      <div className="flex items-center justify-between gap-4">
        <div className="space-y-1">
          <Label htmlFor="nginx-access-list-checks" className="font-bold text-slate-200">Nginx access-list-controle</Label>
          <p className="text-xs text-slate-400">Controleer of publieke proxyhosts een Nginx access list hebben. Schakel dit uit als je setup geen access lists gebruikt.</p>
        </div>
        <Switch id="nginx-access-list-checks" checked={preferences?.nginxAccessListChecksEnabled ?? false} disabled={!preferences || busy || session.user?.role !== "admin"} onCheckedChange={enabled => void save(enabled)} />
      </div>
      <p className="text-xs text-slate-500">Deze instelling beheert controles en weergave. Authentik, certificaten en risico’s van onbeschermde publieke hosts worden steeds gecontroleerd.</p>
      {!preferences && !error && <p className="text-xs text-slate-400">Instelling laden…</p>}
      {notice && <p role="status" className="text-xs text-emerald-300">{notice}</p>}
      {error && <div role="alert" className="text-xs text-rose-300">{error} {!preferences && <Button variant="link" onClick={load}>Opnieuw proberen</Button>}</div>}
    </div>
  );
}

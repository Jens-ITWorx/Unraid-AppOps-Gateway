import { useEffect, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AlertCircle, CheckCircle2, Database, Download, Lock, Server, ShieldCheck, Zap, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { showError, showSuccess } from "@/utils/toast";
import { appopsClient } from "@/api/appopsClient";
import { DeepHealth, RuntimeInfo, SqliteBackupsResponse, SqliteMaintenanceStatus } from "@/types/appops";
import { Link, useSearchParams } from "react-router-dom";
import { buildSettingsRuntimeView } from "@/lib/settingsRuntimeView";
import { formatOperatorError } from "@/lib/operatorError";
import { usePermission } from "@/hooks/useUserSession";
import { UserAccessSettings } from "@/components/UserAccessSettings";
import { ExposureSettings } from "@/components/ExposureSettings";
import { ManagedAiSettings } from "@/components/ManagedAiSettings";
import { ManagedStorageSettings } from "@/components/ManagedStorageSettings";
import { EnrollmentOidcSettings } from "@/components/EnrollmentOidcSettings";

const settingsTabs = ["general", "security", "ai", "notifications", "audit", "voice", "maintenance", "backups"] as const;
type SettingsTab = typeof settingsTabs[number];

const Settings = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [deepHealth, setDeepHealth] = useState<DeepHealth | null>(null);
  const [runtimeError, setRuntimeError] = useState("");
  const [exportError, setExportError] = useState("");
  const [backups, setBackups] = useState<SqliteBackupsResponse | null>(null);
  const [databaseStatus, setDatabaseStatus] = useState<SqliteMaintenanceStatus | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);
  const [verifyingBackup, setVerifyingBackup] = useState<string | null>(null);
  const [verifiedBackups, setVerifiedBackups] = useState<Record<string, string>>({});
  const operatorUnlocked = usePermission("settings.manage");
  const requestedTab = searchParams.get("tab");
  const activeTab: SettingsTab = settingsTabs.includes(requestedTab as SettingsTab) ? requestedTab as SettingsTab : "general";

  const selectTab = (value: string) => {
    const next = new URLSearchParams(searchParams);
    if (value === "general") next.delete("tab");
    else next.set("tab", value);
    setSearchParams(next, { replace: true });
  };

  const loadRuntime = async () => {
    setRuntimeError("");
    const [runtimeResult, healthResult] = await Promise.allSettled([
      appopsClient.getRuntimeInfo(),
      appopsClient.getDeepHealth(),
    ]);

    if (runtimeResult.status === "fulfilled") {
      setRuntime(runtimeResult.value);
    } else {
      setRuntime(null);
      setRuntimeError(formatSettingsError(runtimeResult.reason));
    }

    if (healthResult.status === "fulfilled") {
      setDeepHealth(healthResult.value);
    } else {
      setDeepHealth(null);
      setRuntimeError(previous => previous || formatSettingsError(healthResult.reason));
    }
  };

  useEffect(() => {
    void loadRuntime();
    loadBackups();
  }, []);

  const downloadExport = async (kind: 'config' | 'policies' | 'inventory' | 'audit-summary') => {
    setExportError("");
    try {
      const data = await appopsClient.exportAdminData(kind);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `appops-${kind}.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      showSuccess(`${kind} export gedownload. Secrets zijn niet inbegrepen.`);
    } catch (error) {
      setExportError(formatSettingsError(error));
    }
  };

  const loadBackups = async () => {
    try {
      const [backupResult, statusResult] = await Promise.all([
        appopsClient.listSqliteBackups(),
        appopsClient.getSqliteMaintenanceStatus(),
      ]);
      setBackups(backupResult);
      setDatabaseStatus(statusResult);
    } catch (error) {
      setExportError(formatSettingsError(error));
    }
  };

  const checkpointDatabase = async () => {
    setBackupBusy(true);
    setExportError("");
    try {
      const result = await appopsClient.checkpointSqlite();
      if (!result.success) throw new Error("SQLite checkpoint is niet voltooid.");
      showSuccess("Backup-first SQLite checkpoint voltooid.");
      await loadBackups();
    } catch (error) {
      setExportError(formatSettingsError(error));
    } finally {
      setBackupBusy(false);
    }
  };

  const createSqliteBackup = async () => {
    setExportError("");
    setBackupBusy(true);
    try {
      const result = await appopsClient.createSqliteBackup();
      if (result.success) {
        showSuccess(`SQLite backup klaar: ${result.backup?.name || "backup"}.`);
        await loadBackups();
      } else {
        showError(result.message || "SQLite backup mislukt.");
        setExportError(result.reason || result.message || "SQLite backup mislukt.");
      }
    } catch (error) {
      setExportError(formatSettingsError(error));
    } finally {
      setBackupBusy(false);
    }
  };

  const verifyBackup = async (name: string) => {
    setVerifyingBackup(name);
    setExportError("");
    try {
      const result = await appopsClient.verifySqliteBackup(name);
      setVerifiedBackups(previous => ({ ...previous, [name]: result.integrityCheck || result.status }));
      if (result.success) showSuccess(`${name} is opnieuw gecontroleerd: integrity ok.`);
      else showError(result.message || `${name} is niet geldig.`);
    } catch (error) {
      setExportError(formatSettingsError(error));
    } finally {
      setVerifyingBackup(null);
    }
  };

  const runtimeView = buildSettingsRuntimeView(runtime, deepHealth);

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Control plane configuration</p>
          <h2>Instellingen</h2>
          <p className="mt-1 text-sm text-slate-400">Runtimeprofiel, governance, exports en veilige beheerpaden.</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:justify-end">
          <Button onClick={() => void loadRuntime()} variant="outline" className="border-slate-800 bg-slate-900 text-slate-300">
            <RefreshCw className="w-4 h-4 mr-2" /> Runtime
          </Button>
          <Button asChild className="bg-blue-600 text-white hover:bg-blue-500">
            <Link to="/setup">Open setup</Link>
          </Button>
        </div>
      </div>

      {runtimeError && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-4 text-sm text-amber-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <p className="font-bold text-amber-100">Runtime informatie niet beschikbaar</p>
              <p className="mt-1 text-amber-100/80">{runtimeError}</p>
            </div>
          </CardContent>
        </Card>
      )}

      <Tabs value={activeTab} onValueChange={selectTab} className="space-y-5">
        <div className="scrollbar-hide overflow-x-auto border-b border-slate-800 pb-3">
          <TabsList className="inline-flex w-auto border-slate-800 bg-slate-950">
            <TabsTrigger value="general">Algemeen</TabsTrigger>
            <TabsTrigger value="security">Beveiliging</TabsTrigger>
            <TabsTrigger value="ai">AI & ModelForge</TabsTrigger>
            <TabsTrigger value="notifications">Notificaties</TabsTrigger>
            <TabsTrigger value="audit">Audit</TabsTrigger>
            <TabsTrigger value="voice">Voice Bridge</TabsTrigger>
            <TabsTrigger value="maintenance">Onderhoud</TabsTrigger>
            <TabsTrigger value="backups">Backups</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="general">
          <ManagedStorageSettings />
          <EnrollmentOidcSettings />
          <Card className="signal-rail border-slate-700 bg-slate-900/50">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Runtime Profiel</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="border-y border-blue-500/20 bg-blue-500/5 py-4 text-sm text-blue-200">
                Deze pagina toont het actieve runtimeprofiel. Beheer gebruikers en exposurecontroles bij Beveiliging, modeladvies bij AI & ModelForge, en connectoren via Setup. Policies, notificaties en Voice Bridge hebben hun eigen beheerpagina’s.
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="border-r border-slate-800 p-4">
                  <div className="flex items-center gap-2 mb-2 text-blue-400"><Server className="w-4 h-4" /><span className="text-[10px] uppercase font-bold">Runtime</span></div>
                  <p className="text-sm text-slate-200">{runtimeView.runtimeLabel}</p>
                  <p className="text-[10px] text-slate-500 mt-1">{runtimeView.versionLabel}</p>
                </div>
                <div className="border-r border-slate-800 p-4">
                  <div className="flex items-center gap-2 mb-2 text-emerald-400"><Database className="w-4 h-4" /><span className="text-[10px] uppercase font-bold">Database</span></div>
                  <p className="text-sm text-slate-200">{runtimeView.dbStatusLabel}</p>
                  <p className="text-[10px] text-slate-500 mt-1">{runtimeView.dbPathLabel}</p>
                </div>
                <div className="p-4">
                  <div className="flex items-center gap-2 mb-2 text-amber-400"><ShieldCheck className="w-4 h-4" /><span className="text-[10px] uppercase font-bold">Deep Health</span></div>
                  <p className="text-sm text-slate-200">{runtimeView.deepHealthStatusLabel}</p>
                  <p className="text-[10px] text-slate-500 mt-1">/data writable: {runtimeView.dataDirWritableLabel}</p>
                </div>
              </div>
              <div className="border-t border-slate-800 pt-4">
                <div className="flex items-center gap-2 mb-2 text-emerald-400"><Lock className="w-4 h-4" /><span className="text-[10px] uppercase font-bold">Secret Storage</span></div>
                <div className="grid gap-3 md:grid-cols-4">
                  <p className="text-sm text-slate-200">{runtimeView.secretEncryptedLabel}</p>
                  <p className="text-sm text-slate-200">{runtimeView.secretKeySourceLabel}</p>
                  <p className="text-sm text-slate-200">{runtimeView.secretProductionLabel}</p>
                  <p className="text-sm text-slate-200">{runtimeView.secretRotationLabel}</p>
                </div>
                {runtimeView.secretWarnings.length ? (
                  <p className="mt-2 text-xs text-amber-300">{runtimeView.secretWarnings.join(" ")}</p>
                ) : null}
              </div>
              
              <div className="grid gap-3 md:grid-cols-3">
                <Button asChild variant="outline" className="justify-start border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                  <Link to="/setup">Connector setup</Link>
                </Button>
                <Button asChild variant="outline" className="justify-start border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                  <Link to="/policies">Policy beheer</Link>
                </Button>
                <Button asChild variant="outline" className="justify-start border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                  <Link to="/audit">Audit log</Link>
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="ai"><ManagedAiSettings /></TabsContent>
        <TabsContent value="security">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Beveiligingsbeleid</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <UserAccessSettings />
              <ExposureSettings />
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-slate-200">Strict Policy Mode</Label>
                  <p className="text-xs text-slate-500">Altijd actief in V1: onbekende en destructieve acties falen gesloten via de policy-engine.</p>
                </div>
                <Switch checked disabled title={settingsDisabledTitle} />
              </div>
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-slate-200">MFA voor Kritieke Acties</Label>
                  <p className="text-xs text-slate-500">Kritieke acties blijven blocked of approval-only; er is geen losse V1 toggle die dat beleid versoepelt.</p>
                </div>
                <Switch checked disabled title={settingsDisabledTitle} />
              </div>
              <Button asChild variant="outline" className="border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                <Link to="/policies">Bekijk policies</Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="notifications">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Notification Channels</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="rounded-lg border border-blue-500/10 bg-blue-500/5 p-4 text-sm text-blue-200">
                Dashboardmeldingen zijn lokaal. Home Assistant notify delivery beheer je op de Notifications pagina met een write-only `HOME_ASSISTANT_TOKEN`.
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <p className="text-xs font-bold uppercase tracking-wider text-slate-500">APP_OPS_VOICE_TOKEN</p>
                  <p className="mt-2 text-sm text-slate-300">Token waarmee Home Assistant AppOps aanroept voor voice/rest_commands.</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <p className="text-xs font-bold uppercase tracking-wider text-slate-500">HOME_ASSISTANT_TOKEN</p>
                  <p className="mt-2 text-sm text-slate-300">Token waarmee AppOps Home Assistant aanroept om notificaties te sturen.</p>
                </div>
              </div>
              <Button asChild className="bg-blue-600 text-white hover:bg-blue-500">
                <Link to="/notifications">Open notification channels</Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="audit">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Audit Log Retentie</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-slate-200">Retentie Periode</Label>
                  <p className="text-xs text-slate-500">Auditretentie wordt server-side beheerd. Deze UI kan auditdata lezen en exporteren, maar wist geen historie.</p>
                </div>
                <span className="rounded border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-bold uppercase text-slate-400">Server-side</span>
              </div>
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-slate-200">Metadata Redactie</Label>
                  <p className="text-xs text-slate-500">Altijd actief voor token-, secret-, password- en API-key patronen.</p>
                </div>
                <Switch checked disabled title={settingsDisabledTitle} />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button asChild variant="outline" className="border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                  <Link to="/audit">Open audit log</Link>
                </Button>
                <Button asChild variant="outline" className="border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                  <Link to="/settings?tab=backups">Open backups</Link>
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="voice">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Voice Bridge Configuratie</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="p-4 rounded-lg bg-blue-500/5 border border-blue-500/10 flex items-start gap-4">
                <Zap className="w-5 h-5 text-blue-500 shrink-0" />
                <div>
                  <h4 className="text-sm font-bold text-blue-400 mb-1">V1 Voice Model</h4>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    De gateway accepteert intents via Home Assistant rest_commands. De policy-engine valideert elke actie voordat deze naar een connector wordt gestuurd.
                  </p>
                </div>
              </div>
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-slate-200">Voice Intent Logging</Label>
                  <p className="text-xs text-slate-500">Voice requests blijven policy-gated en redacted. Export/config beheer je op de Voice Bridge pagina.</p>
                </div>
                <Switch checked disabled title={settingsDisabledTitle} />
              </div>
              <Button asChild variant="outline" className="border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                <Link to="/voice">Open Voice Bridge</Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="maintenance">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Systeem Onderhoud</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="flex items-center justify-between p-4 rounded-lg bg-amber-500/5 border border-amber-500/10">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-amber-500">Maintenance Mode</Label>
                  <p className="text-xs text-slate-500">Niet als losse V1 toggle beschikbaar. Gebruik Policies en de serverdeployment voor operationele blokkades.</p>
                </div>
                <Switch disabled title={settingsDisabledTitle} />
              </div>
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="space-y-0.5">
                  <Label className="text-sm font-bold text-slate-200">Read-Only Mode</Label>
                  <p className="text-xs text-slate-500">Destructieve acties zijn al blocked by default; bestaande veilige mutaties blijven policy- en audit-gated.</p>
                </div>
                <Switch checked disabled title={settingsDisabledTitle} />
              </div>
              <div className="pt-4 flex gap-3">
                <Button disabled title="Niet beschikbaar in AppOps V1. Herstart de gateway via Unraid/Portainer wanneer dat echt nodig is." variant="outline" className="bg-slate-900 border-slate-800 text-slate-500">
                  <RefreshCw className="w-4 h-4 mr-2" /> Systeem Herstart
                </Button>
                <Button asChild variant="outline" className="border-slate-800 bg-slate-950 text-slate-200 hover:bg-slate-900">
                  <Link to="/jobs">Open jobs</Link>
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="backups">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Configuratie Backups</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="p-4 rounded-lg bg-blue-500/5 border border-blue-500/10 text-sm text-blue-200">
                Exports bevatten geen secret values. SQLite backups worden server-side in `/data/backups` gemaakt en bevatten encrypted local state.
              </div>
              {exportError && (
                <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-amber-200">
                  {exportError}
                </div>
              )}
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                <div>
                  <p className="text-sm font-bold text-slate-200">SQLite database</p>
                  <p className="text-[10px] text-slate-500 uppercase">{runtime?.dbPath || "/data/appops.db"}</p>
                </div>
                <Button onClick={createSqliteBackup} disabled={backupBusy} className="bg-blue-600 text-white hover:bg-blue-500">
                  <Database className="w-4 h-4 mr-2" /> {backupBusy ? "Backup maken..." : "Maak SQLite backup"}
                </Button>
              </div>
              <div className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950 p-4 sm:grid-cols-2 xl:grid-cols-4">
                <div><p className="data-label">Database</p><p className="mt-1 text-sm font-bold text-slate-200">{formatBytes(databaseStatus?.databaseBytes || 0)}</p></div>
                <div><p className="data-label">WAL</p><p className="mt-1 text-sm font-bold text-slate-200">{formatBytes(databaseStatus?.walBytes || 0)}</p></div>
                <div><p className="data-label">Reclaimable</p><p className="mt-1 text-sm font-bold text-slate-200">{formatBytes(databaseStatus?.reclaimableBytes || 0)}</p></div>
                <div className="flex items-end sm:justify-end">
                  <Button type="button" size="sm" variant="outline" onClick={checkpointDatabase} disabled={!operatorUnlocked || backupBusy} className="border-slate-700 bg-slate-900">
                    <RefreshCw className="mr-2 h-4 w-4" /> Backup + checkpoint
                  </Button>
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="mb-3 flex items-center justify-between gap-3">
                  <div>
                    <p className="text-sm font-bold text-slate-200">Lokale backups</p>
                    <p className="text-[10px] text-slate-500 uppercase">{backups?.backupDir || "/data/backups"}</p>
                  </div>
                  <span className="text-[10px] font-bold uppercase tracking-wider text-amber-300">Restore: stop container</span>
                </div>
                {backups?.backups.length ? (
                  <div className="space-y-2">
                    {backups.backups.slice(0, 5).map((backup) => (
                      <div key={backup.path} className="flex flex-col gap-3 rounded-md border border-slate-800 bg-slate-900 px-3 py-3 sm:flex-row sm:items-center sm:justify-between">
                        <div className="min-w-0">
                          <p className="text-xs font-bold text-slate-200">{backup.name}</p>
                          <p className="text-[10px] text-slate-500">{backup.createdAt}</p>
                          {verifiedBackups[backup.name] ? <p className="mt-1 flex items-center gap-1 text-[10px] text-emerald-400"><CheckCircle2 className="h-3 w-3" /> integrity {verifiedBackups[backup.name]}</p> : null}
                        </div>
                        <span className="text-[10px] text-slate-400 sm:ml-auto">{formatBytes(backup.sizeBytes)}</span>
                        <div className="flex gap-2">
                          <Button type="button" size="sm" variant="outline" onClick={() => verifyBackup(backup.name)} disabled={verifyingBackup !== null} className="border-slate-700 bg-slate-950">
                            <CheckCircle2 className="mr-2 h-4 w-4" />
                            {verifyingBackup === backup.name ? "Controleren..." : "Verifieer"}
                          </Button>
                          <Button asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950">
                            <a href={`/api/admin/backups/sqlite/${encodeURIComponent(backup.name)}/download`} download={backup.name}>
                              <Download className="mr-2 h-4 w-4" />
                              Download
                            </a>
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">Nog geen SQLite backups gevonden.</p>
                )}
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <Button onClick={() => downloadExport("config")} variant="outline" className="bg-slate-900 border-slate-800 text-slate-300"><Download className="w-4 h-4 mr-2" /> Export config</Button>
                <Button onClick={() => downloadExport("policies")} variant="outline" className="bg-slate-900 border-slate-800 text-slate-300"><Download className="w-4 h-4 mr-2" /> Export policies</Button>
                <Button onClick={() => downloadExport("inventory")} variant="outline" className="bg-slate-900 border-slate-800 text-slate-300"><Download className="w-4 h-4 mr-2" /> Export inventory</Button>
                <Button onClick={() => downloadExport("audit-summary")} variant="outline" className="bg-slate-900 border-slate-800 text-slate-300"><Download className="w-4 h-4 mr-2" /> Export audit summary</Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

const formatSettingsError = (error: unknown) => (
  formatOperatorError(error, "Onbekende backendfout.")
);

const settingsDisabledTitle = "Read-only in AppOps V1; wijzig via de specifieke beheerpagina of server-side deploymentconfig.";

const formatBytes = (bytes: number) => {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** index).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
};

export default Settings;

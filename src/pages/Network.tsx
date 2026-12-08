"use client";

import { useCallback, useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Globe, ShieldCheck, ArrowRightLeft, Lock, AlertTriangle, ShieldAlert, KeyRound, FileSearch, RefreshCw } from "lucide-react";
import { StatusChip } from "@/components/StatusChip";
import { buildExposureWarningTriage, type ExposureWarningSource } from "@/lib/exposureWarningTriage";
import { startNetworkSnapshotLoad } from "@/lib/networkSnapshot";
import { buildExposureView, readExposureFilter, toggleExposureFilter, withExposureFilter, type ExposureFilter } from "@/lib/exposureView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";
import type { AuthentikAuthCoverage, AuthentikOutpostHealth, AuthentikSecurityWarnings, NetworkExposure, NpmAccessLists, NpmCertificates, NpmExposureSummary, NpmProxyHosts, NpmSecurityWarnings } from "@/types/appops";
import { Link, useSearchParams } from "react-router-dom";
import { formatOperatorError } from "@/lib/operatorError";

const Network = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const exposureFilter = readExposureFilter(searchParams);
  const selectFilter = (selected: ExposureFilter) => setSearchParams(withExposureFilter(searchParams, toggleExposureFilter(exposureFilter, selected)));
  const [accessListChecksEnabled, setAccessListChecksEnabled] = useState(true);
  const [hosts, setHosts] = useState<NpmProxyHosts | null>(null);
  const [certificates, setCertificates] = useState<NpmCertificates | null>(null);
  const [accessLists, setAccessLists] = useState<NpmAccessLists | null>(null);
  const [summary, setSummary] = useState<NpmExposureSummary | null>(null);
  const [warnings, setWarnings] = useState<NpmSecurityWarnings | null>(null);
  const [authCoverage, setAuthCoverage] = useState<AuthentikAuthCoverage | null>(null);
  const [outpostHealth, setOutpostHealth] = useState<AuthentikOutpostHealth | null>(null);
  const [authWarnings, setAuthWarnings] = useState<AuthentikSecurityWarnings | null>(null);
  const [exposureRows, setExposureRows] = useState<NetworkExposure[]>([]);
  const [partialErrors, setPartialErrors] = useState<string[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedAt, setLoadedAt] = useState<string | null>(null);

  const load = useCallback(async (refresh = false) => {
    if (refresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setDetailsLoading(true);
    setLoadError(null);
    try {
      const startedLoad = await startNetworkSnapshotLoad({
        getExposurePreferences: () => appopsClient.getExposurePreferences(),
        getNpmProxyHosts: () => appopsClient.getNpmProxyHosts(),
        getNpmCertificates: () => appopsClient.getNpmCertificates(),
        getNpmAccessLists: () => appopsClient.getNpmAccessLists(),
        getNpmExposureSummary: () => appopsClient.getNpmExposureSummary(),
        getNpmSecurityWarnings: () => appopsClient.getNpmSecurityWarnings(),
        getAuthentikAuthCoverage: () => appopsClient.getAuthentikAuthCoverage(),
        getAuthentikOutpostHealth: () => appopsClient.getAuthentikOutpostHealth(),
        getAuthentikSecurityWarnings: () => appopsClient.getAuthentikSecurityWarnings(),
        getNetworkExposure: () => appopsClient.getNetworkExposure(refresh),
      });
      setExposureRows(startedLoad.exposureRows);
      setLoadedAt(new Date().toLocaleTimeString());
      setLoading(false);

      const snapshot = await startedLoad.details;
      setAccessListChecksEnabled(snapshot.preferences.nginxAccessListChecksEnabled);
      setHosts(snapshot.hosts);
      setCertificates(snapshot.certificates);
      setAccessLists(snapshot.accessLists);
      setSummary(snapshot.summary);
      setWarnings(snapshot.warnings);
      setAuthCoverage(snapshot.authCoverage);
      setOutpostHealth(snapshot.outpostHealth);
      setAuthWarnings(snapshot.authWarnings);
      setExposureRows(snapshot.exposureRows);
      setPartialErrors(snapshot.errors.map(error => error.source));
      setLoadedAt(new Date().toLocaleTimeString());
    } catch (error) {
      setLoadError(formatOperatorError(error, "Canonical exposure snapshot laden mislukt."));
    } finally {
      setLoading(false);
      setDetailsLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const certById = new Map((certificates?.items || []).map(cert => [cert.id, cert]));
  const accessById = new Map((accessLists?.items || []).map(list => [list.id, list]));
  const authByHostId = new Map((authCoverage?.publicHosts || []).map(host => [host.hostId, host]));
  const rows = hosts?.items || [];
  const exposureView = buildExposureView(exposureRows, exposureFilter);
  const protectedExposure = exposureView.counts.protected;
  const enabledHosts = summary?.enabledProxyHosts ?? (rows.length ? rows.filter(host => host.enabled).length : exposureRows.length);
  const combinedProtectedHosts = (authCoverage?.summary.protectedHosts ?? 0) + (authCoverage?.summary.likelyProtectedHosts ?? 0);
  const accessListCoverage = enabledHosts
    ? Math.round(((enabledHosts - (summary?.hostsWithoutAccessList ?? 0)) / enabledHosts) * 100)
    : 0;
  const protectionCoverage = authCoverage?.summary.totalPublicHosts
    ? Math.round((combinedProtectedHosts / authCoverage.summary.totalPublicHosts) * 100)
    : exposureRows.length
      ? Math.round((protectedExposure / exposureRows.length) * 100)
      : accessListChecksEnabled ? accessListCoverage : 0;
  const authCoveragePercent = authCoverage?.summary.totalPublicHosts
    ? Math.round((combinedProtectedHosts / authCoverage.summary.totalPublicHosts) * 100)
    : 0;
  const authCoverageLabel = authCoverage
    ? `${authCoveragePercent}% Covered`
    : detailsLoading
      ? "Loading"
      : "Unavailable";
  const certificateLabel = certificates
    ? `${certificates.total} Certificaten`
    : detailsLoading
      ? "Loading"
      : "Unavailable";
  const outpostHealthLabel = outpostHealth
    ? (outpostHealth.available ? "Healthy" : "Unverified")
    : detailsLoading
      ? "Loading"
      : "Unavailable";
  const protectedDomains = new Set((authCoverage?.publicHosts || [])
    .filter(host => host.coverageStatus === "protected" || host.coverageStatus === "likely_protected")
    .flatMap(host => host.domains.map(domain => domain.toLowerCase())));
  const allWarnings = [
    ...(authWarnings?.items || []).map(warning => ({ source: "authentik" as ExposureWarningSource, warning })),
    ...(warnings?.items || []).filter(warning => {
    if (!accessListChecksEnabled && warning.type === "public_host_without_access_list") return false;
    if (warning.type !== "public_host_without_access_list") return true;
    const warningText = warning.evidence.join(" ").toLowerCase();
    return !Array.from(protectedDomains).some(domain => warningText.includes(domain));
  }).map(warning => ({ source: "nginx_proxy_manager" as ExposureWarningSource, warning })),
  ];
  const highRiskExposure = exposureView.counts.highRisk;
  const publicHostCount = summary?.publicHosts ?? exposureRows.length;
  const sortedExposureRows = exposureView.rows;
  const exposureFilterLabel = exposureFilter === "protected" ? "Protected" : exposureFilter === "high-risk" ? "High Risk" : "Alle hosts";
  const hasSnapshotEvidence = exposureRows.length > 0 || Boolean(hosts || summary || warnings || authCoverage || authWarnings);
  const snapshotUnavailable = Boolean(loadError && !hasSnapshotEvidence);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("network")} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Public surface intelligence</p>
          <h2>Exposure Center</h2>
          <p className="mt-1 text-sm text-slate-400">Publieke exposure, SSL-certificaten en Authentik-coverage vanuit NPM en Authentik.</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:justify-end">
          <Button onClick={() => load(true)} disabled={refreshing || loading} variant="outline" className="bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800">
            <RefreshCw className={cn("w-4 h-4 mr-2", refreshing && "animate-spin")} /> {refreshing ? "Refreshing" : "Refresh"}
          </Button>
          <Button asChild variant="outline" className="bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800">
            <Link to="/ai/security-reviewer"><FileSearch className="w-4 h-4 mr-2" /> AI Review</Link>
          </Button>
          <Button asChild variant="outline" className="bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800">
            <Link to="/ai/remediation-planner"><FileSearch className="w-4 h-4 mr-2" /> Planner</Link>
          </Button>
          <div className="px-4 py-2 bg-rose-500/10 border border-rose-500/20 rounded-lg flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-500" />
            <span className="text-xs font-bold text-rose-500 uppercase">{snapshotUnavailable ? "n/a" : publicHostCount} Publieke Hosts</span>
          </div>
        </div>
      </div>

      {loadError && (
        <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-100">
          Canonical exposure snapshot kon niet worden bijgewerkt. {loadError}
        </div>
      )}

      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <MetricPill label="Snapshot" value={snapshotUnavailable ? "n/a" : `${exposureRows.length} hosts`} />
          <MetricPill label="Protected" value={snapshotUnavailable ? "n/a" : `${protectedExposure}/${exposureRows.length || 0}`} tone={!snapshotUnavailable && protectedExposure === exposureRows.length ? "healthy" : "warning"} onClick={() => selectFilter("protected")} active={exposureFilter === "protected"} />
          <MetricPill label="High Risk" value={snapshotUnavailable ? "n/a" : highRiskExposure} tone={!snapshotUnavailable && highRiskExposure ? "critical" : "healthy"} onClick={() => selectFilter("high-risk")} active={exposureFilter === "high-risk"} />
          <MetricPill label={detailsLoading ? "Details" : "Updated"} value={detailsLoading ? "Loading" : snapshotUnavailable ? "n/a" : loadedAt || "..."} />
        </div>
        {partialErrors.length > 0 && (
          <div role="status" className="mt-3 rounded-md border border-amber-500/20 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">
            Exposure snapshot deels geladen. Primaire hostlijst blijft zichtbaar; ontbrekende detailbronnen: {partialErrors.join(", ")}.
            {partialErrors.includes("exposurePreferences") && " De monitoringvoorkeur kon niet worden gelezen; Nginx access-list-controle blijft standaard ingeschakeld."}
          </div>
        )}
        {!accessListChecksEnabled && (
          <p className="mt-3 text-xs text-slate-400">Nginx access-list-controle is uitgeschakeld. Authentik, certificaten en risico’s van onbeschermde publieke hosts blijven gecontroleerd. <Link to="/settings?tab=security" className="text-blue-400 underline">Instellingen</Link></p>
        )}
      </div>

      <Card className="bg-slate-900/50 border-slate-800">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
              <Globe className="w-4 h-4" /> Canonical Exposure Snapshot
            </CardTitle>
            <Button size="sm" variant="outline" className="border-slate-700 bg-slate-950 text-slate-300" aria-controls="canonical-exposure-table" aria-pressed={exposureFilter === "all"} onClick={() => setSearchParams(withExposureFilter(searchParams, "all"))}>Alle hosts</Button>
          </div>
          <p role="status" aria-live="polite" className="text-xs text-slate-400">{sortedExposureRows.length} van {exposureRows.length} hosts · Filter: {exposureFilterLabel}. De tellers tonen de volledige snapshot.</p>
        </CardHeader>
        <CardContent className="p-0">
          <Table id="canonical-exposure-table">
            <TableHeader className="bg-slate-950">
              <TableRow className="border-slate-800">
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Hostname</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Protocol</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Protection</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Evidence</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500 text-right">Risk</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sortedExposureRows.map(row => (
                <TableRow key={`${row.source}-${row.host}-${row.port}`} className="border-slate-800 hover:bg-slate-900/50 transition-colors">
                  <TableCell className="font-mono text-xs text-blue-400">{row.host}</TableCell>
                  <TableCell className="text-xs text-slate-300">{row.protocol}:{row.port}</TableCell>
                  <TableCell className="text-[10px] text-slate-400">{row.protected ? (!accessListChecksEnabled && row.protectionSource === "npm_access_list" ? "verified protection" : row.protectionSource || "protected") : "none"}</TableCell>
                  <TableCell className="max-w-[360px] text-[10px] text-slate-400">
                    {row.riskReasons?.length ? row.riskReasons.join("; ") : "No active exposure warning"}
                  </TableCell>
                  <TableCell className="text-right">
                    <span className={cn(
                      "px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border",
                      row.risk === "high" || row.risk === "critical" ? "bg-rose-500/10 text-rose-400 border-rose-500/20" : row.risk === "medium" ? "bg-amber-500/10 text-amber-400 border-amber-500/20" : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                    )}>
                      {row.risk}
                    </span>
                  </TableCell>
                </TableRow>
              ))}
              {!sortedExposureRows.length && (
                <TableRow className="border-slate-800">
                  <TableCell colSpan={5} className="py-6 text-center text-xs text-slate-500">
                    {snapshotUnavailable ? "Live exposure dataset niet beschikbaar." : exposureRows.length ? `Geen hosts voor filter ${exposureFilterLabel}. Kies Alle hosts om de volledige snapshot te zien.` : "Geen canonical exposure rows beschikbaar."}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <Card className="bg-slate-900/50 border-slate-800">
          <CardContent className="pt-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-blue-500/10 text-blue-500">
                <Globe className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-slate-200">Proxy Hosts</h4>
            </div>
            <p className="text-2xl font-mono font-bold text-white">{enabledHosts} enabled</p>
            <p className="text-[10px] text-slate-500 mt-2 uppercase font-bold">Metadata-only target view</p>
          </CardContent>
        </Card>
        <Card className="bg-slate-900/50 border-slate-800">
          <CardContent className="pt-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-500">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-slate-200">SSL Status</h4>
            </div>
            <p className="text-2xl font-bold text-white">{certificateLabel}</p>
            <p className="text-[10px] text-emerald-500 mt-2 uppercase font-bold">{summary ? `${summary.hostsWithExpiringCertificate + summary.hostsWithExpiredCertificate} aandachtspunt(en)` : detailsLoading ? "Detailbron laden" : "Detailbron niet beschikbaar"}</p>
          </CardContent>
        </Card>
        <Card className="bg-slate-900/50 border-slate-800">
          <CardContent className="pt-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-amber-500/10 text-amber-500">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-slate-200">Access Protection</h4>
            </div>
            <p className="text-2xl font-bold text-white">{protectionCoverage}% Coverage</p>
            <p className="text-[10px] text-slate-500 mt-2 uppercase font-bold">{authCoverage?.summary.unprotectedHosts ?? 0} zonder Authentik match{accessListChecksEnabled ? `, ${summary?.hostsWithoutAccessList ?? 0} zonder NPM access list` : " · Nginx access-list-controle uitgeschakeld"}</p>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <Card className="bg-slate-900/50 border-slate-800">
          <CardContent className="pt-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-500">
                <KeyRound className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-slate-200">Auth Coverage</h4>
            </div>
            <p className="text-2xl font-bold text-white">{authCoverageLabel}</p>
            <p className="text-[10px] text-slate-500 mt-2 uppercase font-bold">{authCoverage ? `${authCoverage.summary.unprotectedHosts} unprotected public host(s)` : detailsLoading ? "Authentik coverage laden" : "Authentik detailbron niet beschikbaar"}</p>
          </CardContent>
        </Card>
        <Card className="bg-slate-900/50 border-slate-800">
          <CardContent className="pt-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-blue-500/10 text-blue-500">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-slate-200">Outpost Health</h4>
            </div>
            <p className="text-2xl font-bold text-white">{outpostHealthLabel}</p>
            <p className="text-[10px] text-slate-500 mt-2 uppercase font-bold">{outpostHealth ? `${outpostHealth.total} outpost(s), embedded expected ${outpostHealth.embeddedExpected ? "yes" : "no"}` : detailsLoading ? "Outpost health laden" : "Outpost detailbron niet beschikbaar"}</p>
          </CardContent>
        </Card>
        <Card className="bg-slate-900/50 border-slate-800">
          <CardContent className="pt-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-rose-500/10 text-rose-500">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-slate-200">Combined Warnings</h4>
            </div>
            <p className="text-2xl font-bold text-white">{detailsLoading ? "Loading" : allWarnings.length}</p>
            <p className="text-[10px] text-slate-500 mt-2 uppercase font-bold">{detailsLoading ? "Security detailbronnen laden" : "NPM + Authentik security signals"}</p>
          </CardContent>
        </Card>
      </div>

      <Card className="bg-slate-900/50 border-slate-800">
        <CardHeader>
          <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
            <KeyRound className="w-4 h-4" /> Public Host Coverage
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader className="bg-slate-950">
              <TableRow className="border-slate-800">
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Hostname</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Target</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Authentik Match</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500 text-right">Coverage</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(authCoverage?.publicHosts || []).map(host => (
                <TableRow key={`${host.hostId}-${host.domains.join(",")}`} className="border-slate-800 hover:bg-slate-900/50 transition-colors">
                  <TableCell className="font-mono text-xs text-blue-400">{host.domains.join(", ")}</TableCell>
                  <TableCell className="text-xs text-slate-300">{host.target}</TableCell>
                  <TableCell className="text-[10px] text-slate-500">{host.authentikMatches.join(", ") || "none"}</TableCell>
                  <TableCell className="text-right">
                    <span className={cn(
                      "px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border",
                      host.coverageStatus === "protected" ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" : host.coverageStatus === "likely_protected" ? "bg-amber-500/10 text-amber-400 border-amber-500/20" : "bg-rose-500/10 text-rose-400 border-rose-500/20"
                    )}>
                      {host.coverageStatus.replace("_", " ")}
                    </span>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card className="bg-slate-900/50 border-slate-800">
        <CardHeader>
          <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
            <ArrowRightLeft className="w-4 h-4" /> Proxy Host Inventory
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader className="bg-slate-950">
              <TableRow className="border-slate-800">
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Hostname</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Forward Target</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Exposure</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">SSL</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Auth</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500 text-right">Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(host => {
                const cert = certById.get(host.certificateId);
                const access = accessListChecksEnabled ? accessById.get(host.accessListId) : undefined;
                const auth = authByHostId.get(host.id);
                const authProtected = auth?.coverageStatus === "protected" || auth?.coverageStatus === "likely_protected";
                const ssl = !cert ? "Missing" : cert.isExpired ? "Expired" : cert.isExpiringSoon ? "Expiring" : "Valid";
                const protectionHealthy = Boolean(host.accessListId || authProtected);
                return (
                  <TableRow key={String(host.id)} className="border-slate-800 hover:bg-slate-900/50 transition-colors">
                    <TableCell className="font-mono text-xs text-blue-400">{host.domainNames.join(", ") || "unknown"}</TableCell>
                    <TableCell className="font-bold text-slate-200">{host.forwardScheme}://{host.forwardHost}:{host.forwardPort}</TableCell>
                    <TableCell>
                      <span className={cn(
                        "px-1.5 py-0.5 rounded text-[9px] font-bold uppercase",
                        host.enabled ? "bg-rose-500/10 text-rose-500 border border-rose-500/20" : "bg-slate-950 border border-slate-800 text-slate-500"
                      )}>
                        {host.enabled ? "Public" : "Disabled"}
                      </span>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        <div className={cn("w-1.5 h-1.5 rounded-full", ssl === "Valid" ? "bg-emerald-500" : ssl === "Expired" || ssl === "Missing" ? "bg-rose-500" : "bg-amber-500")} />
                        <span className="text-[10px] text-slate-400">{ssl}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      {protectionHealthy ? (
                        <div className="flex items-center gap-1.5">
                          <Lock className="w-3 h-3 text-emerald-500" />
                          <span className="text-[10px] text-slate-400">{authProtected ? auth?.coverageStatus?.replace("_", " ") : !accessListChecksEnabled ? "verified protection" : access ? "NPM list" : "NPM list assigned"}</span>
                        </div>
                      ) : (
                        <AlertTriangle className="w-3 h-3 text-rose-500" />
                      )}
                    </TableCell>
                    <TableCell className="text-right"><StatusChip status={protectionHealthy && ssl === "Valid" && host.sslForced ? "healthy" : "warning"} className="scale-90 origin-right" /></TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card className="bg-slate-900/50 border-slate-800">
        <CardHeader>
          <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4" /> Security Warnings & Suggested Actions
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {allWarnings.map(({ source, warning }) => {
            const triage = buildExposureWarningTriage(warning, source);
            return (
              <div key={`${source}-${warning.type}-${warning.title}`} className={cn(
                "rounded-lg border p-3",
                triage.tone === "critical" ? "border-rose-500/20 bg-rose-500/5" :
                  triage.tone === "warning" ? "border-amber-500/20 bg-amber-500/5" :
                    "border-slate-800 bg-slate-950",
              )}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-bold text-slate-100">{warning.title}</p>
                  <span className={cn(
                    "rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase",
                    triage.tone === "critical" ? "border-rose-500/20 bg-rose-500/10 text-rose-300" :
                      triage.tone === "warning" ? "border-amber-500/20 bg-amber-500/10 text-amber-300" :
                        "border-slate-700 bg-slate-900 text-slate-300",
                  )}>{warning.severity}</span>
                </div>
                <p className="mt-2 text-xs leading-5 text-slate-300">{triage.description}</p>
                <p className="mt-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">{triage.actionLabel}</p>
                <p className="mt-1 line-clamp-2 font-mono text-[10px] text-slate-500">{triage.evidence}</p>
                <div className="mt-3 flex flex-wrap gap-2">
                  {triage.links.map(link => (
                    <Button key={`${warning.type}-${link.href}`} asChild size="sm" variant="outline" className="h-8 border-slate-700 bg-slate-950 text-slate-200">
                      <Link to={link.href}>{link.label}</Link>
                    </Button>
                  ))}
                </div>
            </div>
            );
          })}
          {!allWarnings.length && (
            <p className="text-xs text-slate-500">
              {snapshotUnavailable ? "Securitywarning-bronnen zijn niet beschikbaar." : "Geen security warnings gevonden."}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

const MetricPill = ({ label, value, tone = "default", onClick, active = false }: { label: string; value: string | number; tone?: "default" | "healthy" | "warning" | "critical"; onClick?: () => void; active?: boolean }) => {
  const className = cn(
    "rounded border px-3 py-2 text-left",
    tone === "healthy" ? "border-emerald-500/20 bg-emerald-500/5" : tone === "warning" ? "border-amber-500/20 bg-amber-500/5" : tone === "critical" ? "border-rose-500/20 bg-rose-500/5" : "border-slate-800 bg-slate-950",
    onClick && "transition-colors hover:border-blue-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400",
    active && "ring-2 ring-blue-400",
  );
  const content = <><span className="block text-[10px] font-bold uppercase text-slate-500">{label}</span><span className="mt-1 block text-sm font-bold text-white">{value}</span></>;
  return onClick ? <button type="button" className={className} onClick={onClick} aria-pressed={active} aria-controls="canonical-exposure-table" aria-label={`Filter ${label}`}>{content}</button> : <div className={className}>{content}</div>;
};

export default Network;

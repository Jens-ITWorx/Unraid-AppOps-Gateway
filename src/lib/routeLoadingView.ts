export const routeLoadingKeys = [
  "apps",
  "containers",
  "connectors",
  "inventory",
  "operations_map",
  "overview",
  "media_pipeline",
  "network",
  "storage",
  "ai_security",
  "ai_remediation",
  "audit",
  "approvals",
  "jobs",
  "incidents",
  "playbooks",
  "policies",
  "stacks",
  "unraid",
  "secrets",
  "notifications",
  "voice",
  "safety",
  "app_detail",
  "ai_dashboard",
  "ai_recommendations",
  "ai_tools",
] as const;

export type RouteLoadingKey = typeof routeLoadingKeys[number];

export interface RouteLoadingState {
  title: string;
  message: string;
  facts: string[];
}

const states: Record<RouteLoadingKey, RouteLoadingState> = {
  apps: {
    title: "Applicaties laden",
    message: "De canonical live app-catalogus, setupstatus en inventory reviewcontext worden opgehaald.",
    facts: ["Live-only catalogus", "Discoveryreview blijft apart", "Geen sampledata"],
  },
  containers: {
    title: "Containers laden",
    message: "De read-only Portainer runtime wordt opgehaald; inventorymetadata wordt daarna veilig gemerged.",
    facts: ["Live runtimebron", "Metadata merge", "Geen historische rows"],
  },
  connectors: {
    title: "Connectors laden",
    message: "Connectorregistry en setupstatus worden opgehaald; binding- en candidate-details volgen gebatcht.",
    facts: ["Registry eerst", "Details gebatcht", "Secrets write-only"],
  },
  inventory: {
    title: "Inventory laden",
    message: "Live discoveryruns, reviewrecords, mappings, drift en runtimevergelijking worden opgehaald.",
    facts: ["Discovery ledger", "Runtimevergelijking", "Geen sample containers"],
  },
  operations_map: {
    title: "Operations Map laden",
    message: "De canonical dependencykaart wordt opgebouwd vanuit apps, connectors, policies en secret-referenties.",
    facts: ["Canonical graph", "Policycontext", "Geen discoveryhistoriek"],
  },
  overview: {
    title: "Dashboard laden",
    message: "Dashboard runtime, appstatus, safety, notificaties en performancegrafieken worden live opgehaald.",
    facts: ["Runtime snapshot", "Operator queue", "Geen setup-ruis bij groen"],
  },
  media_pipeline: {
    title: "Media Pipeline laden",
    message: "Sonarr, Radarr, Prowlarr, Deluge, Plex, Tautulli en Widefrog snapshots worden live opgehaald.",
    facts: ["Connector snapshots", "Read-only diagnose", "Geen media-mutaties"],
  },
  network: {
    title: "Exposure Center laden",
    message: "NPM exposure, certificaten, access lists en Authentik coverage worden samengevoegd tot een live snapshot.",
    facts: ["NPM + Authentik", "Fail-soft details", "Geen proxy-mutaties"],
  },
  storage: {
    title: "Storage laden",
    message: "Unraid array, shares en Portainer mount hints worden live opgehaald zonder storage-mutaties.",
    facts: ["Unraid live schema", "Mount hints", "Geen delete/prune"],
  },
  ai_security: {
    title: "AI Security laden",
    message: "Security findings worden samengesteld uit live safety-, exposure-, media- en inventorysignalen zonder secrets in context.",
    facts: ["Advisory only", "Secret-safe", "Geen autonome mutaties"],
  },
  ai_remediation: {
    title: "AI Remediation laden",
    message: "Remediation plannen worden opgebouwd uit huidige findings en policies; acties blijven approval-first en niet automatisch uitvoerend.",
    facts: ["Policy-first", "Dry-run veilig", "Geen automatische uitvoering"],
  },
  audit: {
    title: "Audit Log laden",
    message: "Audit events, policybeslissingen en job-handoffs worden live opgehaald zonder identifiers te verzinnen.",
    facts: ["Append-only context", "Handoff links", "Geen secretwaarden"],
  },
  approvals: {
    title: "Approvals laden",
    message: "Approval requests en policycontext worden live geladen voordat approve/reject controls zichtbaar worden.",
    facts: ["Menselijke validatie", "Status-aware acties", "Geen automatische uitvoering"],
  },
  jobs: {
    title: "Jobs laden",
    message: "Job runs, statusovergangen en auditverwijzingen worden live opgehaald voor operator follow-up.",
    facts: ["Run history", "Audit deep-links", "Geen rollback-mutaties"],
  },
  incidents: {
    title: "Incidenten laden",
    message: "Incidentstatus, filters en opvolgcontext worden live geladen voordat lege incidentlijsten worden getoond.",
    facts: ["Live incidenten", "Filtercontext", "Geen sampledata"],
  },
  playbooks: {
    title: "Playbooks laden",
    message: "Playbook catalogus en read-only guardrails worden opgehaald voor veilige operationele follow-up.",
    facts: ["Read-only catalogus", "Guardrails", "Geen directe uitvoering"],
  },
  policies: {
    title: "Policies laden",
    message: "Policyregels en simulatiecontext worden live geladen voordat beslissingsmatrices worden weergegeven.",
    facts: ["Policy matrix", "Simulatiecontext", "Geen bypass"],
  },
  stacks: {
    title: "Stacks laden",
    message: "Portainer stacks en veilige redeploy-approval context worden live opgehaald.",
    facts: ["Portainer stacks", "Approval-first", "Geen compose-mutatie"],
  },
  unraid: {
    title: "Unraid laden",
    message: "Unraid array, disks, shares en Dockerstatus worden fail-soft live opgehaald.",
    facts: ["Unraid array", "Fail-soft panels", "Geen host-mutaties"],
  },
  secrets: {
    title: "Secrets laden",
    message: "Write-only secret references en encrypted-at-rest status worden opgehaald zonder secretwaarden te tonen.",
    facts: ["Write-only refs", "Encrypted-at-rest status", "Geen secretwaarden"],
  },
  notifications: {
    title: "Notifications laden",
    message: "Notification events, rules en channels worden live geladen zonder Home Assistant secrets terug te sturen.",
    facts: ["Notification rules", "Write-only secrets", "Cooldown-aware"],
  },
  voice: {
    title: "Voice Bridge laden",
    message: "Home Assistant voice commands, YAML export, audit history en policy dry-runs worden veilig opgehaald.",
    facts: ["Home Assistant export", "Policy dry-run", "Geen tokenwaarden"],
  },
  safety: {
    title: "Safety Center laden",
    message: "Safety signals, findings, recommendations en scorebreakdown worden live samengesteld.",
    facts: ["Safety signals", "Rule-based", "Geen automatische mutaties"],
  },
  app_detail: {
    title: "App detail laden",
    message: "App, containers, connectorpanelen, policies en auditcontext worden live opgehaald.",
    facts: ["App + connector context", "Fail-soft details", "Secret-safe"],
  },
  ai_dashboard: {
    title: "AI Manager laden",
    message: "AI overview en aanbevelingssamenvatting worden read-only geladen zonder externe tooluitvoering.",
    facts: ["AI overview", "Advisory only", "Geen tool-executie"],
  },
  ai_recommendations: {
    title: "AI Recommendations laden",
    message: "Recommendations worden live geladen als advisory queue met policy-gated follow-up.",
    facts: ["Recommendations", "Advisory queue", "Geen directe mutatie"],
  },
  ai_tools: {
    title: "AI Tools laden",
    message: "AI tools en permissies worden geladen als governancecatalogus voor veilige toolgrenzen.",
    facts: ["AI tools", "Governance", "Blocked destructive tools"],
  },
};

export const buildRouteLoadingState = (key: RouteLoadingKey): RouteLoadingState => states[key];

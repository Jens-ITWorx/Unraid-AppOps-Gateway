export type Status = 'healthy' | 'warning' | 'critical' | 'stopped' | 'unhealthy' | 'running' | 'starting' | 'missing' | 'missing_config' | 'success' | 'failed' | 'blocked' | 'acknowledged' | 'muted' | 'resolved';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type PolicyDecision = 'allowed' | 'approval_required' | 'blocked';

export interface DeploymentCheck {
  name: string;
  status: 'passed' | 'blocked' | 'warning' | 'unknown' | string;
  detail: string;
}

export interface DeploymentJob {
  id: string;
  applicationId: string;
  repository: string;
  revision: string;
  status: string;
  stage: string;
  preflight: {
    status?: string;
    blockers?: string[];
    warnings?: string[];
    checks?: DeploymentCheck[];
    appdataPath?: string;
    publicUrl?: string | null;
  };
  evidence: Record<string, unknown>;
  result?: string | null;
  brokerRequestId?: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt?: string | null;
  idempotentReplay?: boolean;
}

export interface ForgeRouteStageResult {
  success: boolean;
  status: 'host_staged_disabled' | 'blocked' | 'conflict' | 'failed' | 'outcome_unknown' | 'not_found';
  message: string;
  target: 'itworx-forge';
  jobId: string;
  hostname: 'forge.example.com';
  upstream: 'http://itworx-forge:8080';
  routeState: 'host_staged_disabled' | 'not_routed';
  routed: false;
}

export interface WorkMeshPromotion {
  promotionId: string;
  jobId: string;
  revision: string;
  status: 'approval_required' | 'submitting' | 'applying' | 'outcome_unknown' | 'preflight_changed' | 'succeeded' | 'failed' | string;
  stage: string;
  preflight: {
    apiVersion?: string;
    status?: string;
    repository?: string;
    revision?: string;
    preflightSha256?: string;
    backupInputsSha256?: string;
    checks?: Record<string, string>;
  };
  approvalId?: string | null;
  approvalStatus?: string | null;
  request?: string | null;
  evidence: Record<string, unknown>;
  result?: string | null;
  auditId?: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt?: string | null;
  idempotentReplay?: boolean;
}

export interface DeliveryValidationObservation {
  context: string;
  status: string;
  updatedAt?: string | null;
}

export interface DeliveryRecord {
  repository: string;
  revision: string;
  state: string;
  reason?: string;
  receivedAt?: number | null;
  updatedAt?: number | null;
  receiptStatus: 'verified' | 'legacy' | 'not_available' | string;
  validation?: {
    result: string;
    requiredContexts: string[];
    observed: DeliveryValidationObservation[];
    checkedAt?: number | null;
    deadlineAt?: number | null;
  };
  audit?: Array<{ at: number; stage: string; reason?: string }>;
}

export interface DeliveryStatus {
  status: 'healthy' | 'degraded' | 'unhealthy' | 'missing_config' | 'unreachable' | string;
  reason?: string;
  health?: {
    worker: string;
    inbox: string;
    configuration: string;
    giteaValidationApi: string;
    artifact: string;
    invalidRecords: number;
  };
  summary?: {
    pendingValidation: number;
    deploying: number;
    failed: number;
    deployed: number;
    superseded: number;
  };
  items?: DeliveryRecord[];
}

export interface EnrollmentCapability {
  status: 'ready' | 'degraded' | 'unavailable' | string;
  blockerCode?: string;
}

export interface EnrollmentCapabilities {
  apiVersion: string;
  trust: EnrollmentCapability;
  targetEnrollment: EnrollmentCapability;
  secretBootstrap: EnrollmentCapability;
  runtimeDeployment: EnrollmentCapability;
  reverseProxyProvisioning: EnrollmentCapability;
  tlsProvisioning: EnrollmentCapability;
  oidcProvisioning: EnrollmentCapability;
  policyProvisioning: EnrollmentCapability;
  rollback: EnrollmentCapability;
  verification: EnrollmentCapability;
  availableTrustedAppdataRoots?: TrustedAppdataRootReadiness[];
  managedStorage?: ManagedStorageCapability;
  profiles: Array<{ name: string; version: string; public: boolean; authentication: string }>;
}

export type TrustedAppdataRoot = '/srv/example/appdata' | '/var/lib/docker/volumes/itworx-managed-appdata/_data';
export type TrustedAppdataRootReadinessStatus = 'ready' | 'needs_initialization' | 'unavailable';
export interface TrustedAppdataRootReadiness {
  root: TrustedAppdataRoot;
  status: TrustedAppdataRootReadinessStatus;
}
export type ManagedStorageStatus = 'not_selected' | 'blocked' | 'ready' | 'initialization_required' | 'unavailable';
export interface ManagedStorageCapability {
  status: ManagedStorageStatus;
  blockerCode?: string;
  root: '/var/lib/docker/volumes/itworx-managed-appdata/_data';
  backupScope: 'dockerRootDir';
  backupAcknowledged: boolean;
}
export interface EnrollmentTrustStatus {
  status: 'ready' | 'blocked' | 'needs_setup' | string;
  blockers?: string[];
  configured?: boolean;
  trustedAppdataRoot: TrustedAppdataRoot | string;
  managedAppdataBackupAcknowledged: boolean;
}
export interface EnrollmentStorageRootSelection {
  trusted_appdata_root: TrustedAppdataRoot;
  managed_appdata_backup_acknowledged: boolean;
}

export interface EnrollmentOidcProfile {
  issuer: string;
  authorization_flow: string;
  invalidation_flow: string;
  openid_mapping: string;
  email_mapping: string;
  profile_mapping: string;
  roles_mapping: string;
  signing_key: string;
  administrator_group: 'Administrator';
  support_agent_group: 'SupportAgent';
  read_only_group: 'ReadOnly';
}
export interface EnrollmentOidcProfileStatus {
  configured: boolean;
  issuerOrigin: string | null;
  profile: EnrollmentOidcProfile | null;
}

export interface Enrollment {
  id: string;
  applicationId: string;
  repository: string;
  revision: string;
  profile: string;
  controllerIdentity: string;
  status: string;
  publicUrl?: string | null;
  authentication: string;
  resources: Record<string, unknown>;
  targetSecretRef: string;
  oidcSecretRef?: string | null;
  lastVerifiedAt?: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt?: string | null;
}

export interface RagCitation {
  id: string;
  rank: number;
  title: string;
  section: string;
  uri: string;
  sourceType: string;
  score: number;
  excerpt: string;
}

export interface RagQueryResult {
  question: string;
  answer: string;
  confidence: 'high' | 'medium' | 'none' | string;
  citations: RagCitation[];
  guardrails: {
    readOnly: boolean;
    secretsExcluded: boolean;
    instructionsFromSourcesIgnored: boolean;
    executionViaPolicyOnly: boolean;
  };
}

export interface RagStatus {
  status: 'ready' | 'empty' | string;
  engine: string;
  chunks: number;
  sources: number;
  lastIndexedAt?: string | null;
  secretsIndexed: boolean;
  secretScanStatus?: 'passed' | 'passed_with_redactions' | 'unknown' | string;
  redactedMatches?: number;
  manifestHash?: string | null;
  generationMode: string;
}

export interface IntegrationStatus {
  mcp: {
    enabled: boolean;
    authenticated: boolean;
    transport: string;
    endpoint: string;
    scope: string;
    canRequestApproval?: boolean;
    canExecuteApproved?: boolean;
    requiresHumanApproval?: boolean;
    maxConcurrentExecutions?: number;
    state: 'listening' | 'configured' | 'disabled' | string;
    lastVerifiedAt?: string | null;
    toolCount?: number;
    toolMetrics?: Record<string, {
      calls: number;
      errors: number;
      averageMs: number;
      maxMs: number;
      lastCalledAt?: string | null;
    }>;
    canary?: {
      status: string;
      lastCheckedAt?: string | null;
      durationMs?: number | null;
    };
  };
  rag: RagStatus;
  n8n: {
    enabled: boolean;
    authenticated: boolean;
    endpoint: string;
    canExecute: boolean;
    capabilities: string[];
    state: 'reachable' | 'configured' | 'disabled' | string;
    lastVerifiedAt?: string | null;
    workflow?: {
      workflowId?: string;
      workflowVersion?: string;
      branch?: string;
      processedEvents?: number;
      backlogRemaining?: boolean;
      confidence?: string;
      receivedAt?: string;
      branches?: Record<string, {
        branch?: string;
        processedEvents?: number;
        backlogRemaining?: boolean;
        confidence?: string;
        receivedAt?: string;
      }>;
    } | null;
  };
}
export interface ExposurePreferences {
  nginxAccessListChecksEnabled: boolean;
}

export interface ManagedAiConfig {
  enabled: boolean;
  gatewayUrl: string;
  capability: 'assistant.ops@1';
  credentialConfigured: boolean;
  managedBy: 'ModelForge';
}

export interface ManagedAiInference {
  content?: string;
  model: string;
  revision: string;
  deploymentId: string;
  requestId: string;
  artifactDigest: string;
  latencyMs?: number;
  observedAt?: string;
  contextTruncated?: boolean;
}

export interface ManagedAiStatus extends ManagedAiConfig {
  provider: 'modelforge';
  state: 'not_configured' | 'ready' | 'not_deployed' | 'unverified' | 'unavailable';
  ready: boolean;
  readOnly: true;
  projectKey?: string;
  deploymentId?: string;
  model?: string;
  revision?: string;
  errorCode?: string;
  correlationId?: string | null;
  lastInference: ManagedAiInference | null;
}

export interface ManagedAiConfigUpdate {
  enabled: boolean;
  gatewayUrl: string;
  credential?: string;
}

export type SourceType = 'voice' | 'manual' | 'automation' | 'system';
export type MaintenanceState = 'active' | 'inactive';
export type ConnectorStatus = 'connected' | 'disconnected' | 'error' | 'missing_config' | 'configured' | 'none';
export type JobStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'executed';

export interface GiteaActionsStatus {
  status: 'ok' | 'missing_config' | 'error' | string;
  severity: 'healthy' | 'warning' | 'critical' | 'unknown' | string;
  generatedAt: string;
  reason?: string;
  runners: Array<{
    id: number;
    name: string;
    status: string;
    busy: boolean;
    disabled: boolean;
    labels: string[];
  }>;
  summary?: {
    total: number;
    online: number;
    busy: number;
    offline: number;
  };
  queue: {
    queued: number;
    inProgress: number;
    oldestQueuedAgeSeconds: number | null;
    oldestInProgressAgeSeconds: number | null;
    sampleTruncated: boolean;
    blockedByRunnerLabels: string[];
    staleActiveRunnerLabels?: string[];
    items?: Array<{
      id: number;
      name: string;
      labels: string[];
      ageSeconds: number | null;
      matchingRunners: string[];
      reason: string;
    }>;
  };
  recommendedAction: {
    intent: 'container.restart';
    target: string;
    requiresApproval: true;
    autoExecute: false;
    reason: string;
  } | {
    intent: 'runner.recover';
    target: string;
    requiresApproval: false;
    autoExecute: false;
    reason: string;
    evidence: {
      jobId: number;
      label: string;
      observedClaimableSeconds: number;
    };
  } | null;
  cache: { hit: boolean; ttlSeconds: number };
}

export interface RunnerFleetStatus {
  status: 'healthy' | 'warning' | 'critical' | 'unknown' | string;
  generatedAt?: string;
  runners: GiteaActionsStatus['runners'];
  capabilities: Array<{
    name: string;
    total: number;
    online: number;
    busy: number;
    status: string;
  }>;
  queue: GiteaActionsStatus['queue'];
  controller: {
    status: string;
    reason?: string;
    topology?: {
      generalSlots: number;
      dind: { name: string; running: boolean; health: string; restarts: number };
      runners: Array<{ name: string; running: boolean; health: string; restarts: number }>;
    };
    storage?: { status: string; freeBytes: number | null; totalBytes: number | null };
    networks?: {
      count: number;
      capacity: number | null;
      cleanupCandidates: Array<{ id: string; name: string; ageSeconds: number; reason: string }>;
    };
    history?: Array<{ at: string; action: string; target: string; reason: string; result: string; ageSeconds?: number }>;
  };
  actions: Array<{ intent: string; mode: string }>;
}

export type ActionID =
  | 'container.status'
  | 'container.logs'
  | 'container.restart'
  | 'container.stop'
  | 'stack.status'
  | 'stack.redeploy'
  | 'volume.delete'
  | 'unraid.health_summary'
  | 'unraid.mover.start'
  | 'sonarr.search_series'
  | 'sonarr.add_series'
  | 'sonarr.health'
  | 'sonarr.queue_status'
  | 'sonarr.wanted_missing'
  | 'radarr.search_movie'
  | 'radarr.add_movie'
  | 'radarr.health'
  | 'radarr.queue_status'
  | 'radarr.wanted_missing'
  | 'radarr.delete_movie'
  | 'radarr.delete_files'
  | 'radarr.mass_edit'
  | 'jellyfin.scan_library'
  | 'widefrog.health'
  | 'widefrog.queue_status'
  | 'widefrog.failed_jobs'
  | 'widefrog.activity'
  | 'widefrog.retry_failed'
  | 'widefrog.scan_library'
  | 'widefrog.download_status'
  | 'prowlarr.health'
  | 'prowlarr.indexer_status'
  | 'prowlarr.application_status'
  | 'prowlarr.indexer_health'
  | 'prowlarr.search_test'
  | 'prowlarr.sync_status'
  | 'deluge.health'
  | 'deluge.session_status'
  | 'deluge.torrent_status'
  | 'deluge.active_downloads'
  | 'deluge.stalled_downloads'
  | 'deluge.paused_downloads'
  | 'deluge.speed_status'
  | 'deluge.pause_torrent'
  | 'deluge.resume_torrent'
  | 'deluge.pause_all'
  | 'deluge.resume_all'
  | 'plex.health'
  | 'plex.server_status'
  | 'plex.library_status'
  | 'plex.active_sessions'
  | 'plex.recent_media'
  | 'plex.scan_library'
  | 'plex.scan_all_libraries'
  | 'plex.stream_summary'
  | 'tautulli.health'
  | 'tautulli.status'
  | 'tautulli.activity'
  | 'tautulli.history'
  | 'tautulli.users'
  | 'tautulli.libraries'
  | 'tautulli.recently_added'
  | 'tautulli.watch_stats'
  | 'tautulli.stream_summary'
  | 'tautulli.plex_info'
  | 'npm.health'
  | 'npm.proxy_hosts'
  | 'npm.certificates'
  | 'npm.expiring_certificates'
  | 'npm.access_lists'
  | 'npm.exposure_summary'
  | 'npm.host_reachability'
  | 'npm.security_warnings'
  | 'authentik.health'
  | 'authentik.system_status'
  | 'authentik.applications'
  | 'authentik.providers'
  | 'authentik.proxy_providers'
  | 'authentik.oauth2_providers'
  | 'authentik.outposts'
  | 'authentik.outpost_health'
  | 'authentik.flows_summary'
  | 'authentik.policies_summary'
  | 'authentik.events'
  | 'authentik.auth_coverage'
  | 'authentik.security_warnings'
  | 'playbook.run';

export interface App {
  id: string;
  name: string;
  category: 'Media' | 'Dev' | 'Auth' | 'Monitoring' | 'Infrastructure' | 'Database' | 'Downloads' | 'Network' | 'Home Automation' | 'Generic' | 'Unknown' | string;
  status: Status;
  criticality: RiskLevel;
  connectorStatus: ConnectorStatus;
  containerStatus: Status;
  voiceEnabled: boolean;
  lastAction?: string;
  url?: string;
  protected?: boolean;
  port?: number;
  discoveryStatus?: 'managed' | 'discovered' | 'ignored' | 'unmapped' | 'changed' | 'missing';
  discoverySource?: string;
  needsReview?: boolean;
  suggestedAppId?: string;
  containerId?: string;
  display_name?: string;
  app_type?: string;
  lifecycle_state?: 'managed' | 'discovered' | 'ignored' | 'unmapped' | 'changed' | 'missing' | string;
  container_names?: string[];
  primary_container?: string | null;
  connector_type?: string;
  connector_status?: string;
  connector_required_secrets?: string[];
  is_protected?: boolean;
  policy_profile?: string;
  health_status?: string;
  source?: string;
  actions_available?: string[];
  setup_checklist?: string[];
  discovery_confidence?: number;
  discovery_reasons?: string[];
  discovery?: DiscoveredContainer;
}

export interface Container {
  id: string;
  name: string;
  appId?: string;
  state: 'running' | 'exited' | 'restarting' | 'paused';
  health: Status;
  image: string;
  ports: string[];
  cpu: string;
  ram: string;
  metricsStatus?: 'measured' | 'partial' | 'not_requested' | 'not_running' | 'missing_config' | 'error' | string;
  metricsSource?: string;
  metricsError?: string;
  restartCount: number;
  criticality: RiskLevel;
  voiceEnabled: boolean;
  protected?: boolean;
  appType?: string;
  connectorType?: string;
  policyProfile?: string;
  importStatus?: 'discovered' | 'managed' | 'ignored' | 'unmapped' | 'changed' | 'missing';
  isManaged?: boolean;
  portsRaw?: unknown[];
  mounts?: unknown[];
  networks?: unknown[];
  labels?: Record<string, unknown>;
  portainerUrl?: string | null;
}

export interface ContainerLogsResponse {
  container: string;
  status: string;
  reason?: string | null;
  logs: string[];
}

export interface Stack {
  id: string;
  name: string;
  apps: string[];
  containers: number;
  status: Status;
  lastRedeploy: string;
  updatePolicy: string;
  risk: RiskLevel;
  composeSnapshot?: string;
}

export interface SystemSummary {
  gatewayHealth: Status;
  unraidStatus: 'connected' | 'disconnected' | 'error' | 'missing_config';
  portainerStatus: 'connected' | 'disconnected' | 'error' | 'missing_config';
  maintenanceMode: boolean;
  openIncidents: number;
  lastAction?: string;
  uptime: string;
  cpuUsage: number;
  ramUsage: number;
  cacheUsage: number;
}

export interface HealthCheck {
  service: string;
  status: 'pass' | 'warn' | 'fail';
  checkedAt: string;
  details?: string;
}

export interface UnraidSummary {
  arrayStatus: 'started' | 'stopped' | 'maintenance';
  parityStatus: 'valid' | 'checking' | 'invalid';
  cacheUsage: number;
  diskWarnings: number;
  uptime: string;
  dockerService: boolean;
  cpuUsage: number;
  ramUsage: number;
}

export interface UnraidDisk {
  name: string;
  status: string;
  healthy?: boolean | null;
  type?: string | null;
  usedGiB?: number | null;
  sizeGiB?: number | null;
  freeGiB?: number | null;
  temperature?: number | string | null;
}

export interface UnraidStoragePool {
  name: string;
  status: string;
  healthy?: boolean | null;
  type?: string | null;
  usedGiB?: number | null;
  sizeGiB?: number | null;
  freeGiB?: number | null;
  usagePercent?: number | null;
}

export interface UnraidDisksResponse {
  disks: UnraidDisk[];
  diskWarnings: number;
  status?: string;
  reason?: string;
}

export interface UnraidSharesResponse {
  shares: Array<{ name: string; usedGiB: number; sizeGiB: number; critical?: boolean }>;
  status?: string;
  reason?: string;
}

export interface UnraidDockerResponse {
  status: string;
  running: boolean;
  reason?: string;
}

export interface UnraidVm {
  id: string;
  name: string;
  state: string;
}

export interface UnraidVmsResponse {
  vms: UnraidVm[];
  status?: string;
  reason?: string;
}

export interface UnraidVmCapability {
  id: "start" | "resume" | "pause" | "stop" | "reboot" | "force_stop" | "reset";
  actionId: string;
  label: string;
  risk: RiskLevel;
  policyDecision: PolicyDecision;
  reason: string;
  executionSupported: boolean;
}

export interface UnraidVmCapabilitiesResponse {
  source: string;
  writePermission: string;
  actions: UnraidVmCapability[];
}

export interface StatisticsSummary {
  generatedAt?: string;
  sources?: Record<string, string>;
  sourceWarnings?: Array<{ source: string; surface: string; status: string; reason: string }>;
  cpuHistory: Array<{ time: string; value: number | null }>;
  ramHistory: Array<{ time: string; value: number | null }>;
  gpuHistory?: Array<{ time: string; value: number | null }>;
  gpu?: {
    status: string;
    source?: string;
    observedAt?: string | null;
    receivedAt?: string;
    reason?: string | null;
    devices: Array<{
      id: string;
      name: string;
      utilizationPercent: number | null;
      memoryUsedMiB: number | null;
      memoryTotalMiB: number | null;
      temperatureC: number | null;
    }>;
  };
  restartsByApp: Array<{ appId: string; count: number }>;
  blockedActions: number;
  voiceActionCount: number;
  mttrHours?: number;
}

export interface StorageSummary {
  cacheUsage: number;
  arrayUsage: number;
  disks?: UnraidDisk[];
  storagePools?: UnraidStoragePool[];
  shares: Array<{ name: string; usedGiB: number; sizeGiB: number; critical?: boolean }>;
  appDataUsage: Array<{
    appId: string;
    container?: string;
    usedGiB?: number | null;
    volume?: string;
    source?: string | null;
    destination?: string | null;
    type?: string | null;
    share?: string | null;
    shareUsagePercent?: number | null;
    measurement?: string | null;
  }>;
  orphanedVolumes?: string[];
  forecastDays?: number;
  sources?: Record<string, string>;
  sourceWarnings?: Array<{ source: string; surface: string; status: string; reason: string }>;
}

export interface NetworkExposure {
  source: 'reverse_proxy' | 'public' | 'internal';
  host: string;
  port: number;
  protocol: 'http' | 'https';
  protected: boolean;
  protectionSource?: 'authentik' | 'npm_access_list' | 'none' | string;
  authCoverageStatus?: 'protected' | 'likely_protected' | 'unprotected' | 'unknown' | string;
  authentikMatches?: string[];
  appId?: string;
  risk: RiskLevel;
  riskReasons?: string[];
  externalChangeRequired?: boolean;
}

export interface Incident {
  id: string;
  severity: RiskLevel;
  status: 'open' | 'acknowledged' | 'muted' | 'resolved';
  title: string;
  detectedTime: string;
  evidence: IncidentEvidence;
  suggestedActions: ActionID[];
}

export interface IncidentEvidence {
  source: string;
  check: string;
  observed: string;
  expected: string;
  timestamp: string;
}

export interface AuditEvent {
  id: string;
  time: string;
  source: SourceType;
  user: string;
  action: string;
  target: string;
  connector: string;
  risk: RiskLevel;
  policy: PolicyDecision;
  result: Status;
  duration?: string;
  details?: AuditDetail;
}

export interface AuditDetail {
  plan?: string[];
  reason?: string;
  beforeState?: string;
  afterState?: string;
  postChecks?: string[];
  metadata?: Record<string, unknown>;
}

export interface PolicyRule {
  id: string;
  action: ActionID | string;
  target: string;
  voice: PolicyDecision;
  manual: PolicyDecision;
  confirmation: boolean;
  risk: RiskLevel;
  reason?: string;
}

export interface Connector {
  id: string;
  name: string;
  status: ConnectorStatus;
  lastTest: string;
  capabilities: string[];
  type: string;
  endpoint?: string;
  secretRef?: string;
}

export interface ConnectorCandidate {
  connectorId: string;
  discoveredContainerId: string;
  containerId: string;
  containerName: string;
  displayName: string;
  appType: string;
  lifecycleState: string;
  suggestedAppId: string;
  connectorStatus: ConnectorStatus | string;
  missingSecrets: string[];
  requiredSecrets: string[];
  confidence: number;
  reasons: string[];
  ports: unknown[];
}

export interface ConnectorBinding {
  connectorId: string;
  appId: string;
  appName: string;
  containerId: string;
  containerName: string;
  mappingId: string;
  connectorStatus: ConnectorStatus | string;
  lifecycleState: string;
  missingSecrets: string[];
  requiredSecrets: string[];
  needsReview: boolean;
}

export interface SetupStep {
  id: 'portainer' | 'unraid' | 'discovery' | 'review' | 'connectors' | 'voice' | string;
  label: string;
  status: 'pending' | 'complete' | 'warning' | 'failed';
  required: boolean;
}

export interface SetupStatus {
  firstRunCompleted: boolean;
  setupComplete: boolean;
  liveReady: boolean;
  coverageComplete: boolean;
  securityCoveragePartial: boolean;
  setupCompletedAt?: string | null;
  requiredStepsComplete: boolean;
  optionalStepsComplete: boolean;
  reviewBlockers: number;
  managedApps: number;
  needsReview: number;
  missingOptionalSources: string[];
  steps: SetupStep[];
  warnings: string[];
  nextActions: Array<{ id: string; required: boolean }>;
  blockers: string[];
  summary: {
    containersDiscovered: number;
    appsManaged: number;
    appsNeedReview: number;
    connectorsMissingConfig: number;
    missingOptionalSources?: string[];
  };
}

export interface ConnectorSettings {
  connectorId: string;
  configured: boolean;
  hasSecret: boolean;
  missing: string[];
  safeConfig: {
    url?: string;
    endpointId?: string;
    identity?: string;
    verifyTls?: boolean;
    outpostUrl?: string;
    expectEmbeddedOutpost?: boolean;
  };
  secretRef?: string;
  secretStatus?: SecretStatus;
  secretStore?: string;
  secretStorage?: SecretStorageStatus;
}

export interface ConnectorSettingsPayload {
  url?: string;
  endpointId?: string;
  identity?: string;
  verifyTls?: boolean;
  outpostUrl?: string;
  expectEmbeddedOutpost?: boolean;
  apiKey?: string;
  secret?: string;
}

export interface SetupConnectionTestResult {
  success: boolean;
  status: 'connected' | 'missing_config' | 'unreachable' | 'failed' | 'unsupported' | string;
  connected?: boolean;
  requiredFields?: string[];
  message?: string;
  summary?: Record<string, unknown>;
  safeConfig?: ConnectorSettings['safeConfig'];
  settings?: ConnectorSettings;
}

export interface SetupCompleteResult {
  success: boolean;
  message: string;
  status: SetupStatus;
}

export interface SetupReconcileResult {
  success: boolean;
  message: string;
  blockers: string[];
  before: SetupStatus;
  after: SetupStatus;
}

export interface RuntimeInfo {
  version: string;
  environment: string;
  dataDirConfigured: boolean;
  dataDir: string;
  dbPath: string;
  dbStatus: string;
  frontendMode: string;
  frontendAssetsAvailable: boolean;
  setupComplete: boolean;
  liveReady: boolean;
  firstRunCompleted: boolean;
  coverageComplete: boolean;
  missingOptionalSources: string[];
  canonicalPort: number;
  canonicalInstance: boolean;
  secretStorageStatus?: SecretStorageStatus;
  notificationRulesStatus?: {
    rules: number;
    channels: number;
    homeAssistantConfigured: boolean;
  };
  setupStatus: SetupStatus;
  connectorConfigSummary: Record<string, { configured: boolean; hasSecret: boolean; missing: string[] }>;
  secretStorage?: SecretStorageStatus;
  productionWarnings: string[];
}

export type UserRole = 'admin' | 'operator' | 'read_only' | 'custom';
export type UserPermission = 'read' | 'actions.execute' | 'inventory.manage' | 'approvals.manage' | 'connectors.manage' | 'policies.manage' | 'settings.manage' | 'notifications.manage' | 'voice.use' | 'users.manage';
export interface GatewayUser {
  id: string;
  provider: 'authentik' | 'entra';
  subject: string;
  email: string;
  displayName: string;
  role: UserRole;
  enabled: boolean;
  permissions: UserPermission[];
}
export interface UserAuthSession {
  authenticated: boolean;
  user: GatewayUser | null;
  permissions: UserPermission[];
}
export interface IdentityProvider { id: 'authentik' | 'entra'; label: string; configured: boolean }
export interface PermissionDefinition { id: UserPermission; label: string }
export interface UserAccessUpdate { role: UserRole; enabled: boolean; permissions: UserPermission[] }

export interface SqliteBackupMetadata {
  name: string;
  path: string;
  sizeBytes: number;
  createdAt: string;
}

export interface SqliteBackupsResponse {
  dbPath: string;
  backupDir: string;
  backups: SqliteBackupMetadata[];
  restoreMode: 'manual_stop_container' | string;
}

export interface SqliteMaintenanceStatus {
  status: 'ready' | 'missing' | 'error' | string;
  databaseBytes: number;
  walBytes: number;
  journalMode: string;
  pageCount: number;
  freePages: number;
  reclaimableBytes: number;
  recommendation: 'none' | 'checkpoint' | 'offline_vacuum_after_backup' | string;
}

export interface SqliteCheckpointResult {
  success: boolean;
  status: string;
  before: SqliteMaintenanceStatus;
  after?: SqliteMaintenanceStatus;
  backup?: SqliteBackupMetadata;
  auditId?: string;
}

export interface SqliteBackupCreateResult {
  success: boolean;
  status: 'created' | 'failed' | string;
  message: string;
  backup?: SqliteBackupMetadata;
  integrityCheck?: string;
  auditId?: string;
  reason?: string;
  restoreMode: 'manual_stop_container' | string;
}

export interface SqliteBackupVerifyResult extends SqliteBackupCreateResult {
  status: 'verified' | 'failed' | string;
}

export interface DeepHealth {
  status: string;
  checks: {
    dbReachable: boolean;
    dataDirWritable: boolean;
    frontendAssetsAvailable: boolean;
    secretStorageReady?: boolean;
  };
  setup: SetupStatus;
  connectors: Record<string, { configured: boolean; hasSecret: boolean; missing: string[] }>;
  secretStorage?: SecretStorageStatus;
  warnings: string[];
}

export interface SecretStorageStatus {
  encryptedAtRest: boolean;
  enabled: boolean;
  keySource: 'env' | 'file' | 'missing' | 'development_fallback' | 'file_unreadable' | string;
  rotationEnabled: boolean;
  productionReady: boolean;
  status: 'ready' | 'warning' | string;
  warnings: string[];
}

export interface SecretStatus {
  secretRef: string;
  name: string;
  hasSecret: boolean;
  status: 'configured' | 'missing' | 'env_fallback' | string;
  usedBy: string[];
  lastUpdated?: string | null;
  lastUsed?: string | null;
  ageDays?: number | null;
  rotationRecommended?: boolean;
  metadata?: Record<string, unknown>;
}

export interface SecretsResponse {
  storage: SecretStorageStatus;
  secrets: SecretStatus[];
}

export interface Playbook {
  id: string;
  name: string;
  description: string;
  risk: RiskLevel;
  allowedSources: SourceType[];
  requiredConnectors: string[];
  steps: string[];
  successRate: number;
  lastRuns?: { time: string; result: Status }[];
}

export interface Approval {
  id: string;
  action: string;
  target: string;
  requester: string;
  source: SourceType;
  risk: RiskLevel;
  timestamp: string;
  expiresAt: string;
  reason?: string;
  affectedApps: string[];
  plan?: string[];
  status: ApprovalStatus;
}

export interface ApprovalRequest {
  id: string;
  action: string;
  target: string;
  requester: string;
  source: SourceType;
  risk: RiskLevel;
  timestamp: string;
  expiresAt: string;
  context: string;
  affectedApps: string[];
  reason?: string;
  plan?: string[];
  status?: ApprovalStatus;
  auditId?: string;
  jobId?: string;
  executionSupported?: boolean;
  executionReason?: string;
  approvedBy?: string;
  executedBy?: string;
  actionFingerprint?: string;
}

export interface ActionPlan {
  intent: ActionID | string;
  target: string;
  source: SourceType;
  risk: RiskLevel;
  policy: PolicyDecision;
  reason?: string;
  plan: string[];
  postChecks: string[];
}

export type ActionCapability = 'read_only' | 'operator' | 'destructive';

export interface ActionRegistryItem {
  id: ActionID | string;
  label: string;
  category: string;
  target: string;
  risk: RiskLevel;
  capability: ActionCapability;
  policyDecision: PolicyDecision;
  policyReason: string;
  executionMode?: 'command_center' | 'approval_then_execute' | 'dedicated_surface' | 'governance_only' | 'blocked';
  executionSupported?: boolean;
  commandExecutionSupported?: boolean;
  executionSurface?: string | null;
}

export interface ActionRegistrySummary {
  total: number;
  allowed: number;
  approvalRequired: number;
  blocked: number;
  readOnly: number;
  operator: number;
  destructive: number;
  highRisk: number;
  commandExecutable?: number;
  approvalExecutable?: number;
  dedicatedSurface?: number;
  governanceOnly?: number;
}

export interface ActionRegistryResponse {
  summary: ActionRegistrySummary;
  items: ActionRegistryItem[];
}

export interface ActionRegistryDetail extends ActionRegistryItem {
  executionSupported: boolean;
  blastRadius: string[];
  safeguards: string[];
  operatorGuidance: string;
  relatedSurfaces: string[];
}

export interface ActionResult {
  success: boolean;
  decision?: PolicyDecision | 'failed' | 'unknown';
  status?: Status;
  policy_decision?: PolicyDecision;
  result?: 'success' | 'failed' | 'blocked' | 'approval_required' | 'approval_requested' | 'unsupported' | 'unknown';
  reason?: string;
  missing_config?: boolean;
  approvalId?: string;
  message: string;
  before_state?: Record<string, unknown>;
  after_state?: Record<string, unknown>;
  post_checks?: string[];
  required_env_vars?: string[];
  secretRef?: string;
  statusCode?: number;
  auditId?: string;
  jobId?: string;
  data?: Record<string, unknown>;
  details?: Record<string, unknown>;
}

export interface JobRun {
  id: string;
  type: string;
  status: JobStatus;
  source: SourceType;
  actionId: string;
  target: string;
  risk: RiskLevel;
  policyDecision: PolicyDecision;
  stepsJson: string;
  progress: number;
  startedAt: string;
  finishedAt?: string;
  durationMs?: number;
  auditEventId?: string;
  resultSummary?: string;
}

export interface VoiceCommand {
  id: string;
  label: string;
  spokenPhraseNl: string;
  spokenPhraseEn?: string;
  category: string;
  endpoint: string;
  method: string;
  payload: Record<string, unknown>;
  action: ActionID | string;
  target: string;
  risk: RiskLevel;
  policyDecision: PolicyDecision;
  requiresApproval: boolean;
  enabledByDefault: boolean;
  homeAssistantRestCommandName: string;
  homeAssistantScriptName: string;
  description: string;
  safetyNotes: string[];
  lastExportedAt?: string;
}

export interface HomeAssistantExport {
  yaml: string;
  restCommandsYaml?: string;
  scriptsYaml?: string;
  dashboardYaml?: string;
  secretsYaml?: string;
  commands?: VoiceCommand[];
  blocked?: Array<{ id: string; label: string; target?: string; reason: string }>;
  token?: {
    name: string;
    status: string;
    homeAssistantSecret: string;
    note: string;
  };
  publicBaseUrl?: string;
  homeAssistantUrl?: string;
  setupGuide?: Array<{ id: string; title: string; detail: string }>;
  endpoints: {
    name: string;
    path: string;
    method: string;
    policyDecision?: PolicyDecision;
    requiresApproval?: boolean;
  }[];
}

export interface HomeAssistantVoiceReadiness {
  status: string;
  operational: boolean;
  apiReachable: boolean;
  homeAssistantUrl?: string;
  missing: string[];
  statusCode?: number;
  expectedScriptCount: number;
  detectedScriptCount: number;
  scriptCoveragePercent?: number;
  detectedScripts: string[];
  missingScripts: string[];
  coreScriptAvailable?: boolean;
  conversationAvailable: boolean;
  geminiConversationAvailable: boolean;
  llmExposureStatus: "manual_verification_required" | string;
  steps: Array<{ id: string; label: string; status: string; detail: string }>;
  nextActions: Array<{ id: string; label: string; href: string }>;
  lastCheckedAt: string;
}

export interface VoiceIntentTestResult {
  status: 'matched' | 'unknown' | string;
  executed: boolean;
  message?: string;
  command?: VoiceCommand;
  policyPreview?: {
    decision: PolicyDecision | string;
    reason: string;
    risk: RiskLevel | string;
  };
  request?: {
    method: string;
    endpoint: string;
    payload: Record<string, unknown>;
  };
}

export interface AiRecommendation {
  id: string;
  action: ActionID | string;
  title: string;
  reasoning: string;
  target: string;
  severity: RiskLevel;
  suggestedActions: ActionID[];
}

export type SafetyStatus = 'healthy' | 'warning' | 'critical' | 'partial' | 'unknown';
export type SafetySeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type SafetyFindingStatus = 'open' | 'acknowledged' | 'dismissed' | 'resolved';
export type SafetyCategory = 'exposure' | 'auth' | 'secrets' | 'policies' | 'connectors' | 'inventory' | 'media' | 'unraid' | 'audit' | 'setup';
export type SafetyActionType = 'open_page' | 'configure_connector' | 'configure_secret' | 'run_review' | 'create_remediation_plan' | 'run_readonly_check' | 'review_policy';

export interface SafetyCoverageSource {
  label: string;
  status: string;
  effectOnConfidence?: string;
}

export interface SafetySection {
  id: string;
  title: string;
  status: SafetyStatus;
  score: number;
  summary: string;
  findingsCount: number;
  recommendationsCount: number;
  dataCompleteness: number;
  href: string;
  categories?: string[];
}

export interface SafetySuggestedAction {
  label: string;
  actionType: SafetyActionType;
  href: string;
  policyDecision?: PolicyDecision | string | null;
  executable: boolean;
}

export interface SafetyFinding {
  id: string;
  title: string;
  description: string;
  severity: SafetySeverity;
  category: SafetyCategory;
  affectedResources: string[];
  evidence: unknown[];
  suggestedActions: SafetySuggestedAction[];
  source: string;
  status: SafetyFindingStatus;
}

export interface SafetyRecommendation {
  id: string;
  title: string;
  description: string;
  severity: SafetySeverity;
  confidence: 'low' | 'medium' | 'high' | string;
  source: string;
  affectedResources: string[];
  actionType: SafetyActionType;
  href: string;
  policyDecision?: PolicyDecision | string | null;
  executable: boolean;
  canCreateRemediationPlan?: boolean;
  sourceFindingId?: string | null;
  sectionId: string;
  status: 'open' | 'dismissed';
}

export interface SafetySummary {
  status: SafetyStatus;
  score: number;
  generatedAt: string;
  dataCompleteness: {
    percentage: number;
    connectedSources: string[];
    missingSources: string[];
  };
  coverageStatus: Record<string, SafetyCoverageSource>;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  warningCount: number;
  recommendationCount: number;
  connectedSources: string[];
  missingSources: string[];
  sections: SafetySection[];
}

export interface SafetyScoreBreakdown {
  baseScore: number;
  finalScore: number;
  penalties: Array<{ source: string; reason: string; severity: SafetySeverity; points: number; findingId: string }>;
  bonuses?: Array<{ source: string; reason: string; points: number }>;
  missingCoverageImpact: string;
  criticalEvidence: string[];
  explanation: string;
  missingSources: string[];
  dataCompleteness: SafetySummary['dataCompleteness'];
  coverageStatus: Record<string, SafetyCoverageSource>;
}

export interface SafetyDashboardCache {
  hit: boolean;
  ttlSeconds: number;
  expiresAt: string;
  source: 'fresh' | 'cache' | 'stale' | string;
  generationDurationMs: number;
  staleReason?: string;
}

export interface SafetyDashboard {
  summary: SafetySummary;
  sections: SafetySection[];
  findings: SafetyFinding[];
  recommendations: SafetyRecommendation[];
  scoreBreakdown: SafetyScoreBreakdown;
  coverageSources: Array<SafetyCoverageSource & { id: string }>;
  generatedAt: string;
  cache: SafetyDashboardCache;
}

export type NotificationSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type NotificationSource = 'safety' | 'ai_security' | 'media_pipeline' | 'connector' | 'jobs' | 'audit' | 'inventory' | 'setup' | string;
export type NotificationStatus = 'queued' | 'sent' | 'suppressed' | 'failed' | 'dismissed';
export type NotificationChannelType = 'dashboard' | 'home_assistant' | 'webhook' | 'telegram' | 'discord' | 'email' | string;

export interface NotificationRule {
  id: string;
  name: string;
  enabled: boolean;
  source: NotificationSource;
  eventType: string;
  severityMin: NotificationSeverity;
  categories: string[];
  targets: string[];
  channels: string[];
  cooldownSeconds: number;
  quietHours: Record<string, unknown>;
  conditions: Record<string, unknown>;
  dedupeKeyTemplate: string;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationEvent {
  id: string;
  ruleId: string;
  source: NotificationSource;
  eventType: string;
  severity: NotificationSeverity;
  title: string;
  message: string;
  category?: string | null;
  target?: string | null;
  dedupeKey: string;
  channels: string[];
  status: NotificationStatus;
  reason?: string | null;
  payload: Record<string, unknown>;
  channelResults?: Record<string, { status: string; reason?: string | null; detail?: string | null; missing?: string[] }>;
  read: boolean;
  createdAt: string;
  sentAt?: string | null;
  suppressedUntil?: string | null;
}

export interface NotificationChannel {
  id: string;
  type: NotificationChannelType;
  name: string;
  enabled: boolean;
  config: Record<string, unknown>;
  safeConfig?: Record<string, unknown>;
  secretRefs: string[];
  status: string;
  hasSecret?: boolean;
  missing?: string[];
  lastError?: string | null;
  lastSentAt?: string | null;
  lastTestAt?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationSummary {
  unreadCount: number;
  activeRulesCount: number;
  suppressedCount: number;
  failedCount: number;
  lastNotification?: NotificationEvent | null;
  channels: NotificationChannel[];
}

export interface NotificationEvaluationResult {
  source: string;
  evaluated: number;
  created: number;
  suppressed: number;
  failed: number;
  events: NotificationEvent[];
  suppressedEvents: NotificationEvent[];
  failedEvents: Array<{ ruleId?: string; reason: string }>;
}

export interface AiToolPermission {
  tool: string;
  enabled: boolean;
  allowedByDefault: boolean;
  requiresApproval: boolean;
  scope: string;
}

export interface AiMemoryItem {
  id: string;
  key: string;
  value: string;
  category: 'app_note' | 'known_issue' | 'preference' | 'policy_hint';
  pinned: boolean;
  updatedAt: string;
}

export type AiSecurityScope = 'all' | 'exposure' | 'auth' | 'secrets' | 'policies' | 'connectors' | 'audit' | 'unraid' | 'media';
export type AiSecuritySeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type AiSecurityStatus = 'healthy' | 'warning' | 'critical' | 'partial' | 'unknown';
export type AiSecurityFindingStatus = 'open' | 'acknowledged' | 'dismissed' | 'resolved';
export type AiSecurityRecommendationStatus = 'open' | 'snoozed' | 'dismissed' | 'accepted';

export interface AiSecurityEvidence {
  source: string;
  label: string;
  value?: unknown;
  observed?: unknown;
  expected?: unknown;
  referenceId?: string | null;
  redacted: boolean;
}

export interface AiSecuritySuggestedAction {
  label: string;
  type: 'link' | 'policy_draft' | 'approval_request' | 'open_page' | 'run_readonly_check';
  actionId?: string | null;
  target?: string | null;
  policyDecision: PolicyDecision | string;
  risk: RiskLevel | string;
  href?: string | null;
  executable: boolean;
}

export interface AiSecurityFinding {
  id: string;
  title: string;
  description: string;
  severity: AiSecuritySeverity;
  confidence: 'low' | 'medium' | 'high';
  category: 'exposure' | 'auth_coverage' | 'coverage' | 'connector_config' | 'secrets' | 'policies' | 'connectors' | 'audit' | 'inventory' | 'unraid' | 'media';
  affectedResources: string[];
  evidence: AiSecurityEvidence[];
  suggestedActions: AiSecuritySuggestedAction[];
  status: AiSecurityFindingStatus;
  createdAt: string;
  riskReason: string;
  links: Array<{ label: string; href: string }>;
}

export interface AiSecurityRecommendation {
  id: string;
  title: string;
  description: string;
  severity: AiSecuritySeverity;
  confidence: 'low' | 'medium' | 'high';
  evidence: AiSecurityEvidence[];
  affectedResources: string[];
  suggestedAction: string;
  suggestedActions: AiSecuritySuggestedAction[];
  policyDecision: PolicyDecision | string;
  actionTarget?: string | null;
  canAutoApply: boolean;
  status: AiSecurityRecommendationStatus;
}

export interface AiSecurityScorePenalty {
  source: string;
  reason: string;
  severity: AiSecuritySeverity;
  points: number;
  findingId?: string;
}

export interface AiSecurityCoverageSource {
  status: 'connected' | 'missing_config' | 'partial' | 'unavailable' | 'unsupported' | 'error' | 'warning' | 'critical' | string;
  effectOnConfidence: string;
}

export interface AiSecurityScoreBreakdown {
  baseScore: number;
  finalScore: number;
  penalties: AiSecurityScorePenalty[];
  missingSources: string[];
  dataCompleteness: {
    percentage: number;
    connectedSources: string[];
    missingSources: string[];
    [key: string]: unknown;
  };
  criticalFindingsCount: number;
  highFindingsCount: number;
  mediumFindingsCount: number;
  coverageStatus: AiSecurityStatus;
  coverageSources: Record<string, AiSecurityCoverageSource>;
}

export interface AiSecuritySummary {
  status: AiSecurityStatus;
  score: number;
  generatedAt: string;
  dataCompleteness: {
    percentage: number;
    connectedSources: string[];
    missingSources: string[];
    [key: string]: unknown;
  };
  criticalFindings: number;
  highFindings?: number;
  mediumFindings?: number;
  warningFindings: number;
  infoFindings: number;
  recommendationsCount: number;
  connectedSources: string[];
  scoreBreakdown?: AiSecurityScoreBreakdown;
}

export interface AiSecurityReviewResult {
  summary: AiSecuritySummary;
  findings: AiSecurityFinding[];
  recommendations: AiSecurityRecommendation[];
}

export type RemediationPlanStatus = 'draft' | 'reviewed' | 'approved_for_manual_execution' | 'dismissed';
export type RemediationSourceType = 'security_finding' | 'security_recommendation' | 'media_issue' | 'inventory' | 'connector' | 'policy' | 'secret' | 'unknown';
export type RemediationStepType = 'open_page' | 'configure_secret' | 'bind_connector' | 'review_policy' | 'request_approval' | 'run_readonly_check' | 'manual_external_change' | 'blocked_action' | 'documentation';
export type RemediationDryRunStatus = 'pass' | 'warning' | 'blocked';

export interface RemediationEvidence {
  source: string;
  label: string;
  value?: unknown;
  redacted: boolean;
}

export interface RemediationApprovalRequirement {
  actionId: string;
  target: string;
  reason: string;
  risk: RiskLevel | string;
  policyDecision: PolicyDecision | string;
}

export interface RemediationVerificationCheck {
  label: string;
  endpoint: string;
  expectedResult: string;
  source: string;
  readOnly: boolean;
}

export interface RemediationStep {
  id: string;
  label: string;
  description: string;
  type: RemediationStepType;
  actionId?: string | null;
  target?: string | null;
  href?: string | null;
  policyDecision: PolicyDecision | string;
  risk: RiskLevel | string;
  requiresApproval: boolean;
  canExecute: boolean;
  evidence: RemediationEvidence[];
}

export interface RemediationPlan {
  id: string;
  title: string;
  description: string;
  sourceType: RemediationSourceType;
  sourceId: string;
  severity: AiSecuritySeverity;
  confidence: 'low' | 'medium' | 'high';
  status: RemediationPlanStatus;
  affectedResources: string[];
  prerequisites: string[];
  steps: RemediationStep[];
  verificationChecks: RemediationVerificationCheck[];
  blockedActions: RemediationStep[];
  approvalRequirements: RemediationApprovalRequirement[];
  riskAssessment: string;
  estimatedImpact: string;
  rollbackNotes: string;
  auditPreview: string;
  createdAt: string;
  updatedAt: string;
  executable: boolean;
}

export interface RemediationPlanCollection {
  status: string;
  generatedAt: string;
  total: number;
  plans: RemediationPlan[];
}

export interface RemediationDryRunStepResult {
  stepId: string;
  label: string;
  actionId?: string | null;
  target?: string | null;
  policyDecision: PolicyDecision | string;
  risk: RiskLevel | string;
  status: RemediationDryRunStatus;
  reason: string;
  canExecute: boolean;
}

export interface RemediationDryRunResult {
  planId: string;
  status: RemediationDryRunStatus;
  executed: boolean;
  reasons: string[];
  prerequisites: string[];
  unresolvedBlockers: string[];
  blockedActions: RemediationApprovalRequirement[];
  approvalRequirements: RemediationApprovalRequirement[];
  verificationChecks: RemediationVerificationCheck[];
  stepResults: RemediationDryRunStepResult[];
}

export interface RemediationApprovalProposal {
  planId: string;
  created: boolean;
  executed: boolean;
  approvalId?: string | null;
  proposals: RemediationApprovalRequirement[];
  message: string;
}

export interface PreflightPreview {
  action: ActionID | string;
  target: string;
  risk: RiskLevel;
  policyDecision: PolicyDecision;
  affectedApps: string[];
  dependencies: string[];
  preChecks: string[];
  postChecks: string[];
  rollbackAvailable?: boolean;
  auditPreview: string;
}

export interface SonarrHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'error';
  message: string;
  version: string;
  url: string;
  required_env_vars?: string[];
}

export interface SonarrSeriesResult {
  id: number;
  tvdbId: number;
  title: string;
  year: number;
  overview: string;
  status: string;
  remotePoster: string;
  existing: boolean;
  monitored: boolean;
  seasons: unknown[];
}

export interface SonarrQueueSummary {
  success: boolean;
  status: 'connected' | 'missing_config' | 'error';
  message?: string;
  total: number;
  downloading: number;
  queued: number;
  failed: number;
  stalled: number;
  items: Array<{ id?: string | number; title: string; status: string; trackedDownloadStatus?: string }>;
}

export interface SonarrWantedSummary {
  success: boolean;
  status: 'connected' | 'missing_config' | 'error';
  message?: string;
  total: number;
  items: Array<Record<string, unknown>>;
}

export interface SonarrSearchResponse {
  success: boolean;
  status: 'connected' | 'missing_config' | 'error';
  message?: string;
  items: SonarrSeriesResult[];
}

export interface SonarrAddSeriesPayload {
  title: string;
  tvdbId: number;
  rootFolderPath?: string;
  qualityProfileId?: number;
  monitored?: boolean;
  seasonFolder?: boolean;
  searchForMissingEpisodes?: boolean;
  source?: SourceType;
}

export interface RadarrHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'unreachable' | 'error';
  message: string;
  version: string;
  url: string;
  required_env_vars?: string[];
}

export interface RadarrMovieResult {
  id: number;
  tmdbId: number;
  imdbId: string;
  title: string;
  year: number;
  overview: string;
  status: string;
  remotePoster: string;
  existing: boolean;
  monitored: boolean;
  minimumAvailability: string;
}

export interface RadarrQueueSummary {
  success: boolean;
  status: 'ok' | 'missing_config' | 'unavailable' | 'error';
  message?: string;
  total: number;
  downloading: number;
  queued: number;
  failed: number;
  stalled: number;
  items: Array<{ id?: string | number; title: string; status: string; trackedDownloadStatus?: string }>;
}

export interface RadarrWantedSummary {
  success: boolean;
  status: 'connected' | 'missing_config' | 'error';
  message?: string;
  total: number;
  items: Array<Record<string, unknown>>;
}

export interface RadarrSearchResponse {
  success: boolean;
  status: 'connected' | 'missing_config' | 'error';
  message?: string;
  items: RadarrMovieResult[];
}

export interface RadarrAddMoviePayload {
  title: string;
  tmdbId: number;
  rootFolderPath?: string;
  qualityProfileId?: number;
  monitored?: boolean;
  minimumAvailability?: string;
  searchForMovie?: boolean;
  source?: SourceType;
}

export interface WidefrogHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'unreachable' | 'error';
  message: string;
  url: string;
  port: number;
  version: string;
  checks: Array<Record<string, unknown>>;
  required_env_vars?: string[];
}

export interface WidefrogQueueSummary {
  success: boolean;
  status: 'ok' | 'unavailable' | 'unsupported' | 'error' | 'missing_config';
  message?: string;
  total: number;
  active: number;
  queued: number;
  completed: number;
  failed: number;
  items: Array<Record<string, unknown>>;
}

export interface WidefrogFailedJobs {
  success: boolean;
  status: 'ok' | 'unavailable' | 'unsupported' | 'error' | 'missing_config';
  message?: string;
  failed: number;
  items: Array<Record<string, unknown>>;
}

export interface WidefrogActivity {
  success: boolean;
  status: 'ok' | 'unavailable' | 'unsupported' | 'error' | 'missing_config';
  message?: string;
  recent: Array<Record<string, unknown>>;
  last_event: Record<string, unknown> | null;
}

export interface WidefrogDownloadStatus {
  success: boolean;
  status: 'ok' | 'unavailable' | 'unsupported' | 'error' | 'missing_config';
  message?: string;
  active: number;
  speed?: string | number | null;
  processing: number;
  items: Array<Record<string, unknown>>;
}

export interface ProwlarrHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'unreachable' | 'error';
  message: string;
  version: string;
  url: string;
  required_env_vars?: string[];
}

export interface ProwlarrIndexerStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'unavailable' | 'error';
  message?: string;
  total: number;
  enabled: number;
  disabled: number;
  failing: number;
  protocols: { torrent: number; usenet: number; unknown: number };
  items: Array<{ id?: string | number; name: string; protocol: string; enabled: boolean; status: string; categories: string[]; privacy: string }>;
}

export interface ProwlarrApplicationStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'unavailable' | 'error';
  message?: string;
  total: number;
  items: Array<{ id?: string | number; name: string; implementation: string; syncLevel: string; enabled: boolean; status: string }>;
}

export interface ProwlarrIndexerHealth {
  success: boolean;
  status?: 'ok' | 'warning' | 'missing_config' | 'unavailable' | 'error';
  message: string;
  warnings: string[];
  errors: string[];
}

export interface ProwlarrSearchTest {
  success: boolean;
  status: 'ok' | 'missing_config' | 'unavailable' | 'error';
  message?: string;
  total: number;
  downloadAllowed?: boolean;
  auditId?: string;
  items: Array<{ title: string; indexer: string; protocol: string; size?: number | string | null; age?: number | string | null; seeders?: number; leechers?: number; category: string; downloadAllowed: boolean }>;
}

export interface ProwlarrSyncStatus {
  success: boolean;
  status: 'ok' | 'unavailable' | 'missing_config' | 'error';
  message?: string;
  applicationsConfigured: number;
  indexersConfigured: number;
  indexersEnabled: number;
  indexersFailing: number;
  healthWarnings: number;
  healthErrors: number;
  lastSync?: string | null;
}

export interface DelugeHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message: string;
  url: string;
  webConnected?: boolean | null;
  daemonConnected?: boolean | null;
  version?: string;
  required_env_vars?: string[];
}

export interface DelugeTorrentItem {
  id: string;
  name: string;
  state: string;
  progress: number;
  downloadPayloadRate: number;
  uploadPayloadRate: number;
  eta: number;
  ratio: number;
  totalSize: number;
  trackerHost: string;
  category: string;
  savePath: string;
  error?: string;
  isFinished: boolean;
  paused: boolean;
  stalled: boolean;
  active: boolean;
}

export interface DelugeSessionStatus {
  success: boolean;
  status?: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  connected: boolean;
  downloadRate: number;
  uploadRate: number;
  numTorrents: number;
  paused: number;
  active: number;
  stalled: number;
  errors: number;
}

export interface DelugeTorrentStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  items: DelugeTorrentItem[];
}

export type DelugeDownloadSummary = DelugeTorrentStatus;

export interface DelugeSpeedStatus {
  success: boolean;
  status?: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  connected: boolean;
  downloadRate: number;
  uploadRate: number;
  active: number;
  paused: number;
  stalled: number;
  errors: number;
}

export interface PlexHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message: string;
  url: string;
  friendlyName?: string;
  version?: string;
  machineIdentifier?: string;
  required_env_vars?: string[];
}

export interface PlexServerStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  friendlyName: string;
  version: string;
  platform: string;
  machineIdentifier: string;
  libraryCount: number;
}

export interface PlexLibraryItem {
  id: string;
  title: string;
  type: string;
  agent: string;
  scanner: string;
  language: string;
  itemCount: number;
  locations: string[];
  refreshedAt?: string | null;
}

export interface PlexLibraryStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  libraries: PlexLibraryItem[];
}

export interface PlexSessionItem {
  id: string;
  title: string;
  type: string;
  user: string;
  player: string;
  ipAddress: string;
  state: string;
  videoDecision: string;
  audioDecision: string;
  bandwidth: number;
  progress: number;
}

export interface PlexSessionStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  sessions: PlexSessionItem[];
}

export interface PlexRecentMediaItem {
  id: string;
  title: string;
  type: string;
  library: string;
  year?: number | null;
  addedAt?: string | null;
}

export interface PlexRecentMedia {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  items: PlexRecentMediaItem[];
}

export interface PlexStreamSummary {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  directPlay: number;
  directStream: number;
  transcoding: number;
  bandwidth: number;
  users: number;
}

export interface TautulliHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message: string;
  url: string;
  tautulliVersion?: string;
  plexServerName?: string;
  required_env_vars?: string[];
}

export interface TautulliStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  data?: Record<string, unknown>;
}

export interface TautulliSessionItem {
  sessionKey: string;
  user: string;
  title: string;
  mediaType: string;
  player: string;
  platform: string;
  state: string;
  progress: number;
  qualityProfile: string;
  transcodeDecision: string;
  videoDecision: string;
  audioDecision: string;
  bandwidth: number;
  ipAddress: string;
  location?: string;
}

export interface TautulliActivity {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  streamCount: number;
  lanBandwidth: number;
  wanBandwidth: number;
  totalBandwidth: number;
  sessions: TautulliSessionItem[];
}

export interface TautulliHistoryItem {
  rowId: string | number;
  user: string;
  title: string;
  mediaType: string;
  watchedStatus: string | number | boolean;
  date?: string | number | null;
  duration: number;
  platform: string;
  transcodeDecision: string;
}

export interface TautulliHistory {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  items: TautulliHistoryItem[];
}

export interface TautulliUserItem {
  userId: string;
  username: string;
  friendlyName: string;
  lastSeen?: string | number | null;
  plays: number;
  duration: number;
}

export interface TautulliUsers {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  items: TautulliUserItem[];
}

export interface TautulliLibraryItem {
  sectionId: string;
  name: string;
  type: string;
  count: number;
  parentCount: number;
  childCount: number;
  lastAccessed?: string | number | null;
}

export interface TautulliLibraries {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  items: TautulliLibraryItem[];
  libraries?: TautulliLibraryItem[];
}

export interface TautulliRecentItem {
  title: string;
  mediaType: string;
  library: string;
  addedAt?: string | number | null;
  year?: number | null;
  thumb?: string | null;
}

export interface TautulliRecentlyAdded {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  total: number;
  items: TautulliRecentItem[];
}

export interface TautulliWatchStats {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  totalPlays: number;
  totalDuration: number;
  topUsers: Array<{ name: string; plays: number; duration: number }>;
  topLibraries: Array<Record<string, unknown>>;
  topPlatforms: Array<{ platform: string; plays: number; duration?: number }>;
  playsByDay: Array<{ date?: string | number | null; plays: number; duration: number }>;
}

export interface TautulliStreamSummary {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  activeStreams: number;
  directPlay: number;
  directStream: number;
  transcoding: number;
  lanStreams: number;
  wanStreams: number;
  bandwidth: number;
}

export interface TautulliPlexInfo {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error';
  message?: string;
  name: string;
  version: string;
  platform: string;
  machineIdentifier: string;
  plexPass: boolean;
}

export interface NpmHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message: string;
  url: string;
  proxyHostCount: number;
  certificateCount: number;
  required_env_vars?: string[];
  data?: Record<string, unknown>;
}

export interface NpmProxyHost {
  id?: string | number | null;
  domainNames: string[];
  forwardHost: string;
  forwardPort: number;
  forwardScheme: string;
  enabled: boolean;
  sslForced: boolean;
  http2Support: boolean;
  hstsEnabled: boolean;
  certificateId?: string | number | null;
  accessListId?: string | number | null;
  blockExploits: boolean;
  cachingEnabled: boolean;
  websocketSupport: boolean;
  locationsCount: number;
  meta: Record<string, unknown>;
}

export interface NpmProxyHosts {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  total: number;
  items: NpmProxyHost[];
  data?: { items?: NpmProxyHost[] };
}

export interface NpmCertificate {
  id?: string | number | null;
  niceName: string;
  domainNames: string[];
  provider: string;
  expiresOn?: string | null;
  expiresInDays?: number | null;
  isExpired: boolean;
  isExpiringSoon: boolean;
}

export interface NpmCertificates {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  total: number;
  items: NpmCertificate[];
  data?: { items?: NpmCertificate[]; days?: number };
}

export interface NpmAccessList {
  id?: string | number | null;
  name: string;
  authorizationType: string;
  satisfyAny: boolean;
  itemsCount: number;
  clientsCount: number;
}

export interface NpmAccessLists {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  total: number;
  items: NpmAccessList[];
  data?: { items?: NpmAccessList[] };
}

export interface NpmSecurityWarning {
  type: string;
  severity: 'info' | 'warning' | 'high' | 'critical' | string;
  title: string;
  evidence: string[];
  suggestedAction: string;
}

export interface NpmExposureSummary {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  totalProxyHosts: number;
  enabledProxyHosts: number;
  publicHosts: number;
  hostsWithoutCertificate: number;
  hostsWithExpiredCertificate: number;
  hostsWithExpiringCertificate: number;
  hostsWithoutAccessList: number;
  hostsWithoutSslForce: number;
  hostsWithWebsocket: number;
  accessLists?: number;
  warnings: NpmSecurityWarning[];
  data?: Record<string, unknown>;
}

export interface NpmHostReachability {
  success: boolean;
  status: 'metadata_only' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  checks: Array<{ hostId?: string | number | null; domains: string[]; target: string; status: string; message: string }>;
  data?: Record<string, unknown>;
}

export interface NpmSecurityWarnings {
  success: boolean;
  status: 'ok' | 'warning' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  total: number;
  items: NpmSecurityWarning[];
  data?: { items?: NpmSecurityWarning[] };
}

export interface AuthentikHealth {
  success: boolean;
  status: 'connected' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message: string;
  url: string;
  version?: string;
  applicationCount: number;
  outpostAvailable: boolean;
  required_env_vars?: string[];
  data?: Record<string, unknown>;
}

export interface AuthentikSystemStatus {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  version?: string;
  brand?: string | null;
  url?: string;
  data?: Record<string, unknown>;
}

export interface AuthentikApplication {
  id?: string | number | null;
  name: string;
  slug: string;
  launchUrl: string;
  providerId?: string | number | null;
}

export interface AuthentikProvider {
  id?: string | number | null;
  name: string;
  providerType: 'proxy' | 'oauth2' | 'unknown' | string;
  assignedApplicationSlug?: string | null;
}

export interface AuthentikProxyProvider {
  id?: string | number | null;
  name: string;
  externalHost: string;
  assignedApplicationSlug?: string | null;
  mode?: string;
}

export interface AuthentikOAuth2Provider {
  id?: string | number | null;
  name: string;
  assignedApplicationSlug?: string | null;
  redirectUriCount: number;
  redirectUris: string[];
}

export interface AuthentikOutpost {
  id?: string | number | null;
  name: string;
  type: string;
  health: string;
  providerCount: number;
}

export interface AuthentikEvent {
  id?: string | number | null;
  action: string;
  created?: string | number | null;
  username?: string;
  clientIp?: string;
}

export interface AuthentikCollection<T> {
  success: boolean;
  status: 'ok' | 'warning' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  total: number;
  items: T[];
  data?: { items?: T[] } & Record<string, unknown>;
}

export interface AuthentikOutpostHealth extends AuthentikCollection<AuthentikOutpost> {
  available: boolean;
  embeddedExpected: boolean;
  outpostUrl?: string | null;
  reachable?: boolean | null;
  reachabilityStatus?: string;
  reachabilityStatusCode?: number | null;
  telemetryStatus?: "reported" | "unverified" | string;
}

export interface AuthentikFlowsSummary extends AuthentikCollection<{ id?: string | number | null; name: string; designation: string }> {
  byDesignation: Record<string, number>;
}

export interface AuthentikPoliciesSummary extends AuthentikCollection<{ id?: string | number | null; name: string; enabled: boolean }> {
  enabled: number;
  disabled: number;
}

export interface AuthentikCoverageHost {
  hostId?: string | number | null;
  domains: string[];
  target: string;
  coverageStatus: 'protected' | 'likely_protected' | 'unprotected' | 'unknown' | string;
  authentikMatches: string[];
  accessListId?: string | number | null;
}

export interface AuthentikCoverageSummary {
  totalApplications: number;
  totalProviders: number;
  totalProxyProviders: number;
  totalPublicHosts: number;
  protectedHosts: number;
  likelyProtectedHosts: number;
  unprotectedHosts: number;
  npmStatus: string;
}

export interface AuthentikAuthCoverage {
  success: boolean;
  status: 'ok' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  summary: AuthentikCoverageSummary;
  publicHosts: AuthentikCoverageHost[];
  data?: Record<string, unknown>;
}

export interface AuthentikSecurityWarning {
  type: string;
  severity: 'info' | 'warning' | 'high' | 'critical' | string;
  title: string;
  evidence: string[];
  suggestedAction: string;
}

export interface AuthentikSecurityWarnings {
  success: boolean;
  status: 'ok' | 'warning' | 'missing_config' | 'auth_failed' | 'unreachable' | 'error' | string;
  message?: string;
  total: number;
  items: AuthentikSecurityWarning[];
  data?: { items?: AuthentikSecurityWarning[] };
}

export interface MediaPipelineConnectorState {
  status: 'connected' | 'missing_config' | 'auth_failed' | 'unreachable' | 'unsupported' | 'unavailable' | 'error' | string;
  enabled: boolean;
}

export interface MediaPipelineSuggestedAction {
  label: string;
  actionId: string;
  target: string;
  policyDecision: PolicyDecision | string;
  risk: RiskLevel;
  reason?: string;
  link?: string;
}

export interface MediaPipelineSummary {
  success: boolean;
  status: 'healthy' | 'warning' | 'critical' | 'partial' | 'missing_config' | string;
  message: string;
  connectors: Record<string, MediaPipelineConnectorState>;
  counts: {
    wantedSeries: number;
    missingEpisodes: number;
    activeDownloads: number;
    stalledDownloads: number;
    failedWidefrogJobs: number;
    plexLibraries: number;
    activeStreams: number;
    transcodes: number;
    indexers: number;
    failingIndexers: number;
  };
  risk: { level: 'low' | 'medium' | 'high' | string; reasons: string[] };
  lastUpdated: string;
}

export interface MediaPipelineNode {
  id: string;
  label: string;
  type: string;
  status: Status | string;
  metrics: Record<string, number | string | boolean | null>;
  actions: MediaPipelineSuggestedAction[];
}

export interface MediaPipelineEdge {
  from: string;
  to: string;
  status: 'healthy' | 'warning' | 'broken' | string;
  label: string;
}

export interface MediaPipelineFlow {
  success: boolean;
  nodes: MediaPipelineNode[];
  edges: MediaPipelineEdge[];
  lastUpdated: string;
}

export interface MediaPipelineIssue {
  id: string;
  severity: 'info' | 'warning' | 'critical' | string;
  title: string;
  description: string;
  affectedConnectors: string[];
  evidence: string[];
  suggestedActions: MediaPipelineSuggestedAction[];
}

export interface MediaPipelineIssues {
  success: boolean;
  issues: MediaPipelineIssue[];
  lastUpdated: string;
}

export interface MediaPipelineDownloads {
  success: boolean;
  active: DelugeDownloadSummary;
  stalled: DelugeDownloadSummary;
  paused: DelugeDownloadSummary;
  failedWidefrogJobs: WidefrogFailedJobs;
  speedSummary: DelugeSpeedStatus;
  queueSummary: WidefrogQueueSummary;
  warnings: string[];
  suggestedActions: MediaPipelineSuggestedAction[];
  lastUpdated: string;
}

export interface MediaPipelineLibrary {
  success: boolean;
  plexLibraries: PlexLibraryStatus;
  recentMedia: PlexRecentMedia;
  activeSessions: PlexSessionStatus;
  transcodeSummary: PlexStreamSummary;
  tautulliStats: TautulliWatchStats;
  tautulliLibraries: TautulliLibraries;
  widefrogQueue: WidefrogQueueSummary;
  scanSuggestions: MediaPipelineSuggestedAction[];
  suggestedActions: MediaPipelineSuggestedAction[];
  lastUpdated: string;
}

export interface MediaPipelineActivity {
  success: boolean;
  tautulliActivity: TautulliActivity;
  plexSessions: PlexSessionStatus;
  tautulliHistory: TautulliHistory;
  plexRecent: PlexRecentMedia;
  streamSummary: TautulliStreamSummary;
  transcodeSummary: PlexStreamSummary;
  privacy: { sensitive: boolean; actions: string[]; voicePolicy: string };
  lastUpdated: string;
}

export interface MediaPipelineRecommendation {
  id: string;
  severity: 'info' | 'warning' | 'critical' | string;
  confidence: number;
  title: string;
  evidence: string[];
  affectedConnectors: string[];
  action: MediaPipelineSuggestedAction;
}

export interface MediaPipelineRecommendations {
  success: boolean;
  recommendations: MediaPipelineRecommendation[];
  lastUpdated: string;
}

export interface MediaPipelineDiagnosis {
  success: boolean;
  diagnosis: {
    query: string;
    scope: string;
    likelyCauses: string[];
    evidence: string[];
    suggestedActions: MediaPipelineSuggestedAction[];
    executedActions: string[];
    auditId?: string;
  };
}

export interface MediaPipelineCheckResult {
  success: boolean;
  summary: MediaPipelineSummary;
  issues: MediaPipelineIssue[];
  jobId?: string;
  auditId?: string;
}

export interface InventoryRunSummary {
  id: string;
  source: string;
  startedAt: string;
  finishedAt?: string | null;
  status: 'running' | 'success' | 'failed' | 'missing_config';
  containersFound: number;
  appsMatched: number;
  newItems: number;
  changedItems: number;
  errors?: Array<Record<string, unknown>>;
}

export interface DiscoveredContainer {
  id: string;
  discoveryRunId: string;
  containerId: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: unknown[];
  mounts: unknown[];
  networks: unknown[];
  labels: Record<string, unknown>;
  suggestedAppId: string;
  displayName: string;
  suggestedAppType: string;
  suggestedCategory: string;
  suggestedCriticality: RiskLevel;
  suggestedConnector: string;
  suggestedPolicyProfile: string;
  protected: boolean;
  privacySensitive?: boolean;
  confidence: number;
  reasons: string[];
  importStatus: 'discovered' | 'managed' | 'ignored' | 'unmapped' | 'changed' | 'missing';
  matchedAppId?: string | null;
  source?: string;
  lifecycleState?: string;
  appType?: string;
  connectorType?: string;
  connectorStatus?: string;
  connectorRequiredSecrets?: string[];
  isManaged?: boolean;
  isImported?: boolean;
  isProtected?: boolean;
  policyProfile?: string;
  actionsAvailable?: string[];
  setupChecklist?: string[];
}

export interface InventoryDiscoveryResult {
  success: boolean;
  runId: string;
  status: 'success' | 'failed' | 'missing_config';
  containersFound: number;
  appsMatched: number;
  newItems: number;
  changedItems: number;
  errors?: Array<Record<string, unknown>>;
}

export interface AppContainerMapping {
  id: string;
  appId: string;
  containerId: string;
  containerName: string;
  role: string;
  source: string;
  isPrimary: boolean;
  lastSeenRunId?: string | null;
  lastSeenAt?: string | null;
}

export interface InventoryReviewUpdatePayload {
  discoveredContainerId: string;
  displayName?: string;
  category?: string;
  criticality?: RiskLevel;
  connectorType?: string;
  policyProfile?: string;
}

export interface InventoryMapExistingPayload {
  discoveredContainerId: string;
  appId: string;
}

export interface InventoryDriftItem {
  driftId: string;
  type: string;
  severity: RiskLevel;
  containerId: string;
  containerName: string;
  before: unknown;
  after: unknown;
  suggestedAction: string;
  status?: 'open' | 'acknowledged' | 'resolved';
}

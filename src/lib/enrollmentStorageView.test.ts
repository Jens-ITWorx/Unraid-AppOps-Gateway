import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildEnrollmentStorageView,
  buildStorageRootSelection,
  canInitializeManagedStorage,
  canRequestManagedStorageInitialization,
  canSaveStorageRootSelection,
  LEGACY_APPDATA_ROOT,
  MANAGED_APPDATA_ROOT,
  MANAGED_STORAGE_INITIALIZE_ACTION,
  MANAGED_STORAGE_TARGET,
  normalizeManagedStoragePreview,
  normalizeManagedStorageActionOutcome,
} from './enrollmentStorageView.ts';

const baseTrust = {
  configured: true,
  status: 'ready',
  trustedAppdataRoot: MANAGED_APPDATA_ROOT,
  managedAppdataBackupAcknowledged: true,
};
const baseCapabilities = {
  availableTrustedAppdataRoots: [
    { root: LEGACY_APPDATA_ROOT, status: 'ready' },
    { root: MANAGED_APPDATA_ROOT, status: 'needs_initialization' },
  ],
  managedStorage: {
    status: 'initialization_required',
    blockerCode: 'managed_appdata_initialization_required',
    root: MANAGED_APPDATA_ROOT,
    backupScope: 'dockerRootDir',
    backupAcknowledged: true,
  },
};

test('malformed or unknown roots fail closed without echoing untrusted paths', () => {
  const view = buildEnrollmentStorageView({ ...baseTrust, trustedAppdataRoot: '/tmp/unknown-secret-path' }, {
    ...baseCapabilities,
    availableTrustedAppdataRoots: [{ root: '/tmp/private', status: 'ready' }, ...baseCapabilities.availableTrustedAppdataRoots],
  });

  assert.equal(view.currentRoot, null);
  assert.equal(view.configured, false);
  assert.equal(view.rootReadiness[LEGACY_APPDATA_ROOT], 'unavailable');
  assert.equal(view.rootReadiness[MANAGED_APPDATA_ROOT], 'unavailable');
  assert.equal(view.managedStatus, 'unavailable');
  assert.equal(view.managedCapabilityValid, false);
});

test('readiness and saved selection fail closed when root evidence or acknowledgement contradicts', () => {
  const unavailableManagedRoot = buildEnrollmentStorageView(baseTrust, {
    ...baseCapabilities,
    availableTrustedAppdataRoots: [
      { root: LEGACY_APPDATA_ROOT, status: 'ready' },
      { root: MANAGED_APPDATA_ROOT, status: 'unavailable' },
    ],
    managedStorage: { ...baseCapabilities.managedStorage, status: 'ready' },
  });
  assert.equal(unavailableManagedRoot.managedStatus, 'unavailable');
  assert.equal(unavailableManagedRoot.managedCapabilityValid, false);

  const contradictoryManagedAcknowledgement = buildEnrollmentStorageView(baseTrust, {
    ...baseCapabilities,
    managedStorage: { ...baseCapabilities.managedStorage, backupAcknowledged: false },
  });
  assert.equal(contradictoryManagedAcknowledgement.configured, false);
  assert.equal(contradictoryManagedAcknowledgement.currentRoot, null);
  assert.equal(contradictoryManagedAcknowledgement.trustStatus, 'unknown');
  assert.equal(contradictoryManagedAcknowledgement.managedStatus, 'unavailable');

  const malformedRootEvidence = buildEnrollmentStorageView(baseTrust, {
    ...baseCapabilities,
    availableTrustedAppdataRoots: [{ root: LEGACY_APPDATA_ROOT, status: 'ready' }],
    managedStorage: { ...baseCapabilities.managedStorage, status: 'ready' },
  });
  assert.equal(malformedRootEvidence.managedStatus, 'unavailable');
});

test('managed-root choice requires explicit backup acknowledgement and sends only the two contract fields', () => {
  assert.equal(buildStorageRootSelection(MANAGED_APPDATA_ROOT, false), null);
  assert.deepEqual(buildStorageRootSelection(MANAGED_APPDATA_ROOT, true), {
    trusted_appdata_root: MANAGED_APPDATA_ROOT,
    managed_appdata_backup_acknowledged: true,
  });
  assert.deepEqual(buildStorageRootSelection(LEGACY_APPDATA_ROOT, true), {
    trusted_appdata_root: LEGACY_APPDATA_ROOT,
    managed_appdata_backup_acknowledged: false,
  });
});

test('a failed refresh disables a dirty storage-root draft from being saved', () => {
  const gate = {
    canManage: true,
    configured: true,
    payloadAvailable: true,
    dirty: true,
    loadError: '',
    refreshing: false,
    saving: false,
    initializing: false,
  };

  assert.equal(canSaveStorageRootSelection(gate), true);
  assert.equal(canSaveStorageRootSelection({ ...gate, loadError: 'Refresh failed; showing last-known configuration.' }), false);
  assert.equal(canSaveStorageRootSelection({ ...gate, refreshing: true }), false);
  assert.equal(canSaveStorageRootSelection({ ...gate, initializing: true }), false);
});

test('initialization requires selected managed root, capability evidence, exact high-risk action and allowed manual policy', () => {
  const view = buildEnrollmentStorageView(baseTrust, baseCapabilities);
  const preview = {
    action: MANAGED_STORAGE_INITIALIZE_ACTION,
    target: MANAGED_STORAGE_TARGET,
    risk: 'high',
    policyDecision: 'allowed',
  };

  assert.equal(canInitializeManagedStorage(view, preview), true);
  assert.equal(canInitializeManagedStorage(view, { ...preview, policyDecision: 'blocked' }), false);
  assert.equal(canInitializeManagedStorage(view, { ...preview, target: 'tower/other' }), false);
  assert.equal(canInitializeManagedStorage(view, { ...preview, risk: 'low' }), false);
  assert.equal(canInitializeManagedStorage(view, { ...view, policyDecision: 'allowed' }), false);
  assert.equal(canInitializeManagedStorage(
    buildEnrollmentStorageView({ ...baseTrust, managedAppdataBackupAcknowledged: false }, baseCapabilities),
    preview,
  ), false);
  assert.equal(canInitializeManagedStorage(
    buildEnrollmentStorageView(baseTrust, { ...baseCapabilities, managedStorage: { ...baseCapabilities.managedStorage, status: 'ready' } }),
    preview,
  ), false);
});

test('initialization stays disabled during stale refresh, conflict recovery, dirty drafts and mutations', () => {
  const view = buildEnrollmentStorageView(baseTrust, baseCapabilities);
  const gate = {
    canManage: true,
    view,
    preview: {
      action: MANAGED_STORAGE_INITIALIZE_ACTION,
      target: MANAGED_STORAGE_TARGET,
      risk: 'high',
      policyDecision: 'allowed',
    },
    dirty: false,
    loadError: '',
    conflict: '',
    refreshing: false,
    saving: false,
    initializing: false,
  };

  assert.equal(canRequestManagedStorageInitialization(gate), true);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, loadError: 'Refresh failed; showing last known data.' }), false);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, conflict: 'The saved selection changed.' }), false);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, dirty: true }), false);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, refreshing: true }), false);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, saving: true }), false);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, initializing: true }), false);
  assert.equal(canRequestManagedStorageInitialization({ ...gate, canManage: false }), false);
});

test('malformed runtime policy preview is rejected before UI uses its arrays or text', () => {
  assert.equal(normalizeManagedStoragePreview({
    action: MANAGED_STORAGE_INITIALIZE_ACTION,
    target: MANAGED_STORAGE_TARGET,
    risk: 'high',
    policyDecision: 'allowed',
    auditPreview: 'Initialize managed storage',
    affectedApps: [],
    dependencies: [],
    preChecks: 'not-an-array',
    postChecks: [],
  }), null);
  assert.equal(normalizeManagedStoragePreview({
    action: MANAGED_STORAGE_INITIALIZE_ACTION,
    target: MANAGED_STORAGE_TARGET,
    risk: 'high',
    policyDecision: 'allowed',
    auditPreview: 42,
    affectedApps: [],
    dependencies: [],
    preChecks: [],
    postChecks: [],
  }), null);
});

test('malformed initializer results never produce a success notice or stringify arbitrary messages', () => {
  const malformedResults: unknown[] = [
    { success: true, jobId: {}, auditId: 'audit-1', message: 'Started' },
    { success: true, jobId: 'job-1', auditId: '   ', message: 'Started' },
    { success: true, jobId: `${' '.repeat(201)}job-1`, auditId: 'audit-1', message: 'Started' },
    { success: true, jobId: 'job-1', auditId: `${' '.repeat(201)}audit-1`, message: 'Started' },
    { success: true, jobId: 'job-1', auditId: 'audit-1', message: { detail: 'Started' } },
    { success: true, jobId: 'job-1', auditId: 'audit-1' },
    { success: 'true', jobId: 'job-1', auditId: 'audit-1', message: 'Started' },
    { success: false, message: { detail: 'Denied' } },
  ];

  for (const result of malformedResults) {
    assert.deepEqual(normalizeManagedStorageActionOutcome(result), {
      tone: 'alert',
      message: 'Het initialisatieverzoek is niet bevestigd met geldige referenties.',
    });
  }

  assert.deepEqual(normalizeManagedStorageActionOutcome({
    success: true,
    jobId: 'job-123',
    auditId: 'audit-456',
    message: 'Accepted',
  }), {
    tone: 'status',
    message: 'Initialisatieverzoek geregistreerd. Job job-123; audit audit-456. De opslag wordt pas als gereed getoond nadat de controller dat bevestigt.',
  });
});

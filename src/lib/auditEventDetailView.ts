import type { AuditEvent } from "@/types/appops";

export interface AuditSummaryRow {
  label: string;
  value: string;
}

export interface AuditStateTransition {
  before: string;
  after: string;
}

export interface AuditEventDetailView {
  summaryRows: AuditSummaryRow[];
  reason: string;
  plan: string[];
  postChecks: string[];
  stateTransition: AuditStateTransition | null;
  metadata: Record<string, unknown>;
}

const sensitiveKeyPattern = /(api[-_]?key|token|secret|password|credential|authorization|bearer)/i;

const redactMetadata = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(redactMetadata);
  if (!value || typeof value !== "object") return value;

  return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, entry]) => [
    key,
    sensitiveKeyPattern.test(key) ? "[REDACTED]" : redactMetadata(entry),
  ]));
};

export const buildAuditEventDetailView = (log: AuditEvent): AuditEventDetailView => {
  const details = log.details || {};
  const rawMetadata = {
    ...(details.metadata || {}),
    connector: log.connector,
    risk: log.risk,
    source: log.source,
    user: log.user,
    timestamp: log.time,
    auditEventId: log.id,
  };

  const before = details.beforeState;
  const after = details.afterState;

  return {
    summaryRows: [
      { label: "Action", value: log.action },
      { label: "Target", value: log.target },
      { label: "Result", value: log.result },
      { label: "Policy", value: log.policy },
      { label: "Risk", value: log.risk },
      { label: "Source", value: log.source },
    ],
    reason: details.reason || "No reason provided.",
    plan: details.plan || [],
    postChecks: details.postChecks || [],
    stateTransition: before || after ? { before: before || "n/a", after: after || "n/a" } : null,
    metadata: redactMetadata(rawMetadata) as Record<string, unknown>,
  };
};

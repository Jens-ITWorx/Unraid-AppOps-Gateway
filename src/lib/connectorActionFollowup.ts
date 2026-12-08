import type { ActionResult } from "../types/appops.ts";
import { buildActionResultFeedback, isApprovalRequiredActionResult, type ActionResultFeedbackTone } from "./actionResultStatus.ts";

export interface ConnectorActionFollowupCopy {
  connectorId: string;
  connectorLabel: string;
  success: string;
  approval: string;
  failure: string;
}

export interface ConnectorActionFollowupLink {
  label: string;
  href: string;
}

export interface ConnectorActionFollowup {
  tone: ActionResultFeedbackTone;
  title: string;
  message: string;
  safetyNote: string;
  links: ConnectorActionFollowupLink[];
}

const queryHref = (base: string, query: string): string => `${base}?query=${encodeURIComponent(query)}`;

const connectorSafetyNote = (connectorId: string): string => {
  if (connectorId === "deluge") {
    return "Deluge pause/resume blijft policy-aware; delete-with-data blijft geblokkeerd in AppOps V1.";
  }
  if (connectorId === "plex") {
    return "Plex scan-acties zijn policy-aware en verwijderen geen media of libraries.";
  }
  if (connectorId === "widefrog") {
    return "Widefrog retry en scan lopen via policy, audit en waar nodig approval; AppOps verwijdert geen queue- of librarydata.";
  }
  if (connectorId === "sonarr") {
    return "Sonarr series add loopt via policy, audit en waar nodig approval; bestaande series en files worden niet verwijderd.";
  }
  if (connectorId === "radarr") {
    return "Radarr movie add loopt via policy, audit en waar nodig approval; delete movie/delete files blijven geblokkeerd.";
  }
  return "Connectoractie loopt via policy, audit en waar nodig approval.";
};

export const buildConnectorActionFollowup = (
  result: ActionResult,
  copy: ConnectorActionFollowupCopy,
): ConnectorActionFollowup => {
  const feedback = buildActionResultFeedback(result, {
    success: copy.success,
    approval: copy.approval,
    failure: copy.failure,
  });

  const approvalRequired = isApprovalRequiredActionResult(result) || result.result === "approval_requested" || Boolean(result.approvalId);
  const blocked = result.decision === "blocked" || result.result === "blocked" || result.status === "blocked";
  const missingConfig = result.status === "missing_config" || result.missing_config;

  const links: ConnectorActionFollowupLink[] = [];
  if (approvalRequired || result.approvalId) {
    links.push({ label: "Open approvals", href: result.approvalId ? queryHref("/approvals", result.approvalId) : "/approvals" });
  }
  if (result.jobId) {
    links.push({ label: "Open job", href: queryHref("/jobs", result.jobId) });
  }
  if (result.auditId) {
    links.push({ label: "Open audit", href: queryHref("/audit", result.auditId) });
  }
  if (missingConfig) {
    links.push({ label: "Open setup", href: `/setup?step=connectors&connector=${encodeURIComponent(copy.connectorId)}` });
  }
  links.push({ label: `Open ${copy.connectorLabel}`, href: `/apps/${copy.connectorId}` });

  return {
    tone: blocked || missingConfig ? "error" : feedback.tone,
    title: approvalRequired
      ? "Approval handoff klaar"
      : blocked
        ? "Actie geblokkeerd"
        : missingConfig
          ? "Configuratie nodig"
          : result.success
            ? "Actie verwerkt"
            : "Actie vraagt aandacht",
    message: feedback.message,
    safetyNote: connectorSafetyNote(copy.connectorId),
    links,
  };
};

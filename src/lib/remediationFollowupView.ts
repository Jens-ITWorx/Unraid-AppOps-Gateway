import type { RemediationApprovalProposal, RemediationDryRunResult, RemediationPlan } from "../types/appops.ts";

export type RemediationFollowupKind = "dry_run" | "review" | "dismiss" | "proposal";
export type RemediationFollowupTone = "success" | "warning" | "error";

export interface RemediationFollowupLink {
  label: string;
  href: string;
}

export interface RemediationFollowupView {
  tone: RemediationFollowupTone;
  title: string;
  description: string;
  safetyNote: string;
  links: RemediationFollowupLink[];
}

interface RemediationFollowupPayload {
  dryRun?: RemediationDryRunResult | null;
  proposal?: RemediationApprovalProposal | null;
}

const safetyNote =
  "AI Remediation voert geen externe mutaties uit; uitvoering blijft via policy, approval en handmatige operatorflow lopen.";

const planHref = (plan: RemediationPlan): string => `/ai/remediation-planner?plan=${encodeURIComponent(plan.id)}`;

const baseLinks = (plan: RemediationPlan): RemediationFollowupLink[] => [
  { label: "Open plan", href: planHref(plan) },
  { label: "Open Security Reviewer", href: "/ai/security-reviewer" },
];

export const buildRemediationFollowupView = (
  kind: RemediationFollowupKind,
  plan: RemediationPlan,
  payload: RemediationFollowupPayload = {},
): RemediationFollowupView => {
  if (kind === "dry_run") {
    const dryRun = payload.dryRun;
    const status = dryRun?.status ?? "warning";
    const blockerCount = (dryRun?.unresolvedBlockers.length ?? 0) + (dryRun?.blockedActions.length ?? 0);
    const approvalCount = dryRun?.approvalRequirements.length ?? 0;
    const checkCount = dryRun?.verificationChecks.length ?? 0;
    const tone: RemediationFollowupTone = status === "blocked" ? "error" : status === "warning" ? "warning" : "success";

    return {
      tone,
      title: status === "blocked" ? "Dry-run geblokkeerd" : status === "warning" ? "Dry-run vraagt review" : "Dry-run klaar",
      description: `Dry-run heeft geen externe systemen gewijzigd. Resultaat: ${status}; blockers: ${blockerCount}; approvals: ${approvalCount}; checks: ${checkCount}.`,
      safetyNote,
      links: baseLinks(plan),
    };
  }

  if (kind === "proposal") {
    const proposal = payload.proposal;
    const approvalId = proposal?.approvalId || null;
    const proposalCount = proposal?.proposals.length ?? plan.approvalRequirements.length;

    return {
      tone: approvalId ? "success" : "warning",
      title: approvalId ? "Approval draft klaar" : "Approval proposal voorbereid",
      description: `Proposal is een draft voor ${proposalCount} approval requirement(s). executed=${String(proposal?.executed ?? false)}; er is geen connector- of infrastructuurmutatie uitgevoerd.`,
      safetyNote,
      links: [
        approvalId
          ? { label: "Open approval draft", href: `/approvals?query=${encodeURIComponent(approvalId)}` }
          : { label: "Open Approvals", href: "/approvals" },
        ...baseLinks(plan),
      ],
    };
  }

  if (kind === "dismiss") {
    return {
      tone: "warning",
      title: "Plan verborgen",
      description: `${plan.id} is metadata-only op dismissed gezet. Er is geen externe connectoractie uitgevoerd.`,
      safetyNote,
      links: baseLinks(plan),
    };
  }

  return {
    tone: "success",
    title: "Plan reviewed",
    description: `${plan.id} is metadata-only als reviewed gemarkeerd. Er is geen externe connectoractie uitgevoerd.`,
    safetyNote,
    links: baseLinks(plan),
  };
};

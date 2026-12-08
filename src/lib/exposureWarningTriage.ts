import type { AuthentikSecurityWarning, NpmSecurityWarning } from "@/types/appops";

export type ExposureWarningSource = "nginx_proxy_manager" | "authentik";
export type ExposureWarningTone = "info" | "warning" | "critical";

export interface ExposureWarningTriageLink {
  label: string;
  href: string;
}

export interface ExposureWarningTriage {
  tone: ExposureWarningTone;
  description: string;
  evidence: string;
  actionLabel: string;
  links: ExposureWarningTriageLink[];
}

type ExposureWarning = NpmSecurityWarning | AuthentikSecurityWarning;

const toneFromSeverity = (severity: string): ExposureWarningTone => {
  if (severity === "critical" || severity === "high") return "critical";
  if (severity === "warning" || severity === "medium") return "warning";
  return "info";
};

const previewEvidence = (evidence: string[]) => {
  if (!evidence.length) return "Geen extra evidence meegegeven.";
  return evidence.slice(0, 3).join(" | ");
};

export const buildExposureWarningTriage = (
  warning: ExposureWarning,
  source: ExposureWarningSource,
): ExposureWarningTriage => {
  const evidence = previewEvidence(warning.evidence || []);
  const tone = toneFromSeverity(warning.severity);

  if (source === "authentik") {
    if (warning.type === "public_host_without_authentik" || warning.type === "authentik_missing_config_with_public_hosts") {
      return {
        tone,
        description: "Controleer Authentik dekking voor deze publieke host. AppOps maakt geen Authentik application, provider of NPM wijziging automatisch aan.",
        evidence,
        actionLabel: "Manual Authentik/NPM review",
        links: [
          { label: "Open Authentik", href: "/apps/authentik" },
          { label: "Open Planner", href: "/ai/remediation-planner" },
        ],
      };
    }

    return {
      tone,
      description: "Controleer Authentik configuratie en outpoststatus handmatig. Deze kaart is read-only triage en voert geen connectoractie uit.",
      evidence,
      actionLabel: "Review Authentik",
      links: [
        { label: "Open Authentik", href: "/apps/authentik" },
        { label: "Open Audit", href: `/audit?query=${encodeURIComponent(warning.type)}` },
      ],
    };
  }

  if (warning.type === "ssl_not_forced" || warning.type === "hsts_disabled") {
    return {
      tone,
      description: "Voer een handmatige NPM review uit voor SSL/HSTS beleid. AppOps toont alleen de bevinding; er wordt geen automatische wijziging uitgevoerd.",
      evidence,
      actionLabel: "Manual NPM policy review",
      links: [
        { label: "Open NPM app", href: "/apps/nginx_proxy_manager" },
        { label: "Open Exposure", href: "/network" },
      ],
    };
  }

  if (warning.type === "host_without_certificate" || warning.type === "certificate_expired" || warning.type === "certificate_expiring_soon") {
    return {
      tone,
      description: "Controleer certificaatstatus in NPM. Renew/delete certificate acties blijven geblokkeerd in AppOps V1.",
      evidence,
      actionLabel: "Manual certificate review",
      links: [
        { label: "Open NPM app", href: "/apps/nginx_proxy_manager" },
        { label: "Open Planner", href: "/ai/remediation-planner" },
      ],
    };
  }

  if (warning.type === "public_host_without_access_list") {
    return {
      tone,
      description: "Controleer of deze publieke host via NPM access list of Authentik hoort beschermd te zijn. AppOps wijzigt access lists niet automatisch.",
      evidence,
      actionLabel: "Review access protection",
      links: [
        { label: "Open NPM app", href: "/apps/nginx_proxy_manager" },
        { label: "Open Authentik", href: "/apps/authentik" },
      ],
    };
  }

  return {
    tone,
    description: "Controleer deze exposure warning handmatig. De triagekaart is read-only en maakt geen wijzigingen aan NPM, Authentik of containers.",
    evidence,
    actionLabel: warning.suggestedAction || "Manual review",
    links: [
      { label: "Open NPM app", href: "/apps/nginx_proxy_manager" },
      { label: "Open Audit", href: `/audit?query=${encodeURIComponent(warning.type)}` },
    ],
  };
};

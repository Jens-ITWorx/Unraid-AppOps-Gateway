import type { SecretStatus } from "@/types/appops";

import { buildConnectorConfigLink } from "./connectorConfigLink.ts";

export interface SecretEmptyStateAction {
  label: string;
  href: string;
}

export interface SecretEmptyState {
  title: string;
  message: string;
  actions: SecretEmptyStateAction[];
}

const connectorOwners = new Set([
  "portainer",
  "unraid",
  "sonarr",
  "radarr",
  "prowlarr",
  "deluge",
  "plex",
  "tautulli",
  "widefrog",
  "nginx_proxy_manager",
  "authentik",
  "home_assistant",
]);

export const buildSecretOwnerLink = (secret: Pick<SecretStatus, "usedBy">): string => {
  const owner = secret.usedBy.find((item) => connectorOwners.has(item));
  if (owner) return buildConnectorConfigLink(owner);
  if (secret.usedBy.some((item) => item === "notification_channel:home_assistant")) return "/notifications";
  return "/setup";
};

export const filterSecrets = <T extends Pick<SecretStatus, "secretRef" | "name" | "status" | "usedBy">>(
  secrets: T[],
  query: string,
): T[] => {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return secrets;

  return secrets.filter(secret => [
    secret.secretRef,
    secret.name,
    secret.status,
    ...secret.usedBy,
  ].some(value => value.toLowerCase().includes(normalized)));
};

export const buildSecretEmptyState = (
  options: { totalSecrets: number; visibleSecrets: number; query: string },
): SecretEmptyState => {
  const query = options.query.trim();

  if (options.totalSecrets === 0) {
    return {
      title: "Nog geen secret references",
      message: "Er zijn nog geen secret references geregistreerd. Voeg secrets write-only toe via Setup of de eigenaarconfiguratie; waarden worden nooit teruggelezen.",
      actions: [
        { label: "Open setup", href: "/setup" },
        { label: "AI Security Review", href: "/ai/security-reviewer?scope=secrets" },
      ],
    };
  }

  if (query && options.visibleSecrets === 0) {
    return {
      title: "Geen secret-ref voor deze filter",
      message: `Er is geen secret reference gevonden voor "${query}". Controleer Setup, Audit of AI Security zonder secretwaarden bloot te leggen.`,
      actions: [
        { label: "Toon alle secrets", href: "/secrets" },
        { label: "Open setup", href: "/setup" },
        { label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` },
        { label: "AI Security Review", href: "/ai/security-reviewer?scope=secrets" },
      ],
    };
  }

  return {
    title: "Geen secrets zichtbaar",
    message: "De huidige filter toont geen secret references. Wis de filter of open Setup om write-only configuratie te beheren.",
    actions: [
      { label: "Toon alle secrets", href: "/secrets" },
      { label: "Open setup", href: "/setup" },
    ],
  };
};

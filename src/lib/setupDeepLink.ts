export type SetupDeepLinkTarget = {
  step: string;
  connectorId?: string;
};

const knownSteps = new Set(["welcome", "portainer", "unraid", "discovery", "review", "connectors", "voice", "complete"]);

export const parseSetupDeepLink = (search: string): SetupDeepLinkTarget | null => {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const step = params.get("step");

  if (!step || !knownSteps.has(step)) {
    return null;
  }

  const connectorId = params.get("connector") || undefined;
  if (step !== "connectors" || !connectorId) {
    return { step };
  }

  return { step, connectorId };
};

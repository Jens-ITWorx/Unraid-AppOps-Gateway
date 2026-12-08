import type { Connector, ConnectorBinding, ConnectorCandidate } from "@/types/appops";

type SetupConnectorContextClient = {
  getCandidates: (connectorId: string) => Promise<ConnectorCandidate[]>;
  getBindings: (connectorId: string) => Promise<ConnectorBinding[]>;
};

export type SetupConnectorContextResult = {
  candidates: Record<string, ConnectorCandidate[]>;
  bindings: Record<string, ConnectorBinding[]>;
  partial: boolean;
};

const CONNECTOR_CONTEXT_BATCH_SIZE = 2;

const retryOnce = async <T,>(operation: () => Promise<T>): Promise<T> => {
  try {
    return await operation();
  } catch {
    return operation();
  }
};

export const loadSetupConnectorContext = async (
  connectors: Connector[],
  client: SetupConnectorContextClient,
): Promise<SetupConnectorContextResult> => {
  const entries: Array<{
    id: string;
    candidates: ConnectorCandidate[];
    bindings: ConnectorBinding[];
    partial: boolean;
  }> = [];

  const loadConnector = async (connector: Connector) => {
    const [candidateData, bindingData] = await Promise.allSettled([
      retryOnce(() => client.getCandidates(connector.id)),
      retryOnce(() => client.getBindings(connector.id)),
    ]);

    return {
      id: connector.id,
      candidates: candidateData.status === "fulfilled" ? candidateData.value : [],
      bindings: bindingData.status === "fulfilled" ? bindingData.value : [],
      partial: candidateData.status === "rejected" || bindingData.status === "rejected",
    };
  };

  for (let index = 0; index < connectors.length; index += CONNECTOR_CONTEXT_BATCH_SIZE) {
    const batch = connectors.slice(index, index + CONNECTOR_CONTEXT_BATCH_SIZE);
    entries.push(...await Promise.all(batch.map(loadConnector)));
  }

  return {
    candidates: Object.fromEntries(entries.map(entry => [entry.id, entry.candidates])),
    bindings: Object.fromEntries(entries.map(entry => [entry.id, entry.bindings])),
    partial: entries.some(entry => entry.partial),
  };
};

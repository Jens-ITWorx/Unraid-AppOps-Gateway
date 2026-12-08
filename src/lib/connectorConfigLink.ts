export const buildConnectorConfigLink = (connectorId: string): string => (
  `/setup?step=connectors&connector=${encodeURIComponent(connectorId)}`
);

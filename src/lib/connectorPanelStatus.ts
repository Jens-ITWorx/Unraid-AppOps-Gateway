export const connectorPanelStatus = (status?: string | null): string => {
  if (!status) return "checking";
  return status === "connected" ? "healthy" : status;
};

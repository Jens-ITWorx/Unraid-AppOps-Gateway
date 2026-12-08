export type ContainerLogExportInput = {
  containerName: string;
  containerId: string;
  status?: string;
  logs: string[];
  exportedAt?: string;
};

export const safeContainerLogFilename = (containerName: string): string => {
  const safeName = containerName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return `appops-${safeName || "container"}-logs.txt`;
};

export const buildContainerLogExportText = (input: ContainerLogExportInput): string => {
  const lines = [
    "AppOps container logs export",
    `container=${input.containerName}`,
    `containerId=${input.containerId}`,
    `status=${input.status || "unknown"}`,
    `exportedAt=${input.exportedAt || new Date().toISOString()}`,
    "redaction=backend-applied",
    "",
    ...input.logs,
  ];
  return lines.join("\n");
};

export const normalizeCommandCenterQuery = (query: string | null): string => {
  return (query || "").trim().slice(0, 120);
};

const compactDuration = (totalSeconds: number): string => {
  const safeSeconds = Math.max(0, Math.floor(totalSeconds));
  const days = Math.floor(safeSeconds / 86400);
  const hours = Math.floor((safeSeconds % 86400) / 3600);
  const minutes = Math.floor((safeSeconds % 3600) / 60);

  if (days > 0) return `${days}d ${hours}u`;
  if (hours > 0) return `${hours}u ${minutes}m`;
  return `${Math.max(1, minutes)}m`;
};

export const formatUptimeLabel = (value: unknown, nowMs = Date.now()): string => {
  const raw = String(value ?? "").trim();
  if (!raw || ["unknown", "unavailable", "n/a", "null"].includes(raw.toLowerCase())) return "n.v.t.";

  if (/^\d+(?:\.\d+)?$/.test(raw)) return compactDuration(Number(raw));

  const timestamp = Date.parse(raw);
  if (Number.isFinite(timestamp) && timestamp <= nowMs) {
    return compactDuration((nowMs - timestamp) / 1000);
  }

  return raw.length <= 14 ? raw : `${raw.slice(0, 13)}…`;
};

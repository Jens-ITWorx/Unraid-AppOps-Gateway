const NAIVE_UTC_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;

export const toIsoString = (value: unknown, fallback = ''): string => {
  if (!value) return fallback;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'number') return new Date(value).toISOString();

  if (typeof value === 'string') {
    // FastAPI serializes the existing naive SQLite UTC columns without a zone.
    // Append Z so browsers do not reinterpret them as local wall-clock time.
    const parsed = new Date(NAIVE_UTC_ISO.test(value) ? `${value}Z` : value);
    return Number.isNaN(parsed.getTime()) ? fallback : parsed.toISOString();
  }

  return fallback;
};

import type { App } from "@/types/appops";

export const getAppExternalUrl = (app: App): string | null => {
  const url = app.url?.trim();
  if (!url) return null;
  if (/^https?:\/\//i.test(url)) return url;
  if (app.port) return `http://${url}:${app.port}`;
  return `http://${url}`;
};

export type MediaDownloadTriageTone = "healthy" | "warning" | "critical";

export interface MediaDownloadTriageInput {
  stalledCount: number;
  activeCount: number;
  failedWidefrogJobs: number;
  warnings: string[];
}

export interface MediaDownloadTriageLink {
  label: string;
  href: string;
}

export interface MediaDownloadTriage {
  tone: MediaDownloadTriageTone;
  title: string;
  description: string;
  evidence: string[];
  links: MediaDownloadTriageLink[];
}

export const buildMediaDownloadTriage = (input: MediaDownloadTriageInput): MediaDownloadTriage => {
  const evidence = [
    `${input.activeCount} active downloads`,
    `${input.stalledCount} stalled downloads`,
    `${input.failedWidefrogJobs} failed Widefrog jobs`,
    ...input.warnings.slice(0, 3),
  ];

  if (input.stalledCount > 0) {
    return {
      tone: input.failedWidefrogJobs > 0 ? "critical" : "warning",
      title: `${input.stalledCount} stalled download${input.stalledCount === 1 ? "" : "s"} require review`,
      description: "Controleer Deluge stalled torrents eerst read-only. Resume of pause hoort via policy/approval te lopen; delete-with-data blijft geblokkeerd.",
      evidence,
      links: [
        { label: "Open Deluge", href: "/apps/deluge" },
        { label: "Open Planner", href: "/ai/remediation-planner" },
      ],
    };
  }

  if (input.failedWidefrogJobs > 0) {
    return {
      tone: "warning",
      title: `${input.failedWidefrogJobs} Widefrog job${input.failedWidefrogJobs === 1 ? "" : "s"} need review`,
      description: "Controleer Widefrog jobs voordat je retry-acties aanvraagt. Retries kunnen downloads of verwerking starten en blijven operator-controlled.",
      evidence,
      links: [
        { label: "Open Widefrog", href: "/apps/widefrog" },
        { label: "Open Planner", href: "/ai/remediation-planner" },
      ],
    };
  }

  return {
    tone: "healthy",
    title: "Download queue has no stalled items",
    description: "Downloadstatus is read-only geobserveerd. Er zijn geen stalled Deluge downloads of failed Widefrog jobs in deze snapshot.",
    evidence,
    links: [{ label: "Open Deluge", href: "/apps/deluge" }],
  };
};

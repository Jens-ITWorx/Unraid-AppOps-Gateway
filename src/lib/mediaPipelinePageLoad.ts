import type {
  MediaPipelineActivity,
  MediaPipelineDownloads,
  MediaPipelineFlow,
  MediaPipelineIssues,
  MediaPipelineLibrary,
  MediaPipelineRecommendations,
  MediaPipelineSummary,
} from "@/types/appops";

type Settled<T> = PromiseSettledResult<T>;

export interface MediaPipelinePageLoadResults {
  summary: Settled<MediaPipelineSummary>;
  flow: Settled<MediaPipelineFlow>;
  issues: Settled<MediaPipelineIssues>;
  downloads: Settled<MediaPipelineDownloads>;
  library: Settled<MediaPipelineLibrary>;
  activity: Settled<MediaPipelineActivity>;
  recommendations: Settled<MediaPipelineRecommendations>;
}

export interface MediaPipelinePageLoadState {
  blockingError: boolean;
  errorMessage: string | null;
  warningMessage: string | null;
  summary: MediaPipelineSummary | null;
  flow: MediaPipelineFlow | null;
  issues: MediaPipelineIssues["issues"];
  downloads: MediaPipelineDownloads | null;
  library: MediaPipelineLibrary | null;
  activity: MediaPipelineActivity | null;
  recommendations: MediaPipelineRecommendations | null;
}

export interface MediaPipelinePageLoadClient {
  getMediaPipelineSummary(refresh?: boolean): Promise<MediaPipelineSummary>;
  getMediaPipelineFlow(): Promise<MediaPipelineFlow>;
  getMediaPipelineIssues(): Promise<MediaPipelineIssues>;
  getMediaPipelineDownloads(): Promise<MediaPipelineDownloads>;
  getMediaPipelineLibrary(): Promise<MediaPipelineLibrary>;
  getMediaPipelineActivity(): Promise<MediaPipelineActivity>;
  getMediaPipelineRecommendations(): Promise<MediaPipelineRecommendations>;
}

export interface StartedMediaPipelinePageLoad {
  summary: MediaPipelineSummary;
  details: Promise<MediaPipelinePageLoadState>;
}

const reasonMessage = (reason: unknown): string => {
  if (reason instanceof Error) return reason.message;
  if (typeof reason === "string") return reason;
  return "Onbekende fout";
};

const valueOrNull = <T>(result: Settled<T>): T | null => (
  result.status === "fulfilled" ? result.value : null
);

export const buildMediaPipelinePageLoadState = (results: MediaPipelinePageLoadResults): MediaPipelinePageLoadState => {
  if (results.summary.status === "rejected") {
    return {
      blockingError: true,
      errorMessage: reasonMessage(results.summary.reason),
      warningMessage: null,
      summary: null,
      flow: null,
      issues: [],
      downloads: null,
      library: null,
      activity: null,
      recommendations: null,
    };
  }

  const failedPanels = ([
    ["flow", results.flow],
    ["issues", results.issues],
    ["downloads", results.downloads],
    ["library", results.library],
    ["activity", results.activity],
    ["recommendations", results.recommendations],
  ] as const)
    .filter(([, result]) => result.status === "rejected")
    .map(([label]) => label);

  return {
    blockingError: false,
    errorMessage: null,
    warningMessage: failedPanels.length
      ? `Media Pipeline deels geladen. Ontbrekende panelen: ${failedPanels.join(", ")}. De summary blijft bruikbaar; probeer refresh voor trage connectorpanelen.`
      : null,
    summary: results.summary.value,
    flow: valueOrNull(results.flow),
    issues: valueOrNull(results.issues)?.issues ?? [],
    downloads: valueOrNull(results.downloads),
    library: valueOrNull(results.library),
    activity: valueOrNull(results.activity),
    recommendations: valueOrNull(results.recommendations),
  };
};

export const startMediaPipelinePageLoad = async (
  client: MediaPipelinePageLoadClient,
  refreshSummary = false,
): Promise<StartedMediaPipelinePageLoad> => {
  const summaryPromise = client.getMediaPipelineSummary(refreshSummary);
  const detailResults = Promise.allSettled([
    client.getMediaPipelineFlow(),
    client.getMediaPipelineIssues(),
    client.getMediaPipelineDownloads(),
    client.getMediaPipelineLibrary(),
    client.getMediaPipelineActivity(),
    client.getMediaPipelineRecommendations(),
  ] as const);

  const summary = await summaryPromise;

  return {
    summary,
    details: detailResults.then(([flow, issues, downloads, library, activity, recommendations]) => (
      buildMediaPipelinePageLoadState({
        summary: { status: "fulfilled", value: summary },
        flow,
        issues,
        downloads,
        library,
        activity,
        recommendations,
      })
    )),
  };
};

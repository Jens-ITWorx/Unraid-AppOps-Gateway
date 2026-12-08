import type { SetupStatus } from "@/types/appops";

export type SetupBannerKind = "hidden" | "setup_incomplete" | "coverage_partial";

export const getSetupBannerKind = (status: SetupStatus | null): SetupBannerKind => {
  if (!status) return "hidden";

  const requiredSetupOpen = !status.requiredStepsComplete || !status.liveReady || status.blockers.length > 0;
  if (requiredSetupOpen) return "setup_incomplete";

  const optionalCoverageOpen = status.liveReady && !status.coverageComplete;
  if (optionalCoverageOpen) return "coverage_partial";

  return "hidden";
};

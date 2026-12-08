import type { SetupStatus } from "@/types/appops";

export const shouldShowManualSetupComplete = (status: SetupStatus | null): boolean => {
  if (!status) return false;
  if (status.liveReady || status.setupComplete) return false;
  if (!status.requiredStepsComplete) return false;
  if (status.blockers.length > 0) return false;
  return true;
};

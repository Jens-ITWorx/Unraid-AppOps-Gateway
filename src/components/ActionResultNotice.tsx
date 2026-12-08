import type { ActionResult } from "@/types/appops";
import { buildActionResultFeedback, type ActionResultFeedbackCopy } from "@/lib/actionResultStatus";
import { cn } from "@/lib/utils";

interface ActionResultNoticeProps {
  result: ActionResult;
  copy: ActionResultFeedbackCopy;
  className?: string;
}

const toneClasses = {
  success: "bg-emerald-500/5 border-emerald-500/20 text-emerald-400",
  approval: "bg-amber-500/5 border-amber-500/20 text-amber-400",
  error: "bg-rose-500/5 border-rose-500/20 text-rose-400",
};

export const ActionResultNotice = ({ result, copy, className }: ActionResultNoticeProps) => {
  const feedback = buildActionResultFeedback(result, copy);

  return (
    <div className={cn("rounded-lg border p-3 text-xs", toneClasses[feedback.tone], className)}>
      {feedback.message}
    </div>
  );
};

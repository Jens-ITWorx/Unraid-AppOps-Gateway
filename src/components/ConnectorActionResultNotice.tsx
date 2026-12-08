import { Link } from "react-router-dom";
import type { ActionResult } from "@/types/appops";
import { Button } from "@/components/ui/button";
import { buildConnectorActionFollowup, type ConnectorActionFollowupCopy } from "@/lib/connectorActionFollowup";
import { cn } from "@/lib/utils";

interface ConnectorActionResultNoticeProps {
  result: ActionResult;
  copy: ConnectorActionFollowupCopy;
  className?: string;
}

const toneClasses = {
  success: "border-emerald-500/20 bg-emerald-500/5 text-emerald-100",
  approval: "border-amber-500/20 bg-amber-500/5 text-amber-100",
  error: "border-rose-500/20 bg-rose-500/5 text-rose-100",
};

export const ConnectorActionResultNotice = ({ result, copy, className }: ConnectorActionResultNoticeProps) => {
  const view = buildConnectorActionFollowup(result, copy);

  return (
    <div className={cn("rounded-lg border p-3", toneClasses[view.tone], className)}>
      <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0">
          <p className="text-xs font-bold">{view.title}</p>
          <p className="mt-1 text-xs leading-5 text-slate-300">{view.message}</p>
          <p className="mt-2 text-[10px] uppercase tracking-wider text-slate-500">{view.safetyNote}</p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-2">
          {view.links.map(link => (
            <Button key={`${link.label}-${link.href}`} asChild size="sm" variant="outline" className="h-8 border-slate-700 bg-slate-950 text-slate-200">
              <Link to={link.href}>{link.label}</Link>
            </Button>
          ))}
        </div>
      </div>
    </div>
  );
};

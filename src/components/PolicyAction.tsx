import React from 'react';
import { cn } from "@/lib/utils";
import { PolicyDecision, RiskLevel } from "@/types/appops";
import { Shield, Lock, Check, X, AlertTriangle, Clock, Info, Zap, History } from "lucide-react";
import { Button, ButtonProps } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { RiskBadge } from "@/components/RiskBadge";
import { getPolicyActionButtonLabel, getPolicyActionState } from "@/lib/policyActionState";
import { showError } from "@/utils/toast";
import { usePermission } from "@/hooks/useUserSession";

interface PolicyBadgeProps {
  decision: PolicyDecision | string;
  className?: string;
}

export const PolicyBadge = ({ decision, className }: PolicyBadgeProps) => {
  const styles: Record<string, string> = {
    allowed: 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20',
    approval_required: 'bg-amber-500/10 text-amber-500 border-amber-500/20',
    blocked: 'bg-rose-500/10 text-rose-500 border-rose-500/20',
  };

  const icons: Record<string, React.ReactNode> = {
    allowed: <Check className="w-3 h-3" />,
    approval_required: <Clock className="w-3 h-3" />,
    blocked: <Lock className="w-3 h-3" />,
  };

  const labels: Record<string, string> = {
    allowed: 'ALLOWED',
    approval_required: 'NEEDS APPROVAL',
    blocked: 'BLOCKED',
  };

  const d = decision.toLowerCase();

  return (
    <span className={cn(
      "px-2 py-0.5 rounded-full text-[10px] font-bold flex items-center gap-1.5 border",
      styles[d] || styles.blocked,
      className
    )}>
      {icons[d] || icons.blocked}
      {labels[d] || labels.blocked}
    </span>
  );
};

interface ActionButtonProps extends ButtonProps {
  decision: PolicyDecision | string;
  risk: RiskLevel;
  label: string;
  reason?: string;
  explicitOverride?: boolean;
  onExecute?: () => void;
  onRequestApproval?: () => void;
}

export const ActionButton = ({ 
  decision, 
  risk, 
  label, 
  reason,
  explicitOverride = false,
  onExecute, 
  onRequestApproval,
  className,
  disabled,
  title,
  ...props 
}: ActionButtonProps) => {
  const operatorUnlocked = usePermission("actions.execute");
  const d = decision.toLowerCase();
  const state = getPolicyActionState(decision, risk, Boolean(onExecute), Boolean(onRequestApproval), explicitOverride);

  if (state.kind === 'critical_override_required') {
    return (
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button 
              variant="outline" 
              className={cn("border-rose-500/20 text-rose-500", className)} 
              onClick={() => showError(state.fallbackMessage || "Kritieke actie vereist handmatige override in Safety Center.")}
              {...props}
            >
              <AlertTriangle className="w-4 h-4 mr-2" /> {label}
            </Button>
          </TooltipTrigger>
          <TooltipContent className="bg-slate-900 border-slate-800 text-rose-500">
            Kritieke actie: Directe uitvoering geblokkeerd voor veiligheid.
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>
    );
  }

  if (d === 'blocked') {
    return (
      <Button disabled variant="outline" className={cn("text-rose-500/50 border-rose-500/10 cursor-not-allowed", className)} {...props}>
        <X className="w-4 h-4 mr-2" /> {label}
      </Button>
    );
  }

  if (state.kind === 'approval') {
    return (
      <Button 
        disabled={!operatorUnlocked || disabled}
        title={!operatorUnlocked ? "Je account mag geen goedkeuring voor deze actie aanvragen." : title}
        onClick={() => {
          if (onRequestApproval) {
            onRequestApproval();
            return;
          }
          showError(state.fallbackMessage || "Goedkeuringsflow is voor deze actie nog niet aangesloten.");
        }}
        className={cn("h-auto min-h-10 whitespace-normal text-left bg-amber-600 hover:bg-amber-500 text-white", className)}
        {...props}
      >
        <Shield className="w-4 h-4 mr-2 shrink-0" /> {getPolicyActionButtonLabel(decision, label)}
      </Button>
    );
  }

  return (
    <Button 
      disabled={!operatorUnlocked || disabled}
      title={!operatorUnlocked ? "Je account heeft geen rechten voor deze actie." : title}
      onClick={() => {
        if (onExecute) {
          onExecute();
          return;
        }
        showError(state.fallbackMessage || "Deze actie heeft nog geen veilige uitvoerflow in AppOps V1.");
      }}
      className={cn("bg-blue-600 hover:bg-blue-500 text-white", className)} 
      {...props}
    >
      {label}
    </Button>
  );
};

export const ActionImpactDrawer = ({ 
  action, 
  target, 
  risk, 
  policy,
  affectedApps = [],
  plan = [],
  postChecks = [],
  onAuditPreview,
  onConfirm,
  onRequestApproval
}: { 
  action: string, 
  target: string, 
  risk: RiskLevel, 
  policy: PolicyDecision,
  affectedApps?: string[],
  plan?: string[],
  postChecks?: string[],
  onAuditPreview?: () => void,
  onConfirm?: () => void,
  onRequestApproval?: () => void
}) => (
  <Sheet>
    <SheetTrigger asChild>
      <Button variant="outline" size="sm" className="h-7 text-[10px] uppercase font-bold text-blue-400">
        Impact <Info className="w-3 h-3 ml-1" />
      </Button>
    </SheetTrigger>
    <SheetContent className="bg-slate-950 border-l-slate-800 text-slate-200 w-[500px]">
      <SheetHeader>
        <SheetTitle className="text-white flex items-center gap-2">
          <Zap className="w-5 h-5 text-amber-500" /> Action Impact Analysis
        </SheetTitle>
      </SheetHeader>
      <div className="mt-8 space-y-8">
        <div className="grid grid-cols-2 gap-4">
          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Action / Target</p>
            <p className="text-xs font-bold text-white">{action} on {target}</p>
          </div>
          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Risk / Policy</p>
            <div className="flex items-center gap-2">
              <RiskBadge level={risk} />
              <PolicyBadge decision={policy} />
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-500" /> Blast Radius
          </h4>
          <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/10">
            <p className="text-xs text-slate-300 mb-3">Deze actie kan de volgende services beïnvloeden:</p>
            <div className="flex flex-wrap gap-2">
              {affectedApps.map(app => (
                <span key={app} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-rose-400 font-bold">{app}</span>
              ))}
              {affectedApps.length === 0 && <span className="text-xs text-slate-500 italic">Geen directe afhankelijkheden gedetecteerd.</span>}
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest flex items-center gap-2">
            <Zap className="w-4 h-4 text-blue-500" /> Execution Plan
          </h4>
          <div className="space-y-2">
            {plan.map((step, idx) => (
              <div key={idx} className="flex items-center gap-3 p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300">
                <span className="text-slate-600 font-mono">{idx + 1}.</span>
                {step}
              </div>
            ))}
          </div>
        </div>

        <div className="pt-6 border-t border-slate-800 space-y-3">
          {postChecks.length > 0 && (
            <div className="rounded-lg border border-emerald-500/10 bg-emerald-500/5 p-4">
              <p className="mb-3 text-[10px] font-bold uppercase tracking-widest text-emerald-400">Post-checks</p>
              <div className="space-y-2">
                {postChecks.map((check, idx) => (
                  <div key={idx} className="flex items-center gap-2 text-xs text-slate-400">
                    <Check className="h-3 w-3 text-emerald-500" />
                    {check}
                  </div>
                ))}
              </div>
            </div>
          )}
          {(onAuditPreview || onConfirm || onRequestApproval) ? (
            <div className="flex gap-3">
              {onAuditPreview && (
                <Button onClick={onAuditPreview} variant="outline" className="flex-1 bg-slate-900 border-slate-800 text-slate-300">
                  <History className="w-4 h-4 mr-2" /> Audit Preview
                </Button>
              )}
              {(onConfirm || onRequestApproval) && (
                <ActionButton decision={policy} risk={risk} label="Confirm Action" onExecute={onConfirm} onRequestApproval={onRequestApproval} className="flex-1" />
              )}
            </div>
          ) : (
            <div className="rounded-lg border border-blue-500/10 bg-blue-500/5 p-4 text-xs text-slate-300">
              Dit paneel is read-only. Gebruik de actieknop naast de analyse voor uitvoering of goedkeuring.
            </div>
          )}
        </div>
      </div>
    </SheetContent>
  </Sheet>
);

export const ActionPlanPreview = ({ plan, postChecks }: { plan: string[], postChecks: string[] }) => (
  <div className="space-y-6">
    <div className="bg-slate-950 rounded-lg p-4 border border-slate-800">
      <h4 className="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-3">Execution Plan</h4>
      <div className="space-y-2">
        {plan.map((step, idx) => (
          <div key={idx} className="flex items-center gap-3 text-xs text-slate-400">
            <div className="w-4 h-4 rounded-full bg-slate-900 border border-slate-800 flex items-center justify-center text-[8px] font-bold">
              {idx + 1}
            </div>
            {step}
          </div>
        ))}
      </div>
    </div>
    <div className="bg-emerald-500/5 rounded-lg p-4 border border-emerald-500/10">
      <h4 className="text-[10px] font-bold text-emerald-500 uppercase tracking-widest mb-3">Post-Execution Checks</h4>
      <div className="space-y-2">
        {postChecks.map((check, idx) => (
          <div key={idx} className="flex items-center gap-2 text-xs text-slate-400">
            <Check className="w-3 h-3 text-emerald-500" />
            {check}
          </div>
        ))}
      </div>
    </div>
  </div>
);

import { cn } from "@/lib/utils";
import { Status } from "@/types/appops";

interface StatusChipProps {
  status: Status | string;
  className?: string;
}

export const StatusChip = ({ status, className }: StatusChipProps) => {
  const getStatusStyles = (s: string) => {
    switch (s.toLowerCase()) {
      case 'healthy':
      case 'running':
      case 'success':
        return 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20';
      case 'warning':
      case 'starting':
        return 'bg-amber-500/10 text-amber-500 border-amber-500/20';
      case 'checking':
      case 'loading':
        return 'bg-blue-500/10 text-blue-500 border-blue-500/20';
      case 'unknown':
        return 'bg-amber-500/10 text-amber-400 border-amber-500/30';
      case 'critical':
      case 'unhealthy':
      case 'failed':
        return 'bg-rose-500/10 text-rose-500 border-rose-500/20';
      case 'stopped':
      case 'exited':
        return 'bg-slate-500/10 text-slate-300 border-slate-500/30';
      default:
        return 'bg-blue-500/10 text-blue-500 border-blue-500/20';
    }
  };

  const labelMap: Record<string, string> = {
    healthy: 'Gezond',
    running: 'Actief',
    warning: 'Waarschuwing',
    critical: 'Kritiek',
    unhealthy: 'Ongezond',
    stopped: 'Gestopt',
    starting: 'Starten...',
    checking: 'Checking',
    loading: 'Laden',
    unknown: 'Onbekend',
    success: 'Succes',
    failed: 'Gefaald'
  };

  return (
    <span className={cn(
      "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider",
      getStatusStyles(status),
      className
    )}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {labelMap[status.toLowerCase()] || status}
    </span>
  );
};

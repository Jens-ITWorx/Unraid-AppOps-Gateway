import { Card, CardContent } from "@/components/ui/card";
import { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

interface MetricCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: LucideIcon;
  trend?: {
    value: string;
    positive: boolean;
  };
  color?: "blue" | "emerald" | "amber" | "rose" | "indigo";
  className?: string;
}

export const MetricCard = ({ 
  title, 
  value, 
  subtitle, 
  icon: Icon, 
  trend, 
  color = "blue",
  className 
}: MetricCardProps) => {
  const colorStyles = {
    blue: "text-blue-500 bg-blue-500/10",
    emerald: "text-emerald-500 bg-emerald-500/10",
    amber: "text-amber-500 bg-amber-500/10",
    rose: "text-rose-500 bg-rose-500/10",
    indigo: "text-indigo-500 bg-indigo-500/10",
  };

  return (
    <Card className={cn("bg-slate-900/50 border-slate-800 overflow-hidden relative", className)}>
      <CardContent className="pt-6">
        <div className="flex items-center justify-between mb-4">
          <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">{title}</p>
          <div className={cn("p-2 rounded-lg", colorStyles[color])}>
            <Icon className="w-4 h-4" />
          </div>
        </div>
        
        <div className="flex items-baseline gap-2">
          <h3 className="text-2xl font-bold text-white">{value}</h3>
          {trend && (
            <span className={cn(
              "text-[10px] font-bold",
              trend.positive ? "text-emerald-500" : "text-rose-500"
            )}>
              {trend.value}
            </span>
          )}
        </div>
        
        {subtitle && (
          <p className="text-[10px] text-slate-500 mt-1 font-medium uppercase tracking-tight">
            {subtitle}
          </p>
        )}
        
        <div className="mt-4 h-1 w-full bg-slate-800 rounded-full overflow-hidden">
          <div className={cn(
            "h-full transition-all duration-500",
            color === 'blue' && "bg-blue-500",
            color === 'emerald' && "bg-emerald-500",
            color === 'amber' && "bg-amber-500",
            color === 'rose' && "bg-rose-500",
            color === 'indigo' && "bg-indigo-500",
          )} style={{ width: '70%' }} />
        </div>
      </CardContent>
    </Card>
  );
};
import { useMemo, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { cn } from "@/lib/utils";
import { ChevronDown, ChevronRight, ShieldCheck } from "lucide-react";
import { findActiveNavigationGroup, isNavigationActive, navigationGroups } from "@/lib/navigationGroups";

export const Sidebar = () => {
  const location = useLocation();
  const activeGroupLabel = useMemo(
    () => findActiveNavigationGroup(location.pathname)?.label,
    [location.pathname]
  );
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set(["Core"]));

  const toggleGroup = (label: string) => {
    setExpandedGroups((current) => {
      const next = new Set(current);
      if (next.has(label)) {
        next.delete(label);
      } else {
        next.add(label);
      }
      return next;
    });
  };

  return (
    <aside className="sticky top-0 flex h-screen w-[248px] flex-col border-r border-slate-800 bg-slate-950">
      <div className="border-b border-slate-800 px-5 py-5">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-blue-500/50 bg-blue-500/10">
            <ShieldCheck className="h-5 w-5 text-blue-400" />
          </div>
          <div className="min-w-0">
            <p className="font-display text-sm font-semibold leading-tight text-slate-100">UNRAID</p>
            <p className="font-mono text-[10px] font-semibold uppercase leading-tight text-blue-400">AppOps Gateway</p>
          </div>
        </div>
      </div>

      <div className="scrollbar-hide min-h-0 flex-1 overflow-y-auto px-3 py-4">
        <nav className="space-y-3" aria-label="Hoofdnavigatie">
          {navigationGroups.map((group) => {
            const isActiveGroup = activeGroupLabel === group.label;
            const isExpanded = isActiveGroup || expandedGroups.has(group.label);

            return (
              <div key={group.label} className="space-y-1">
                <button
                  type="button"
                  aria-expanded={isExpanded}
                  onClick={() => toggleGroup(group.label)}
                  className={cn(
                    "flex min-h-8 w-full items-center justify-between rounded px-2.5 py-1.5 font-mono text-[9px] font-semibold uppercase tracking-wider transition-colors",
                    isActiveGroup
                      ? "text-blue-300"
                      : "text-slate-500 hover:bg-slate-900 hover:text-slate-300"
                  )}
                >
                  <span>{group.label}</span>
                  {isExpanded ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                </button>

                {isExpanded && (
                  <div className="space-y-1">
                    {group.items.map((item) => {
                      const isActive = isNavigationActive(location.pathname, item);
                      return (
                        <Link
                          key={item.path}
                          to={item.path}
                          className={cn(
                            "group relative flex min-h-9 items-center justify-between rounded px-2.5 py-2 text-[13px] transition-colors",
                            isActive
                              ? "bg-slate-900 font-semibold text-blue-300 before:absolute before:inset-y-1 before:left-0 before:w-0.5 before:bg-blue-500"
                              : "text-slate-400 hover:bg-slate-900/80 hover:text-slate-100"
                          )}
                        >
                          <div className="flex items-center gap-3">
                            <item.icon className={cn("h-4 w-4", isActive ? "text-blue-400" : "text-slate-500 group-hover:text-slate-300")} />
                            {item.label}
                          </div>
                          {isActive && <ChevronRight className="h-3 w-3 text-blue-500" />}
                        </Link>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </nav>
      </div>
      <div className="border-t border-slate-800 px-5 py-3">
        <p className="font-mono text-[9px] font-semibold uppercase tracking-wider text-slate-600">
          Policy-driven control plane
        </p>
      </div>
    </aside>
  );
};

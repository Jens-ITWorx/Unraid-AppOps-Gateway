import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Shield, Activity, Server, Lock, Bell, Search, Menu, Zap } from "lucide-react";
import { StatusChip } from "./StatusChip";
import { appopsClient } from "@/api/appopsClient";
import { cn } from "@/lib/utils";
import { Button } from "./ui/button";
import { Sheet, SheetContent, SheetTrigger } from "./ui/sheet";
import { Sidebar } from "./Sidebar";
import { createCommandPaletteShortcutEvent } from "@/lib/commandPaletteShortcut";
import { useUserSession } from "@/hooks/useUserSession";

export const TopStatusBar = () => {
  const navigate = useNavigate();
  const session = useUserSession();
  const operatorUnlocked = session.permissions.some(permission => permission !== 'read');
  const summaryQuery = useQuery({
    queryKey: ['system-summary'],
    queryFn: () => appopsClient.getSystemSummary(),
    enabled: session.authenticated,
    refetchInterval: 30_000,
  });
  const notificationsQuery = useQuery({
    queryKey: ['notifications-summary'],
    queryFn: () => appopsClient.getNotificationSummary(),
    enabled: session.authenticated,
    refetchInterval: 30_000,
  });
  const summary = summaryQuery.data ?? null;
  const notifications = notificationsQuery.data ?? null;
  const summaryError = summaryQuery.isError;
  const isLoadingSummary = summaryQuery.isPending;

  return (
    <header className="h-14 min-w-0 sticky top-0 z-20 flex items-center justify-between gap-3 border-b border-slate-800 bg-slate-950 px-3 sm:px-4 lg:px-5">
      <div className="flex min-w-0 items-center gap-3 lg:gap-6">
        <div className="md:hidden">
          <Sheet>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon" className="text-slate-400" aria-label="Navigatie openen">
                <Menu className="w-5 h-5" />
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="p-0 w-64 bg-slate-950 border-r-slate-800">
              <Sidebar />
            </SheetContent>
          </Sheet>
        </div>

        <div className="hidden lg:flex items-center gap-2">
          <Activity className={cn(
            "h-4 w-4",
            summary?.gatewayHealth === "healthy"
              ? "text-emerald-500"
              : isLoadingSummary || summaryError
                ? "text-amber-500"
                : "text-rose-500"
          )} />
          <span className="text-xs font-medium text-slate-300">Gateway:</span>
          <StatusChip
            status={summary?.gatewayHealth ?? (isLoadingSummary ? "checking" : "unknown")}
            className="origin-left scale-90"
          />
        </div>
        
        <div className="hidden xl:block h-4 w-px bg-slate-800" />
        
        <div className="flex min-w-0 items-center gap-3 xl:gap-4">
          <div className="hidden xl:flex items-center gap-2 opacity-80">
            <Server className="w-3.5 h-3.5 text-slate-400" />
            <span className="text-[11px] text-slate-400 hidden sm:inline">Unraid:</span>
          <span className={cn(
              "text-[11px] font-bold",
              summary?.unraidStatus === 'connected' ? "text-emerald-500" : isLoadingSummary || summaryError ? "text-slate-500" : "text-rose-500"
            )}>
              {summary?.unraidStatus === 'connected' ? 'ONLINE' : isLoadingSummary ? 'CHECKING' : summaryError ? 'UNKNOWN' : 'OFFLINE'}
            </span>
          </div>
          <div className="hidden xl:flex items-center gap-2 opacity-80">
            <Shield className="w-3.5 h-3.5 text-slate-400" />
            <span className="text-[11px] text-slate-400">Portainer:</span>
          <span className={cn(
              "text-[11px] font-bold",
              summary?.portainerStatus === 'connected' ? "text-emerald-500" : isLoadingSummary || summaryError ? "text-slate-500" : "text-rose-500"
            )}>
              {summary?.portainerStatus === 'connected' ? 'CONNECTED' : isLoadingSummary ? 'CHECKING' : summaryError ? 'UNKNOWN' : summary?.portainerStatus === 'missing_config' ? 'MISSING CONFIG' : 'ERROR'}
            </span>
          </div>
        </div>
      </div>

      <div className="flex min-w-0 shrink-0 items-center gap-1.5 sm:gap-2 xl:gap-4">
        <Button
          variant="ghost"
          size="sm"
          className={operatorUnlocked ? "text-emerald-300" : "text-amber-300"}
          onClick={() => navigate("/settings?tab=security")}
          title="Gebruikersaccount en rechten"
        >
          <Lock className="h-4 w-4" />
          <span className="hidden 2xl:inline">{session.user?.role === 'admin' ? 'ADMIN' : operatorUnlocked ? 'GEBRUIKER' : 'READ-ONLY'}</span>
        </Button>
        {summary?.lastAction && (
          <div className="hidden 2xl:flex items-center gap-2 px-3 py-1 rounded border border-slate-800 bg-slate-900">
            <Zap className="w-3 h-3 text-blue-500" />
            <span className="font-mono text-[9px] font-semibold uppercase text-slate-500">Last</span>
            <span className="text-[10px] text-slate-300 font-mono truncate max-w-[150px]">{summary.lastAction}</span>
          </div>
        )}

        <Button 
          variant="ghost" 
          size="icon" 
          className="text-slate-400 hover:text-slate-200"
          onClick={() => document.dispatchEvent(createCommandPaletteShortcutEvent())}
          aria-label="Open zoeken"
          title="Zoeken"
        >
          <Search className="w-4 h-4" />
        </Button>

        <div className={cn(
          "hidden min-h-7 items-center gap-2 rounded border px-2.5 py-1 xl:flex",
          summary?.maintenanceMode ? "bg-amber-500/10 border-amber-500/20 text-amber-500" : "bg-slate-900 border-slate-800 text-slate-500"
        )}>
          <Lock className="w-3 h-3" />
          <span className="font-mono text-[9px] font-semibold uppercase tracking-wider">Maintenance {summary?.maintenanceMode ? 'ON' : 'OFF'}</span>
        </div>
        
        <Button
          type="button"
          variant="ghost"
          size="icon"
          className="relative text-slate-400 hover:text-slate-200"
          onClick={() => navigate("/notifications")}
          aria-label="Open notificaties"
          title="Notificaties"
        >
          <Bell className="w-4 h-4" />
          {notifications?.unreadCount && notifications.unreadCount > 0 ? (
            <span className="absolute -right-0.5 -top-0.5 min-w-4 rounded-full bg-blue-500 px-1 text-center text-[9px] font-bold leading-4 text-blue-950">
              {notifications.unreadCount > 9 ? "9+" : notifications.unreadCount}
            </span>
          ) : summary?.openIncidents && summary.openIncidents > 0 ? (
            <span className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full border border-slate-950 bg-rose-500" />
          ) : null}
        </Button>
        
        <div className="flex items-center gap-2 pl-2 lg:gap-3 xl:pl-4 border-l border-slate-800">
          <div className="text-right hidden xl:block">
            <p className="text-[11px] font-bold text-slate-200 leading-none">{session.user?.displayName || session.user?.email || 'Niet aangemeld'}</p>
            <p className="text-[9px] text-slate-500 uppercase tracking-widest mt-1">{session.user?.role === 'admin' ? 'Beheerder' : session.user?.role === 'read_only' ? 'Alleen lezen' : session.user?.role || 'Aanmelden'}</p>
          </div>
          <div className="flex h-8 w-8 items-center justify-center rounded-full border border-blue-500/50 bg-blue-500/10 font-mono text-[9px] font-bold text-blue-300">
            {session.user?.role === 'admin' ? "AD" : operatorUnlocked ? "OP" : "RO"}
          </div>
        </div>
      </div>
    </header>
  );
};

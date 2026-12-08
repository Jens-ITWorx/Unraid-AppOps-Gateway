import { Sidebar } from "./Sidebar";
import { TopStatusBar } from "./TopStatusBar";
import { CommandPalette } from "./CommandPalette";
import { ReactNode, useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { AlertTriangle, Boxes, CheckSquare, Settings, X } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { getSetupBannerKind, type SetupBannerKind } from "@/lib/setupBannerView";
import { getRouteContentWidthClass } from "@/lib/routeContentWidth";
import { OperatorReadOnlyBanner } from "./OperatorReadOnlyBanner";
import { getRouteDocumentTitle } from "@/lib/routeTitle";
import { setUserSessionStatus } from "@/api/userSession";
import { useUserSession } from "@/hooks/useUserSession";
import { SignInPanel } from "./SignInPanel";

interface AppShellProps {
  children: ReactNode;
}

export const AppShell = ({ children }: AppShellProps) => {
  const location = useLocation();
  const session = useUserSession();
  const [isMaintenance, setIsMaintenance] = useState(false);
  const [showBanner, setShowBanner] = useState(true);
  const [setupBannerKind, setSetupBannerKind] = useState<SetupBannerKind>("hidden");
  const contentWidthClass = getRouteContentWidthClass(location.pathname);

  useEffect(() => {
    document.title = session.authenticated ? getRouteDocumentTitle(location.pathname) : 'Aanmelden · AppOps Gateway';
  }, [location.pathname, session.authenticated]);

  useEffect(() => {
    let active = true;
    const refresh = () => appopsClient.getUserSession().then(status => {
      if (active) setUserSessionStatus(status);
    }).catch(() => { if (active) setUserSessionStatus({ authenticated: false, user: null, permissions: [] }); });
    void refresh();
    const interval = window.setInterval(() => void refresh(), 60000);
    window.addEventListener('focus', refresh);
    return () => { active = false; window.clearInterval(interval); window.removeEventListener('focus', refresh); };
  }, []);

  useEffect(() => {
    if (!session.authenticated) return;
    appopsClient.getSystemSummary().then(s => {
      setIsMaintenance(s.maintenanceMode);
    }).catch(() => setIsMaintenance(false));
    appopsClient.getSetupStatus().then(status => {
      setSetupBannerKind(getSetupBannerKind(status));
    }).catch(() => {
      setSetupBannerKind("hidden");
    });
  }, [session.authenticated]);

  const setupIncomplete = setupBannerKind === "setup_incomplete";
  const coveragePartial = setupBannerKind === "coverage_partial";
  const routeName = location.pathname === "/"
    ? "overview"
    : location.pathname.split("/").filter(Boolean).join("-");

  if (!session.authenticated) return <SignInPanel checkingSession={!session.ready} />;

  return (
    <div className="app-shell flex min-h-screen text-slate-200">
      <a href="#main-content" className="app-skip-link">Ga naar hoofdinhoud</a>
      <div className="hidden md:block">
        <Sidebar />
      </div>
      <div className="app-workspace flex min-w-0 flex-1 flex-col">
        {isMaintenance && showBanner && (
          <div className="flex items-center justify-between border-b border-amber-500/40 bg-amber-950 px-4 py-2 text-amber-100 animate-in slide-in-from-top duration-300">
            <div className="flex items-center gap-3 text-sm font-semibold">
              <AlertTriangle className="w-4 h-4" />
              <span>ONDERHOUDSMODUS ACTIEF: Automatisering en Voice commando's zijn gepauzeerd.</span>
            </div>
            <button
              type="button"
              aria-label="Melding sluiten"
              onClick={() => setShowBanner(false)}
              className="rounded p-1 text-amber-200 transition-colors hover:bg-amber-500/10 hover:text-white"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}
        {setupIncomplete && showBanner && (
          <div className="flex flex-col gap-2 border-b border-blue-500/30 bg-blue-950 px-4 py-2 text-blue-100 animate-in slide-in-from-top duration-300 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex items-center gap-3 text-sm font-semibold">
              <Settings className="w-4 h-4 text-blue-300" />
              <span>Setup nog niet voltooid. Verbind Portainer, draai discovery en review apps voordat je live gaat.</span>
            </div>
            <div className="flex flex-wrap gap-2">
              <Link to="/setup" className="inline-flex items-center rounded border border-blue-500/30 px-2 py-1 text-xs hover:bg-blue-500/10">
                <Settings className="mr-1 h-3 w-3" /> Open Setup
              </Link>
              <Link to="/inventory/discovery" className="inline-flex items-center rounded border border-blue-500/30 px-2 py-1 text-xs hover:bg-blue-500/10">
                <Boxes className="mr-1 h-3 w-3" /> Run Discovery
              </Link>
              <Link to="/apps" className="inline-flex items-center rounded border border-blue-500/30 px-2 py-1 text-xs hover:bg-blue-500/10">
                <CheckSquare className="mr-1 h-3 w-3" /> Review Apps
              </Link>
              <button
                type="button"
                aria-label="Melding sluiten"
                onClick={() => setShowBanner(false)}
                className="rounded p-1 transition-colors hover:bg-blue-500/10"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
        {coveragePartial && showBanner && (
          <div className="flex flex-col gap-2 border-b border-amber-500/30 bg-amber-950 px-4 py-2 text-amber-100 animate-in slide-in-from-top duration-300 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex items-center gap-3 text-sm font-semibold">
              <AlertTriangle className="w-4 h-4 text-amber-300" />
              <span>Setup is live-ready. Optionele connectorcoverage is nog gedeeltelijk.</span>
            </div>
            <div className="flex flex-wrap gap-2">
              <Link to="/setup" className="inline-flex items-center rounded border border-amber-500/30 px-2 py-1 text-xs hover:bg-amber-500/10">
                <Settings className="mr-1 h-3 w-3" /> Coverage aanvullen
              </Link>
              <button
                type="button"
                aria-label="Melding sluiten"
                onClick={() => setShowBanner(false)}
                className="rounded p-1 transition-colors hover:bg-amber-500/10"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
        <OperatorReadOnlyBanner />
        <TopStatusBar />
        <main id="main-content" tabIndex={-1} className="flex-1 overflow-y-auto px-4 py-5 md:px-6 md:py-6 2xl:px-8 2xl:py-7">
          <div className={`mx-auto w-full ${contentWidthClass}`}>
            <div className="app-route" data-route={routeName}>
          {children}
            </div>
          </div>
        </main>
      </div>
      <CommandPalette />
    </div>
  );
};

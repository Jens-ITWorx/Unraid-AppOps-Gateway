import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const readSource = (relativePath: string) =>
  readFileSync(new URL(`../${relativePath}`, import.meta.url), "utf8");

describe("responsive route hardening", () => {
  it("keeps shared data tables scrollable instead of compressing every column on small viewports", () => {
    const source = readSource("components/ui/table.tsx");

    assert.match(source, /overflow-auto/);
    assert.match(source, /min-w-\[720px\]/);
  });

  it("keeps shared tab lists within the viewport on tablet routes", () => {
    const source = readSource("components/ui/tabs.tsx");

    assert.match(source, /h-10 max-w-full/);
    assert.match(source, /justify-start overflow-x-auto/);
  });

  it("keeps operator detail sheets capped to the viewport width", () => {
    const containersSource = readSource("pages/Containers.tsx");
    const stacksSource = readSource("pages/Stacks.tsx");

    assert.match(containersSource, /w-\[min\(100vw,600px\)\]/);
    assert.match(stacksSource, /w-\[min\(100vw,600px\)\]/);
    assert.doesNotMatch(containersSource, /w-\[600px\]/);
    assert.doesNotMatch(stacksSource, /w-\[600px\]/);
  });

  it("lets route action groups wrap or stack on mobile viewports", () => {
    const routeSources = [
      "pages/Network.tsx",
      "pages/AiSecurityReviewer.tsx",
      "pages/AiRemediationPlanner.tsx",
      "pages/Audit.tsx",
      "pages/Settings.tsx",
      "pages/Secrets.tsx",
    ];

    for (const routeSource of routeSources) {
      const source = readSource(routeSource);
      assert.match(source, /flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap/);
    }
  });

  it("prevents AI security finding cards from forcing mobile grid width", () => {
    const source = readSource("pages/AiSecurityReviewer.tsx");

    assert.match(source, /grid min-w-0 gap-4 xl:grid-cols-\[minmax\(0,1fr\)_420px\]/);
    assert.match(source, /<FindingCard/);
    assert.match(source, /min-w-0 rounded-lg border border-slate-800/);
  });

  it("keeps the shared top bar compact on tablet when the sidebar is visible", () => {
    const source = readSource("components/TopStatusBar.tsx");

    assert.match(source, /<header className="h-14 min-w-0/);
    assert.match(source, /hidden lg:flex items-center gap-2/);
    assert.match(source, /hidden xl:flex items-center gap-2 opacity-80/);
    assert.match(source, /hidden 2xl:flex items-center gap-2 px-3 py-1/);
    assert.match(source, /hidden xl:block/);
    assert.doesNotMatch(source, /md:flex items-center gap-2/);
    assert.doesNotMatch(source, /hidden sm:block/);
  });

  it("lets the app shell and overview use wider responsive workspaces on ultrawide displays", () => {
    const shellSource = readSource("components/AppShell.tsx");
    const widthSource = readSource("lib/routeContentWidth.ts");
    const overviewSource = readSource("pages/Overview.tsx");

    assert.match(shellSource, /getRouteContentWidthClass\(location\.pathname\)/);
    assert.match(shellSource, /mx-auto w-full/);
    assert.doesNotMatch(shellSource, /max-w-7xl/);
    assert.match(widthSource, /overview: "max-w-\[118rem\]"/);
    assert.match(widthSource, /dense: "max-w-\[128rem\]"/);
    assert.match(overviewSource, /2xl:grid-cols-\[minmax\(0,1fr\)_440px\]/);
    assert.match(overviewSource, /2xl:h-\[340px\]/);
    assert.match(overviewSource, /grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap/);
    assert.match(overviewSource, /className="w-full bg-blue-600 hover:bg-blue-500 text-white sm:w-auto"/);
  });

  it("does not present unresolved network detail sources as live zero values", () => {
    const networkSource = readSource("pages/Network.tsx");

    assert.match(networkSource, /const \[detailsLoading, setDetailsLoading\] = useState\(true\)/);
    assert.match(networkSource, /detailsLoading\s+\? "Loading"\s+: "Unavailable"/);
    assert.match(networkSource, /rows\.length \? rows\.filter\(host => host\.enabled\)\.length : exposureRows\.length/);
    assert.match(networkSource, /outpostHealth\.available \? "Healthy" : "Unverified"/);
    assert.doesNotMatch(networkSource, /certificates\?\.total \?\? 0/);
    assert.doesNotMatch(networkSource, /outpostHealth\?\.available \? "Healthy" : "Unknown"/);
  });

  it("keeps high-density operational routes from reintroducing narrow desktop wrappers", () => {
    const commandSource = readSource("pages/CommandCenter.tsx");
    const appsSource = readSource("pages/Apps.tsx");
    const operationsSource = readSource("pages/OperationsMap.tsx");
    const inventorySource = readSource("pages/Inventory.tsx");
    const networkSource = readSource("pages/Network.tsx");

    assert.match(commandSource, /<div className="w-full space-y-8">/);
    assert.doesNotMatch(commandSource, /max-w-6xl/);
    assert.match(commandSource, /h-auto w-full min-w-0 items-start justify-start whitespace-normal p-4 text-left/);
    assert.match(commandSource, /<span className="min-w-0 flex-1">/);
    assert.match(appsSource, /lg:grid-cols-3 2xl:grid-cols-4/);
    assert.match(operationsSource, /lg:grid-cols-\[minmax\(0,1fr\)_360px\]/);
    assert.match(operationsSource, /2xl:grid-cols-\[minmax\(0,1fr\)_440px\]/);
    assert.match(inventorySource, /xl:grid-cols-2 2xl:grid-cols-3/);
    assert.match(networkSource, /xl:grid-cols-3 2xl:grid-cols-4/);
  });

  it("lets app cards and app detail actions fit tablet content width", () => {
    const appsSource = readSource("pages/Apps.tsx");
    const appDetailSource = readSource("pages/AppDetail.tsx");

    assert.match(appsSource, /mb-4 flex min-w-0 flex-col gap-3 sm:flex-row sm:items-start sm:justify-between/);
    assert.match(appsSource, /flex shrink-0 flex-row items-center gap-2 sm:flex-col sm:items-end/);
    assert.match(appDetailSource, /flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap xl:w-auto xl:justify-end/);
    assert.match(appDetailSource, /className="w-full sm:w-auto"/);
  });

  it("extends remaining data-heavy routes without forcing page-wide overflow", () => {
    const appDetailSource = readSource("pages/AppDetail.tsx");
    const appDetailActionsSource = readSource("components/AppDetailActionPanel.tsx");
    const storageSource = readSource("pages/Storage.tsx");
    const safetySource = readSource("pages/Safety.tsx");
    const connectorsSource = readSource("pages/Connectors.tsx");
    const aiChatSource = readSource("pages/ai/AIChat.tsx");
    const aiToolsSource = readSource("pages/ai/AITools.tsx");
    const commandSource = readSource("pages/CommandCenter.tsx");
    const mediaSource = readSource("pages/MediaPipeline.tsx");
    const unraidSource = readSource("pages/Unraid.tsx");

    assert.match(appDetailSource, /lg:grid-cols-\[minmax\(0,1fr\)_340px\]/);
    assert.match(appDetailSource, /2xl:grid-cols-\[minmax\(0,1fr\)_420px\]/);
    assert.match(appDetailActionsSource, /lg:grid-cols-3 2xl:grid-cols-4/);
    assert.match(storageSource, /lg:grid-cols-\[minmax\(0,1fr\)_340px\]/);
    assert.match(storageSource, /min-w-0 overflow-hidden border-slate-800/);
    assert.match(storageSource, /max-w-full overflow-x-auto/);
    assert.match(storageSource, /min-w-\[760px\] w-full border-collapse/);
    assert.match(storageSource, /xl:grid-cols-4 2xl:grid-cols-5/);
    assert.match(safetySource, /xl:grid-cols-3 2xl:grid-cols-4/);
    assert.match(connectorsSource, /xl:grid-cols-2 2xl:grid-cols-3/);
    assert.match(aiChatSource, /w-full max-w-\[96rem\]/);
    assert.match(aiChatSource, /max-w-\[min\(80%,52rem\)\]/);
    assert.match(aiToolsSource, /lg:grid-cols-\[minmax\(0,1fr\)_340px\]/);
    assert.match(aiToolsSource, /overflow-hidden bg-slate-900\/50 border-slate-800/);
    assert.match(aiToolsSource, /grid gap-3 p-4 sm:hidden/);
    assert.match(aiToolsSource, /hidden max-w-full overflow-x-auto sm:block/);
    assert.match(aiToolsSource, /min-w-\[760px\] w-full text-left border-collapse/);
    assert.match(commandSource, /lg:grid-cols-3 2xl:grid-cols-4/);
    assert.match(mediaSource, /xl:grid-cols-3 2xl:grid-cols-4/);
    assert.match(unraidSource, /xl:grid-cols-3 2xl:grid-cols-4/);
  });

  it("keeps notification rules usable while the slower event inbox read is still loading", () => {
    const source = readSource("pages/Notifications.tsx");

    assert.match(source, /const \[eventsLoading, setEventsLoading\] = useState\(true\)/);
    assert.match(source, /Promise\.allSettled\(\[\s*appopsClient\.getNotificationSummary\(\),\s*appopsClient\.getNotificationRules\(\),\s*appopsClient\.getNotificationChannels\(\),\s*\] as const\)/);
    assert.match(source, /Event inbox laden\. Rules, channels en deliverystatus blijven alvast zichtbaar\./);
    assert.match(source, /!eventsLoading && !hasMoreEvents && filteredEvents\.length === 0/);
    assert.doesNotMatch(source, /const nextEvents = await appopsClient\.getNotificationEvents\(\);\s*const \[nextSummary/);
  });
});

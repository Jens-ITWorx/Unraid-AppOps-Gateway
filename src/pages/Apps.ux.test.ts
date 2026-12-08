import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const appsSource = readFileSync(new URL("./Apps.tsx", import.meta.url), "utf8");
const commandSource = readFileSync(new URL("./CommandCenter.tsx", import.meta.url), "utf8");
const shellSource = readFileSync(new URL("../components/AppShell.tsx", import.meta.url), "utf8");
const routeTitleSource = readFileSync(new URL("../lib/routeTitle.ts", import.meta.url), "utf8");

test("apps bounds the large catalog and labels its search field", () => {
  assert.match(appsSource, /const pageSize = 24/);
  assert.match(appsSource, /const visibleApps = filteredApps\.slice/);
  assert.match(appsSource, /visibleApps\.map\(app =>/);
  assert.match(appsSource, /aria-label="Apps zoeken"/);
  assert.match(appsSource, /aria-label="Paginering applicaties"/);
});

test("command inputs have persistent accessible names", () => {
  assert.match(commandSource, /aria-label="Opdracht voor Command Center"/);
  assert.match(commandSource, /aria-label="Actieregister doorzoeken"/);
});

test("the app shell sets a route-specific document title", () => {
  assert.match(shellSource, /document\.title =/);
  assert.match(shellSource, /location\.pathname/);
  assert.match(shellSource, /getRouteDocumentTitle/);
  assert.match(routeTitleSource, /Unraid AppOps Gateway/);
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./Integrations.tsx", import.meta.url), "utf8");
const flowSource = readFileSync(new URL("../components/integrations/GovernedIntegrationFlow.tsx", import.meta.url), "utf8");
const clipboardSource = readFileSync(new URL("../lib/clipboard.ts", import.meta.url), "utf8");

test("locked integration status stays unknown instead of reporting false outages", () => {
  assert.match(source, /if \(unavailable\) return "warning"/);
  assert.match(source, /RAG-status is onbekend totdat je opnieuw bent aangemeld/);
  assert.match(source, /statusQuery\.isError \? "ONBEKEND"/);
});

test("locked integration controls stay disabled until operator authorization returns", () => {
  assert.match(source, /disabled=\{statusQuery\.isError \|\| reindexMutation\.isPending\}/);
  assert.match(source, /const canQuery = ragReadyForQuery/);
  assert.match(source, /<form[^>]+onSubmit=\{submitQuery\}/);
  assert.match(source, /<Button type="submit" disabled=\{!canQuery\}>/);
  assert.doesNotMatch(source, /onKeyDown=/);
});

test("integration status uses verified runtime states and stops locked polling", () => {
  assert.match(source, /state === "listening" \|\| state === "reachable"/);
  assert.match(source, /query\.state\.status === "error" \? false : 30_000/);
  assert.match(source, /USER_SESSION_EVENT/);
  assert.match(source, /laatst geverifieerd/);
  assert.match(source, /Workflowstatus/);
});

test("copy controls report success and failure accessibly through shared toasts", () => {
  assert.match(source, /copyTextToClipboard\(value\)/);
  assert.match(source, /showSuccess\(`\$\{label\} gekopieerd\.`\)/);
  assert.match(source, /showError\(`\$\{label\} kon niet worden gekopieerd\.`\)/);
  assert.match(clipboardSource, /window\.isSecureContext/);
  assert.match(clipboardSource, /document\.execCommand\("copy"\)/);
});

test("the cockpit visualizes the governed machine boundary as an interactive two-lane flow", () => {
  assert.match(source, /GovernedIntegrationFlow/);
  assert.match(flowSource, /Contextlane/);
  assert.match(flowSource, /Actionlane/);
  assert.match(flowSource, /Geen execute-endpoint/);
  assert.match(flowSource, /aria-pressed=\{selected\}/);
  assert.match(flowSource, /aria-live="polite"/);
  assert.match(flowSource, /aria-controls="integration-flow-detail"/);
});

test("runtime safety messaging never claims a green boundary before verification", () => {
  assert.match(source, /Executiegrens niet geverifieerd/);
  assert.match(source, /role=\{boundaryCritical \? "alert" : "status"\}/);
  assert.match(source, /getIntegrationRuntimeStates\(status, statusQuery\.isPending, statusQuery\.isError\)/);
  assert.match(source, /Opnieuw controleren/);
  assert.match(source, /<StatusChip status=\{runtimeStates\.rag\}/);
  assert.match(source, /RAG-query's zijn fail-closed/);
});

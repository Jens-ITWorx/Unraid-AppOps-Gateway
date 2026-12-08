import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./Inventory.tsx", import.meta.url), "utf8");

test("inventory loads live ledger sources independently and keeps partial data visible", () => {
  assert.match(source, /Promise\.allSettled/);
  assert.match(source, /setPartialLoadWarning/);
  assert.match(source, /setReviewRecordsLoaded\(true\)/);
  assert.match(source, /Beschikbare ledgerdata blijft zichtbaar/);
  assert.doesNotMatch(source, /await Promise\.all\(\[/);
});

test("inventory does not claim discovery is empty after a blocking load failure", () => {
  assert.match(source, /!loadError && reviewRecordsLoaded && !summary\.missingConfig && containers\.length === 0/);
});

test("large inventory reads use a dedicated timeout budget", () => {
  const clientSource = readFileSync(new URL("../api/liveClient.ts", import.meta.url), "utf8");
  assert.match(clientSource, /const inventoryConfig[\s\S]*requestTimeoutMs: 30000/);
  assert.match(clientSource, /const containerListConfig[\s\S]*requestTimeoutMs: 30000/);
  assert.match(clientSource, /getDiscoveredContainers[\s\S]*inventoryConfig/);
  assert.match(clientSource, /getInventoryDrift[\s\S]*inventoryConfig/);
  assert.match(clientSource, /includeStats \? containerStatsConfig : containerListConfig/);
});

test("inventory uses the compact canonical app catalog for mapping choices", () => {
  assert.match(source, /appopsClient\.getApps\(false\)/);
  assert.doesNotMatch(source, /appopsClient\.getInventoryApps\(\)/);
});

test("inventory bounds review card rendering with operator pagination", () => {
  assert.match(source, /const REVIEW_PAGE_SIZE = 24/);
  assert.match(source, /reviewQueue\.items\.slice\(offset, offset \+ REVIEW_PAGE_SIZE\)/);
  assert.match(source, /pagedReviewItems\.map\(container =>/);
  assert.match(source, /Resultaten \{reviewPageStart\}-\{reviewPageEnd\} van \{reviewQueue\.items\.length\}/);
});

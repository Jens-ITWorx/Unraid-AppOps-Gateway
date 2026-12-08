import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./AIDashboard.tsx", import.meta.url), "utf8");

test("AI dashboard loads recommendations fail-soft beside the required summary", () => {
  assert.match(source, /Promise\.allSettled/);
  assert.match(source, /setRecs\(.*\[\]/s);
  assert.doesNotMatch(source, /await Promise\.all\(\[/);
});

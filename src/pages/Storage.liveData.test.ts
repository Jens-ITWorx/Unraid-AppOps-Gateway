import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./Storage.tsx", import.meta.url), "utf8");
const typesSource = readFileSync(new URL("../types/appops.ts", import.meta.url), "utf8");

test("storage page renders live storage pools from the storage summary contract", () => {
  assert.match(typesSource, /storagePools\?:/);
  assert.match(source, /summary\?\.storagePools/);
  assert.match(source, /Storage Pools/);
  assert.match(source, /nearFullPools/);
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./appopsClient.ts", import.meta.url), "utf8");
const liveClientSource = readFileSync(new URL("./liveClient.ts", import.meta.url), "utf8");

test("appops client is live-only and never instantiates mock data", () => {
  assert.match(source, /createLiveClient/);
  assert.match(source, /mode\(\)[\s\S]+live/);
  assert.doesNotMatch(source, /createMockClient|mockClient|mockData|aiMockData|VITE_APPOPS_API_MODE|API_MODE|liveOnly|withFallback/);
});

test("browser client never embeds the Home Assistant voice token", () => {
  assert.doesNotMatch(liveClientSource, /VITE_APPOPS_VOICE_TOKEN|voiceToken|\/api\/voice\//);
  assert.match(liveClientSource, /\/api\/operator\/voice\//);
});

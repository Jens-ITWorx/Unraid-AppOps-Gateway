import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./Notifications.tsx", import.meta.url), "utf8");
const clientSource = readFileSync(new URL("../api/liveClient.ts", import.meta.url), "utf8");

test("notification history is progressively pageable instead of silently truncated", () => {
  assert.match(source, /NOTIFICATION_EVENT_PAGE_SIZE = 100/);
  assert.match(source, /const loadEvents = useCallback\(async \(offset = 0\)/);
  assert.match(source, /const append = offset > 0/);
  assert.match(source, /limit: NOTIFICATION_EVENT_PAGE_SIZE \+ 1/);
  assert.match(source, /Oudere events laden/);
  assert.match(source, /loadEvents\(events\.length\)/);
  assert.match(source, /!eventsLoading && !hasMoreEvents && filteredEvents\.length === 0/);
  assert.match(clientSource, /params\.set\('offset', String\(options\.offset\)\)/);
  assert.match(clientSource, /include_dismissed/);
});

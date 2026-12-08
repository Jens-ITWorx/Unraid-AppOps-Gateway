import assert from "node:assert/strict";
import test from "node:test";

import { getAiChatSuggestedActionNotice } from "./aiChatView.ts";

test("AI chat suggested actions are presented as advisory copy only", () => {
  const notice = getAiChatSuggestedActionNotice(["container.restart", "widefrog.retry_failed"]);

  assert.equal(notice.executionCopyAllowed, false);
  assert.match(notice.title, /Advisory/i);
  assert.deepEqual(notice.items, ["container.restart", "widefrog.retry_failed"]);
});

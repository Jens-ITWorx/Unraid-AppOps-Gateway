import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { buildContainerLogExportText, safeContainerLogFilename } from "./containerLogExport.ts";

describe("containerLogExport", () => {
  it("builds stable safe filenames", () => {
    assert.equal(safeContainerLogFilename("Authentik Worker / Prod"), "appops-authentik-worker-prod-logs.txt");
    assert.equal(safeContainerLogFilename("  "), "appops-container-logs.txt");
  });

  it("marks log exports as backend-redacted text", () => {
    const text = buildContainerLogExportText({
      containerName: "widefrog",
      containerId: "abc123",
      status: "ok",
      exportedAt: "2026-07-04T10:00:00.000Z",
      logs: ["INFO started", "WARN retry"],
    });

    assert.match(text, /container=widefrog/);
    assert.match(text, /containerId=abc123/);
    assert.match(text, /status=ok/);
    assert.match(text, /redaction=backend-applied/);
    assert.match(text, /INFO started/);
  });
});

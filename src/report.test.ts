import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { exitCodeForFindings, formatReport } from "./report.js";
import type { AuditReport } from "./types.js";
import { summarize } from "./types.js";

describe("formatReport", () => {
  it("renders json", () => {
    const report: AuditReport = {
      target: "demo",
      kind: "package",
      packageName: "demo",
      version: "1.0.0",
      scannerVersion: 2,
      findings: [],
      summary: summarize([]),
      scannedAt: "2026-01-01T00:00:00.000Z",
    };
    const out = formatReport(report, { json: true });
    assert.equal(JSON.parse(out).packageName, "demo");
  });
});

describe("exitCodeForFindings", () => {
  it("fails on high by default", () => {
    assert.equal(
      exitCodeForFindings([{ id: "x", severity: "high", title: "t", detail: "d" }]),
      1,
    );
    assert.equal(
      exitCodeForFindings([{ id: "x", severity: "low", title: "t", detail: "d" }]),
      0,
    );
  });
});

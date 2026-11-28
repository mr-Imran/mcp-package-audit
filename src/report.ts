import type { AuditReport, Finding, Severity } from "./types.js";
import { SEVERITY_ORDER, maxSeverity } from "./types.js";

const COLORS = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  magenta: "\x1b[35m",
};

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: COLORS.red + COLORS.bold,
  high: COLORS.red,
  medium: COLORS.yellow,
  low: COLORS.cyan,
  info: COLORS.dim,
};

export function formatReport(
  report: AuditReport,
  opts: { color?: boolean; json?: boolean } = {},
): string {
  if (opts.json) return JSON.stringify(report, null, 2);

  const color = opts.color !== false && process.stdout.isTTY;
  const c = (code: string, text: string) =>
    color ? `${code}${text}${COLORS.reset}` : text;

  const lines: string[] = [];
  lines.push(c(COLORS.bold, `mcp-package-audit`) + c(COLORS.dim, ` — ${report.target}`));
  lines.push(
    c(
      COLORS.dim,
      `kind=${report.kind}` +
        (report.packageName ? ` package=${report.packageName}` : "") +
        (report.version ? `@${report.version}` : "") +
        ` scanner=v${report.scannerVersion}` +
        ` scanned=${report.scannedAt}`,
    ),
  );
  lines.push("");

  const worst = maxSeverity(report.findings);
  if (!worst) {
    lines.push(c(COLORS.green, "No findings."));
    return lines.join("\n");
  }

  const counts = SEVERITY_ORDER
    .filter((s) => report.summary[s] > 0)
    .map((s) => `${s}=${report.summary[s]}`)
    .join("  ");
  lines.push(c(COLORS.bold, `Summary:`) + ` ${counts}`);
  lines.push("");

  const sorted = [...report.findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );

  for (const f of sorted) {
    lines.push(
      `${c(SEVERITY_COLOR[f.severity], f.severity.toUpperCase().padEnd(8))} ${c(COLORS.bold, f.title)}`,
    );
    lines.push(`         ${f.detail}`);
    if (f.evidence) {
      lines.push(c(COLORS.dim, `         evidence: ${truncate(f.evidence, 160)}`));
    }
    lines.push(c(COLORS.dim, `         id: ${f.id}`));
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}

function truncate(s: string, n: number): string {
  const oneLine = s.replace(/\s+/g, " ").trim();
  return oneLine.length <= n ? oneLine : `${oneLine.slice(0, n - 1)}…`;
}

export function exitCodeForFindings(
  findings: Finding[],
  failOn: Severity = "high",
): number {
  const threshold = SEVERITY_ORDER.indexOf(failOn);
  for (const f of findings) {
    if (SEVERITY_ORDER.indexOf(f.severity) <= threshold) return 1;
  }
  return 0;
}

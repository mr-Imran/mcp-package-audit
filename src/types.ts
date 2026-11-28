export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  evidence?: string;
}

export interface PackageMeta {
  name: string;
  version: string;
  description?: string;
  repository?: unknown;
  homepage?: string;
  license?: unknown;
  author?: unknown;
  maintainers?: unknown[];
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  bin?: string | Record<string, string>;
  keywords?: string[];
  _npmUser?: unknown;
  dist?: {
    tarball?: string;
    integrity?: string;
    shasum?: string;
    attestations?: unknown;
  };
  publishConfig?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface AuditReport {
  target: string;
  kind: "package" | "local" | "agent-config";
  packageName?: string;
  version?: string;
  /** npm dist.integrity when verified / used as cache key. */
  integrity?: string;
  /** Detection brain version — bump when rules change. */
  scannerVersion: number;
  findings: Finding[];
  summary: Record<Severity, number>;
  scannedAt: string;
}

export const SEVERITY_ORDER: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

export function emptySummary(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function summarize(findings: Finding[]): Record<Severity, number> {
  const summary = emptySummary();
  for (const f of findings) summary[f.severity] += 1;
  return summary;
}

export function maxSeverity(findings: Finding[]): Severity | null {
  for (const s of SEVERITY_ORDER) {
    if (findings.some((f) => f.severity === s)) return s;
  }
  return null;
}

/** Dedupe by rule id + path evidence — one hit per rule/file, not per match. */
export function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.id}|${f.severity}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

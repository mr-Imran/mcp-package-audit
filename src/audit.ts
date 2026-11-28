import { existsSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { scanAgentConfigs } from "./agent-config.js";
import { cacheKey, defaultCache } from "./cache.js";
import { mapPool } from "./concurrency.js";
import { AuditError } from "./errors.js";
import { verifySri } from "./integrity.js";
import { LIMITS } from "./limits.js";
import { downloadTarball, fetchPackageMeta, splitSpec } from "./registry.js";
import { auditPackageMeta, auditSourceText } from "./rules.js";
import { auditTarballContents } from "./tarball.js";
import type { AuditReport, Finding, PackageMeta } from "./types.js";
import { dedupeFindings, summarize } from "./types.js";
import { SCANNER_VERSION } from "./version.js";

export interface AuditPackageOptions {
  /** Skip downloading / scanning the published tarball. */
  metaOnly?: boolean;
  /** Bypass in-process cache. */
  noCache?: boolean;
}

function readLocalPackageJson(dir: string): PackageMeta {
  const pkgPath = join(dir, "package.json");
  if (!existsSync(pkgPath)) {
    throw new AuditError("NOT_FOUND", `No package.json found in ${dir}`);
  }
  try {
    const raw = JSON.parse(readFileSync(pkgPath, "utf8")) as PackageMeta;
    if (!raw.name) raw.name = "(local)";
    if (!raw.version) raw.version = "0.0.0";
    return raw;
  } catch (err) {
    throw new AuditError("PARSE", `Invalid package.json in ${dir}`, err);
  }
}

function makeReport(
  partial: Omit<AuditReport, "scannerVersion" | "summary" | "scannedAt" | "findings"> & {
    findings: Finding[];
  },
): AuditReport {
  const findings = dedupeFindings(partial.findings);
  return {
    ...partial,
    findings,
    summary: summarize(findings),
    scannerVersion: SCANNER_VERSION,
    scannedAt: new Date().toISOString(),
  };
}

export async function auditPackage(
  spec: string,
  options: AuditPackageOptions = {},
): Promise<AuditReport> {
  const findings: Finding[] = [];
  let meta: PackageMeta;
  let kind: AuditReport["kind"] = "package";
  let target = spec;
  let integrity: string | undefined;

  const localPath = resolve(spec);
  const isLocal =
    spec === "." ||
    spec === "./" ||
    existsSync(join(localPath, "package.json"));

  if (isLocal) {
    kind = "local";
    const dir = spec === "." || spec === "./" ? process.cwd() : localPath;
    target = dir;
    meta = readLocalPackageJson(dir);
    findings.push(...auditPackageMeta(meta));

    if (!options.metaOnly) {
      for (const file of collectLocalEntrypoints(dir, meta)) {
        try {
          const st = statSync(file);
          if (st.size > LIMITS.maxFileScanBytes) continue;
          const text = readFileSync(file, "utf8");
          if (text.includes("\u0000")) continue;
          findings.push(...auditSourceText(relative(dir, file) || file, text));
        } catch {
          // ignore unreadable
        }
      }
    }

    return makeReport({
      target,
      kind,
      packageName: meta.name,
      version: meta.version,
      findings,
    });
  }

  const [name, version] = splitSpec(spec);
  meta = await fetchPackageMeta(name, version);
  integrity = typeof meta.dist?.integrity === "string" ? meta.dist.integrity : undefined;

  const key = cacheKey(meta.name, meta.version, integrity, options.metaOnly);
  if (!options.noCache) {
    const cached = defaultCache.get(key);
    if (cached) return cached;
  }

  findings.push(...auditPackageMeta(meta));

  if (!options.metaOnly && meta.dist?.tarball) {
    try {
      const tarball = await downloadTarball(meta.dist.tarball);
      if (integrity) {
        try {
          verifySri(tarball, integrity, `${meta.name}@${meta.version}`);
        } catch (err) {
          findings.push({
            id: "integrity-mismatch",
            severity: "critical",
            title: "Tarball failed dist.integrity verification",
            detail: err instanceof Error ? err.message : String(err),
          });
          // Still attempt heuristic scan — mismatch itself is the critical signal
        }
      } else {
        findings.push({
          id: "missing-integrity",
          severity: "medium",
          title: "Registry metadata has no dist.integrity",
          detail: "Cannot verify tarball authenticity against SRI hash.",
        });
      }
      findings.push(...auditTarballContents(tarball));
    } catch (err) {
      findings.push({
        id: "tarball-download-failed",
        severity: "medium",
        title: "Could not download package tarball for deep scan",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const report = makeReport({
    target: `${meta.name}@${meta.version}`,
    kind,
    packageName: meta.name,
    version: meta.version,
    integrity,
    findings,
  });

  if (!options.noCache) defaultCache.set(key, report);
  return report;
}

export async function auditAgentConfig(
  cwd: string = process.cwd(),
  configPaths?: string[],
  options: {
    alsoAuditPackages?: boolean;
    metaOnly?: boolean;
    concurrency?: number;
  } = {},
): Promise<AuditReport[]> {
  const scans = scanAgentConfigs(cwd, configPaths);
  const reports: AuditReport[] = [];
  const concurrency = options.concurrency ?? LIMITS.concurrency;

  for (const scan of scans) {
    reports.push(
      makeReport({
        target: scan.configPath,
        kind: "agent-config",
        findings: scan.findings,
      }),
    );

    if (options.alsoAuditPackages === false) continue;

    const hints = scan.packageHints.slice(0, LIMITS.maxPackageHints);
    const packageReports = await mapPool(hints, concurrency, async (hint) => {
      try {
        return await auditPackage(hint, { metaOnly: options.metaOnly });
      } catch (err) {
        return makeReport({
          target: hint,
          kind: "package",
          packageName: hint,
          findings: [
            {
              id: `hint-audit-failed:${hint}`,
              severity: "medium",
              title: `Could not audit hinted package ${hint}`,
              detail: err instanceof Error ? err.message : String(err),
            },
          ],
        });
      }
    });
    reports.push(...packageReports);
  }

  return reports;
}

function collectLocalEntrypoints(dir: string, meta: PackageMeta): string[] {
  const files: string[] = [];
  const add = (rel?: string) => {
    if (!rel || typeof rel !== "string") return;
    const p = join(dir, rel);
    if (existsSync(p) && statSync(p).isFile()) files.push(p);
  };
  add(typeof meta.main === "string" ? meta.main : undefined);
  add(typeof meta.module === "string" ? (meta.module as string) : undefined);
  if (typeof meta.bin === "string") add(meta.bin);
  else if (meta.bin && typeof meta.bin === "object") {
    for (const v of Object.values(meta.bin)) add(v);
  }
  for (const s of ["index.js", "dist/index.js", "dist/cli.js"]) add(s);
  return [...new Set(files)].slice(0, 20);
}

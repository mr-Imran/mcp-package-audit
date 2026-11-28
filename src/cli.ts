#!/usr/bin/env node
/**
 * Thin CLI shell — parse args, call library, map exit codes.
 * Keep imports light; heavy work stays in audit/*.
 */
import { AuditError, toAuditError } from "./errors.js";
import type { AuditReport, Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";

function printHelp(): void {
  console.log(`
mcp-package-audit — audit MCP packages & agent configs for supply-chain risk

Usage:
  npx mcp-package-audit                         Audit current directory package.json
  npx mcp-package-audit <pkg[@version]>         Audit a package from the npm registry
  npx mcp-package-audit pkg <name>              Same as above (explicit)
  npx mcp-package-audit --config [path...]      Scan Cursor/Claude MCP configs
  npx mcp-package-audit --help

Options:
  --config, -c [path]   Scan agent MCP configs (auto-discover if no path)
  --meta-only           Skip tarball / deep source scan
  --json                Output JSON
  --fail-on <level>     Exit 1 on this severity or worse (default: high)
                        levels: critical|high|medium|low|info
  --no-color            Disable ANSI colors
  --no-packages         With --config, do not also audit hinted npm packages
  --no-cache            Bypass in-process audit cache
  -h, --help            Show help

Exit codes: 0 ok · 1 findings ≥ fail-on · 2 usage · 3 network/not-found

Examples:
  npx mcp-package-audit @modelcontextprotocol/server-filesystem
  npx mcp-package-audit --config
  npx audit-mcp pkg lodash --meta-only --json
`.trim());
}

function parseArgs(argv: string[]) {
  const args = argv.slice(2);
  const positional: string[] = [];
  const configPaths: string[] = [];
  let configMode = false;
  let metaOnly = false;
  let json = false;
  let color = true;
  let alsoPackages = true;
  let noCache = false;
  let failOn: Severity = "high";
  let help = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-h" || a === "--help") {
      help = true;
    } else if (a === "--json") {
      json = true;
    } else if (a === "--meta-only") {
      metaOnly = true;
    } else if (a === "--no-color") {
      color = false;
    } else if (a === "--no-packages") {
      alsoPackages = false;
    } else if (a === "--no-cache") {
      noCache = true;
    } else if (a === "--fail-on") {
      const level = args[++i];
      if (!level || !SEVERITY_ORDER.includes(level as Severity)) {
        throw new AuditError("USAGE", `Invalid --fail-on level: ${level ?? "(missing)"}`);
      }
      failOn = level as Severity;
    } else if (a === "--config" || a === "-c") {
      configMode = true;
      const next = args[i + 1];
      if (next && !next.startsWith("-")) {
        configPaths.push(next);
        i++;
        while (args[i + 1] && !args[i + 1]!.startsWith("-") && args[i + 1] !== "pkg") {
          const candidate = args[i + 1]!;
          if (
            candidate.includes("/") ||
            candidate.includes("\\") ||
            candidate.endsWith(".json")
          ) {
            configPaths.push(candidate);
            i++;
          } else break;
        }
      }
    } else if (a === "pkg") {
      const name = args[++i];
      if (!name) throw new AuditError("USAGE", "Missing package name after pkg");
      positional.push(name);
    } else if (a.startsWith("-")) {
      throw new AuditError("USAGE", `Unknown option: ${a}`);
    } else {
      positional.push(a);
    }
  }

  return {
    help,
    configMode,
    configPaths,
    positional,
    metaOnly,
    json,
    color,
    alsoPackages,
    noCache,
    failOn,
  };
}

async function main(): Promise<number> {
  let opts;
  try {
    opts = parseArgs(process.argv);
  } catch (err) {
    const e = toAuditError(err);
    console.error(e.message);
    printHelp();
    return e.exitCode;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  // Lazy-load heavy modules after help/usage paths
  const { auditAgentConfig, auditPackage } = await import("./audit.js");
  const { exitCodeForFindings, formatReport } = await import("./report.js");

  const reports: AuditReport[] = [];

  try {
    if (opts.configMode) {
      reports.push(
        ...(await auditAgentConfig(
          process.cwd(),
          opts.configPaths.length ? opts.configPaths : undefined,
          {
            alsoAuditPackages: opts.alsoPackages,
            metaOnly: opts.metaOnly,
          },
        )),
      );
    } else {
      const target = opts.positional[0] ?? ".";
      reports.push(
        await auditPackage(target, {
          metaOnly: opts.metaOnly,
          noCache: opts.noCache,
        }),
      );
    }
  } catch (err) {
    const e = toAuditError(err);
    console.error(`Error: ${e.message}`);
    return e.exitCode;
  }

  if (opts.json) {
    console.log(
      JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2),
    );
  } else {
    for (let i = 0; i < reports.length; i++) {
      if (i > 0) console.log("\n" + "-".repeat(60) + "\n");
      console.log(formatReport(reports[i]!, { color: opts.color, json: false }));
    }
  }

  return exitCodeForFindings(
    reports.flatMap((r) => r.findings),
    opts.failOn,
  );
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(err);
    process.exit(2);
  },
);

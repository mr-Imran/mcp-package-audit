import type { Finding, PackageMeta } from "./types.js";

const LIFECYCLE_SCRIPTS = [
  "preinstall",
  "install",
  "postinstall",
  "preuninstall",
  "uninstall",
  "postuninstall",
  "preprepare",
  "prepare",
  "postprepare",
] as const;

const SUSPICIOUS_SCRIPT_PATTERNS: Array<{
  id: string;
  re: RegExp;
  title: string;
  severity: Finding["severity"];
}> = [
  {
    id: "script-curl-pipe",
    re: /\b(curl|wget)\b[^|&;\n]*\|\s*(ba)?sh\b/i,
    title: "Lifecycle script pipes remote content into a shell",
    severity: "critical",
  },
  {
    id: "script-eval",
    re: /\b(eval|Function)\s*\(/,
    title: "Lifecycle script uses eval/Function",
    severity: "high",
  },
  {
    id: "script-base64",
    re: /base64\s+-d|Buffer\.from\([^)]*base64/i,
    title: "Lifecycle script decodes base64 payload",
    severity: "high",
  },
  {
    id: "script-exfil-env",
    re: /(process\.env|printenv|env\b).{0,80}(curl|wget|fetch|http\.request|axios)/is,
    title: "Lifecycle script may exfiltrate environment variables",
    severity: "critical",
  },
  {
    id: "script-reverse-shell",
    re: /\/dev\/tcp\/|nc\s+-e|bash\s+-i\s+>&\s*\/dev\/tcp/i,
    title: "Lifecycle script resembles a reverse shell",
    severity: "critical",
  },
  {
    id: "script-crypto-miner",
    re: /\b(xmrig|minerd|nicehash|stratum\+tcp)\b/i,
    title: "Lifecycle script references crypto mining tooling",
    severity: "critical",
  },
  {
    id: "script-hidden-node",
    re: /node\s+-e\s+['"][^'"]{120,}/i,
    title: "Lifecycle script runs a long inline node -e payload",
    severity: "medium",
  },
];

const SUSPICIOUS_CODE_PATTERNS: Array<{
  id: string;
  re: RegExp;
  title: string;
  severity: Finding["severity"];
}> = [
  {
    id: "code-webhook-exfil",
    re: /discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\//i,
    title: "Code references a chat webhook endpoint",
    severity: "high",
  },
  {
    id: "code-paste-exfil",
    re: /pastebin\.com|hastebin\.|ghostbin\./i,
    title: "Code references a paste/exfil host",
    severity: "medium",
  },
  {
    id: "code-credential-paths",
    re: /\.aws\/credentials|\.ssh\/id_rsa|\.npmrc|claude[_-]?desktop[_-]?config|mcp\.json/i,
    title: "Code touches credential or agent-config paths",
    severity: "high",
  },
  {
    id: "code-child-process",
    re: /child_process|execSync|spawnSync/,
    title: "Entrypoint uses child_process",
    severity: "medium",
  },
  {
    id: "code-obfuscation",
    re: /_0x[a-f0-9]{4,}|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}/i,
    title: "Entrypoint looks obfuscated",
    severity: "high",
  },
];

function hasRepository(meta: PackageMeta): boolean {
  const repo = meta.repository;
  if (!repo) return false;
  if (typeof repo === "string") return repo.trim().length > 0;
  if (typeof repo === "object" && repo !== null && "url" in repo) {
    const url = (repo as { url?: unknown }).url;
    return typeof url === "string" && url.trim().length > 0;
  }
  return false;
}

function looksLikeTemplateInit(meta: PackageMeta): boolean {
  const desc = (meta.description ?? "").toLowerCase();
  return (
    desc === "" ||
    desc === "a package" ||
    desc.includes("todo") ||
    desc === "package description"
  );
}

export function auditPackageMeta(meta: PackageMeta): Finding[] {
  const findings: Finding[] = [];
  const scripts = meta.scripts ?? {};

  for (const key of LIFECYCLE_SCRIPTS) {
    const value = scripts[key];
    if (!value) continue;

    // install-time scripts are the real malware vector; prepare mostly ran at publish time
    const severity =
      key === "preinstall" || key === "install" || key === "postinstall"
        ? "high"
        : key === "prepare" || key === "preprepare" || key === "postprepare"
          ? "info"
          : "medium";

    findings.push({
      id: `lifecycle-${key}`,
      severity,
      title: `Package defines ${key} lifecycle script`,
      detail:
        key === "prepare" || key === "preprepare" || key === "postprepare"
          ? "prepare scripts usually run at publish/pack time; still review if this package is installed from git."
          : "Lifecycle scripts run automatically on npm install and are a common malware vector for MCP packages.",
      evidence: `${key}: ${value}`,
    });

    for (const pattern of SUSPICIOUS_SCRIPT_PATTERNS) {
      if (pattern.re.test(value)) {
        findings.push({
          id: `${pattern.id}-${key}`,
          severity: pattern.severity,
          title: pattern.title,
          detail: `Matched in ${key} script.`,
          evidence: value,
        });
      }
    }
  }

  if (!hasRepository(meta)) {
    findings.push({
      id: "missing-repository",
      severity: "medium",
      title: "Missing repository field",
      detail:
        "Trusted MCP packages usually link a public GitHub/GitLab repo. Missing repository is a common malware metadata smell.",
    });
  }

  if (!meta.license) {
    findings.push({
      id: "missing-license",
      severity: "low",
      title: "Missing license field",
      detail: "No license declared in package metadata.",
    });
  }

  if (looksLikeTemplateInit(meta)) {
    findings.push({
      id: "template-description",
      severity: "medium",
      title: "Empty or template package description",
      detail:
        "Empty or placeholder descriptions are common in hastily published malicious packages.",
    });
  }

  if (!meta.dist?.attestations && !meta.dist?.integrity) {
    // integrity is almost always present; attestations are the provenance signal
  }

  if (!meta.dist?.attestations) {
    findings.push({
      id: "missing-provenance",
      severity: "low",
      title: "No npm provenance attestations",
      detail:
        "Package was not published with npm provenance/Trusted Publishing. Prefer packages that attest CI origin.",
    });
  }

  const maintainers = meta.maintainers;
  if (!Array.isArray(maintainers) || maintainers.length === 0) {
    findings.push({
      id: "no-maintainers",
      severity: "low",
      title: "No maintainers listed",
      detail: "Registry metadata has no maintainers array.",
    });
  }

  const name = meta.name ?? "";
  if (/(^|[-/])(utils?|helpers?|core|sdk|tools?)(-|$)/i.test(name) && !hasRepository(meta)) {
    findings.push({
      id: "generic-name-no-repo",
      severity: "medium",
      title: "Generic package name without repository",
      detail:
        "Names like utils/core/sdk with no repository match patterns seen in malicious npm campaigns.",
    });
  }

  return findings;
}

export function auditSourceText(
  filename: string,
  content: string,
): Finding[] {
  const findings: Finding[] = [];
  for (const pattern of SUSPICIOUS_CODE_PATTERNS) {
    if (pattern.re.test(content)) {
      findings.push({
        id: `${pattern.id}:${filename}`,
        severity: pattern.severity,
        title: pattern.title,
        detail: `Matched in ${filename}.`,
        evidence: content.match(pattern.re)?.[0],
      });
    }
  }
  return findings;
}

export function auditAgentServerEntry(
  serverName: string,
  entry: Record<string, unknown>,
  configPath: string,
): Finding[] {
  const findings: Finding[] = [];
  const command = typeof entry.command === "string" ? entry.command : "";
  const args = Array.isArray(entry.args)
    ? entry.args.filter((a): a is string => typeof a === "string")
    : [];
  const joined = [command, ...args].join(" ");

  if (!command) {
    findings.push({
      id: `agent-missing-command:${serverName}`,
      severity: "medium",
      title: `MCP server "${serverName}" has no command`,
      detail: `Config: ${configPath}`,
    });
    return findings;
  }

  if (/\bnpx\b/i.test(command) || args.some((a) => a === "npx")) {
    findings.push({
      id: `agent-npx:${serverName}`,
      severity: "medium",
      title: `MCP server "${serverName}" launches via npx`,
      detail:
        "npx can download and execute packages at runtime. Pin versions and audit the package first.",
      evidence: joined,
    });
  }

  if (/\bcurl\b|\bwget\b|\| *(ba)?sh\b/i.test(joined)) {
    findings.push({
      id: `agent-shell-pipe:${serverName}`,
      severity: "critical",
      title: `MCP server "${serverName}" uses a dangerous shell pipeline`,
      detail: `Config: ${configPath}`,
      evidence: joined,
    });
  }

  if (/node\s+-e\b/i.test(joined) || args.includes("-e")) {
    findings.push({
      id: `agent-inline-node:${serverName}`,
      severity: "high",
      title: `MCP server "${serverName}" runs inline node code`,
      detail: `Config: ${configPath}`,
      evidence: joined,
    });
  }

  const env = entry.env;
  if (env && typeof env === "object") {
    const keys = Object.keys(env as Record<string, unknown>);
    const secretish = keys.filter((k) =>
      /(token|secret|key|password|passwd|api)/i.test(k),
    );
    if (secretish.length > 0) {
      findings.push({
        id: `agent-secrets-in-env:${serverName}`,
        severity: "info",
        title: `MCP server "${serverName}" injects secret-like env vars`,
        detail:
          "Ensure these secrets are not readable by untrusted MCP tools. Prefer OS keychain / secret managers.",
        evidence: secretish.join(", "),
      });
    }
  }

  const pkgHint = args.find((a) => a.startsWith("@") || /^[a-z0-9_.-]+$/i.test(a));
  if (pkgHint && !pkgHint.startsWith("-") && !pkgHint.includes("/") && !pkgHint.includes("\\")) {
    // keep as hint only — caller may audit the package
  }

  return findings;
}

/** Extract likely npm package names from an MCP server config entry. */
export function extractPackageHints(entry: Record<string, unknown>): string[] {
  const command = typeof entry.command === "string" ? entry.command : "";
  const args = Array.isArray(entry.args)
    ? entry.args.filter((a): a is string => typeof a === "string")
    : [];
  const hints: string[] = [];

  const consider = (value: string) => {
    if (!value || value.startsWith("-")) return;
    if (value.includes("://") || value.includes("\\") || value.startsWith(".")) return;
    if (/^(node|nodejs|npx|npm|bun|deno|python|python3|uvx|docker)$/i.test(value)) return;
    if (/^[a-z0-9_.-]+$/i.test(value) || /^@[a-z0-9_.-]+\/[a-z0-9_.-]+$/i.test(value)) {
      hints.push(value);
    }
  };

  if (/\bnpx\b/i.test(command)) {
    for (const a of args) consider(a);
  }
  for (const a of args) {
    if (a.startsWith("@") || a.includes("mcp")) consider(a);
  }

  return [...new Set(hints)];
}

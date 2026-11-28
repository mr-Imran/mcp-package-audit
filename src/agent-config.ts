import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  auditAgentServerEntry,
  extractPackageHints,
} from "./rules.js";
import type { Finding } from "./types.js";

export interface AgentConfigScan {
  configPath: string;
  findings: Finding[];
  packageHints: string[];
}

function candidatePaths(cwd: string): string[] {
  const home = homedir();
  return [
    join(cwd, ".cursor", "mcp.json"),
    join(cwd, "mcp.json"),
    join(home, ".cursor", "mcp.json"),
    join(home, "AppData", "Roaming", "Cursor", "User", "globalStorage", "mcp.json"),
    join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json"),
    join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    join(home, ".config", "Claude", "claude_desktop_config.json"),
    join(home, ".claude.json"),
  ];
}

function discoverProjectConfigs(cwd: string): string[] {
  const found: string[] = [];
  const tryPath = (p: string) => {
    if (existsSync(p) && statSync(p).isFile()) found.push(p);
  };
  tryPath(join(cwd, ".cursor", "mcp.json"));
  tryPath(join(cwd, "mcp.json"));

  // shallow scan for *.mcp.json
  try {
    for (const name of readdirSync(cwd)) {
      if (name.endsWith(".mcp.json") || name === "mcp.json") {
        tryPath(join(cwd, name));
      }
    }
  } catch {
    // ignore
  }
  return found;
}

export function resolveAgentConfigPaths(
  cwd: string,
  explicit?: string[],
): string[] {
  if (explicit && explicit.length > 0) return explicit.filter((p) => existsSync(p));
  const all = [...discoverProjectConfigs(cwd), ...candidatePaths(cwd)];
  return [...new Set(all.filter((p) => existsSync(p)))];
}

function extractServers(
  json: unknown,
): Record<string, Record<string, unknown>> {
  if (!json || typeof json !== "object") return {};
  const obj = json as Record<string, unknown>;

  const mcpServers = obj.mcpServers;
  if (mcpServers && typeof mcpServers === "object") {
    return mcpServers as Record<string, Record<string, unknown>>;
  }

  const servers = obj.servers;
  if (servers && typeof servers === "object") {
    return servers as Record<string, Record<string, unknown>>;
  }

  return {};
}

export function scanAgentConfigFile(configPath: string): AgentConfigScan {
  const findings: Finding[] = [];
  const packageHints: string[] = [];

  let raw: string;
  try {
    raw = readFileSync(configPath, "utf8");
  } catch (err) {
    return {
      configPath,
      findings: [
        {
          id: `config-unreadable:${configPath}`,
          severity: "medium",
          title: "Could not read agent config",
          detail: String(err),
        },
      ],
      packageHints: [],
    };
  }

  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return {
      configPath,
      findings: [
        {
          id: `config-invalid-json:${configPath}`,
          severity: "high",
          title: "Agent config is not valid JSON",
          detail: configPath,
        },
      ],
      packageHints: [],
    };
  }

  const servers = extractServers(json);
  const names = Object.keys(servers);

  if (names.length === 0) {
    findings.push({
      id: `config-no-servers:${configPath}`,
      severity: "info",
      title: "No MCP servers found in config",
      detail: configPath,
    });
  }

  for (const name of names) {
    const entry = servers[name] ?? {};
    findings.push(...auditAgentServerEntry(name, entry, configPath));
    packageHints.push(...extractPackageHints(entry));
  }

  return {
    configPath,
    findings,
    packageHints: [...new Set(packageHints)],
  };
}

export function scanAgentConfigs(
  cwd: string,
  explicit?: string[],
): AgentConfigScan[] {
  const paths = resolveAgentConfigPaths(cwd, explicit);
  if (paths.length === 0) {
    return [
      {
        configPath: "(none)",
        findings: [
          {
            id: "no-agent-configs",
            severity: "info",
            title: "No Cursor/Claude MCP config files found",
            detail:
              "Looked for .cursor/mcp.json, Claude desktop config, and related paths. Pass --config <path> to scan a specific file.",
          },
        ],
        packageHints: [],
      },
    ];
  }
  return paths.map(scanAgentConfigFile);
}

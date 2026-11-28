export { auditPackage, auditAgentConfig } from "./audit.js";
export type { AuditPackageOptions } from "./audit.js";
export {
  scanAgentConfigs,
  resolveAgentConfigPaths,
  scanAgentConfigFile,
} from "./agent-config.js";
export { formatReport, exitCodeForFindings } from "./report.js";
export {
  auditPackageMeta,
  auditSourceText,
  auditAgentServerEntry,
} from "./rules.js";
export { fetchPackageMeta, splitSpec, encodePackageName } from "./registry.js";
export { verifySri, sha512Integrity } from "./integrity.js";
export { LIMITS } from "./limits.js";
export { AuditError } from "./errors.js";
export { SCANNER_VERSION } from "./version.js";
export { defaultCache } from "./cache.js";
export type {
  AuditReport,
  Finding,
  Severity,
  PackageMeta,
} from "./types.js";
export {
  summarize,
  maxSeverity,
  dedupeFindings,
  SEVERITY_ORDER,
} from "./types.js";

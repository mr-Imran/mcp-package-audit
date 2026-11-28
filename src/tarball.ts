import { gunzipSync } from "node:zlib";
import { AuditError } from "./errors.js";
import { LIMITS } from "./limits.js";
import { auditSourceText } from "./rules.js";
import type { Finding } from "./types.js";

const INTERESTING = /\.(m?[jt]s|cjs)$|package\.json$/i;
const INSTALL_HELPER = /(^|\/)(install|postinstall|preinstall)\.(js|cjs|mjs|sh)$/i;

export interface TarEntry {
  name: string;
  size: number;
  /** Present only when retained for scanning (keeps memory bounded). */
  content?: Buffer;
}

export interface UnpackResult {
  entries: TarEntry[];
  truncated: boolean;
  unpackedBytes: number;
}

function readNullTerminated(buf: Buffer): string {
  const end = buf.indexOf(0);
  return buf.subarray(0, end === -1 ? buf.length : end).toString("utf8");
}

/**
 * ustar reader with gzip-bomb and entry caps.
 * Skips symlink/hardlink; only buffers "interesting" files under maxFileScanBytes.
 */
export function extractTarEntries(
  tarBuffer: Buffer,
  opts: {
    maxUnpackedBytes?: number;
    maxEntries?: number;
    maxFileScanBytes?: number;
    keep?: (name: string) => boolean;
  } = {},
): UnpackResult {
  const maxUnpacked = opts.maxUnpackedBytes ?? LIMITS.maxUnpackedBytes;
  const maxEntries = opts.maxEntries ?? LIMITS.maxTarEntries;
  const maxFile = opts.maxFileScanBytes ?? LIMITS.maxFileScanBytes;
  const keep =
    opts.keep ??
    ((name: string) => {
      const base = name.split("/").pop() ?? name;
      return INTERESTING.test(base) || INSTALL_HELPER.test(name);
    });

  const entries: TarEntry[] = [];
  let offset = 0;
  let unpackedBytes = 0;
  let truncated = false;

  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    offset += 512;

    if (header.every((b) => b === 0)) break;

    const name = readNullTerminated(header.subarray(0, 100));
    const sizeOctal = readNullTerminated(header.subarray(124, 136)).trim();
    const size = parseInt(sizeOctal || "0", 8) || 0;
    const typeFlag = String.fromCharCode(header[156] ?? 0);
    const prefix = readNullTerminated(header.subarray(345, 500));
    const fullName = prefix ? `${prefix}/${name}` : name;

    // Count declared payload toward bomb budget before reading body
    unpackedBytes += size;
    if (unpackedBytes > maxUnpacked || entries.length >= maxEntries) {
      truncated = true;
      break;
    }

    const contentView = tarBuffer.subarray(offset, offset + size);
    offset += Math.ceil(size / 512) * 512;

    // Skip links — never follow / materialize them
    if (typeFlag === "2" || typeFlag === "1") continue;
    if (!(typeFlag === "0" || typeFlag === "\0" || typeFlag === "")) continue;

    const entry: TarEntry = { name: shortName(fullName), size };
    if (keep(fullName) && size > 0 && size <= maxFile) {
      entry.content = Buffer.from(contentView);
    }
    entries.push(entry);
  }

  return { entries, truncated, unpackedBytes };
}

function shortName(name: string): string {
  return name.replace(/^package\//, "");
}

export function unpackNpmTarball(tarballGz: Buffer): UnpackResult {
  let tar: Buffer;
  try {
    // maxOutputLength aborts gzip bombs at the inflate boundary (not after).
    tar = gunzipSync(tarballGz, { maxOutputLength: LIMITS.maxUnpackedBytes });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/exceed|maxOutputLength|ERR_BUFFER_TOO_LARGE/i.test(msg)) {
      throw new AuditError(
        "LIMIT",
        `Unpacked tarball exceeds cap ${LIMITS.maxUnpackedBytes} (possible gzip bomb)`,
        err,
      );
    }
    throw new AuditError("PARSE", "Failed to gunzip npm tarball", err);
  }
  return extractTarEntries(tar);
}

export function auditTarballContents(tarballGz: Buffer): Finding[] {
  const { entries, truncated } = unpackNpmTarball(tarballGz);
  const findings: Finding[] = [];

  if (truncated) {
    findings.push({
      id: "tarball-truncated",
      severity: "critical",
      title: "Tarball extraction hit safety limits",
      detail:
        "Unpacked size or entry count exceeded scanner caps — possible decompression bomb. Treat as hostile until proven otherwise.",
    });
  }

  let scanned = 0;
  for (const entry of entries) {
    if (INSTALL_HELPER.test(entry.name)) {
      findings.push({
        id: `tarball-install-helper:${entry.name}`,
        severity: "high",
        title: "Tarball contains an install helper script file",
        detail:
          "Standalone install scripts in the published tarball are a common malware pattern.",
        evidence: entry.name,
      });
    }

    if (!entry.content || scanned >= LIMITS.maxFilesScanned) continue;
    const text = entry.content.toString("utf8");
    if (!text || text.includes("\u0000")) continue;
    scanned += 1;
    findings.push(...auditSourceText(entry.name, text));
  }

  return findings;
}

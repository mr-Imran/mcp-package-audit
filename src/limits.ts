/** Hard caps — security scanners must fail closed on hostile inputs. */

export const LIMITS = {
  /** Max packument JSON body (compressed/transfer bytes). */
  maxPackumentBytes: 32 * 1024 * 1024,
  /** Max compressed tarball download. */
  maxTarballBytes: 64 * 1024 * 1024,
  /** Max gunzipped tar size (gzip bomb guard). */
  maxUnpackedBytes: 256 * 1024 * 1024,
  /** Max tar entries inspected. */
  maxTarEntries: 20_000,
  /** Max single file scanned for heuristics. */
  maxFileScanBytes: 1.5 * 1024 * 1024,
  /** Max source files pattern-scanned per package. */
  maxFilesScanned: 80,
  /** HTTP timeout for registry / tarball fetches. */
  fetchTimeoutMs: 30_000,
  /** Parallel package audits when scanning agent configs. */
  concurrency: 4,
  /** In-process audit cache entries. */
  cacheSize: 64,
  /** Max package hints followed from one agent config. */
  maxPackageHints: 10,
} as const;

export type Limits = typeof LIMITS;

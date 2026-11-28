import { AuditError } from "./errors.js";
import { LIMITS } from "./limits.js";

export interface FetchCappedOptions {
  timeoutMs?: number;
  maxBytes?: number;
  accept?: string;
  label?: string;
}

/** fetch with AbortSignal timeout + hard body size cap (content-length can lie). */
export async function fetchCapped(
  url: string,
  opts: FetchCappedOptions = {},
): Promise<Buffer> {
  const timeoutMs = opts.timeoutMs ?? LIMITS.fetchTimeoutMs;
  const maxBytes = opts.maxBytes ?? LIMITS.maxTarballBytes;
  const label = opts.label ?? url;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: opts.accept ? { accept: opts.accept } : undefined,
    });

    if (!res.ok) {
      throw new AuditError(
        res.status === 404 ? "NOT_FOUND" : "NETWORK",
        `Failed to fetch ${label} (${res.status} ${res.statusText})`,
      );
    }

    const declared = res.headers.get("content-length");
    if (declared) {
      const n = Number(declared);
      if (Number.isFinite(n) && n > maxBytes) {
        throw new AuditError(
          "LIMIT",
          `${label}: content-length ${n} exceeds cap ${maxBytes}`,
        );
      }
    }

    if (!res.body) {
      const ab = await res.arrayBuffer();
      if (ab.byteLength > maxBytes) {
        throw new AuditError("LIMIT", `${label}: body exceeds cap ${maxBytes}`);
      }
      return Buffer.from(ab);
    }

    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        throw new AuditError("LIMIT", `${label}: body exceeds cap ${maxBytes}`);
      }
      chunks.push(value);
    }

    return Buffer.concat(chunks.map((c) => Buffer.from(c)));
  } catch (err) {
    if (err instanceof AuditError) throw err;
    if (err instanceof Error && err.name === "AbortError") {
      throw new AuditError("NETWORK", `${label}: timed out after ${timeoutMs}ms`, err);
    }
    throw new AuditError(
      "NETWORK",
      `${label}: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  } finally {
    clearTimeout(timer);
  }
}

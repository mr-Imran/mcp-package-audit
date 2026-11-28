import { LIMITS } from "./limits.js";
import type { AuditReport } from "./types.js";

/** Tiny LRU for name@version(+integrity) → report within one CLI process. */
export class AuditCache {
  private readonly map = new Map<string, AuditReport>();
  constructor(private readonly max = LIMITS.cacheSize) {}

  get(key: string): AuditReport | undefined {
    const hit = this.map.get(key);
    if (!hit) return undefined;
    // refresh LRU order
    this.map.delete(key);
    this.map.set(key, hit);
    return hit;
  }

  set(key: string, report: AuditReport): void {
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, report);
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }

  clear(): void {
    this.map.clear();
  }
}

export const defaultCache = new AuditCache();

export function cacheKey(
  name: string,
  version: string,
  integrity?: string,
  metaOnly?: boolean,
): string {
  return `${name}@${version}|${integrity ?? "no-integrity"}|meta:${metaOnly ? 1 : 0}`;
}

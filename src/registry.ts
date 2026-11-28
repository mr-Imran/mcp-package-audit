import { fetchCapped } from "./http.js";
import { LIMITS } from "./limits.js";
import { AuditError } from "./errors.js";
import type { PackageMeta } from "./types.js";

const REGISTRY = "https://registry.npmjs.org";

export function encodePackageName(name: string): string {
  if (name.startsWith("@")) {
    const slash = name.indexOf("/");
    if (slash === -1) return encodeURIComponent(name);
    return `${name.slice(0, slash)}%2f${encodeURIComponent(name.slice(slash + 1))}`;
  }
  return encodeURIComponent(name);
}

export function splitSpec(spec: string): [string, string | undefined] {
  if (spec.startsWith("@")) {
    const at = spec.indexOf("@", 1);
    if (at === -1) return [spec, undefined];
    return [spec.slice(0, at), spec.slice(at + 1)];
  }
  const at = spec.indexOf("@");
  if (at === -1) return [spec, undefined];
  return [spec.slice(0, at), spec.slice(at + 1)];
}

export async function fetchPackageMeta(
  name: string,
  version?: string,
): Promise<PackageMeta> {
  const url = `${REGISTRY}/${encodePackageName(name)}`;
  const body = await fetchCapped(url, {
    maxBytes: LIMITS.maxPackumentBytes,
    accept: "application/json",
    label: `packument ${name}`,
  });

  let data: {
    name?: string;
    "dist-tags"?: { latest?: string };
    versions?: Record<string, PackageMeta>;
  };
  try {
    data = JSON.parse(body.toString("utf8")) as typeof data;
  } catch (err) {
    throw new AuditError("PARSE", `Invalid JSON packument for ${name}`, err);
  }

  const tag = version ?? data["dist-tags"]?.latest;
  if (!tag || !data.versions?.[tag]) {
    throw new AuditError(
      "NOT_FOUND",
      version
        ? `Could not resolve ${name}@${version}`
        : `Could not resolve latest version for ${name}`,
    );
  }

  const meta = data.versions[tag]!;
  return {
    ...meta,
    name: meta.name ?? data.name ?? name,
    version: meta.version ?? tag,
  };
}

export async function downloadTarball(url: string): Promise<Buffer> {
  return fetchCapped(url, {
    maxBytes: LIMITS.maxTarballBytes,
    label: "tarball",
  });
}

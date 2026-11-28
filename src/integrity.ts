import { createHash } from "node:crypto";
import { AuditError } from "./errors.js";

/** Verify npm `dist.integrity` (SRI) against downloaded tarball bytes. Zero deps. */
export function verifySri(data: Buffer, integrity: string, label = "tarball"): void {
  const token = integrity
    .split(/\s+/)
    .map((t) => t.trim())
    .find((t) => t.startsWith("sha512-") || t.startsWith("sha256-") || t.startsWith("sha1-"));

  if (!token) {
    throw new AuditError(
      "INTEGRITY",
      `${label}: no usable SRI algorithm in integrity field`,
    );
  }

  const [algo, b64] = token.split("-", 2);
  if (!b64) {
    throw new AuditError("INTEGRITY", `${label}: malformed integrity token`);
  }

  const nodeAlgo =
    algo === "sha512" ? "sha512" : algo === "sha256" ? "sha256" : algo === "sha1" ? "sha1" : null;
  if (!nodeAlgo) {
    throw new AuditError("INTEGRITY", `${label}: unsupported SRI algorithm ${algo}`);
  }

  let expected: Buffer;
  try {
    expected = Buffer.from(b64, "base64");
  } catch (err) {
    throw new AuditError("INTEGRITY", `${label}: invalid base64 in integrity`, err);
  }

  const actual = createHash(nodeAlgo).update(data).digest();
  if (expected.length !== actual.length || !actual.equals(expected)) {
    throw new AuditError(
      "INTEGRITY",
      `${label}: integrity mismatch — downloaded bytes do not match registry dist.integrity`,
    );
  }
}

export function sha512Integrity(data: Buffer): string {
  return `sha512-${createHash("sha512").update(data).digest("base64")}`;
}

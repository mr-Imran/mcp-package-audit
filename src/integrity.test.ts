import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sha512Integrity, verifySri } from "./integrity.js";
import { AuditError } from "./errors.js";

describe("verifySri", () => {
  it("accepts matching sha512", () => {
    const data = Buffer.from("npm-tarball-bytes");
    const integrity = sha512Integrity(data);
    assert.doesNotThrow(() => verifySri(data, integrity));
  });

  it("rejects tampered bytes", () => {
    const data = Buffer.from("npm-tarball-bytes");
    const integrity = sha512Integrity(data);
    const bad = Buffer.from("npm-tarball-byteX");
    assert.throws(() => verifySri(bad, integrity), AuditError);
  });
});

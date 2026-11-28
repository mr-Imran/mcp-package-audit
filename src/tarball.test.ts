import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { gzipSync } from "node:zlib";
import { extractTarEntries, unpackNpmTarball } from "./tarball.js";

function makeUstar(name: string, content: string): Buffer {
  const data = Buffer.from(content, "utf8");
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, "utf8");
  header.write("0000644", 100, 8, "utf8"); // mode
  header.write("0000000", 108, 8, "utf8"); // uid
  header.write("0000000", 116, 8, "utf8"); // gid
  const sizeOct = data.length.toString(8).padStart(11, "0") + "\0";
  header.write(sizeOct, 124, 12, "utf8");
  header.write("00000000000\0", 136, 12, "utf8"); // mtime
  header.write("        ", 148, 8, "utf8"); // chksum placeholder
  header[156] = "0".charCodeAt(0);
  header.write("ustar\0", 257, 6, "utf8");
  header.write("00", 263, 2, "utf8");

  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i]!;
  const chk = sum.toString(8).padStart(6, "0") + "\0 ";
  header.write(chk, 148, 8, "utf8");

  const pad = Buffer.alloc(Math.ceil(data.length / 512) * 512 - data.length, 0);
  const end = Buffer.alloc(1024, 0);
  return Buffer.concat([header, data, pad, end]);
}

describe("extractTarEntries", () => {
  it("extracts a regular file and strips package/ prefix", () => {
    const tar = makeUstar("package/index.js", 'console.log("hi")');
    const { entries } = extractTarEntries(tar);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]!.name, "index.js");
    assert.equal(entries[0]!.content?.toString("utf8"), 'console.log("hi")');
  });

  it("marks truncated when entry budget exceeded", () => {
    const tar = makeUstar("package/a.js", "x");
    const { truncated } = extractTarEntries(tar, { maxEntries: 0 });
    assert.equal(truncated, true);
  });
});

describe("unpackNpmTarball", () => {
  it("gunzips npm-style tarball", () => {
    const tar = makeUstar("package/postinstall.js", "evil()");
    const gz = gzipSync(tar);
    const { entries } = unpackNpmTarball(gz);
    assert.ok(entries.some((e) => e.name === "postinstall.js"));
  });
});

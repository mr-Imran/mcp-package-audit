/**
 * Publish with web 2FA when stdout is not a TTY (Cursor agent shells).
 */
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const require = createRequire(path.join(root, "package.json"));

const npmRoot = path.join(
  process.env.APPDATA,
  "npm",
  "node_modules",
  "npm",
  "node_modules",
);

const { publish } = require(path.join(npmRoot, "libnpmpublish"));
const { webAuthOpener } = require(path.join(npmRoot, "npm-profile"));

function openBrowser(url) {
  console.log("Opening npm 2FA page in your browser — approve the publish request.");
  spawn("cmd", ["/c", "start", "", url], {
    detached: true,
    stdio: "ignore",
    cwd: process.env.USERPROFILE || "C:\\",
  }).unref();
  return Promise.resolve();
}

async function readToken() {
  if (process.env.NPM_TOKEN) return process.env.NPM_TOKEN.trim();
  const npmrc = path.join(process.env.USERPROFILE || "", ".npmrc");
  const text = await fs.readFile(npmrc, "utf8");
  const m = text.match(/\/\/registry\.npmjs\.org\/:_authToken=(\S+)/);
  if (!m) throw new Error("No registry token in ~/.npmrc — run npm login");
  return m[1];
}

function runInherit(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd: root, shell: true, stdio: "inherit" });
    child.on("exit", (c) =>
      c === 0 ? resolve() : reject(new Error(`${cmd} ${args.join(" ")} failed`)),
    );
  });
}

async function npmPack(manifest) {
  await runInherit("npm", ["run", "build"]);
  await runInherit("npm", ["pack", "--ignore-scripts"]);
  const filename = `${manifest.name}-${manifest.version}.tgz`;
  const tarballPath = path.join(root, filename);
  const tarballData = await fs.readFile(tarballPath);
  return { tarballPath, tarballData };
}

async function pollDone(doneUrl, timeoutMs = 5 * 60 * 1000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await fetch(doneUrl, { headers: { accept: "application/json" } });
    if (res.status === 200) {
      const content = await res.json();
      if (content.token) return content;
      throw new Error("done URL returned 200 without token");
    }
    if (res.status === 202) {
      const retry = Number(res.headers.get("retry-after") || "2") * 1000;
      await sleep(Math.max(retry, 1000));
      process.stdout.write(".");
      continue;
    }
    const text = await res.text();
    throw new Error(`done URL unexpected status ${res.status}: ${text}`);
  }
  throw new Error("Timed out waiting for 2FA approval");
}

async function main() {
  const token = await readToken();
  const manifest = JSON.parse(
    await fs.readFile(path.join(root, "package.json"), "utf8"),
  );
  const { tarballPath, tarballData } = await npmPack(manifest);
  console.log(`Packed ${path.basename(tarballPath)} (${tarballData.length} bytes)`);

  const baseOpts = {
    access: "public",
    defaultTag: "latest",
    registry: "https://registry.npmjs.org/",
    forceAuth: { token },
    token,
  };

  try {
    await publish(manifest, tarballData, baseOpts);
    console.log("\nPublished without extra OTP.");
  } catch (err) {
    if (err.code !== "EOTP" || !err.body?.authUrl || !err.body?.doneUrl) {
      console.error("Publish failed:", err.code || err.statusCode, err.message);
      if (err.body) console.error(err.body);
      process.exit(1);
    }

    console.log("\n2FA required.");
    // Prefer npm-profile helper; fall back to manual poll
    let otp;
    try {
      const result = await webAuthOpener(
        openBrowser,
        err.body.authUrl,
        err.body.doneUrl,
        { registry: "https://registry.npmjs.org/" },
      );
      otp = result.token;
    } catch {
      openBrowser(err.body.authUrl);
      console.log("Waiting for browser approval...");
      const result = await pollDone(err.body.doneUrl);
      otp = result.token;
    }

    console.log("\nRetrying publish with OTP...");
    await publish(manifest, tarballData, { ...baseOpts, otp });
    console.log("\nPublished successfully after 2FA.");
  }

  await fs.unlink(tarballPath).catch(() => {});
  console.log("https://www.npmjs.com/package/mcp-package-audit");
  console.log(`npx mcp-package-audit --help`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

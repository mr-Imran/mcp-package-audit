import fs from "node:fs";
import { execFileSync } from "node:child_process";

const dir = "E:/cache/npm/_logs";
const logs = fs
  .readdirSync(dir)
  .filter((f) => f.endsWith(".log"))
  .map((f) => ({ f, t: fs.statSync(`${dir}/${f}`).mtimeMs }))
  .sort((a, b) => b.t - a.t);

let url = null;
for (const { f } of logs.slice(0, 8)) {
  const text = fs.readFileSync(`${dir}/${f}`, "utf8");
  // npm may store the real URL or already-redacted ***
  const match = text.match(
    /https:\/\/www\.npmjs\.com\/auth\/cli\/[0-9a-f-]{8,}/i,
  );
  if (match) {
    url = match[0];
    break;
  }
}

if (!url) {
  console.log("NO_URL_IN_LOGS");
  process.exit(2);
}

fs.writeFileSync("otp-url.txt", url);
execFileSync("cmd", ["/c", "start", "", url], { stdio: "ignore" });
console.log("OPENED_AUTH_URL");

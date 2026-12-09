#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const os = require("os");
const https = require("https");
const { spawnSync } = require("child_process");

const REPO = "ImFardad/cflan";
const pkgVersion = require("../package.json").version;
const RELEASE_URL = `https://github.com/${REPO}/releases/download/v${pkgVersion}/cflan.exe`;

function downloadFile(url, dest, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) return reject(new Error("Too many redirects"));
    https
      .get(url, { headers: { "User-Agent": "cflan-cli" } }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return resolve(downloadFile(res.headers.location, dest, redirects + 1));
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
        }
        const tmp = `${dest}.tmp`;
        const file = fs.createWriteStream(tmp);
        res.pipe(file);
        file.on("finish", () => {
          file.close(() => {
            fs.renameSync(tmp, dest);
            resolve();
          });
        });
        file.on("error", (err) => {
          fs.unlink(tmp, () => {});
          reject(err);
        });
      })
      .on("error", reject);
  });
}

async function main() {
  if (process.platform !== "win32") {
    console.error("cflan currently supports Windows only.");
    process.exit(1);
  }

  const localExe = path.join(__dirname, "..", "client", "cflan.exe");
  const cacheDir = path.join(os.homedir(), ".cflan");
  const cachedExe = path.join(cacheDir, "cflan.exe");
  const versionFile = path.join(cacheDir, "version");

  let exePath = localExe;
  if (!fs.existsSync(localExe)) {
    const cachedVersion = fs.existsSync(versionFile)
      ? fs.readFileSync(versionFile, "utf8").trim()
      : "";
    if (!fs.existsSync(cachedExe) || cachedVersion !== pkgVersion) {
      fs.mkdirSync(cacheDir, { recursive: true });
      console.log(`[*] Downloading cflan.exe v${pkgVersion} from ${REPO} releases...`);
      try {
        await downloadFile(RELEASE_URL, cachedExe);
        fs.writeFileSync(versionFile, pkgVersion, "utf8");
      } catch (err) {
        console.error(`[!] Failed to download cflan.exe: ${err.message}`);
        console.error(`    You can also download it manually from: https://github.com/${REPO}/releases`);
        process.exit(1);
      }
    }
    exePath = cachedExe;
  }

  const result = spawnSync(exePath, process.argv.slice(2), {
    stdio: "inherit",
  });

  if (result.error) {
    console.error(`[!] Failed to launch cflan.exe: ${result.error.message}`);
    process.exit(1);
  }
  process.exit(result.status ?? 0);
}

main();

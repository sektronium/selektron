#!/usr/bin/env node
// Wrapper npm do selektron: baixa o binário musl da release do GitHub,
// confere o SHA-256 contra o SHA256SUMS.txt da MESMA release, cacheia e
// executa com stdio herdado e exit code repassado.
//
// Limite honesto: checksum vindo da mesma origem que o binário prova
// integridade contra corrupção/troca parcial, não é assinatura independente.
// Overrides (teste/offline): SELEKTRON_BIN (binário local, sem download),
// SELEKTRON_RELEASE_BASE_URL, SELEKTRON_CACHE_DIR.
"use strict";
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const VERSION = "0.1.1";
const ASSET = "selektron-x86_64-unknown-linux-musl";
const BASE =
  process.env.SELEKTRON_RELEASE_BASE_URL ||
  `https://github.com/sektronium/selektron/releases/download/v${VERSION}`;

function fail(msg) {
  console.error(`selektron (wrapper npm): ${msg}`);
  process.exit(4);
}

async function fetchBytes(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) fail(`download falhou: HTTP ${res.status} em ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

async function ensureBinary() {
  if (process.env.SELEKTRON_BIN) return process.env.SELEKTRON_BIN;
  if (process.platform !== "linux" || process.arch !== "x64") {
    fail(
      `sem asset para ${process.platform}/${process.arch}: ` +
        "a v0.1.1 só publica Linux x86_64 (musl)"
    );
  }
  const cacheDir =
    process.env.SELEKTRON_CACHE_DIR ||
    path.join(os.homedir(), ".cache", "selektron", VERSION);
  const dest = path.join(cacheDir, "selektron");
  if (fs.existsSync(dest)) return dest;

  const [bin, sums] = await Promise.all([
    fetchBytes(`${BASE}/${ASSET}`),
    fetchBytes(`${BASE}/SHA256SUMS.txt`),
  ]);
  const line = sums
    .toString("utf8")
    .split(/\r?\n/)
    .find((l) => new RegExp(`^[0-9a-fA-F]{64}[ \\t]+\\*?${ASSET}$`).test(l.trim()));
  if (!line) fail(`SHA256SUMS.txt sem linha para ${ASSET}; recusando executar`);
  const expected = line.trim().slice(0, 64).toLowerCase();
  const actual = crypto.createHash("sha256").update(bin).digest("hex");
  if (actual !== expected) {
    fail(`sha256 diverge (esperado ${expected}, obtido ${actual}); recusando executar`);
  }
  fs.mkdirSync(cacheDir, { recursive: true });
  const tmp = `${dest}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, bin, { mode: 0o755 });
  fs.renameSync(tmp, dest);
  return dest;
}

(async () => {
  const bin = await ensureBinary();
  const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
  if (r.error) fail(`não consegui executar ${bin}: ${r.error.message}`);
  process.exit(r.status === null ? 4 : r.status);
})();

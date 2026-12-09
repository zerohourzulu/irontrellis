// writePrivateFile's replacing branch (exclusive = false): the config rewrite at `irontrellis-witness token create`. `init`
// writes the key file and the config with exclusive = true, opened "wx" at their final paths, and was never exposed; the
// private key was never written through a temporary name. The replacing branch's temp file is created exclusively, under a
// name nobody can predict (<path>.tmp-<pid>-<16 random hex>): a symlink, FIFO or file already at the old predictable name
// `<path>.tmp-<pid>` is neither written through nor waited on (1.0.0-rc.3; before, that name was opened with "w"), and one
// planted at the exact candidate chosen is refused with EEXIST (the collision controls below, which fix the random source in
// a child process; production randomness is unchanged). The FIFO cases run in a child with a time limit, so a regression
// fails instead of hanging the suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { lstatSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tempDir as makeTemp } from "./helpers.mjs";

const tempDir = (t) => { const { dir, cleanup } = makeTemp("irontrellis-witness-private-"); t.after(cleanup); return dir; };
const config = await import("../dist/config.js");
const POSIX = process.platform !== "win32";
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;

test("a symlink at the old predictable temp name is not written through; the file is replaced in place, 0600", { skip: !POSIX }, (t) => {
  const dir = tempDir(t), path = join(dir, "config.json"), victim = join(dir, "victim.txt"), old = `${path}.tmp-${process.pid}`;
  writeFileSync(victim, "untouched\n");
  writeFileSync(path, "old\n", { mode: 0o600 });
  symlinkSync(victim, old);
  config.writePrivateFile(path, "new\n");
  assert.equal(readFileSync(path, "utf8"), "new\n");
  assert.ok(lstatSync(path).isFile() && !lstatSync(path).isSymbolicLink());
  assert.equal(lstatSync(path).mode & 0o777, 0o600);
  assert.equal(readFileSync(victim, "utf8"), "untouched\n", "the write went through the symlink");
  assert.ok(lstatSync(old).isSymbolicLink(), "the planted symlink is left alone");
  assert.deepEqual(readdirSync(dir).sort(), ["config.json", "config.json.tmp-" + process.pid, "victim.txt"], "no temp file is left behind");
});

test("a FIFO at the old predictable temp name is never waited on", { skip: !hasMkfifo }, (t) => {
  const dir = tempDir(t), path = join(dir, "config.json");
  const script = 'const { spawnSync } = require("node:child_process");' +
    'if (spawnSync("mkfifo", [process.argv[1] + ".tmp-" + process.pid]).status !== 0) process.exit(3);' +
    'import(process.argv[2]).then((config) => { config.writePrivateFile(process.argv[1], "new\\n"); process.stdout.write("WROTE"); });';
  const child = spawnSync(process.execPath, ["-e", script, "--", path, new URL("../dist/config.js", import.meta.url).href], { encoding: "utf8", timeout: 20_000 });
  assert.equal(child.signal, null, "the write waited on the FIFO until the time limit");
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stdout, "WROTE");
  assert.equal(readFileSync(path, "utf8"), "new\n");
});

// Collision controls at the exact candidate (Astra-Sec AMEND B, 20261123T123159Z): a child process fixes node:crypto's
// randomBytes (8 bytes of 0xab, so the suffix is "abababababababab"; syncBuiltinESMExports carries the stub to config.js's
// named import), plants a FIFO or a symlink at <path>.tmp-<child pid>-abababababababab, then calls writePrivateFile. The
// "wx" open must refuse at once with EEXIST: no write through the link, no wait on the pipe, no rename, the config as it was.
// A copy with "w" in place of "wx" fails both (receipts: the witness private-file mutant run, 23 Nov 2026).
const SUFFIX = "ab".repeat(8);
const plantAndWrite = (path, kind, victim) => {
  const script = [
    'const crypto = require("node:crypto"), { syncBuiltinESMExports } = require("node:module"), fs = require("node:fs");',
    'const { spawnSync } = require("node:child_process");',
    'let asked = [];',
    'crypto.randomBytes = (n) => { asked.push(n); return Buffer.alloc(n, 0xab); };',
    'syncBuiltinESMExports();',
    'const [path, kind, url, victim] = process.argv.slice(1);',
    'const candidate = path + ".tmp-" + process.pid + "-" + "' + SUFFIX + '";',
    'if (kind === "fifo") { if (spawnSync("mkfifo", [candidate]).status !== 0) process.exit(3); } else fs.symlinkSync(victim, candidate);',
    'import(url).then((config) => {',
    '  const started = Date.now();',
    '  let code = "WROTE";',
    '  try { config.writePrivateFile(path, "new\\n"); } catch (e) { code = e.code ?? String(e); }',
    '  process.stdout.write(JSON.stringify({ code, ms: Date.now() - started, asked, candidate }));',
    '});',
  ].join("\n");
  return spawnSync(process.execPath, ["-e", script, "--", path, kind, new URL("../dist/config.js", import.meta.url).href, victim ?? ""], { encoding: "utf8", timeout: 20_000 });
};
const parse = (child) => { try { return JSON.parse(child.stdout); } catch { return undefined; } };

test("collision at the exact candidate: a FIFO there is refused at once with EEXIST, never waited on; the config is unchanged", { skip: !hasMkfifo }, (t) => {
  const dir = tempDir(t), path = join(dir, "config.json");
  writeFileSync(path, "old\n", { mode: 0o600 });
  const before = lstatSync(path);
  const child = plantAndWrite(path, "fifo");
  assert.equal(child.signal, null, "the write waited on the FIFO at the candidate until the time limit");
  assert.equal(child.status, 0, child.stderr);
  const out = parse(child);
  assert.deepEqual(out?.asked, [8], "the stubbed random source chose the candidate: " + child.stdout);
  assert.equal(out.code, "EEXIST", child.stdout);
  assert.ok(out.ms < 5_000, "refused promptly (" + out.ms + " ms)");
  assert.equal(readFileSync(path, "utf8"), "old\n", "the config is unchanged");
  assert.equal(lstatSync(path).ino, before.ino, "the config was not replaced (no rename)");
  assert.ok(lstatSync(out.candidate).isFIFO(), "the planted FIFO is left alone");
  assert.deepEqual(readdirSync(dir).sort(), ["config.json", out.candidate.slice(dir.length + 1)].sort(), "nothing else was created");
});

test("collision at the exact candidate: a symlink there is refused with EEXIST, never written through; the config is unchanged", { skip: !POSIX }, (t) => {
  const dir = tempDir(t), path = join(dir, "config.json"), victim = join(dir, "victim.txt");
  writeFileSync(victim, "untouched\n");
  writeFileSync(path, "old\n", { mode: 0o600 });
  const before = lstatSync(path);
  const child = plantAndWrite(path, "symlink", victim);
  assert.equal(child.signal, null, child.stderr);
  assert.equal(child.status, 0, child.stderr);
  const out = parse(child);
  assert.deepEqual(out?.asked, [8], "the stubbed random source chose the candidate: " + child.stdout);
  assert.equal(out.code, "EEXIST", child.stdout);
  assert.equal(readFileSync(victim, "utf8"), "untouched\n", "the write went through the symlink at the candidate");
  assert.equal(readFileSync(path, "utf8"), "old\n", "the config is unchanged");
  assert.ok(lstatSync(path).isFile() && !lstatSync(path).isSymbolicLink() && lstatSync(path).ino === before.ino, "the config was not replaced (no rename)");
  assert.ok(lstatSync(out.candidate).isSymbolicLink(), "the planted symlink is left alone");
  assert.deepEqual(readdirSync(dir).sort(), ["config.json", out.candidate.slice(dir.length + 1), "victim.txt"].sort(), "nothing else was created");
});

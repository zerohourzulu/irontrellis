import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { openWriter } from "../dist/history.js";
import { tracked } from "./support/tmp.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));
const run = (...args) => {
  const result = spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8" }, 60_000);
  return { status: result.status, value: JSON.parse(result.stdout) };
};

test("owner rotation through a history symlink uses the canonical sidecars", { skip: process.platform === "win32" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-owner-alias-"))), history = join(dir, "real.jsonl"), alias = join(dir, "alias.jsonl");
  assert.equal(run("init", "--history", history).status, 0); symlinkSync(history, alias);
  const rotated = run("owner", "rotate-key", "--history", alias);
  assert.equal(rotated.status, 0, JSON.stringify(rotated.value));
  assert.equal(rotated.value.keyFile, `${realpathSync(history)}.owner-key.json`);
  assert.equal(existsSync(`${alias}.owner-key.json`), false);
  assert.equal(run("agent", "create", "alice", "--history", history).status, 0);
  assert.equal(run("verify", "--history", history).status, 0);
});

test("writer refuses a different history substituted after the reader opens", async () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-owner-swap-"))), original = join(dir, "first.jsonl"), other = join(dir, "second.jsonl");
  assert.equal(run("init", "--history", original, "--deployment", "same-test-domain").status, 0);
  assert.equal(run("init", "--history", other, "--deployment", "same-test-domain").status, 0);
  const waiting = openWriter({ history: original, json: true }).then((writer) => ({ writer }), (error) => ({ error }));
  for (const suffix of ["", ".head", ".owner-key.json", ".owner-next-key.json"]) {
    const first = `${original}${suffix}`, second = `${other}${suffix}`;
    if (existsSync(first)) renameSync(first, `${first}.saved`);
    if (existsSync(second)) renameSync(second, first);
  }
  const before = readFileSync(original);
  const result = await waiting;
  if (result.writer) result.writer.owner.close();
  assert.ok(result.error, "the writer must refuse the substituted history");
  assert.equal(result.error.code, "HISTORY_IDENTITY_MISMATCH");
  assert.deepEqual(readFileSync(original), before, "the substituted history must remain unchanged");
});

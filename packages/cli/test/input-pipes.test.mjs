// Inputs the operator names on the command line may be pipes (/dev/stdin, <(…)), read up to a size cap; files the CLI
// finds by itself next to a history (here the pin) must be regular files and are refused at once otherwise.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
const POSIX = process.platform !== "win32";
const hasBash = POSIX && spawnSync("bash", ["-c", "true"]).status === 0;
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;

const json = (args, input) => {
  const r = spawnSync(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", input, env: { ...process.env, NO_COLOR: "1" }, timeout: 60_000 });
  if (r.error?.code === "ETIMEDOUT" || r.signal !== null) return { timedOut: true };
  return { code: r.status, value: JSON.parse(r.stdout), stdout: r.stdout, stderr: r.stderr };
};
const q = (s) => `'${s.replaceAll("'", "'\\''")}'`;

async function historyUnderPolicy(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-pipes-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  assert.equal(json(["init", "--history", history, "--owner", "operations", "--controller", "operator"]).code, 0);
  const state = core.openHistoryStore(history).state();
  const owner = core.openLocalOwner({ historyFile: history, domain: state.genesis.domain, owner: "operations", controller: "operator", now: () => Date.now() });
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, labels: { "owner:1": "laptop" } } });
  await owner.flush();
  owner.close();
  return { dir, history };
}

test("--owner-policy read from /dev/stdin and from <(…): the explicit input may be a pipe", { skip: !POSIX && "POSIX pipes" }, async (t) => {
  const { dir, history } = await historyUnderPolicy(t);
  const fromStdin = json(["owner", "rotate-key", "--history", history, "--owner-policy", "/dev/stdin"], JSON.stringify({ threshold: 1, labels: { "owner:2": "stdin" } }));
  assert.notEqual(fromStdin.timedOut, true);
  assert.equal(fromStdin.code, 0, fromStdin.stdout);
  assert.equal(json(["owner", "status", "--history", history]).value.ownerPolicy.labels["owner:2"], "stdin");
  // From a shell pipe, as an operator types it: `… | irontrellis … --owner-policy /dev/stdin`.
  const piped = spawnSyncBounded("/bin/sh", ["-c", `printf '%s' ${q(JSON.stringify({ threshold: 1, labels: { "owner:3": "shell pipe" } }))} | ${q(process.execPath)} ${q(BIN)} owner rotate-key --history ${q(history)} --owner-policy /dev/stdin --json`], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" }, timeout: 60_000 });
  assert.equal(piped.status, 0, piped.stdout + piped.stderr);
  assert.equal(json(["owner", "status", "--history", history]).value.ownerPolicy.labels["owner:3"], "shell pipe");
  if (hasBash) {
    const file = join(dir, "policy.json");
    writeFileSync(file, JSON.stringify({ threshold: 1, labels: { "owner:4": "substituted" } }));
    const r = spawnSyncBounded("bash", ["-c", `${q(process.execPath)} ${q(BIN)} owner rotate-key --history ${q(history)} --owner-policy <(cat ${q(file)}) --json`], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" }, timeout: 60_000 });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(json(["owner", "status", "--history", history]).value.ownerPolicy.labels["owner:4"], "substituted");
  }
  assert.equal(json(["verify", "--history", history]).code, 0);
});

test("a FIFO at the pin next to the history is refused at once (READ_UNAVAILABLE), never read as an input", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, async (t) => {
  const { history } = await historyUnderPolicy(t);
  rmSync(`${history}.head`);
  assert.equal(spawnSync("mkfifo", [`${history}.head`]).status, 0);
  const r = json(["verify", "--history", history]);
  assert.notEqual(r.timedOut, true, "verify must not block on a FIFO pin");
  assert.notEqual(r.code, 0);
  assert.equal(r.value.error.code, "READ_UNAVAILABLE", r.stdout); // the CLI words this code as a general "cannot be read"
});

test("an explicit input past the 64 MiB pipe cap is INPUT_TOO_LARGE end to end (--expect-owner-keys, --owner-policy)", { skip: !POSIX && "POSIX pipes" }, async (t) => {
  const { history } = await historyUnderPolicy(t);
  const tooLarge = Buffer.alloc(64 * 1024 * 1024 + 1, 0x20);
  for (const args of [["verify", "--history", history, "--expect-owner-keys", "/dev/stdin"], ["owner", "rotate-key", "--history", history, "--owner-policy", "/dev/stdin"]]) {
    const r = json(args, tooLarge);
    assert.notEqual(r.timedOut, true);
    assert.notEqual(r.code, 0, args.join(" "));
    assert.equal(r.value.error.code, "INPUT_TOO_LARGE", `${args.join(" ")}: ${r.stdout}`);
    assert.match(r.value.error.message, /more than 67108864 bytes/);
  }
  assert.equal(json(["verify", "--history", history]).code, 0, "nothing was written");
});

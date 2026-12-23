import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnBounded } from "./bounded-child.mjs";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "../../../core/test/helpers/fake-witness.mjs";
import { tracked } from "./tmp.mjs";

const here = fileURLToPath(new URL("..", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
const ENV = { ...process.env, NO_COLOR: "1" };
const parse = (text) => { try { return JSON.parse(text); } catch { return undefined; } };
// MR-455 finding (c): bounded. A command that waits (for example for co-signers, 60 min by default) instead of answering is
// stopped here and fails its test visibly, instead of blocking this test process past every test timeout (spawnSync blocks).
const RUN_LIMIT_MS = 300_000;
const run = (args, json = true) => {
  const r = spawnSync(process.execPath, [BIN, ...args, ...(json ? ["--json"] : [])], { encoding: "utf8", env: ENV, stdio: ["ignore", "pipe", "pipe"], timeout: RUN_LIMIT_MS, killSignal: "SIGKILL" });
  if (r.error?.code === "ETIMEDOUT") return { code: null, value: undefined, stdout: r.stdout ?? "", stderr: `${r.stderr ?? ""}\n[cosign-fixture] stopped after ${RUN_LIMIT_MS} ms: the command waited instead of answering`, timedOut: true };
  return { code: r.status, value: json ? parse(r.stdout) : undefined, stdout: r.stdout, stderr: r.stderr };
};
/** A command left running in the background (it waits for co-signatures). MR-475 item 3: bound to its test: killed with its
 * process group past START_LIMIT_MS (above the longest --cosign-timeout these tests give, 5 min); `done` then rejects naming
 * the command. A test that stops it itself (child.kill) sees it end as before. */
const START_LIMIT_MS = 360_000;
/** `nodeArgs` and `env` are for the child alone (a test's preload). */
const start = (args, { nodeArgs = [], env = {} } = {}) => {
  const child = spawnBounded(process.execPath, [...nodeArgs, BIN, ...args, "--json"], { env: { ...ENV, ...env }, stdio: ["ignore", "pipe", "pipe"] }, { limitMs: START_LIMIT_MS });
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  let finished;
  const done = child.ended.then(({ code, signal }) => { finished = { code, signal, stdout, stderr, value: parse(stdout) }; return finished; });
  return { child, done, stderr: () => stderr, finished: () => finished };
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Waits for `check`; a wait on a background `job` that exits first fails at once with its output. */
const waitFor = async (what, check, job, ms = 30_000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = check(); if (v) return v;
    if (job?.finished() !== undefined) throw new Error(`the command exited while waiting for ${what}: ${JSON.stringify(job.finished())}`);
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(40);
  }
};
const preparedFiles = (dir) => readdirSync(dir).filter((n) => n.endsWith(".prepared.json")).sort();
const stemOf = (name) => name.slice(0, -".prepared.json".length);
/** The n-th prepared file (1-based) once it appears. */
const nthPrepared = (dir, n = 1, job, ms) => waitFor(`prepared file ${n}`, () => { const p = preparedFiles(dir); return p.length >= n ? join(dir, p[n - 1]) : undefined; }, job, ms);
/** The first prepared file not in `seen` (then added to it): files are found by creation, not by name order. */
const nextPrepared = (dir, seen, job) => waitFor("the next prepared file", () => { const n = preparedFiles(dir).find((x) => !seen.has(x)); if (n !== undefined) seen.add(n); return n === undefined ? undefined : join(dir, n); }, job);
const events = history => {
  const store = core.openHistoryStore(history, { inspect: true, witness: false });
  try { return store.state().events; } finally { store.close(); }
};

/** A history under a 2-of-2 owner policy: owner:1 beside the history (the CLI's key), owner:2 in its own file. */
async function twoOfTwo(t, { ownerPolicy = { threshold: 2 }, beforePolicy, extraCoOwners = [], ...extra } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cosign-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const o1 = core.createOwnerKeyFile(core.ownerKeyPathFor(history), "owner:1");
  const o2File = join(dir, "second.owner-key.json");
  const o2 = core.createOwnerKeyFile(o2File, "owner:2");
  const domain = core.createLocalDomain();
  const owner = await core.createLocalOwner({
    historyFile: history, domain, owner: "operations", controller: "operator", now: () => Date.now(), signer: o1, reuseExistingKey: true, witness: false,
    coOwnerKeys: [{ keyId: o2.keyId, scheme: o2.scheme, credential: o2.credential }, ...extraCoOwners], ...extra,
  });
  // Created under one signature (the creation is signed by owner:1 alone), then raised.
  await beforePolicy?.(owner);
  await owner.rotateOwnerPolicy({ ownerPolicy: typeof ownerPolicy === "function" ? ownerPolicy({ dir, history, domain, o1, o2 }) : ownerPolicy });
  await owner.flush();
  owner.close();
  const cosignDir = join(dir, "cosign");
  mkdirSync(cosignDir, { mode: 0o700 });
  chmodSync(cosignDir, 0o700);
  return { dir, history, o1, o2, o2File, domain, cosignDir };
}
/** The second owner signs one prepared file (non-interactive: --yes). */
const cosign = (prepared, keyFile, extra = []) => run(["cosign", prepared, "--key", keyFile, "--yes", ...extra]);
async function witnessedBackup(t, { others = [], sideOnly, ownerPolicy, version = "2.3" } = {}) {
  const w = await startFakeWitness({ name: "longer-loss-copy", seed: 711 });
  t.after(() => w.close());
  const h = await twoOfTwo(t, { ...(version ? { versionSet: version } : {}), ownerPolicy, witness: { witnesses: [w, ...others].map(({ url, verifierKey }) => ({ url, verifierKey })), mode: "sync" } });
  if (sideOnly) {
    const file = core.witnessStatePathFor(h.history);
    const side = JSON.parse(readFileSync(file));
    side.policy.witnesses.push({ url: sideOnly.url, verifierKey: sideOnly.verifierKey });
    writeFileSync(file, JSON.stringify(side));
  }
  const backup = join(h.dir, "backup.jsonl");
  for (const suffix of ["", ".head", ".witness.json", ".anchors"]) {
    if (existsSync(h.history + suffix)) writeFileSync(backup + suffix, readFileSync(h.history + suffix), { mode: 0o600 });
  }
  writeFileSync(core.ownerKeyPathFor(backup), readFileSync(core.ownerKeyPathFor(h.history)), { mode: 0o600 });
  const common = { domain: h.domain, owner: "operations", controller: "operator", signer: h.o1, now: Date.now };
  const current = core.openLocalOwner({ ...common, historyFile: h.history });
  try {
    const event = await current.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId: "preserved", principalId: "operations", exclusive: true } });
    await current.submitControlEvent(event, await Promise.all([h.o1, h.o2].slice(0, event.required).map(key => core.authorizeControlEvent(key, event))));
    await current.flush();
  } finally { current.close(); }
  const reader = core.openHistoryStore(h.history, { inspect: true, witness: false });
  let historyId, longer;
  try { historyId = reader.state().eventHistoryHashes[0]; longer = reader.head(); } finally { reader.close(); }
  assert.deepEqual(w.latest(historyId), longer);
  return { h, w, backup, common, historyId, longer };
}

export { witnessedBackup, run, start, sleep, waitFor, preparedFiles, stemOf, nthPrepared, nextPrepared, events, twoOfTwo, cosign };

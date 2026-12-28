// Builder-owned (Fable review A545-06, finding M2; K1's traced row). account-owner.test.mjs binds the home in a process that
// had already imported Core. A hook process does the reverse: the binding preload first, Core's built code after it. These
// rows run that order in a child and check that Core's owner lookup (install-owner.ts installOwner) uses the private home:
// first by a lock planted only there, then with the Builder's file-access trace (fs-trace-567.mjs, a per-run copy): zero
// accesses under the account's real .irontrellis folder, and, as the contrast, recorded accesses under the private one.
//
// macOS only: the checkout account binding exists only there (Core test/support/seams-live.mjs testRoot).
// The traced row needs FS_TRACE_567=<absolute path of the fs-trace-567.mjs template>; without it that row is SKIPPED, and a
// skip is not a pass.
import assert from "node:assert/strict";
import { plain, spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";
import * as seams from "#test-seams";
import { homeEnv } from "./support/home-env.mjs";

const CHILD = fileURLToPath(new URL("./support/account-owner-child.mjs", import.meta.url));
const TEMPLATE = process.env.FS_TRACE_567;
const mac = process.platform === "darwin";

function fixture(t) {
  assert.equal(seams.SEAMS_LIVE, true);
  const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "hooks-owner-child-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return { directory, home: seams.makeAccountHomeForChild(directory) };
}
/** The child, as a hook process is started in the checkout: the trace (when given) first, then the binding preload, then Core. */
function runChild(home, traceCopies = []) {
  const preload = new URL("./support/step1-account-preload.mjs", import.meta.url);
  preload.searchParams.set("home", home);
  const options = [...traceCopies.map((copy) => "--import=" + pathToFileURL(copy).href), "--import=" + preload.href, "--conditions=irontrellis-test"];
  const r = spawnSync(process.execPath, [CHILD], {
    cwd: home, encoding: "utf8", timeout: 60_000,
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C", TMPDIR: tmpdir(), ...homeEnv(home), IRONTRELLIS_HOME: join(home, ".irontrellis"),
      IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN, NODE_OPTIONS: options.join(" ") },
  });
  assert.ifError(r.error);
  assert.equal(r.status, 0, "the child: exit " + r.status + " " + r.signal + "\nstdout: " + r.stdout + "\nstderr: " + r.stderr);
  assert.equal(r.stderr, "", "the child wrote nothing on standard error");
  const result = JSON.parse(r.stdout);
  assert.equal(result.pid, r.pid);
  return result;
}
/** fs-trace-567.mjs as a tool: no product code, no test condition; PATH only. */
function traceTool(args) {
  const r = plain.spawnSync(process.execPath, [TEMPLATE, ...args], { encoding: "utf8", timeout: 60_000, env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } });
  assert.ifError(r.error);
  return r;
}
function traceCopy(directory, name, root) {
  const copy = join(directory, name + ".mjs"), notes = join(directory, name + ".jsonl");
  const made = traceTool(["make-copy", copy, notes, ...(root === undefined ? [] : [root])]);
  assert.equal(made.status, 0, "fs-trace-567 make-copy: " + made.stdout + made.stderr);
  return { copy, notes };
}
const verdictOf = (notes) => { const r = traceTool(["verify", notes]); return { code: r.status, report: JSON.parse(r.stdout) }; };
const linesOf = (notes) => readFileSync(notes, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l));

test("M2: a process that loads the binding preload before Core: Core's owner lookup uses the private home (free while it is empty; the owner of a lock planted only there once it exists)", {
  skip: mac ? false : "the checkout account binding is macOS only",
}, (t) => {
  const { home } = fixture(t);
  const result = runChild(home);
  assert.equal(result.home, home);
  assert.deepEqual(result.free, { state: "free" });
  assert.equal(result.lock, join(home, ".irontrellis", "guard", "install.lock"));
  assert.equal(result.held.state, "live");
  assert.equal(result.held.pid, result.pid);
  assert.ok(existsSync(join(result.lock, result.held.name)), "the reported owner is the file in the private home");
  assert.equal(home.startsWith(userInfo().homedir + "/"), false);
});

test("M2, traced (fs-trace-567): the same child with the trace loaded before the binding preload: zero file accesses under the account's real .irontrellis folder; the contrast, traced on the private folder instead, records the lookup's access to the private install.lock", {
  skip: !mac ? "the checkout account binding is macOS only"
    : TEMPLATE === undefined || TEMPLATE === "" ? "SKIPPED, NOT A PASS: set FS_TRACE_567 to the absolute path of the fs-trace-567.mjs template" : false,
}, (t) => {
  assert.ok(isAbsolute(TEMPLATE) && existsSync(TEMPLATE), "FS_TRACE_567 names the template: " + TEMPLATE);
  // The real folder (the copy computes it from the account, never from HOME): no hit, one process, its summary written.
  {
    const { directory, home } = fixture(t);
    const { copy, notes } = traceCopy(directory, "trace-real");
    const result = runChild(home, [copy]);
    const { code, report } = verdictOf(notes);
    assert.equal(code, 0, "fs-trace-567 verify (the real folder): " + JSON.stringify(report));
    assert.equal(report.verdict, "ZERO HITS");
    assert.deepEqual([report.processesLoaded, report.summaries, report.totalHits], [1, 1, 0], JSON.stringify(report));
    const load = linesOf(notes).find((l) => l.loaded === true);
    assert.equal(load.pid, result.pid, "the traced process is the child");
    assert.ok(load.roots.some((r) => r.toLowerCase() === join(userInfo().homedir, ".irontrellis").toLowerCase()), "the protected root is the account's real folder: " + JSON.stringify(load.roots));
  }
  // The contrast: the same trace on the private folder sees the lookup (so the zero above is not a blind tracer).
  {
    const { directory, home } = fixture(t);
    const root = join(home, ".irontrellis");
    const { copy, notes } = traceCopy(directory, "trace-private", root);
    const result = runChild(home, [copy]);
    const { code, report } = verdictOf(notes);
    assert.equal(code, 1, "fs-trace-567 verify (the private folder): hits are expected: " + JSON.stringify(report));
    assert.equal(report.processesLoaded, 1);
    // The suite's own home guard (support/seams-live.mjs, its functions physical and deep) looks the folder up before the child starts its work.
    // Only accesses made directly by those two functions are left out; one by the binding or by the product still counts.
    const guard = /^at (?:physical|deep) \(file:\/\/\/\S*\/packages\/hooks\/test\/support\/seams-live\.mjs:\d+:\d+\)$/;
    const hits = linesOf(notes).filter((l) => typeof l.op === "string" && !guard.test(String(l.stackTop)));
    const first = hits.find((l) => l.path.toLowerCase() === result.lock.toLowerCase());
    assert.ok(first !== undefined && first.pid === result.pid && /(^|\.)lstat(Sync)?$/.test(first.op), "the owner lookup's lstat of the private install.lock is recorded: " + JSON.stringify(hits.slice(0, 5)));
    assert.equal(hits.indexOf(first), 0, "it is the first access under the private folder: the binding itself read nothing there: " + JSON.stringify(hits.slice(0, 3)));
  }
});

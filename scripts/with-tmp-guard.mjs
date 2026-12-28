#!/usr/bin/env node
/**
 * Temp-folder guard for test runs: runs `node <args>` with TMPDIR (and TMP/TEMP) set to a fresh, empty folder made here.
 * A test must remove what it makes there (see each package's test/support/tmp.mjs). When the run ends, anything still in
 * the folder is listed and the run fails, even if every test passed; the folder is then removed either way, so a test run
 * leaves nothing in the system temp folder. Used by the package test scripts, directly or through with-test-seams.mjs.
 *   node scripts/with-tmp-guard.mjs --test "test/*.test.mjs"
 * The folder name is short on purpose: some tests make Unix sockets inside it (macOS allows 104 bytes in a socket path).
 * A cache meant to outlive runs (the fuzz seeds) goes in IRONTRELLIS_CACHE_TMPDIR, the temp folder the guard started in.
 * Fails closed (Astra 20261110T021528Z): if the folder cannot be read or cannot be removed afterwards, the run fails too
 * (TMP-GUARD-FAILED, exit 1 when the tests passed; a nonzero test exit is kept), so a guard that could not look never
 * reports a clean run.
 * MR-464 (the Coordinator's rule, 2026-12-07): a test run never changes the REAL account's IronTrellis home either. Before the run
 * the guard records <real home>/.irontrellis (every entry's type, size and mtime, and a sha256 of each file up to 1 MiB, 64 MiB in
 * all); after it, again. Anything added, removed or changed fails the run (REAL-HOME-CHANGED on stderr and as a TAP comment,
 * exit 1 when the tests passed; a nonzero test exit is kept). Absent before and after is fine. The real home is read from this
 * process's own environment before any test runs: USERPROFILE on Windows (what os.homedir() reads there), HOME on POSIX (else
 * os.homedir()). IRONTRELLIS_TEST_REAL_HOME_FOR_GUARD_SELFTEST replaces it, for the guard's own self-test only.
 * A login that is not the account's own (TEST_LOGIN_DIFFERS, exit 1 before any test): on Linux, a process that root started for
 * another account (runuser, su, sudo -u) keeps root's login number, and the product then takes the account's own home from the
 * account database, whatever HOME and IRONTRELLIS_HOME say. The tests' records would go into the real ~/.irontrellis, and rows
 * about them turn red one by one. So the run stops here with one sentence. Root itself is not stopped (some rows need root), and
 * a machine without login numbers (a container, a service) is not either.
 * IRONTRELLIS_TEST_LOGIN_FOR_GUARD_SELFTEST replaces the number, for the guard's own self-test only.
 * Receipt (optional): with IRONTRELLIS_GUARD_RECEIPT_DIR set to a folder (made if absent), each run also writes one small JSON
 * file there, guard-receipt-<ms>-<pid>-<random>.json, for its before and its after record of that home: whether it was present,
 * how many regular files it held, how many of them were over the hashing limits above, and ONE sha256 over the files in path
 * order, one line each: JSON string of the relative path (with "/"), a space, the size, a space, the file's sha256 ("-" when
 * over the limits), a newline. Counts and that one hash only: no name, path or content is written. "changeReported" is the
 * guard's own verdict (REAL-HOME-CHANGED), which also sees folders, links and times, so it can be true with equal hashes.
 * "selfTestHome" marks a run on the self-test's fake home. A receipt that cannot be written fails the run (TMP-GUARD-FAILED).
 * Unset or empty: no receipt, nothing else differs.
 */
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

/** The login number of this process on Linux; undefined when there is none, or none can be read. */
function loginNumber() {
  if (process.platform !== "linux") return undefined;
  let text = process.env.IRONTRELLIS_TEST_LOGIN_FOR_GUARD_SELFTEST;
  if (text === undefined) { try { text = readFileSync("/proc/self/loginuid", "utf8").trim(); } catch { return undefined; } }
  return /^\d+$/.test(text) && text !== "4294967295" ? Number(text) : undefined;
}
const login = loginNumber(), account = process.geteuid?.();
if (login !== undefined && account !== 0 && login !== account) {
  process.stderr.write(`TEST_LOGIN_DIFFERS: this run belongs to account ${account}, but its login is account ${login} (started through runuser, su or sudo), so none of the tests ran. `
    + "Their records would go into the account's real ~/.irontrellis. Log in as the account itself (ssh) and start the tests there.\n");
  process.exit(1);
}

const REAL_HOME = process.env.IRONTRELLIS_TEST_REAL_HOME_FOR_GUARD_SELFTEST
  || (process.platform === "win32" ? process.env.USERPROFILE || homedir() : process.env.HOME || homedir());
const REAL_STATE = join(REAL_HOME, ".irontrellis");
/** The real IronTrellis home, entry by entry (relative path -> a description); undefined when it is absent. Throws when it exists
 * but cannot be read: the caller turns that into a failed run. */
function realStateSnapshot() {
  let top;
  try { top = lstatSync(REAL_STATE); } catch (error) { if (error.code === "ENOENT") return undefined; throw error; }
  const out = new Map();
  out.files = []; // [relative path, size, sha256 or "-"] of each regular file, for the receipt
  let hashed = 0;
  const visit = (abs, rel, st) => {
    if (st.isSymbolicLink()) { out.set(rel, `link ${readlinkSync(abs)}`); return; }
    if (st.isDirectory()) {
      out.set(rel, "dir");
      for (const name of readdirSync(abs).sort()) visit(join(abs, name), rel === "" ? name : `${rel}/${name}`, lstatSync(join(abs, name)));
      return;
    }
    let digest = "-";
    if (st.isFile() && st.size <= 1_048_576 && hashed + st.size <= 67_108_864) { digest = createHash("sha256").update(readFileSync(abs)).digest("hex"); hashed += st.size; }
    out.set(rel, `${st.isFile() ? "file" : "other"} ${st.size} ${st.mtimeMs} ${digest}`);
    if (st.isFile()) out.files.push([rel, st.size, digest]);
  };
  visit(REAL_STATE, "", top);
  return out;
}
const RECEIPT_DIR = process.env.IRONTRELLIS_GUARD_RECEIPT_DIR || undefined;
/** One record of the real home for the receipt: counts and one combined sha256, never a name or a path. */
function receiptPart(snapshot) {
  const files = [...(snapshot?.files ?? [])].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const hash = createHash("sha256");
  for (const [rel, size, digest] of files) hash.update(JSON.stringify(rel) + " " + size + " " + digest + "\n");
  return { read: true, present: snapshot !== undefined, files: files.length, filesNotHashed: files.filter((f) => f[2] === "-").length, sha256: hash.digest("hex") };
}
/** Writes the receipt; throws when it cannot (the caller fails the run). afterRead is false when the home could not be read. */
function writeReceipt(after, afterRead, changeReported) {
  mkdirSync(RECEIPT_DIR, { recursive: true });
  const receipt = { format: "irontrellis-guard-receipt-1", at: new Date().toISOString(),
    selfTestHome: Boolean(process.env.IRONTRELLIS_TEST_REAL_HOME_FOR_GUARD_SELFTEST),
    before: realBeforeError === undefined ? receiptPart(realBefore) : { read: false },
    after: afterRead ? receiptPart(after) : { read: false }, changeReported };
  writeFileSync(join(RECEIPT_DIR, "guard-receipt-" + Date.now() + "-" + process.pid + "-" + randomBytes(4).toString("hex") + ".json"), JSON.stringify(receipt, null, 2) + "\n", { flag: "wx" });
}
let realBefore, realBeforeError;
try { realBefore = realStateSnapshot(); } catch (error) { realBeforeError = error; }

const testTmp = mkdtempSync(join(tmpdir(), "itt-"));
// As root the folder is 0711, search only and no listing (Coordinator ruling 20261126T061348Z): the tests that need root run
// a child as another OS user (uid 65534) and hand it a scratch folder below this one, which a 0700 folder would hide from it.
// CI's "Two OS users" step gives the checkout's parents the same o+x. For any other user the folder stays 0700.
if (process.getuid?.() === 0) chmodSync(testTmp, 0o711);
// f25 (regression item 2): refused test commands now write operator records under IRONTRELLIS_HOME. A run that does not name
// one gets its own folder beside the temp folder (not inside it, so a test's records are not leftovers), removed at the end.
const testHome = process.env.IRONTRELLIS_HOME === undefined || process.env.IRONTRELLIS_HOME === "" ? mkdtempSync(join(tmpdir(), "ith-")) : undefined;
const env = { ...process.env, IRONTRELLIS_CACHE_TMPDIR: process.env.IRONTRELLIS_CACHE_TMPDIR || tmpdir(), TMPDIR: testTmp, TMP: testTmp, TEMP: testTmp,
  ...(testHome === undefined ? {} : { IRONTRELLIS_HOME: testHome }),
  // The marker scripts/test-runner-only.mjs asks for; with-test-seams.mjs has set its own.
  IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN || "with-tmp-guard-v1" };

/** What the run left behind: each top-level entry, with a count and the first names of a folder's contents. Throws when
 * the folder itself cannot be read: the caller turns that into a failed run, never into "nothing left". */
function leftovers() {
  const names = readdirSync(testTmp);
  return names.sort().map((name) => {
    let inner = null;
    try { inner = readdirSync(join(testTmp, name)).sort(); } catch { /* a file, socket or link */ }
    if (inner === null) return name;
    return `${name}/ (${inner.length} entr${inner.length === 1 ? "y" : "ies"}${inner.length === 0 ? "" : `: ${inner.slice(0, 3).join(", ")}${inner.length > 3 ? ", ..." : ""}`})`;
  });
}

/** Lists and removes the leftovers; returns the exit code. A run that left something, or whose folder could not be read or
 * removed, fails with 1 if the tests passed; a nonzero test exit is kept. */
function finish(code) {
  const failures = [];
  let left = [];
  try { left = leftovers(); } catch (error) { failures.push(`could not read the test temp folder ${testTmp}: ${error.code ?? ""} ${error.message}`); }
  try { rmSync(testTmp, { recursive: true, force: true }); } catch (error) { failures.push(`could not remove the test temp folder ${testTmp}: ${error.code ?? ""} ${error.message}`); }
  if (testHome !== undefined) { try { rmSync(testHome, { recursive: true, force: true }); } catch (error) { failures.push(`could not remove the test IronTrellis home ${testHome}: ${error.code ?? ""} ${error.message}`); } }
  if (failures.length === 0 && existsSync(testTmp)) failures.push(`the test temp folder ${testTmp} is still present after its removal`);
  // MR-464: the real IronTrellis home, as it was before the run.
  let realChanged = [], realAfter, realAfterRead = false;
  try {
    if (realBeforeError !== undefined) throw realBeforeError;
    const after = realStateSnapshot();
    realAfter = after; realAfterRead = true;
    const before = realBefore ?? new Map(), now = after ?? new Map();
    for (const [rel, what] of now) if (!before.has(rel)) realChanged.push(`added ${rel || "."}`); else if (before.get(rel) !== what) realChanged.push(`changed ${rel || "."}`);
    for (const rel of before.keys()) if (!now.has(rel)) realChanged.push(`removed ${rel || "."}`);
  } catch (error) { failures.push(`could not read the real IronTrellis home ${REAL_STATE}: ${error.code ?? ""} ${error.message}`); }
  if (realChanged.length > 0) {
    const line = `REAL-HOME-CHANGED: the tests changed the real IronTrellis home ${REAL_STATE} (${realChanged.length} path${realChanged.length === 1 ? "" : "s"}); a test must use its own home (HOME and USERPROFILE, test/support/home-env.mjs): ${realChanged.slice(0, 20).join(", ")}${realChanged.length > 20 ? `, ... and ${realChanged.length - 20} more` : ""}`;
    process.stdout.write(`# ${line}\n`);
    process.stderr.write(`${line}\n`);
    if (code === 0) code = 1;
  }
  if (RECEIPT_DIR !== undefined) {
    try { writeReceipt(realAfter, realAfterRead, realChanged.length > 0); } catch (error) { failures.push("could not write the guard receipt in " + RECEIPT_DIR + ": " + (error.code ?? "") + " " + error.message); }
  }
  for (const f of failures) process.stderr.write(`TMP-GUARD-FAILED: ${f}\n`);
  if (left.length === 0) return failures.length === 0 || code !== 0 ? code : 1;
  process.stderr.write(`TMP-LEFTOVERS: the tests left ${left.length} entr${left.length === 1 ? "y" : "ies"} in their temp folder; ` +
    `each test must remove what it makes (test/support/tmp.mjs):\n${left.slice(0, 50).map((l) => `  ${l}\n`).join("")}` +
    `${left.length > 50 ? `  ... and ${left.length - 50} more\n` : ""}`);
  return code === 0 ? 1 : code;
}

// A job-wide bound for every test (Coordinator, 10 Dec 2026): node:test has no per-test limit by default, Node refuses
// --test-timeout in NODE_OPTIONS, and a hung test would hold a CI job until GitHub cancels it (a cancelled required job stops the
// release runner). With IRONTRELLIS_TEST_TIMEOUT_MS set to a positive integer, the runner gets --test-timeout=<ms> ahead of its
// arguments: a test that sets its own timeout keeps it; every other test is cut there and reported as timed out, by name.
// NOT --test-force-exit (P11, 10 Dec 2026): with it, Node ends a file's process once the tests registered SO FAR have finished, so a
// file that registers more tests after a later top-level await (about 40 files here) loses them: cancelled on Node 24, never run
// and not reported on Node 22 (measured: mem52-record-caps.test.mjs, 17 of 23 tests; hooks lock-reclaim.test.mjs). The cost: a test
// cut while it holds an open handle can keep its file's process alive; the CI jobs' own time limits (per step on Windows) bound
// that. Only for a test run (--test), and
// only on Node 24 or later: on Node 22 (22.18.0, 22.24.0) --test-timeout bounds each test FILE as a whole and overrides the tests'
// own timeouts (measured 10 Dec 2026), so the per-test value would cut long files that pass (f24-windows-rotation.test.mjs takes
// ~48 min on our Windows VM). On Node 22 the guard uses IRONTRELLIS_TEST_FILE_TIMEOUT_MS instead, as a per-FILE bound (with
// a hung file is cut there and named; the tests' own timeouts do not apply above it.
const NODE_MAJOR = Number(process.versions.node.split(".")[0]);
const boundMs = NODE_MAJOR >= 24 ? process.env.IRONTRELLIS_TEST_TIMEOUT_MS : process.env.IRONTRELLIS_TEST_FILE_TIMEOUT_MS;
const bound = process.argv.includes("--test") && /^[1-9][0-9]*$/.test(boundMs ?? "") ? ["--test-timeout=" + boundMs] : [];
const child = spawn(process.execPath, [...bound, ...process.argv.slice(2)], { stdio: "inherit", env });
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
child.on("exit", (code, signal) => {
  const exitCode = finish(code ?? 1);
  if (signal !== null) { process.removeAllListeners(signal); process.kill(process.pid, signal); return; }
  process.exit(exitCode);
});

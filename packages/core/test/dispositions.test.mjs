// The disposition log (4ge/4gf; OVERRIDES-DESIGN-02; Astra 142113Z, 142645Z): reason rules, redaction, the chain, signing,
// torn tails and repair, the lock, short writes, concurrent appenders, and reconciliation by attribution only.
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, chmodSync, existsSync, readdirSync, renameSync, unlinkSync, utimesSync, writeSync, constants as fsConstants } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync, spawn } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  REASON_MAX_CHARS, appendAgainstAnchorIntents, appendIntent, appendOutcome, checkReason, dispositionLogPathFor, identityWords, intentAbandoned, openIntents,
  readDispositionLog, readWhole, reconcile, recordedArgs, repairTornTail, scrubUrl,
} from "../src/dispositions.ts";
const appendIntentRaw = appendIntent, reconcileRaw = reconcile;
/** The pid of a process that has exited (a writer that is provably gone). */
const DEAD_PID = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
import { createOwnerKeyFile } from "../src/signer.ts";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

// An import specifier, so a file URL (a bare Windows path is not a valid specifier there).
const MODULE = new URL("../src/dispositions.ts", import.meta.url).href;
// 4ge R7: an intent carries the full notice text, whose sha256 is its noticeSha256.
const NOTICE_TEXT = "TEST NOTICE: a relaxed verify; read before choosing.";
const NOTICE = { noticeId: "verify.accept-missing-anchor-entries/1", noticeText: NOTICE_TEXT, noticeSha256: "0x" + createHash("sha256").update(NOTICE_TEXT, "utf8").digest("hex") };
const dir = () => tracked(mkdtempSync(join(tmpdir(), "it-disp-")));
const intent = (over = {}) => ({ path: "verify --accept-missing-anchor-entries", readOnly: false, ...NOTICE, reason: "anchor log was archived on 4 Nov; checked the archive by hand", args: [], ...over });
const intentBase = intent;
const sha = (b) => "0x" + createHash("sha256").update(b).digest("hex");
const rawLines = (p) => readFileSync(p, "utf8").split("\n").filter(Boolean);

test("final anchor append checks both exclusive deadlines under the journal lock", t => {
  const root = dir();
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const journal = join(root, "dispositions.jsonl");
  const clock = { deadline: 901, monotonicDeadline: 91 };
  let wall = 900, elapsed = 90, writes = 0;
  t.mock.method(Date, "now", () => wall);
  t.mock.method(performance, "now", () => elapsed);
  const head = { position: 0, hash: "0x" + "ab".repeat(32), canonicalTime: 1 };
  const writer = { appendAllAtExpectedHead() {
    assert.ok(existsSync(journal + ".lock"));
    writes++;
    return head;
  } };
  const append = () => appendAgainstAnchorIntents(journal, [], writer, [], head, clock);
  const expired = { code: "CONTROL_AUTHORIZATION_INVALID", message: /expired before the atomic append/ };
  assert.equal(append(), head);
  wall = clock.deadline;
  assert.throws(append, expired);
  wall = 899;
  elapsed = clock.monotonicDeadline;
  assert.throws(append, expired);
  assert.equal(writes, 1);
  assert.equal(existsSync(journal + ".lock"), false);
});

test("checkReason (4ge R7): the Unicode Bidi_Control set is refused, naming the character; joiners are allowed", () => {
  for (const cp of [0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]) {
    const name = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    assert.throws(() => checkReason(`approved ${String.fromCodePoint(cp)}x`), (e) => e.code === "DISPOSITION_REASON_INVALID" && e.message.includes(name), name);
  }
  assert.equal(checkReason("a\u200db\u200cc"), "a\u200db\u200cc", "ZWJ and ZWNJ stay allowed");
});

test("displayComment (4ge R7): other format characters are shown escaped; joiners and ordinary text unchanged", async () => {
  const { displayComment } = await import("../src/dispositions.ts");
  assert.equal(displayComment("soft\u00adhyphen and \ufeffBOM"), "soft\\u{AD}hyphen and \\u{FEFF}BOM");
  assert.equal(displayComment("a\u200db plain"), "a\u200db plain");
});

test("checkReason: required, at most 200 characters, one line, no secrets; trimmed", () => {
  for (const bad of [undefined, "", "   ", 42]) assert.throws(() => checkReason(bad), { code: "DISPOSITION_REASON_REQUIRED" });
  assert.equal(checkReason("  ok, reviewed  "), "ok, reviewed");
  assert.equal(checkReason("é".repeat(REASON_MAX_CHARS)).length, REASON_MAX_CHARS);
  assert.throws(() => checkReason("x".repeat(REASON_MAX_CHARS + 1)), { code: "DISPOSITION_REASON_TOO_LONG" });
  assert.throws(() => checkReason("two\nlines"), { code: "DISPOSITION_REASON_INVALID" });
  for (const secret of ["token ghp_" + "a".repeat(36), "-----BEGIN OPENSSH PRIVATE KEY----- x", "password=hunter22", "AKIAABCDEFGHIJKLMNOP", "npm_" + "b".repeat(36)]) {
    assert.throws(() => checkReason(secret), { code: "DISPOSITION_REASON_SECRET" }, secret);
  }
  assert.equal(checkReason("head 0x" + "c".repeat(64) + " checked"), "head 0x" + "c".repeat(64) + " checked"); // a hash is not a secret
});

test("recordedArgs: names always; safe values kept, URLs scrubbed; other values redacted; positionals kept", () => {
  const args = recordedArgs({ "anchors-file": "/h/anchors.log", "witness": "https://user:pw@w.example/x?token=1#f", "key": "secret-material", "yes": true, "no": false },
    ["/h/history.jsonl"], new Set(["anchors-file", "witness"]));
  assert.deepEqual(args.map((a) => a.name), ["--anchors-file", "--key", "--witness", "--yes", "(argument)"]);
  assert.equal(args[0].value, "/h/anchors.log");
  assert.match(args[1].value, /^<redacted:[0-9a-f]{12}>$/);
  assert.equal(args[2].value, "https://w.example/x");
  assert.equal(args[3].value, undefined);
  assert.equal(args[4].value, "/h/history.jsonl");
  assert.equal(scrubUrl("not a url"), "not a url");
});

test("intent then outcome: one chain, seq and prev link, file 0600, last verified head", { skip: WIN_SKIP_MODES }, () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    const { intentId, line } = appendIntent(log, intent({ args: [{ name: "--accept-missing-anchor-entries" }] }), { keyUnavailable: "read-only path, no key loaded" });
    assert.match(intentId, /^[0-9a-f]{32}$/);
    assert.equal(line.seq, 1); assert.equal(line.prev, "0x" + "0".repeat(64)); assert.equal(line.key, null);
    assert.equal(line.keyUnavailable, "read-only path, no key loaded");
    assert.equal(line.operator.reportedBy, "machine");
    appendOutcome(log, intentId, "done", { checked: 3 });
    const view = readDispositionLog(log);
    assert.equal(view.count, 2); assert.equal(view.torn, undefined);
    const raw = rawLines(log);
    assert.equal(view.lines[1].prev, sha(raw[0]));
    assert.equal(view.lastVerifiedHead, sha(raw[1]));
    assert.equal(statSync(log).mode & 0o777, 0o600);
    assert.deepEqual(openIntents(view), []);
    assert.match(identityWords(view.lines[0]), /reported by this machine; not a verified person; not signed: no key at hand \(read-only path, no key loaded\)/);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a signed line names its key and role; the signature covers the line without it", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    const signer = createOwnerKeyFile(join(d, "owner-key.json"), "owner:1");
    const { line } = appendIntent(log, intent(), { signer: { signer, role: "owner" } });
    assert.deepEqual(line.key, { id: "owner:1", role: "owner", scheme: signer.scheme });
    assert.match(line.sig, /^0x[0-9a-f]+$/);
    assert.equal(line.keyUnavailable, undefined);
    assert.match(identityWords(line), /signed by the owner key owner:1/);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a reason problem refuses before anything is written (no record, no override)", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    assert.throws(() => appendIntent(log, intent({ reason: " " })), { code: "DISPOSITION_REASON_REQUIRED" });
    assert.equal(existsSync(log), false);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a torn tail blocks appends until repair quarantines it; repair is recorded with its reason", { skip: WIN_SKIP_MODES }, () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    const { intentId } = appendIntent(log, intent());
    const TORN = '{"schema":"irontrellis-disposition-log/1","seq":2,"ki';
    appendFileSync(log, TORN); // an interrupted write
    const view = readDispositionLog(log);
    assert.equal(view.count, 1); assert.match(view.torn.why, /no newline/);
    assert.throws(() => appendOutcome(log, intentId, "done"), { code: "DISPOSITION_LOG_TORN" });
    assert.throws(() => repairTornTail(log, ""), { code: "DISPOSITION_REASON_REQUIRED" });
    const { quarantined, line } = repairTornTail(log, "machine crashed during a verify; torn bytes kept aside");
    assert.equal(line.kind, "repair"); assert.equal(line.tornBytes, Buffer.byteLength(TORN)); assert.match(quarantined, /\.torn-[0-9a-f]{16}$/);
    assert.equal(readFileSync(quarantined, "utf8"), TORN);
    assert.equal(statSync(quarantined).mode & 0o777, 0o600);
    appendOutcome(log, intentId, "done");
    const after = readDispositionLog(log);
    assert.equal(after.count, 3); assert.equal(after.torn, undefined);
    assert.throws(() => repairTornTail(log, "nothing to do"), { code: "DISPOSITION_LOG_NOT_TORN" });
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a repair backup without a torn tail: repair says to keep it and compare, and it changes neither file", { skip: WIN_SKIP_MODES }, () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl"), backup = `${log}.repair-backup`;
  try {
    appendIntent(log, intent());
    const whole = readFileSync(log);
    writeFileSync(backup, whole, { mode: 0o600 }); // the whole copy
    writeFileSync(log, whole.subarray(0, 20)); // the log is what was lost
    assert.throws(() => repairTornTail(log, "finish the repair"), (error) => {
      assert.equal(error.code, "DISPOSITION_LOG_UNREADABLE");
      assert.match(error.message, /keep both files as they are and make a private copy of each: the backup may be the only whole copy\. Ask for help/);
      assert.doesNotMatch(error.message, /remove/);
      return true;
    });
    assert.deepEqual([readFileSync(backup), readFileSync(log).length], [whole, 20]);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a changed earlier line breaks the chain: reported, appends refused", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    appendIntent(log, intent()); appendIntent(log, intent());
    const raw = rawLines(log);
    writeFileSync(log, raw[0].replace("archived", "deleted!") + "\n" + raw[1] + "\n");
    const view = readDispositionLog(log);
    assert.equal(view.count, 1); assert.match(view.torn.why, /line 2 does not link/);
    assert.throws(() => appendIntent(log, intent()), { code: "DISPOSITION_LOG_TORN" });
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("a short write is cut back and refused; the log stays as it was", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    appendIntent(log, intent());
    const before = readFileSync(log);
    assert.throws(() => appendIntent(log, intent(), { testWrite: (fd, bytes) => { appendFileSync(log, bytes.subarray(0, 10)); return 10; } }), (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /the log was cut back to its last verified line and nothing was recorded$/.test(e.message));
    assert.deepEqual(readFileSync(log), before);
    assert.equal(readDispositionLog(log).torn, undefined);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("the lock: a live holder makes the append wait and then refuse; a dead holder's lock is reclaimed", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    writeFileSync(`${log}.lock`, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now() }));
    const t0 = Date.now();
    assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 300 }), { code: "DISPOSITION_LOG_BUSY" });
    assert.ok(Date.now() - t0 >= 250);
    const dead = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" });
    writeFileSync(`${log}.lock`, JSON.stringify({ pid: Number(dead.stdout), hostname: hostname(), createdAt: Date.now() }));
    appendIntent(log, intent(), { lockWaitMs: 300 });
    assert.equal(readDispositionLog(log).count, 1);
    assert.equal(existsSync(`${log}.lock`), false);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("concurrent appenders in separate processes keep one intact chain", async () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  try {
    const code = `import { appendIntent } from ${JSON.stringify(MODULE)};
      for (let i = 0; i < 15; i++) appendIntent(${JSON.stringify(log)}, { path: "p", readOnly: true, noticeId: "n/1", noticeSha256: ${JSON.stringify(NOTICE.noticeSha256)}, noticeText: ${JSON.stringify(NOTICE_TEXT)}, reason: "load test " + i, args: [] }, { lockWaitMs: 20000 });`;
    const run = () => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code], { stdio: ["ignore", "ignore", "pipe"] });
      let err = ""; child.stderr.on("data", (c) => { err += c; });
      child.on("close", (status) => (status === 0 ? resolve() : reject(new Error(`child ${status}: ${err}`))));
    });
    await Promise.all([run(), run(), run(), run()]);
    const view = readDispositionLog(log);
    assert.equal(view.torn, undefined);
    assert.equal(view.count, 60);
    assert.deepEqual(view.lines.map((l) => l.seq), Array.from({ length: 60 }, (_, i) => i + 1));
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("reconcile: done or not-applied only from attributing evidence; otherwise unknown (Astra 142645Z)", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl");
  const gone = { testPid: DEAD_PID };
  const intent = (over = {}) => intentBase(over);
  const appendIntent = (l, i) => appendIntentRaw(l, i, gone);
  const reconcile = (l, f) => reconcileRaw(l, f).closed;
  try {
    // A history stand-in: events with an optional intentId; the attributor accepts ONLY an event carrying this intent's id.
    const history = { head: 5, events: [] };
    const attribute = (it) => {
      const ev = history.events.find((e) => e.intentId === it.intentId);
      return ev ? { attributed: `event ${ev.id} carries intentId ${it.intentId}` } : { note: `head ${history.head}; no event carries this intentId` };
    };
    // 1. attributed: the override's own event (format 2.3) carries the intentId
    const a = appendIntent(log, intent({ history: { head: { position: 5, hash: "0x" + "1".repeat(64) } } }));
    history.events.push({ id: "e6", intentId: a.intentId }); history.head = 6;
    // 2. an UNRELATED action in between: the head moved, but no event carries this intent's id -> unknown, never done
    const b = appendIntent(log, intent({ history: { head: { position: 6, hash: "0x" + "2".repeat(64) } } }));
    history.events.push({ id: "e7", intentId: undefined }); history.head = 7;
    // 3. a SIDE EFFECT OUTSIDE the history: the head did not move, yet a pin file changed -> unknown, never not-applied
    const c = appendIntent(log, intent({ history: { head: { position: 7, hash: "0x" + "3".repeat(64) } } }));
    // 4. a read-only path: closes as unknown-read-only
    const r = appendIntent(log, intent({ readOnly: true }));
    const out = reconcile(log, attribute);
    const byId = Object.fromEntries(out.map((l) => [l.intentId, l]));
    assert.equal(byId[a.intentId].result, "reconciled-done");
    assert.match(byId[a.intentId].details.evidence, /carries intentId/);
    assert.equal(byId[b.intentId].result, "reconciled-unknown");
    assert.equal(byId[c.intentId].result, "reconciled-unknown");
    assert.equal(byId[r.intentId].result, "unknown-read-only");
    assert.deepEqual(openIntents(readDispositionLog(log)), []);
    // contradictory or empty evidence never counts
    const e = appendIntent(log, intent());
    const [both] = reconcile(log, () => ({ attributed: "x", notApplied: "y" }));
    assert.equal(both.intentId, e.intentId); assert.equal(both.result, "reconciled-unknown");
    const f = appendIntent(log, intent());
    const [blank] = reconcile(log, () => ({ attributed: "  " }));
    assert.equal(blank.intentId, f.intentId); assert.equal(blank.result, "reconciled-unknown");
    const g = appendIntent(log, intent());
    const [na] = reconcile(log, () => ({ notApplied: "refusal recorded before any write (STORE_BUSY)" }));
    assert.equal(na.intentId, g.intentId); assert.equal(na.result, "reconciled-not-applied");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("dispositionLogPathFor: explicit, beside the history, the per-user folder for a read-only history, else refuse", { skip: WIN_SKIP_MODES }, () => {
  assert.equal(dispositionLogPathFor("/h/x.jsonl", { explicit: "/e/log.jsonl" }), "/e/log.jsonl");
  assert.equal(dispositionLogPathFor("/h/x.jsonl", { writable: () => true }), "/h/x.jsonl.dispositions.jsonl");
  assert.equal(dispositionLogPathFor("/ro/x.jsonl", { writable: () => false, historyId: "0x" + "9".repeat(64), userDir: "/u/.irontrellis/dispositions" }), "/u/.irontrellis/dispositions/" + "9".repeat(64) + ".jsonl");
  assert.throws(() => dispositionLogPathFor("/ro/x.jsonl", { writable: () => false }), { code: "DISPOSITION_LOG_UNAVAILABLE" });
  if (process.getuid?.() !== 0) {
    const d = dir();
    try {
      chmodSync(d, 0o500);
      assert.throws(() => dispositionLogPathFor(join(d, "x.jsonl")), { code: "DISPOSITION_LOG_UNAVAILABLE" });
      assert.deepEqual(readdirSync(d), []);
    } finally { chmodSync(d, 0o700); rmSync(d, { recursive: true, force: true }); }
  }
});

// The read before the append refuses a FIFO first (its open is already non-blocking). The append's own open is made
// non-blocking too, for a FIFO swapped in between the two; that window is not exercised here.
test("a FIFO at the log path is refused at once (DISPOSITION_LOG_UNREADABLE: not a regular file), never waited on", { skip: process.platform === "win32" && "Windows has no FIFOs at a file path (f22 step 6, INVENTORY §5 #16; docs/PLATFORMS.md §3)" }, (t) => {
  const d = dir();
  t.after(() => rmSync(d, { recursive: true, force: true }));
  const log = join(d, "h.dispositions.jsonl");
  assert.equal(spawnSync("mkfifo", [log]).status, 0, "mkfifo");
  const started = Date.now();
  assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_UNREADABLE" && /is not a regular file/.test(e.message));
  assert.ok(Date.now() - started < 5000, "returned without waiting for a reader");
});


// ---------------------------------------------------------------- R1 early findings (Astra 152520Z, 152545Z)

const lockOf = (log) => `${log}.lock`;
const seed = (d) => { const log = join(d, "h.dispositions.jsonl"); appendIntent(log, intent()); return log; };

// Seeded from Astra's reproduction (live-lock-repro-01/repro.mjs, 860993dd): a lock naming this LIVE process, its file
// and its createdAt 60 s old (past the old 30 s age rule). c231299 took it over and removed it; the fix must not.
test("R1 F1: a LIVE holder is never taken over, however old: the lock stays, nothing is recorded, the writer refuses naming the holder", () => {
  const d = dir();
  try {
    const log = seed(d);
    const live = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now() - 60000 });
    writeFileSync(lockOf(log), live);
    const old = new Date(Date.now() - 60000); utimesSync(lockOf(log), old, old);
    let outcome;
    const t0 = Date.now();
    try { appendIntent(log, intent(), { lockWaitMs: 300 }); outcome = "appended"; } catch (e) { outcome = e; }
    // Behavior first: the live holder's lock is still there, unchanged, and no line was added.
    assert.equal(existsSync(lockOf(log)), true, "the live holder's lock was removed (taken over)");
    assert.equal(readFileSync(lockOf(log), "utf8"), live);
    assert.equal(readDispositionLog(log).count, 1, "a line was recorded under a live holder's lock");
    // Then the refusal itself.
    assert.notEqual(outcome, "appended");
    assert.equal(outcome.code, "DISPOSITION_LOG_BUSY");
    assert.match(outcome.message, new RegExp(`held by pid ${process.pid} on host .*not taken over`));
    assert.ok(Date.now() - t0 >= 250, "it waited first");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F1: a holder on another host, or a lock that cannot be read, is refused, not taken over", () => {
  const d = dir();
  try {
    const log = seed(d);
    for (const content of [JSON.stringify({ pid: 1, hostname: "elsewhere.invalid", createdAt: 0, token: "b".repeat(32) }), "not json"]) {
      writeFileSync(lockOf(log), content);
      assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => e.code === "DISPOSITION_LOG_BUSY" && /not taken over/.test(e.message));
      assert.equal(readFileSync(lockOf(log), "utf8"), content);
    }
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F1: a writer releases only its own lock instance: a lock replaced during its write survives", () => {
  const d = dir();
  try {
    const log = seed(d);
    const other = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), token: "c".repeat(32) });
    appendIntent(log, intent(), { testWrite: (fd, bytes) => {
      // Something replaces the lock while this writer holds it (the case an unconditional unlink would break).
      unlinkSync(lockOf(log)); writeFileSync(lockOf(log), other);
      return writeSync(fd, bytes, 0, bytes.length);
    } });
    assert.equal(readFileSync(lockOf(log), "utf8"), other, "the other lock is left in place");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F1: a provably dead holder's lock is taken over (a real crashed writer); a dead holder behind a guard a live writer holds is refused", () => {
  const d = dir();
  try {
    const log = seed(d);
    // A writer process that dies while holding the lock (it exits inside its write).
    const code = `import { appendIntent } from ${JSON.stringify(MODULE)};
      appendIntent(${JSON.stringify(log)}, { path: "p", readOnly: true, noticeId: "n/1", noticeSha256: ${JSON.stringify(NOTICE.noticeSha256)}, noticeText: ${JSON.stringify(NOTICE_TEXT)}, reason: "crash test", args: [] }, { testWrite: () => process.exit(9) });`;
    const crashed = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code], { encoding: "utf8" }, 60_000);
    assert.equal(crashed.status, 9, crashed.stderr);
    assert.ok(existsSync(lockOf(log)), "the crashed writer left its lock");
    // Its lock is taken over (the append gets past the lock), and its write-pending marker then refuses the append
    // until repair checks the log (R1 F5): the crash came before its line.
    assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 2000 }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED");
    assert.equal(existsSync(lockOf(log)), false, "the dead writer's lock was taken over and released");
    const { line } = repairTornTail(log, "the crashed writer's line is not there");
    assert.equal(line.attemptedLinePresent, false);
    appendIntent(log, intent(), { lockWaitMs: 2000 });
    assert.equal(readDispositionLog(log).count, 3);
    // Dead holder, but the take-over guard is held by a live writer (this process's pid; not a guard it made): refused, naming the
    // guard's holder, nothing removed. MR-426 L8 changed the case this pinned before (a guard left by a writer that is gone too was
    // refused and had to be removed by hand): such a guard is now taken over (mr426-c-dispositions-lock.test.mjs).
    const deadLock = JSON.stringify({ pid: DEAD_PID, hostname: hostname(), createdAt: 0, token: "d".repeat(32) });
    const liveGuard = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: 0, token: "e".repeat(32) });
    writeFileSync(lockOf(log), deadLock); writeFileSync(`${lockOf(log)}.reclaim`, liveGuard);
    assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => e.code === "DISPOSITION_LOG_BUSY" && /take-over guard/.test(e.message) && new RegExp(`is held by pid ${process.pid} `).test(e.message));
    assert.equal(readFileSync(lockOf(log), "utf8"), deadLock);
    assert.equal(readFileSync(`${lockOf(log)}.reclaim`, "utf8"), liveGuard, "the live writer's guard is untouched");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

const TORN = '{"schema":"irontrellis-disposition-log/1","seq":2,"ki';
for (const at of ["backup-written", "tail-quarantined", "log-cut", "record-written"]) {
  test(`R1 F2: a repair interrupted at "${at}" leaves appends refused, and running it again finishes it: one repair line, the torn bytes kept`, () => {
    const d = dir();
    try {
      const log = seed(d);
      appendFileSync(log, TORN);
      assert.throws(() => repairTornTail(log, "crashed during verify", { testStage: (s) => { if (s === at) throw new Error(`simulated crash at ${s}`); } }), /simulated crash/);
      assert.ok(existsSync(`${log}.repair-backup`), "the full backup stays until the record is durable");
      assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_REPAIR_PENDING");
      const { quarantined, line } = repairTornTail(log, "finishing the interrupted repair");
      assert.equal(existsSync(`${log}.repair-backup`), false);
      assert.equal(readFileSync(quarantined, "utf8"), TORN);
      const view = readDispositionLog(log);
      assert.equal(view.torn, undefined);
      assert.equal(view.lines.filter((l) => l.kind === "repair").length, 1, "exactly one repair line");
      assert.equal(line.tornSha256, sha(Buffer.from(TORN)));
      appendIntent(log, intent());
      assert.equal(readDispositionLog(log).count, 3);
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
}

test("R1 F2: one lock is held from the backup to the record (an appender trying at any stage is refused)", () => {
  const d = dir();
  try {
    const log = seed(d);
    appendFileSync(log, TORN);
    const tried = [];
    repairTornTail(log, "lock held throughout", { testStage: (s) => {
      assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 30 }), (e) => e.code === "DISPOSITION_LOG_BUSY", s);
      tried.push(s);
    } });
    assert.deepEqual(tried, ["backup-written", "tail-quarantined", "log-cut", "record-written"]);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F2: a repair process killed after cutting the log: its lock is taken over and the repair is finished", () => {
  const d = dir();
  try {
    const log = seed(d);
    appendFileSync(log, TORN);
    const code = `import { repairTornTail } from ${JSON.stringify(MODULE)};
      repairTornTail(${JSON.stringify(log)}, "first try", { testStage: (s) => { if (s === "log-cut") process.exit(9); } });`;
    const r = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code], { encoding: "utf8" }, 60_000);
    assert.equal(r.status, 9, r.stderr);
    assert.ok(existsSync(lockOf(log)) && existsSync(`${log}.repair-backup`));
    repairTornTail(log, "second try", { lockWaitMs: 2000 });
    const view = readDispositionLog(log);
    assert.deepEqual([view.torn, view.lines.filter((l) => l.kind === "repair").length, existsSync(`${log}.repair-backup`)], [undefined, 1, false]);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F3: an intent gets at most one outcome; an unknown intent gets none", () => {
  const d = dir();
  try {
    const log = join(d, "h.dispositions.jsonl");
    const { intentId } = appendIntent(log, intent());
    appendOutcome(log, intentId, "done");
    assert.throws(() => appendOutcome(log, intentId, "failed"), (e) => e.code === "DISPOSITION_OUTCOME_EXISTS");
    assert.throws(() => appendOutcome(log, "f".repeat(32), "done"), (e) => e.code === "DISPOSITION_INTENT_UNKNOWN");
    assert.equal(readDispositionLog(log).count, 2);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F3: only abandoned intents are reconciled; a live writer's intent stays open unless the operator names it with a reason", () => {
  const d = dir();
  try {
    const log = join(d, "h.dispositions.jsonl");
    const live = appendIntent(log, intent());                       // written by this (live) process
    const gone = appendIntent(log, intent(), { testPid: DEAD_PID });  // written by a process that has exited
    assert.deepEqual([intentAbandoned(live.line), intentAbandoned(gone.line)], [false, true]);
    const r1 = reconcile(log, () => ({}));
    assert.deepEqual(r1.closed.map((l) => l.intentId), [gone.intentId]);
    assert.equal(r1.closed[0].details.abandoned.by, "writer-gone");
    assert.deepEqual(r1.skipped.map((x) => x.intentId), [live.intentId]);
    assert.throws(() => reconcile(log, () => ({}), { operatorAbandoned: { intentIds: [live.intentId], reason: "" } }), { code: "DISPOSITION_REASON_REQUIRED" });
    const r2 = reconcile(log, () => ({}), { operatorAbandoned: { intentIds: [live.intentId], reason: "the run was on a VM that was destroyed" } });
    assert.deepEqual([r2.closed.length, r2.closed[0].details.abandoned.by, r2.closed[0].result], [1, "operator", "reconciled-unknown"]);
    assert.deepEqual(openIntents(readDispositionLog(log)), []);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F3: interleavings: a normal completion racing a reconciler, and two reconcilers, give exactly one outcome", () => {
  const d = dir();
  try {
    const log = join(d, "h.dispositions.jsonl");
    // 1. The writer finishes (its own outcome) after the reconciler read the open intents, before it appends.
    const a = appendIntent(log, intent(), { testPid: DEAD_PID });
    const r1 = reconcile(log, (it) => { appendOutcome(log, it.intentId, "done", { by: "the writer" }); return { attributed: "event e1 carries the intentId" }; });
    assert.deepEqual([r1.closed.length, r1.skipped[0]?.intentId, r1.skipped[0]?.why], [0, a.intentId, "another writer recorded its outcome meanwhile"]);
    // 2. A second reconciler runs to completion inside the first one's window.
    const b = appendIntent(log, intent(), { testPid: DEAD_PID });
    let inner;
    const r2 = reconcile(log, () => { inner = reconcile(log, () => ({ notApplied: "nothing was written" })); return { attributed: "late" }; });
    assert.deepEqual([inner.closed.length, inner.closed[0].result, r2.closed.length, r2.skipped[0]?.intentId], [1, "reconciled-not-applied", 0, b.intentId]);
    const view = readDispositionLog(log);
    for (const id of [a.intentId, b.intentId]) assert.equal(view.lines.filter((l) => l.kind === "outcome" && l.intentId === id).length, 1, id);
  } finally { rmSync(d, { recursive: true, force: true }); }
});


// ---------------------------------------------------------------- R1 F4 (Astra 153402Z): a rollback is confirmed or it is not

const UNCONFIRMED_FOLLOW_UP = (log) => `disposition log ${log} has a write that was not confirmed (${log}.write-pending); nothing more is recorded until \`irontrellis dispositions repair\` checks it. Nothing was recorded`;
const unconfirmedMessage = (log, cause, rollback) => `could not record the disposition in ${log} (${cause}), and the rollback could not be confirmed (${rollback}): the log may now hold a partial or complete line of uncertain durability. Nothing more is written to this log until it is checked: run \`irontrellis dispositions repair\`. The marker ${log}.write-pending, written before the attempt, stays until then`;

test("R1 F4: a failed write with a CONFIRMED rollback says the log was cut back; the next append works", () => {
  const d = dir();
  try {
    const log = seed(d);
    const before = readFileSync(log);
    assert.throws(() => appendIntent(log, intent(), { testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, 10); return 10; } }),
      (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && e.message === `could not record the disposition in ${log} (short write: 10 of ${e.message.match(/of (\d+) bytes/)[1]} bytes); the log was cut back to its last verified line and nothing was recorded`);
    assert.deepEqual(readFileSync(log), before);
    assert.equal(existsSync(`${log}.write-pending`), false);
    appendIntent(log, intent());
    assert.equal(readDispositionLog(log).count, 2);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F4: the rollback's TRUNCATE fails after a partial write: unconfirmed, evidence kept, writes refused until repair quarantines the tail", () => {
  const d = dir();
  try {
    const log = seed(d);
    assert.throws(() => appendIntent(log, intent(), {
      testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, 10); return 10; },
      testRollback: (step) => { if (step === "truncate") throw new Error("EIO: truncate failed"); },
    }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && e.message === unconfirmedMessage(log, e.message.match(/\((short write: [^)]*)\)/)[1], "EIO: truncate failed"));
    const why = JSON.parse(readFileSync(`${log}.write-pending.why`, "utf8")), marker = JSON.parse(readFileSync(`${log}.write-pending`, "utf8"));
    assert.deepEqual([why.writeError.startsWith("short write"), why.rollbackError, typeof marker.attemptedLineSha256, typeof marker.sizeBefore], [true, "EIO: truncate failed", "string", "number"]);
    assert.ok(readDispositionLog(log).torn, "the partial line is still there");
    assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && e.message === UNCONFIRMED_FOLLOW_UP(log));
    const { line } = repairTornTail(log, "checked the unconfirmed write");
    assert.deepEqual([line.checked, line.attemptedLinePresent, existsSync(`${log}.write-pending`)], ["unconfirmed-write", false, false]);
    appendIntent(log, intent());
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F4: the rollback's FSYNC fails after the cut: unconfirmed, refused until checked; the check finds the line absent", () => {
  const d = dir();
  try {
    const log = seed(d);
    assert.throws(() => appendIntent(log, intent(), {
      testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, bytes.length); throw new Error("EIO: fsync failed"); },
      testRollback: (step) => { if (step === "fsync") throw new Error("EIO: fsync failed again"); },
    }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && e.message === unconfirmedMessage(log, "EIO: fsync failed", "EIO: fsync failed again"));
    assert.equal(readDispositionLog(log).torn, undefined, "cut back, but the cut is not known to be durable");
    assert.throws(() => appendOutcome(log, "f".repeat(32), "done"), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && e.message === UNCONFIRMED_FOLLOW_UP(log));
    const { line } = repairTornTail(log, "checked after the fsync error");
    assert.deepEqual([line.checked, line.attemptedLinePresent], ["unconfirmed-write", false]);
    assert.equal(existsSync(`${log}.write-pending`), false);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F4: a complete line whose rollback failed is found PRESENT by the check, and stays in the chain", () => {
  const d = dir();
  try {
    const log = seed(d);
    assert.throws(() => appendIntent(log, intent(), {
      testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, bytes.length); throw new Error("EIO: fsync failed"); },
      testRollback: (step) => { if (step === "truncate") throw new Error("EIO: truncate failed"); },
    }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED");
    assert.equal(readDispositionLog(log).count, 2, "the whole line landed");
    const { line } = repairTornTail(log, "the line landed; recorded as present");
    assert.deepEqual([line.checked, line.attemptedLinePresent, line.seq], ["unconfirmed-write", true, 3]);
  } finally { rmSync(d, { recursive: true, force: true }); }
});


// ---------------------------------------------------------------- R1 seeds from Astra's recovery-repro.mjs (2e2a8f15)

test("R1 F3 seed: a normal 'done' appended during reconcile's evidence callback is not followed by a contradictory second outcome", () => {
  const d = dir();
  try {
    const race = join(d, "race");
    const i = appendIntent(race, intent(), { testPid: DEAD_PID });
    reconcile(race, () => { appendOutcome(race, i.intentId, "done"); return { notApplied: "fixture stale observation" }; });
    const outcomes = readDispositionLog(race).lines.filter((x) => x.kind === "outcome" && x.intentId === i.intentId);
    assert.deepEqual(outcomes.map((x) => x.result), ["done"], "exactly one outcome, the writer's own");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F2 seed: a repair whose record cannot be signed changes nothing (no cut log without a repair line)", () => {
  const d = dir();
  try {
    const repair = join(d, "repair");
    appendIntent(repair, intent());
    appendFileSync(repair, '{"torn":');
    const before = readFileSync(repair);
    let refused;
    try { repairTornTail(repair, "fixture repair", { signer: { role: "owner", signer: { keyId: "fixture", scheme: "fixture" } } }); } catch (e) { refused = e; }
    // Behavior first: nothing changed on disk.
    assert.deepEqual(readFileSync(repair), before, "the log is exactly as it was");
    assert.deepEqual(readdirSync(d).filter((x) => x !== "repair"), [], "no quarantine, backup or lock left");
    assert.equal(refused?.code, "DISPOSITION_LOG_UNAVAILABLE");
    assert.match(refused.message, /nothing was changed/);
    const { line } = repairTornTail(repair, "fixture repair, unsigned");
    assert.equal(line.kind, "repair");
  } finally { rmSync(d, { recursive: true, force: true }); }
});


test("R1 F4 seed (rollback-repro.mjs, 2dd6f00d): the real ftruncateSync fails after a 5-byte partial write: evidence kept, not 'cut back'", async (t) => {
  const { createRequire, syncBuiltinESMExports } = await import("node:module");
  const fs = createRequire(import.meta.url)("node:fs"), original = fs.ftruncateSync;
  const d = dir();
  t.after(() => { fs.ftruncateSync = original; syncBuiltinESMExports(); rmSync(d, { recursive: true, force: true }); });
  const log = join(d, "log");
  let err;
  fs.ftruncateSync = () => { throw new Error("injected truncate failure"); };
  syncBuiltinESMExports();
  try {
    appendIntent(log, intent(), { testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, 5); throw new Error("injected write failure"); } });
  } catch (e) { err = e; } finally { fs.ftruncateSync = original; syncBuiltinESMExports(); }
  // Behavior first: the 5 partial bytes are there, and the evidence of the unconfirmed write is kept.
  assert.equal(readFileSync(log).length, 5);
  assert.equal(existsSync(`${log}.write-pending`), true, "the evidence of an unconfirmed rollback is kept");
  assert.equal(err?.code, "DISPOSITION_LOG_UNCONFIRMED");
  assert.equal(err.message, unconfirmedMessage(log, "injected write failure", "injected truncate failure"));
  assert.doesNotMatch(err.message, /cut back/);
  assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && e.message === UNCONFIRMED_FOLLOW_UP(log));
});


// ---------------------------------------------------------------- R1 F5–F7 (Astra 155139Z, 155225Z, 155251Z)

test("R1 F5: a full valid line, a failed rollback and a failed evidence write: the marker written BEFORE the attempt still refuses the next append", () => {
  const d = dir();
  try {
    const log = seed(d);
    assert.throws(() => appendIntent(log, intent(), {
      testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, bytes.length); throw new Error("EIO: fsync failed"); },
      testRollback: (step) => { if (step === "truncate") throw new Error("EIO: truncate failed"); },
      testMarker: (step) => { if (step === "evidence") throw new Error("ENOSPC: no space left on device"); },
    }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED");
    assert.equal(readDispositionLog(log).count, 2, "a complete, parseable line is in the log");
    assert.equal(existsSync(`${log}.write-pending.why`), false, "the evidence write failed");
    assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && e.message === UNCONFIRMED_FOLLOW_UP(log));
    assert.equal(readDispositionLog(log).count, 2, "nothing more was written");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F5: if the marker cannot be written, nothing is written to the log", () => {
  const d = dir();
  try {
    const log = seed(d);
    const before = readFileSync(log);
    assert.throws(() => appendIntent(log, intent(), { testMarker: (step) => { if (step === "create") throw new Error("ENOSPC: no space left on device"); } }), /ENOSPC/);
    assert.deepEqual(readFileSync(log), before);
    assert.equal(existsSync(`${log}.write-pending`), false);
    appendIntent(log, intent());
  } finally { rmSync(d, { recursive: true, force: true }); }
});

for (const code of ["EACCES", "EIO"]) {
  test(`R1 F5: an lstat ${code} on the marker or the backup refuses (only ENOENT means absent)`, async (t) => {
    const { createRequire, syncBuiltinESMExports } = await import("node:module");
    const fs = createRequire(import.meta.url)("node:fs"), original = fs.lstatSync;
    const d = dir();
    t.after(() => { fs.lstatSync = original; syncBuiltinESMExports(); rmSync(d, { recursive: true, force: true }); });
    const log = seed(d);
    const before = readFileSync(log);
    for (const suffix of [".write-pending", ".repair-backup"]) {
      fs.lstatSync = (path, ...rest) => { if (String(path).endsWith(suffix)) throw Object.assign(new Error(`${code}: injected`), { code }); return original(path, ...rest); };
      syncBuiltinESMExports();
      let err;
      try { appendIntent(log, intent()); } catch (e) { err = e; } finally { fs.lstatSync = original; syncBuiltinESMExports(); }
      assert.deepEqual(readFileSync(log), before, `${suffix}: nothing written`);
      assert.equal(err?.code, "DISPOSITION_LOG_UNAVAILABLE", suffix);
      assert.match(err.message, new RegExp(`cannot check .*${suffix.replace(".", "\\.")} \\(${code}: injected\\)`));
    }
  });
}

test("R1 F5: a writer killed after its line is durable but before clearing the marker: later appends refuse; repair finds the line present", () => {
  const d = dir();
  try {
    const log = seed(d);
    const code = `import { appendIntent } from ${JSON.stringify(MODULE)};
      appendIntent(${JSON.stringify(log)}, { path: "p", readOnly: true, noticeId: "n/1", noticeSha256: ${JSON.stringify(NOTICE.noticeSha256)}, noticeText: ${JSON.stringify(NOTICE_TEXT)}, reason: "killed before clearing", args: [] }, { testMarker: (s) => { if (s === "clear") process.exit(9); } });`;
    const r = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code], { encoding: "utf8" }, 60_000);
    assert.equal(r.status, 9, r.stderr);
    assert.equal(readDispositionLog(log).count, 2);
    assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 2000 }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED");
    const { line } = repairTornTail(log, "the writer was killed after its line", { lockWaitMs: 2000 });
    assert.deepEqual([line.checked, line.attemptedLinePresent], ["unconfirmed-write", true]);
    appendIntent(log, intent());
  } finally { rmSync(d, { recursive: true, force: true }); }
});

for (const landed of [true, false]) {
  test(`R1 F6: an unconfirmed write (line ${landed ? "complete" : "absent"}); repair interrupted after its record; the retry records nothing more and keeps attemptedLinePresent=${landed}`, () => {
    const d = dir();
    try {
      const log = seed(d);
      assert.throws(() => appendIntent(log, intent(), {
        testWrite: (fd, bytes) => { writeSync(fd, bytes, 0, bytes.length); throw new Error("EIO: fsync failed"); },
        testRollback: (step) => { if (landed ? step === "truncate" : step === "fsync") throw new Error("EIO: rollback failed"); },
      }), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED");
      assert.throws(() => repairTornTail(log, "first check", { testStage: (s) => { if (s === "record-written") throw new Error("crash after the record"); } }), /crash after the record/);
      assert.equal(existsSync(`${log}.write-pending`), true, "the marker is still there");
      const { line } = repairTornTail(log, "second check");
      const repairs = readDispositionLog(log).lines.filter((l) => l.kind === "repair");
      assert.equal(repairs.length, 1, "exactly one repair record");
      assert.deepEqual([repairs[0].attemptedLinePresent, line.seq, existsSync(`${log}.write-pending`)], [landed, repairs[0].seq, false]);
      appendIntent(log, intent());
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
}

test("R1 F7: a backup write that fails part-way leaves no backup under its name; the log is untouched; the retry completes", () => {
  const d = dir();
  try {
    const log = seed(d);
    appendFileSync(log, TORN);
    const original = readFileSync(log);
    let calls = 0;
    assert.throws(() => repairTornTail(log, "first try", { testBackupWrite: (fd, bytes) => { calls += 1; if (calls === 1) return writeSync(fd, bytes, 0, 7); throw new Error("EIO: disk error mid-backup"); } }),
      (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /could not write .*repair-backup .*EIO: disk error mid-backup/.test(e.message));
    assert.deepEqual(readFileSync(log), original, "the log is exactly as it was");
    assert.equal(existsSync(`${log}.repair-backup`), false, "no partial backup under the final name");
    appendFileSync(join(d, ".h.dispositions.jsonl.repair-backup.deadbeefdeadbeef.tmp"), "a stale temporary file from a crash");
    const { line } = repairTornTail(log, "second try");
    assert.equal(line.kind, "repair");
    assert.equal(readDispositionLog(log).lines.filter((l) => l.kind === "repair").length, 1);
    assert.equal(existsSync(`${log}.repair-backup`), false);
  } finally { rmSync(d, { recursive: true, force: true }); }
});


// ---------------------------------------------------------------- R1 F8–F9 (Astra 155446Z)

test("R1 F8: after the cut, a log with the same number of lines but other bytes is refused; the backup and the log are kept", () => {
  const d = dir();
  try {
    const log = seed(d);
    appendFileSync(log, TORN);
    assert.throws(() => repairTornTail(log, "first try", { testStage: (s) => { if (s === "log-cut") throw new Error("crash after the cut"); } }), /crash after the cut/);
    // Someone replaces the cut log with another one-line log (same count, other bytes).
    const other = join(d, "other.jsonl");
    appendIntent(other, intent({ reason: "a different line entirely" }));
    const replacement = readFileSync(other);
    writeFileSync(log, replacement);
    assert.equal(readDispositionLog(log).count, 1);
    assert.throws(() => repairTornTail(log, "second try"), (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /same number of lines, other bytes/.test(e.message));
    assert.deepEqual(readFileSync(log), replacement, "the log is kept as found");
    assert.equal(existsSync(`${log}.repair-backup`), true, "the backup is kept");
    assert.equal(readDispositionLog(log).lines.filter((l) => l.kind === "repair").length, 0, "no repair record");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F9: a failed folder fsync after publishing the backup refuses before any cut; the backup name is taken back; the retry completes", () => {
  const d = dir();
  try {
    const log = seed(d);
    appendFileSync(log, TORN);
    const original = readFileSync(log);
    assert.throws(() => repairTornTail(log, "first try", { testDirSync: (what) => { if (what.endsWith(".repair-backup")) throw new Error("EIO: injected folder fsync failure"); } }),
      (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /fsync of folder .* failed \(EIO: injected folder fsync failure\)/.test(e.message));
    assert.deepEqual(readFileSync(log), original, "not cut");
    assert.equal(existsSync(`${log}.repair-backup`), false, "the backup that may not be durable is not left under its name");
    repairTornTail(log, "second try");
    assert.equal(readDispositionLog(log).lines.filter((l) => l.kind === "repair").length, 1);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F9: a failed folder fsync for the write-pending marker refuses the append before anything is written", () => {
  const d = dir();
  try {
    const log = seed(d);
    const before = readFileSync(log);
    assert.throws(() => appendIntent(log, intent(), { testDirSync: (what) => { if (what.endsWith(".write-pending")) throw new Error("EIO: injected"); } }),
      (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /write-pending/.test(e.message));
    assert.deepEqual(readFileSync(log), before);
    assert.equal(existsSync(`${log}.write-pending`), false);
    appendIntent(log, intent());
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F9: a NEW log whose folder entry cannot be made durable is not acknowledged: unconfirmed, marker kept, repair finds the line", () => {
  const d = dir();
  try {
    const log = join(d, "new.dispositions.jsonl");
    assert.throws(() => appendIntent(log, intent(), { testDirSync: (what) => { if (what.startsWith("the new log")) throw new Error("EIO: injected"); } }),
      (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED" && /folder entry could not be made durable/.test(e.message));
    assert.equal(existsSync(`${log}.write-pending`), true);
    assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_UNCONFIRMED");
    const { line } = repairTornTail(log, "checked the new log");
    assert.equal(line.attemptedLinePresent, true);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("R1 F9: a failed folder fsync for the repair's cleanup is reported, and a rerun finishes with one record", () => {
  const d = dir();
  try {
    const log = seed(d);
    appendFileSync(log, TORN);
    const original = readFileSync(log);
    assert.throws(() => repairTornTail(log, "first try", { testDirSync: (what) => { if (what === "the repair's cleanup") throw new Error("EIO: injected"); } }),
      (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /the repair is recorded, but .* may come back after a crash/.test(e.message));
    // The crash this guards against: the backup's removal is lost and the file comes back.
    writeFileSync(`${log}.repair-backup`, original);
    assert.throws(() => appendIntent(log, intent()), (e) => e.code === "DISPOSITION_LOG_REPAIR_PENDING");
    repairTornTail(log, "second try");
    assert.equal(readDispositionLog(log).lines.filter((l) => l.kind === "repair").length, 1, "one record");
    assert.equal(existsSync(`${log}.repair-backup`), false);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

// MR-366: on Windows the open of the lock can fail EPERM (or EBUSY) while its holder is deleting it. That open now counts as
// "held or being removed": the writer waits within the same bound, then refuses naming the lock file (never the raw EPERM,
// never an endless loop). The open is failed through AppendOptions.testLockOpen (tests only), so it runs on every platform;
// the concurrent-appenders test above stays the stress test on Windows.
test("MR-366: an EPERM opening the lock while its holder removes it is waited out; the append then succeeds", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl"), lock = log + ".lock";
  try {
    writeFileSync(lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), token: "c".repeat(32) }));
    let calls = 0;
    const testLockOpen = (path) => {
      calls += 1;
      assert.equal(path, lock);
      if (calls === 1) { unlinkSync(lock); throw Object.assign(new Error("EPERM: operation not permitted, open '" + path + "'"), { code: "EPERM" }); }
    };
    appendIntent(log, intent(), { lockWaitMs: 2000, testLockOpen });
    assert.equal(calls, 1, "the lock's open failed once (EPERM), and the next attempt created the lock");
    assert.equal(readDispositionLog(log).count, 1, "the line was recorded");
    assert.equal(existsSync(lock), false, "the writer released its own lock");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

for (const code of ["EPERM", "EBUSY"]) test("MR-366: an open of the lock that keeps failing " + code + " refuses at the bound, naming the lock file; nothing is recorded", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl"), lock = log + ".lock";
  try {
    const held = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), token: "d".repeat(32) });
    writeFileSync(lock, held);
    let calls = 0;
    const testLockOpen = (path) => { calls += 1; throw Object.assign(new Error(code + ": open '" + path + "'"), { code }); };
    const t0 = Date.now();
    let outcome;
    try { appendIntent(log, intent(), { lockWaitMs: 300, testLockOpen }); outcome = "appended"; } catch (e) { outcome = e; }
    const elapsed = Date.now() - t0;
    assert.notEqual(outcome, "appended");
    assert.equal(outcome.code, "DISPOSITION_LOG_BUSY", String(outcome?.stack ?? outcome));
    assert.ok(outcome.message.includes(lock), "the refusal names the lock file: " + outcome.message);
    assert.match(outcome.message, new RegExp("cannot be opened \\(" + code + "\\)"));
    assert.equal(outcome.detail.lockPath, lock);
    assert.equal(outcome.detail.cause, code);
    assert.ok(elapsed >= 250 && elapsed < 5000, "it waited the bound, then stopped: " + elapsed + " ms");
    assert.ok(calls > 1, "it retried within the bound: " + calls);
    assert.equal(existsSync(log), false, "nothing was recorded");
    assert.equal(readFileSync(lock, "utf8"), held, "the lock is untouched");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test("MR-366: any other error opening the lock is not waited on (it surfaces at once)", () => {
  const d = dir(); const log = join(d, "h.dispositions.jsonl"), lock = log + ".lock";
  try {
    writeFileSync(lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), token: "e".repeat(32) }));
    const t0 = Date.now();
    assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 2000, testLockOpen: () => { throw Object.assign(new Error("EIO"), { code: "EIO" }); } }), (e) => e.code === "EIO");
    assert.ok(Date.now() - t0 < 1500, "not waited on");
  } finally { rmSync(d, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- MR-351 rows 39 and 40 (the Windows branches)
// The win32 arm runs with process.platform reporting "win32" (natively on a Windows host). An id the Windows helper
// reported as not exact (MR-308 M5: its 64-bit id is not the packing of its 128-bit id) is planted with
// noteWindowsIdVerdict for the very file, so each exact-id guard is seen to decide on its own.
const { createRequire, syncBuiltinESMExports } = await import("node:module");
const { noteWindowsIdVerdict } = await import("../src/platform.ts");
const fsMutable = createRequire(import.meta.url)("node:fs");
const WIN = process.platform === "win32";
const PLATFORM_MODULE = new URL("../src/platform.ts", import.meta.url).href;
// A planted verdict lives as long as this test file's process: platform.ts keeps every verdict and drops none. So no marked
// file may be deleted while this file's tests run: Linux reuses a freed inode number at once, and a later temp or lock file
// would inherit the planted "not exact" verdict (gate69L4 on test129, MR-448: row 40 failed once, "...tmp changed while it was
// being read" and "its file id could not be confirmed"). The marked files are row 39 (c) log3, row 40 (a) log and (b) lock2
// (moved aside to lock2.kept); rows 39 and 40 therefore leave their folders to tracked()'s after() hook, which removes them
// only after every test of this file has run.
// Why the product path is safe (MR-448): the only production writer is readApproval in windows-rotation.ts (the Windows
// helper's id check of the history file), reached only on Windows; the cache is never dropped (process lifetime), but
// windowsInoExact returns true off win32 before it reads the cache, so no Linux path writes or reads a verdict. On NTFS a
// reused file record gets a new sequence number (the top 16 bits of the 64-bit id), so a new file gets a new id, and NTFS ids
// check exact (no "not exact" verdict exists to go stale). A stale "not exact" verdict on a tagged volume (ReFS, Dev Drive)
// can only make an identity check answer "different file", a refusal: it never makes two files compare as the same.
const markInexact = (path) => { const s = statSync(path, { bigint: true }); noteWindowsIdVerdict(String(s.dev), String(s.ino), { vol64: "", tagged: false, check: 3 }); };
function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** Runs `fn` with each named node:fs function replaced by `make(original)` (ESM named imports follow), restored afterwards. */
function withFs(replacements, fn) {
  const saved = Object.fromEntries(Object.keys(replacements).map((name) => [name, fsMutable[name]]));
  for (const [name, make] of Object.entries(replacements)) fsMutable[name] = make(saved[name]);
  syncBuiltinESMExports();
  try { return fn(); } finally { Object.assign(fsMutable, saved); syncBuiltinESMExports(); }
}
const outcome = (fn) => { try { return { value: fn() }; } catch (error) { return { error }; } };
/** A write that puts 5 bytes of the line in the log and then fails (the rollback must cut them). */
const partialWrite = (before) => (fd, bytes) => { before?.(); writeSync(fd, bytes, 0, 5); throw new Error("injected write failure"); };

test("MR-351 row 39: on Windows the rollback cuts through a second descriptor opened by name, and only when it is the same exactly identified file", (t) => {
  const d = dir();
  // Not removed by this test: log3 below is marked (see markInexact); tracked() removes the folder after the file's last test.
  // (a) The plain case: an O_APPEND descriptor may not set a file's end on Windows, so the cut opens the log again for
  // reading and writing; the rollback is confirmed and the log is back at its last verified line.
  const log = join(d, "a", "h.dispositions.jsonl");
  fsMutable.mkdirSync(join(d, "a"));
  appendIntent(log, intent());
  const size = statSync(log).size, opens = [];
  const plain = withFs({ openSync: (real) => function (p, flags, ...rest) { if (p === log) opens.push(flags); return real.call(this, p, flags, ...rest); } },
    () => asWin32(() => outcome(() => appendIntent(log, intent(), { testWrite: partialWrite() }))));
  assert.equal(statSync(log).size, size, "cut back to its last verified line");
  assert.equal(existsSync(`${log}.write-pending`), false, "a confirmed rollback clears the marker");
  assert.equal(plain.error?.code, "DISPOSITION_LOG_UNAVAILABLE");
  assert.equal(opens.filter((f) => typeof f === "number" && (f & 3) === fsConstants.O_RDWR).length, 1, "the cut went through one more descriptor, opened read-write by name");
  // (b) The log's name is moved to another file between the write and the cut: the descriptor opened by name is not the
  // written file, so nothing is cut (the file now at the name is someone else's) and the rollback is not confirmed.
  const log2 = join(d, "b", "h.dispositions.jsonl"), moved = `${log2}.moved`;
  fsMutable.mkdirSync(join(d, "b"));
  appendIntent(log2, intent());
  const size2 = statSync(log2).size, replacement = Buffer.from("REPLACEMENT ".repeat(200));
  const swapped = asWin32(() => outcome(() => appendIntent(log2, intent(), { testWrite: partialWrite(() => { renameSync(log2, moved); writeFileSync(log2, replacement); }) })));
  assert.deepEqual(readFileSync(log2), replacement, "the file now at the log's name was not cut");
  assert.equal(statSync(moved).size, size2 + 5, "the written file was not reached by its name: its partial bytes stay");
  assert.equal(swapped.error?.code, "DISPOSITION_LOG_UNCONFIRMED");
  assert.equal(existsSync(`${log2}.write-pending`), true, "the marker keeps later appends refused until repair checks the log");
  // (c) The same file, but its id is one the Windows helper reported as not exact: it cannot be proven the same, so it
  // is not cut either.
  const log3 = join(d, "c", "h.dispositions.jsonl");
  fsMutable.mkdirSync(join(d, "c"));
  appendIntent(log3, intent());
  const size3 = statSync(log3).size;
  markInexact(log3);
  const inexact = asWin32(() => outcome(() => appendIntent(log3, intent(), { testWrite: partialWrite() })));
  assert.equal(statSync(log3).size, size3 + 5, "an id that is not exact: not cut");
  assert.equal(inexact.error?.code, "DISPOSITION_LOG_UNCONFIRMED");
  if (!WIN) {
    // Contrast (POSIX hosts): elsewhere the written descriptor itself is cut, whatever is at the name now.
    const log4 = join(d, "e", "h.dispositions.jsonl"), moved4 = `${log4}.moved`;
    fsMutable.mkdirSync(join(d, "e"));
    appendIntent(log4, intent());
    const size4 = statSync(log4).size, opens4 = [];
    const posix = withFs({ openSync: (real) => function (p, flags, ...rest) { if (p === log4) opens4.push(flags); return real.call(this, p, flags, ...rest); } },
      () => outcome(() => appendIntent(log4, intent(), { testWrite: partialWrite(() => { renameSync(log4, moved4); writeFileSync(log4, replacement); }) })));
    assert.equal(posix.error?.code, "DISPOSITION_LOG_UNAVAILABLE");
    assert.equal(statSync(moved4).size, size4, "POSIX: the written file itself was cut back");
    assert.equal(opens4.filter((f) => typeof f === "number" && (f & 3) === fsConstants.O_RDWR).length, 0, "POSIX: no second descriptor");
  }
});

test("MR-351 row 40: on Windows the lock's release, a dead holder's take-over and the whole-log read each need an exact id", (t) => {
  const d = dir();
  // Not removed by this test: log and lock2 below are marked (see markInexact); tracked() removes the folder after the file's last test.
  // (a) readWhole: the name and the open file compared by an exact id.
  const log = seed(d);
  assert.deepEqual(asWin32(() => readWhole(log)), readFileSync(log), "an exact id: read whole");
  markInexact(log);
  const unread = asWin32(() => outcome(() => readWhole(log)));
  assert.equal(unread.value, undefined, "an id that is not exact: no bytes are returned");
  assert.equal(unread.error?.code, "DISPOSITION_LOG_UNREADABLE");
  if (!WIN) assert.deepEqual(readWhole(log), readFileSync(log), "elsewhere ids are exact: the same file reads");
  // (b) The release: a writer removes only the lock it can prove is its own (same token, same exact id). Its own lock,
  // reported as not exactly identified the moment it is linked into place, is left (fail closed), never removed.
  const log2 = join(d, "release.jsonl"), lock2 = lockOf(log2);
  const kept = withFs({ linkSync: (real) => function (from, to) { real.call(this, from, to); if (to === lock2) markInexact(to); } },
    () => asWin32(() => outcome(() => appendIntent(log2, intent()))));
  assert.equal(kept.error, undefined, String(kept.error?.message));
  assert.equal(readDispositionLog(log2).count, 1, "the line was recorded");
  assert.equal(existsSync(lock2), true, "a lock whose id is not exact is not removed");
  assert.equal(JSON.parse(readFileSync(lock2, "utf8")).pid, process.pid, "guard: it is this writer's own lock");
  // The kept lock is moved aside, not deleted: on Linux a deleted file's inode number is reused at once, and the next lock would then
  // carry the id this test marked as not exact (pre71 on test129 failed here; APFS does not reuse it so soon).
  renameSync(lock2, lock2 + ".kept");
  asWin32(() => appendIntent(log2, intent()));
  assert.equal(existsSync(lock2), false, "contrast: an exact id, the writer's lock is released");
  // (c) A dead holder's lock is taken over only when it is still exactly that lock. In a child (win32, the lock's id
  // reported as not exact), with a hard time limit: the lock must not be taken over and nothing recorded.
  const log3 = join(d, "takeover.jsonl"), lock3 = lockOf(log3);
  appendIntent(log3, intent());
  const deadLock = JSON.stringify({ pid: DEAD_PID, hostname: hostname(), createdAt: 0, token: "d".repeat(32) });
  // Sweep row (SWEEP-WALL-CLOCK.md, high): the child's hard limit used to be 4000 ms from spawn, so Node's start-up with
  // --experimental-strip-types (compiling core's TS sources) counted against it. CHILD_HARD_LIMIT_MS only has to stop a writer
  // that never ends (the MR-395 spin), so it is sized for a slow shared runner: a duration, not a product promise. The time
  // appendIntent itself takes is measured in the child (start-up excluded) and still held to the old 4000 ms (APPEND_LIMIT_MS),
  // so the check is no weaker than before; the product's own bound is lockWaitMs (300 ms) and the code DISPOSITION_LOG_BUSY.
  const CHILD_HARD_LIMIT_MS = 60_000, APPEND_LIMIT_MS = 4000;
  const child = (inexact) => {
    writeFileSync(lock3, deadLock);
    const s = statSync(lock3, { bigint: true });
    const code = `Object.defineProperty(process, "platform", { value: "win32" });
      const { noteWindowsIdVerdict } = await import(${JSON.stringify(PLATFORM_MODULE)});
      const { appendIntent } = await import(${JSON.stringify(MODULE)});
      const [log, dev, ino, inexact] = process.argv.slice(1);
      if (inexact === "1") noteWindowsIdVerdict(dev, ino, { vol64: "", tagged: false, check: 3 });
      const t0 = performance.now();
      try { appendIntent(log, { path: "p", readOnly: true, noticeId: "n/1", noticeSha256: ${JSON.stringify(NOTICE.noticeSha256)}, noticeText: ${JSON.stringify(NOTICE_TEXT)}, reason: "take-over test", args: [] }, { lockWaitMs: 300 }); console.log("appended"); }
      catch (e) { console.log(e.code); }
      console.log("appendIntentMs=" + Math.round(performance.now() - t0));`;
    const r = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code, "--", log3, String(s.dev), String(s.ino), inexact ? "1" : "0"], { encoding: "utf8", timeout: CHILD_HARD_LIMIT_MS, killSignal: "SIGKILL" });
    const lines = r.stdout.trim().split("\n"), timing = lines.find((l) => l.startsWith("appendIntentMs=")), killed = r.signal !== null;
    const ms = timing === undefined ? undefined : Number(timing.slice("appendIntentMs=".length));
    if (!killed) assert.ok(ms !== undefined && ms < APPEND_LIMIT_MS, `appendIntent took ${ms} ms in the child (APPEND_LIMIT_MS ${APPEND_LIMIT_MS}): ${r.stdout} ${r.stderr.slice(-400)}`);
    return { said: lines.filter((l) => !l.startsWith("appendIntentMs=")).join("\n"), killed, stderr: r.stderr };
  };
  const refused = child(true);
  // MR-395 (F1): the writer must END within its bound: before the fix it spun until this test's hard limit killed it.
  assert.equal(refused.killed, false, "an id that is not exact: the writer was still spinning at the child's hard limit (CHILD_HARD_LIMIT_MS; no refusal within its 300 ms bound)");
  assert.equal(refused.said, "DISPOSITION_LOG_BUSY", "an id that is not exact: not taken over, refused DISPOSITION_LOG_BUSY within the bound");
  assert.equal(readFileSync(lock3, "utf8"), deadLock, "the dead holder's lock is untouched");
  assert.equal(readDispositionLog(log3).count, 1, "nothing was recorded");
  rmSync(`${lock3}.reclaim`, { force: true });
  const taken = child(false);
  assert.equal(taken.said, "appended", `contrast: an exact id, the dead holder's lock is taken over (${taken.stderr.slice(-400)})`);
  assert.equal(readDispositionLog(log3).count, 2);
  assert.equal(existsSync(lock3), false);
});

// Astra final pass M4 (MR-405: shipped code): transient lock errors in a take-over stay inside the wait, and every immediate retry
// keeps to the bound. Steps are failed through AppendOptions.testLockStep (tests only), so this runs on every platform.
const deadLockOf = (pid = DEAD_PID, tok = "d") => JSON.stringify({ pid, hostname: hostname(), createdAt: 0, token: tok.repeat(32) });
const eperm = (path) => Object.assign(new Error("EPERM: operation not permitted, unlink '" + path + "'"), { code: "EPERM" });
test("M4: an EPERM on a dead holder's lock removal is waited out within the bound; the append then succeeds", () => {
  const d = mkdtempSync(join(tmpdir(), "it-m4a-")), log = join(d, "log.jsonl"), lock = lockOf(log);
  try {
    appendIntent(log, intent());
    writeFileSync(lock, deadLockOf());
    let failures = 0;
    appendIntent(log, intent(), { lockWaitMs: 2000, testLockStep: (stage, path) => { if (stage === "unlink" && failures++ === 0) throw eperm(path); } });
    assert.equal(failures, 2, "the removal failed once (EPERM) and was tried again");
    assert.equal(readDispositionLog(log).count, 2, "the append went through");
    assert.equal(existsSync(lock + ".reclaim"), false, "the take-over guard was released");
  } finally { rmSync(d, { recursive: true, force: true }); }
});
test("M4: a take-over step that keeps failing EPERM refuses DISPOSITION_LOG_BUSY at the bound, naming it; nothing changes", () => {
  const d = mkdtempSync(join(tmpdir(), "it-m4b-")), log = join(d, "log.jsonl"), lock = lockOf(log);
  try {
    appendIntent(log, intent());
    writeFileSync(lock, deadLockOf());
    for (const stage of ["recheck", "unlink", "guard-state"]) {
      let e; try { appendIntent(log, intent(), { lockWaitMs: 150, testLockStep: (s, path) => { if (s === stage) throw eperm(path); } }); } catch (error) { e = error; }
      assert.equal(e?.code, "DISPOSITION_LOG_BUSY", stage + ": " + String(e?.stack ?? e));
      assert.match(e.message, /taking its lock over failed EPERM/, stage);
      assert.equal(readFileSync(lock, "utf8"), deadLockOf(), stage + ": the dead holder's lock is untouched");
      assert.equal(readDispositionLog(log).count, 1, stage + ": nothing was recorded");
      assert.equal(existsSync(lock + ".reclaim"), false, stage + ": the take-over guard is released (by its token when its state could not be read)");
    }
  } finally { rmSync(d, { recursive: true, force: true }); }
});
// The loops: in a child with a hard time limit (before the fix each ran until killed).
// Sweep row (SWEEP-WALL-CLOCK.md, high): the hard limit used to be 4000 ms from spawn, Node's strip-types start-up included.
// M4_CHILD_HARD_LIMIT_MS only stops a writer that loops for ever, so it is sized for a slow shared runner (a duration, not a
// product promise). appendIntent's own time is measured in the child (start-up excluded) and still held to the old 4000 ms
// (M4_APPEND_LIMIT_MS); the product's bound is each test's lockWaitMs and its refusal code, asserted by the tests.
const M4_CHILD_HARD_LIMIT_MS = 60_000, M4_APPEND_LIMIT_MS = 4000;
const m4child = (log, options) => {
  const code = `const { appendIntent } = await import(${JSON.stringify(MODULE)});
    const { writeFileSync, unlinkSync } = await import("node:fs");
    const [log] = process.argv.slice(1);
    const t0 = performance.now();
    try { appendIntent(log, { path: "p", readOnly: true, noticeId: "n/1", noticeSha256: ${JSON.stringify(NOTICE.noticeSha256)}, noticeText: ${JSON.stringify(NOTICE_TEXT)}, reason: "m4", args: [] }, ${options}); console.log("appended"); }
    catch (e) { console.log(e.code); console.log(e.message); }
    console.log("appendIntentMs=" + Math.round(performance.now() - t0));`;
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code, "--", log], { encoding: "utf8", timeout: M4_CHILD_HARD_LIMIT_MS, killSignal: "SIGKILL" });
  const lines = r.stdout.trim().split("\n"), timing = lines.find((l) => l.startsWith("appendIntentMs=")), killed = r.signal !== null;
  const ms = timing === undefined ? undefined : Number(timing.slice("appendIntentMs=".length));
  if (!killed) assert.ok(ms !== undefined && ms < M4_APPEND_LIMIT_MS, `appendIntent took ${ms} ms in the child (M4_APPEND_LIMIT_MS ${M4_APPEND_LIMIT_MS}): ${r.stdout} ${r.stderr.slice(-400)}`);
  const [said = "", message = ""] = lines.filter((l) => !l.startsWith("appendIntentMs="));
  return { said, message, killed };
};
test("M4: a lock that keeps going before it can be read refuses at the bound (never loops)", () => {
  const d = mkdtempSync(join(tmpdir(), "it-m4c-")), log = join(d, "log.jsonl"), lock = lockOf(log);
  try {
    appendIntent(log, intent());
    writeFileSync(lock, deadLockOf(process.pid));
    const gone = m4child(log, `{ lockWaitMs: 200, testLockOpen: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }); } }`);
    assert.equal(gone.killed, false, "a lock that reads as gone each time: the writer was still looping at the child's hard limit (M4_CHILD_HARD_LIMIT_MS)");
    assert.equal(gone.said, "DISPOSITION_LOG_BUSY"); assert.match(gone.message, /kept appearing and going/);
    assert.equal(readDispositionLog(log).count, 1, "nothing was recorded");
  } finally { rmSync(d, { recursive: true, force: true }); }
});
test("M4: a dead holder's lock that comes back after each removal refuses at the bound (never loops)", () => {
  const d = mkdtempSync(join(tmpdir(), "it-m4e-")), log = join(d, "log.jsonl"), lock = lockOf(log);
  try {
    appendIntent(log, intent());
    writeFileSync(lock, deadLockOf());
    const back = m4child(log, `{ lockWaitMs: 200, testLockStep: (stage, path) => { if (stage === "unlinked") writeFileSync(path, ${JSON.stringify(deadLockOf())}); } }`);
    assert.equal(back.killed, false, "a dead holder's lock that comes back after each removal: the writer was still looping at the child's hard limit (M4_CHILD_HARD_LIMIT_MS)");
    assert.equal(back.said, "DISPOSITION_LOG_BUSY"); assert.match(back.message, /another lock kept taking its place/);
    assert.equal(readDispositionLog(log).count, 1, "nothing was recorded");
  } finally { rmSync(d, { recursive: true, force: true }); }
});
test("M4: a dead holder's lock that goes while it is checked, at the bound, is tried once more (not refused against a free name)", () => {
  const d = mkdtempSync(join(tmpdir(), "it-m4d-")), log = join(d, "log.jsonl"), lock = lockOf(log);
  try {
    appendIntent(log, intent());
    writeFileSync(lock, deadLockOf());
    const r = m4child(log, `{ lockWaitMs: 0, testLockStep: (stage, path) => { if (stage === "recheck") { const t = Date.now(); while (Date.now() < t + 5) {} unlinkSync(path); } } }`);
    assert.equal(r.killed, false);
    assert.equal(r.said, "appended", "the name was free: " + r.message);
    assert.equal(readDispositionLog(log).count, 2);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

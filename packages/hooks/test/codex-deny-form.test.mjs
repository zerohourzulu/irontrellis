// MR-577 L4 (plan 09 section 3; integration addendum 74 item 2): the Codex PreToolUse deny form of the launcher
// (bin/irontrellis-hook.mjs), pinned per Node from OBSERVED output. MR-561 names two forms a Codex tool refusal may take:
//   form 1: exit 2, the whole reason on standard error, nothing on standard output;
//   form 2: exit 0, one complete structured deny line on standard output, nothing on standard error.
// Which one a call gets depends on the path and on whether standard error takes bytes. Each row below runs one path of the
// shipped launcher and accepts only the bytes recorded for THIS Node: the exit code and both streams, byte for byte. A change
// of form, of one byte, or of the exit code is a red, to be read as a finding (never re-pinned without a ruling).
//
// Observed at commit 4fc2a36d4bf724eb574a3dc64bf6d33fe980627b (macOS arm64, five runs of each path on each Node, all
// identical), on Node 24.22.3 and Node 22.18.0. The two Nodes gave the same bytes; each has its own row of the table all the
// same, so a later difference between them shows as one Node's red. A Node with no recorded form is a NAMED skip (a skip is
// not a pass): the form is recorded first, then pinned.
//
// The paths (none reads an account file, a history or a home: the launcher answers before any of that):
//   account not verified   "codex PreToolUse" as the tests may start it since MR-586 addendum 11: under the test condition
//                      (support/spawn-guard.mjs). There the seam supplies the account's entry word and the entry's environment
//                      (support/seams-live.mjs ACCOUNT_START words, environment), so the launcher does NOT take the
//                      unverified-entry branch (hook-launch.mjs launch, "unverified"): it goes on to the account, finds no
//                      account home bound, and refuses with the same fixed sentence (src/guard-entry.ts ACCOUNT_REFUSAL)
//                      through the protocol's blocking reply (form 1). With standard error full and never read it retries
//                      for its one second and leaves with exit 2 and NOT ONE byte on either stream: no form 2 after an
//                      answer was begun. When these bytes were recorded (4fc2a36d) the call ran WITHOUT the condition and
//                      the cause was the unverified entry form; the bytes are the same, the cause reached is not (MR-586
//                      addendum 16 (e)). The unverified entry form itself is not reached by this file.
//   cannot load        a copy of the package holding bin/ only, so the launcher's first import fails: the launcher's own fixed
//                      refusal (form 1). With standard error full and never read it gives Codex form 2, the same reason.
// macOS and Linux (the account entry exists only there; a full pipe is made with mkfifo). Windows: a named skip.
import assert from "node:assert/strict";
import { spawn, spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { createHash } from "node:crypto";
import { closeSync, constants as fsConstants, cpSync, mkdirSync, mkdtempSync, openSync, readSync, realpathSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const HOOKS = resolve(fileURLToPath(new URL("..", import.meta.url)));
const UNVERIFIED = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n";
const NO_LOAD = "IronTrellis: the IronTrellis hook could not load. The call is refused. [HOOK_NO_ANSWER] Nothing was changed. Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.\n";
const NO_LOAD_DENY = "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"IronTrellis: the IronTrellis hook could not load. The call is refused. [HOOK_NO_ANSWER] Nothing was changed. Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.\"}}\n";
const FORM_1 = (stderr) => ({ exit: 2, signal: null, stdout: "", stderr });
const RECORDED = Object.freeze({ "account not verified, open streams": FORM_1(UNVERIFIED), "account not verified, standard error full and never read": FORM_1(""),
  "cannot load, open streams": FORM_1(NO_LOAD), "cannot load, standard error full and never read": { exit: 0, signal: null, stdout: NO_LOAD_DENY, stderr: "" } });
/** The form each Node gave, by its major version: one entry per Node observed. When one Node's form changes by ruling, give that Node its own values. */
const PINNED = Object.freeze({ 22: { observedOn: "v22.18.0", ...RECORDED }, 24: { observedOn: "v24.22.3", ...RECORDED } });
/** sha256 of the recorded streams (stdout, stderr), a second, independent statement of the bytes. */
const DIGESTS = Object.freeze({
  "account not verified, open streams": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "6e8e1946d5a8de42680c2cab95c8a48c31e9642c662b6d15b3fe92b5d87da479"],
  "account not verified, standard error full and never read": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  "cannot load, open streams": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "b76eac8cf8a9449a09f36ef7a656d3adf44ee8f8ed1c6f50c1da72a4269f44cd"],
  "cannot load, standard error full and never read": ["0e9686d3f40e3f9cc2693700027151465b99b7ac4846d1d59dd2fd4ba415d5a1", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
});
const major = Number(process.versions.node.split(".")[0]);
const SKIP = process.platform !== "darwin" && process.platform !== "linux" ? "NAMED SKIP, NOT A PASS: the account entry and mkfifo exist on macOS and Linux only; this is " + process.platform
  : !Object.hasOwn(PINNED, major) ? "NAMED SKIP, NOT A PASS: no Codex deny form is recorded for Node " + process.versions.node + " (recorded: " + Object.values(PINNED).map((p) => p.observedOn).join(", ") + "); record it, then pin it (MR-577 L4)" : false;
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const FILL = 0x2e;

function fixture() {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "codex-deny-form-"))));
  const home = join(root, "home"), alone = join(root, "alone", "packages", "hooks");
  mkdirSync(home); mkdirSync(alone, { recursive: true });
  cpSync(join(HOOKS, "bin"), join(alone, "bin"), { recursive: true });
  cpSync(join(HOOKS, "package.json"), join(alone, "package.json"));
  const payload = JSON.stringify({ session_id: "thr_l4", transcript_path: join(root, "rollout.jsonl"), cwd: root, hook_event_name: "PreToolUse", model: "gpt-5-codex", permission_mode: "default", turn_id: "turn_1", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "call_1" });
  return { root, payload, env: withTestCondition({ PATH: "/usr/bin:/bin", HOME: home, NO_COLOR: "1", NODE_DISABLE_COMPILE_CACHE: "1" }), shipped: join(HOOKS, "bin", "irontrellis-hook.mjs"), alone: join(alone, "bin", "irontrellis-hook.mjs") };
}
/** A standard error that takes not one byte more: a FIFO filled until EAGAIN (4 KiB pieces, then single bytes), never read while the hook runs. */
function fullStream(root) {
  const path = join(root, "stderr-" + Math.random().toString(36).slice(2, 8));
  assert.equal(spawnSync("mkfifo", [path]).status, 0, "mkfifo");
  const reader = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK), writer = openSync(path, fsConstants.O_WRONLY | fsConstants.O_NONBLOCK);
  let filled = 0;
  for (const piece of [Buffer.alloc(4096, FILL), Buffer.alloc(1, FILL)]) {
    let full = false;
    for (let i = 0; i < 8192 && !full; i += 1) { try { filled += writeSync(writer, piece); } catch (error) { if (error.code === "EAGAIN") full = true; else throw error; } }
    assert.ok(full && filled > 0, "SETUP: the stream is full (EAGAIN after " + filled + " bytes)");
  }
  return { fd: writer, close: () => { closeSync(writer); closeSync(reader); },
    /** What the hook put on the stream: what follows the test's own filler, which must come out first and unchanged. */
    hookBytes: () => {
      const chunks = [], buf = Buffer.alloc(65536);
      for (;;) { let n = 0; try { n = readSync(reader, buf, 0, buf.length, null); } catch { break; } if (n <= 0) break; chunks.push(Buffer.from(buf.subarray(0, n))); }
      const all = Buffer.concat(chunks);
      assert.ok(all.length >= filled && all.subarray(0, filled).every((b) => b === FILL), "the test's own " + filled + " filler bytes come out first, unchanged (" + all.length + " bytes read)");
      return all.subarray(filled);
    } };
}
/** One "codex PreToolUse" call of the launcher as Codex makes it: the payload on standard input; both streams as bytes. */
function call(f, launcher, stalled) {
  return new Promise((done, failed) => {
    const stream = stalled ? fullStream(f.root) : undefined;
    const child = spawn(process.execPath, [launcher, "codex", "PreToolUse"], { cwd: f.root, env: f.env, stdio: ["pipe", "pipe", stream ? stream.fd : "pipe"] });
    const out = [], err = [];
    child.stdout.on("data", (d) => out.push(d));
    if (!stream) child.stderr.on("data", (d) => err.push(d));
    child.stdin.on("error", () => undefined);
    child.stdin.end(f.payload);
    const timer = setTimeout(() => child.kill("SIGKILL"), 30_000);
    child.on("error", failed);
    child.on("close", (exit, signal) => {
      clearTimeout(timer);
      try { const stderr = stream ? stream.hookBytes() : Buffer.concat(err); stream?.close(); done({ exit, signal, stdout: Buffer.concat(out), stderr }); } catch (error) { failed(error); }
    });
  });
}
/** The recorded form of this Node, whole: the exit code and both streams byte for byte, said twice (the text and its digest). */
async function assertPinned(name, f, launcher, stalled) {
  const want = PINNED[major][name], [outDigest, errDigest] = DIGESTS[name];
  assert.deepEqual([sha(Buffer.from(want.stdout, "utf8")), sha(Buffer.from(want.stderr, "utf8"))], [outDigest, errDigest], "SETUP: the recorded text and the recorded digests are the same bytes");
  // Twice: the form is the launcher's, not one run's.
  for (const round of [1, 2]) {
    const got = await call(f, launcher, stalled);
    assert.deepEqual({ exit: got.exit, signal: got.signal, stdout: got.stdout.toString("utf8"), stderr: got.stderr.toString("utf8") }, { exit: want.exit, signal: want.signal, stdout: want.stdout, stderr: want.stderr },
      name + " (run " + round + ", Node " + process.versions.node + "): the Codex deny form recorded on " + PINNED[major].observedOn + ", exit code and both streams");
    assert.deepEqual([got.stdout.length, sha(got.stdout), got.stderr.length, sha(got.stderr)], [Buffer.byteLength(want.stdout), outDigest, Buffer.byteLength(want.stderr), errDigest], name + " (run " + round + "): byte for byte");
  }
  return want;
}

test("MR-577 L4, Codex PreToolUse, an account that cannot be verified (under the test condition: the seam supplies the entry word, no account home is bound; the unverified entry form is not reached), open streams: form 1 as recorded for this Node (exit 2, the whole reason on standard error, nothing on standard output)", { skip: SKIP, timeout: 120_000 }, async () => {
  const f = fixture();
  const want = await assertPinned("account not verified, open streams", f, f.shipped, false);
  assert.ok(want.stderr.endsWith("\n") && want.stderr.indexOf("\n") === want.stderr.length - 1 && want.stderr.includes("The call is refused."), "the recorded reason is one complete line that says the call is refused");
});
test("MR-577 L4, Codex PreToolUse, an account that cannot be verified (under the test condition: the seam supplies the entry word, no account home is bound; the unverified entry form is not reached), standard error full and never read: as recorded for this Node, exit 2 and not one byte on either stream (no structured deny after an answer was begun, and never exit 0)", { skip: SKIP, timeout: 120_000 }, async () => {
  const f = fixture();
  await assertPinned("account not verified, standard error full and never read", f, f.shipped, true);
});
test("MR-577 L4, Codex PreToolUse, a launcher that cannot load, open streams: form 1 as recorded for this Node (exit 2, the launcher's fixed reason on standard error, nothing on standard output)", { skip: SKIP, timeout: 120_000 }, async () => {
  const f = fixture();
  const want = await assertPinned("cannot load, open streams", f, f.alone, false);
  assert.ok(want.stderr.includes("[HOOK_NO_ANSWER]") && want.stderr.includes("The call is refused."), "the recorded reason is the launcher's fixed refusal");
});
test("MR-577 L4, Codex PreToolUse, a launcher that cannot load, standard error full and never read: form 2 as recorded for this Node (exit 0, one complete structured deny line on standard output carrying the same reason, nothing on standard error)", { skip: SKIP, timeout: 120_000 }, async () => {
  const f = fixture();
  const want = await assertPinned("cannot load, standard error full and never read", f, f.alone, true);
  // The recorded line itself is the deny MR-561 describes, and its reason is the reason form 1 gives on standard error.
  assert.ok(want.stdout.endsWith("\n") && want.stdout.indexOf("\n") === want.stdout.length - 1, "one complete line");
  assert.deepEqual(JSON.parse(want.stdout), { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: PINNED[major]["cannot load, open streams"].stderr.trimEnd() } });
});

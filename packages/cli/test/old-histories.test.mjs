// Old histories in the normal commands (founder rulings 2a, 2b, 4 Nov 2026): a Continuity 0.3 directory store, or the
// migration marker in place of its old file, opens read only at its manifest head; --allow-unpinned and --no-witness
// let the question commands read a copy without its pin or without its witnesses, and say what they skipped.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { chmodSync, cpSync, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const CORPUS = resolve(here, "../../../conformance/history-corpus/corpus/continuity-0.3.0-preview.10.2");

const run = (args) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" }, timeout: 60_000 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
};
const json = (args) => { const r = run([...args, "--json"]); let value; try { value = JSON.parse(r.stdout); } catch { assert.fail(`not JSON:\n${r.stdout}\n${r.stderr}`); } return { ...r, value }; };
const tempDir = (t) => { const d = tracked(mkdtempSync(join(tmpdir(), "irontrellis-old-"))); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
/** Every file of a directory tree and its sha256, to prove a read changed nothing. */
const fingerprint = (dir) => {
  const out = {};
  const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else out[p.slice(dir.length)] = createHash("sha256").update(readFileSync(p)).digest("hex"); } };
  walk(dir);
  return out;
};

test("a Continuity 0.3 store opens read only at its manifest head, through its migration marker or the directory; nothing in it changes", (t) => {
  const dir = tempDir(t);
  cpSync(join(CORPUS, "e6"), dir, { recursive: true });
  const manifest = JSON.parse(readFileSync(join(dir, "store", "manifest.json"), "utf8"));
  const before = fingerprint(dir);
  for (const history of [join(dir, "history.jsonl"), join(dir, "store")]) {
    const status = json(["status", "--history", history]);
    assert.equal(status.code, 0, `${history}: ${status.stdout}${status.stderr}`);
    assert.equal(status.value.head.position, manifest.head.position);
    assert.equal(status.value.head.hash, manifest.head.hash);
    assert.ok(status.value.readNotes.some((n) => /is a Continuity 0\.3 directory store .* read only, at its manifest head \(position 14\)/.test(n)), JSON.stringify(status.value.readNotes));
    const human = run(["status", "--history", history]);
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /note: .*Continuity 0\.3 directory store/);
    // export prints the events (data on stdout); the note goes to stderr.
    const exported = run(["export", "--history", history]);
    assert.equal(exported.code, 0, exported.stderr);
    assert.equal(JSON.parse(exported.stdout).length, manifest.head.position + 1);
    assert.match(exported.stderr, /note: .*Continuity 0\.3 directory store/);
  }
  // A write is refused as a read-only format (not as a usage error: the grant itself is well formed), through the
  // marker and through the directory, and nothing in the store or beside it changed.
  for (const history of [join(dir, "history.jsonl"), join(dir, "store")]) {
    const grant = json(["grant", "g1", "--history", history, "--to", "bea", "--actions", "read", "--resources", "doc:1", "--expires", "+1d"]);
    assert.equal(grant.code, 1, `${history}: ${grant.stdout}${grant.stderr}`);
    assert.deepEqual([grant.value.error.code, grant.value.error.context?.reason], ["FORMAT_READ_ONLY", "CONTINUITY_0_3"], grant.stdout);
  }
  assert.deepEqual(fingerprint(dir), before);
});

test("a corrupted 0.3 store is refused with INVALID_HISTORY and the reader's reason", (t) => {
  const dir = tempDir(t);
  cpSync(join(CORPUS, "e6"), dir, { recursive: true });
  const m = JSON.parse(readFileSync(join(dir, "store", "manifest.json"), "utf8"));
  m.nodes += 1; m.segments[0].nodes += 1;
  writeFileSync(join(dir, "store", "manifest.json"), `${JSON.stringify(m)}\n`);
  const r = json(["status", "--history", join(dir, "history.jsonl")]);
  assert.notEqual(r.code, 0);
  assert.equal(r.value.error.code, "INVALID_HISTORY", r.stdout);
});

test("--allow-unpinned reads a copy made without its pin, and says the pin check was skipped; without it the open refuses", (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  assert.equal(json(["init", "--history", history, "--owner", "operations", "--controller", "operator"]).code, 0);
  rmSync(`${history}.head`);
  const refused = json(["status", "--history", history]);
  assert.notEqual(refused.code, 0, "the pin is missing");
  assert.equal(refused.value.error.code, "ROLLBACK_DETECTED", refused.stdout);
  for (const args of [["status"], ["survives", "operator"], ["export"]]) {
    const r = run([...args, "--history", history, "--allow-unpinned", "--reason", "test: read a copy made without its pin", ...(args[0] === "export" ? [] : ["--json"])]);
    assert.equal(r.code, 0, `${args[0]}: ${r.stdout}${r.stderr}`);
    const notes = args[0] === "export" ? r.stderr : JSON.stringify(JSON.parse(r.stdout).readNotes);
    assert.match(notes, /the pin check was skipped \(--allow-unpinned\)/, args[0]);
  }
  assert.equal(existsSync(`${history}.head`), false, "reading wrote no pin");
});

test("--no-witness says the witness check was skipped; the read-only options cannot record a refusal", (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  assert.equal(json(["init", "--history", history, "--owner", "operations", "--controller", "operator"]).code, 0);
  const r = json(["status", "--history", history, "--no-witness", "--reason", "test: read without the witness check"]);
  assert.equal(r.code, 0, r.stdout);
  assert.ok(r.value.readNotes.some((n) => /the witness check was skipped \(--no-witness\)/.test(n)));
  const plain = json(["status", "--history", history]);
  assert.equal(plain.value.readNotes, undefined, "no note when nothing was skipped");
  const usage = json(["authorize", "--history", history, "--actor", "bea", "--action", "read", "--resource", "doc:1", "--record-refusal", "--allow-unpinned", "--reason", "test: reach the USAGE refusal with --record-refusal"]);
  assert.equal(usage.value.error.code, "USAGE", usage.stdout);
  assert.ok(statSync(history).size > 0);
});

test("a 0.3 store other users could change is read, with a warning that names the files; an owner-only one has none", { skip: process.platform === "win32" && "POSIX modes" }, (t) => {
  const dir = tempDir(t);
  cpSync(join(CORPUS, "e6"), dir, { recursive: true });
  const own = (p) => { const i = lstatSync(p); if (i.isSymbolicLink()) return; chmodSync(p, i.isDirectory() ? 0o700 : 0o600); if (i.isDirectory()) for (const n of readdirSync(p)) own(join(p, n)); };
  own(dir);
  const quiet = json(["status", "--history", join(dir, "history.jsonl")]);
  assert.equal(quiet.code, 0, quiet.stdout);
  assert.equal(quiet.value.readNotes.some((n) => /can be changed by other users/.test(n)), false, JSON.stringify(quiet.value.readNotes));
  chmodSync(join(dir, "store", "manifest.json"), 0o664);
  const warned = json(["status", "--history", join(dir, "history.jsonl")]);
  assert.equal(warned.code, 0, "read, never refused for its modes");
  assert.equal(warned.value.head.hash, quiet.value.head.hash);
  assert.ok(warned.value.readNotes.some((n) => n.startsWith("warning: the store can be changed by other users on this machine; content checks passed; protect the files:") && n.includes("manifest.json (group-writable)")), JSON.stringify(warned.value.readNotes));
  const human = run(["status", "--history", join(dir, "history.jsonl")]);
  assert.match(human.stdout + human.stderr, /can be changed by other users on this machine/);
});

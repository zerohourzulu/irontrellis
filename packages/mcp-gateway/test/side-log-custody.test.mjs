// A-42 side-log custody and completeness (the Coordinator's ruling 20261122T092627Z item 5; Astra-Sec 20261122T085224Z findings
// 1-3, Astra-Review 20261122T085604Z finding 4). The rendered-request side log <history>.refusals.rendered.log is sensitive
// local data: records.ts appendSideLogLine appends only to a private file, checked on the descriptor it writes (no symbolic
// link, a regular file, one link, this user's, no group or other permission; created 0600), and the gateway writes a line
// only for a refusal it recorded, through one helper for the ordinary per-call template DENY and the A-38.4 path.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, linkSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hashCanonical, openHistoryStore } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { appendSideLogLine, renderedRequestLogPathFor } from "../dist/records.js";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const POSIX = process.platform !== "win32";
const mode = (path) => statSync(path).mode & 0o777;
const refusedPrivate = (e) => e?.code === "SIDE_LOG_NOT_PRIVATE";
const scratch = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-sidelog-"))); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };

test("appendSideLogLine custody: an absent side log is created owner-only (0600) and appended; a symbolic link (to a private regular file), a hard-linked file, a pre-existing 0644 file, a FIFO with no reader (refused at once, never waited on) and a device are each refused SIDE_LOG_NOT_PRIVATE with nothing written and nothing re-permissioned", { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const dir = scratch(t), line = { refusalId: "refusal:x", detailDigest: "0x" + "ab".repeat(32), rendered: { resource: "document:secret" } }, text = JSON.stringify(line) + "\n";
  const fresh = join(dir, "fresh.log");
  await appendSideLogLine(fresh, line);
  await appendSideLogLine(fresh, line);
  assert.equal(readFileSync(fresh, "utf8"), text + text, "created, then appended");
  if (POSIX) assert.equal(mode(fresh), 0o600, "created owner-only");
  // A symbolic link at the path, to a private regular file: refused by the open itself (O_NOFOLLOW), the target untouched.
  const target = join(dir, "target.log"), link = join(dir, "link.log");
  writeFileSync(target, "kept\n", { mode: 0o600 }); symlinkSync(target, link);
  await assert.rejects(appendSideLogLine(link, line), (e) => refusedPrivate(e) && /symbolic link/.test(e.detail), "symbolic link");
  assert.equal(readFileSync(target, "utf8"), "kept\n");
  // A hard link: two names for one file (the other could be anywhere the user can write): refused, both names untouched.
  const original = join(dir, "original.log"), hard = join(dir, "hard.log");
  writeFileSync(original, "kept\n", { mode: 0o600 }); linkSync(original, hard);
  await assert.rejects(appendSideLogLine(hard, line), (e) => refusedPrivate(e) && /2 links/.test(e.detail), "hard link");
  assert.equal(readFileSync(original, "utf8"), "kept\n");
  if (POSIX) {
    // A pre-existing file others can read: refused, never chmodded (what it held may already have been read).
    const wide = join(dir, "wide.log");
    writeFileSync(wide, "kept\n"); chmodSync(wide, 0o644);
    await assert.rejects(appendSideLogLine(wide, line), (e) => refusedPrivate(e) && /mode 0644/.test(e.detail), "0644");
    assert.deepEqual([mode(wide), readFileSync(wide, "utf8")], [0o644, "kept\n"], "0644 left as it was");
    const group = join(dir, "group.log");
    writeFileSync(group, "kept\n"); chmodSync(group, 0o620);
    await assert.rejects(appendSideLogLine(group, line), refusedPrivate, "0620");
    // A FIFO with no reader: the nonblocking open fails (ENXIO) at once.
    const fifo = join(dir, "fifo.log");
    assert.equal(spawnSync("mkfifo", [fifo]).status, 0, "mkfifo");
    const started = Date.now();
    await assert.rejects(appendSideLogLine(fifo, line), (e) => refusedPrivate(e) && /FIFO/.test(e.detail), "FIFO");
    assert.ok(Date.now() - started < 2000, "the FIFO is never waited on");
    // A device (a character device writable by everyone): opened, then refused on its descriptor, nothing written to it.
    await assert.rejects(appendSideLogLine("/dev/null", line), (e) => refusedPrivate(e) && /not a regular file/.test(e.detail), "device");
  }
});

async function perCall(t, extra = {}) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-sidelog-gw-"))), f = await setup(join(root, "case"), { mode: "per-call" }), gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const g = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner, ...extra });
  gateways.push(g);
  const events = () => { const s = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return s.state().events; } finally { s.close(); } };
  return { ...f, g, events, log: renderedRequestLogPathFor(f.config.historyFile) };
}
const withStderr = async (work) => {
  const written = [], write = process.stderr.write;
  process.stderr.write = function (chunk, ...rest) { written.push(String(chunk)); return write.call(this, chunk, ...rest); };
  try { return { value: await work(), written }; } finally { process.stderr.write = write; }
};

test("A-42 completeness, the ordinary per-call template DENY (the shared helper): a DENY the grants decide on a tool whose template renders an argument is recorded as a CONNECTOR refusal by the template and digest AND its rendered request is appended to the side log (one line, the hook's shape: refusalId, detailDigest, rendered; mode 0600), never into the history; the identical second call is COALESCED and appends nothing; the answer is the DENIED decision as before", async (t) => {
  const f = await perCall(t);
  await f.owner.revoke("read");
  const from = f.events().length, bytes = readFileSync(f.config.historyFile);
  const first = await f.g.run("read_incident", { document: "incident" }), second = await f.g.run("read_incident", { document: "incident" });
  assert.deepEqual([first.status, first.refusal?.recorded, second.status, second.refusal?.recorded, second.refusal?.reason], ["DENIED", true, "DENIED", false, "COALESCED"]);
  await f.g.close(); // waits for any side-log append still running (drain) before the log is read
  const added = f.events().slice(from);
  assert.deepEqual(added.map((e) => e.type), ["REQUEST_REFUSED"]);
  const d = added[0].data, rendered = { actorId: "worker", action: "read_document", resource: "document:incident", claimedAt: d.request.claimedAt };
  assert.deepEqual([d.refusalSource, d.request.resource, d.connector.refusalCode, d.connector.detailDigest], ["CONNECTOR", "document:{document}", "REVOKED", hashCanonical(rendered, "sha256")]);
  assert.deepEqual(readFileSync(f.log, "utf8").trim().split("\n").map((l) => JSON.parse(l)), [{ refusalId: d.refusalId, detailDigest: d.connector.detailDigest, rendered }], "one line, for the recorded refusal only");
  if (POSIX) assert.equal(mode(f.log), 0o600);
  assert.equal(readFileSync(f.config.historyFile).subarray(bytes.length).includes("document:incident"), false, "the rendered resource is not in what was appended to the history");
});

const reasons = { "pre-existing 0644": /mode 0644/, "symbolic link": /symbolic link/, "hard link": /2 links/ };
for (const [kind, prepare] of Object.entries({
  "pre-existing 0644": (log) => { writeFileSync(log, "kept\n"); chmodSync(log, 0o644); return () => [mode(log), readFileSync(log, "utf8")]; },
  "symbolic link": (log) => { const target = log + ".target"; writeFileSync(target, "kept\n", { mode: 0o600 }); symlinkSync(target, log); return () => readFileSync(target, "utf8"); },
  "hard link": (log) => { const other = log + ".other"; writeFileSync(other, "kept\n", { mode: 0o600 }); linkSync(other, log); return () => [statSync(other).nlink, readFileSync(other, "utf8")]; },
})) test(`A-42 side log refused (${kind}), on both paths that write it (the per-call template DENY and A-38.4 for a fenced worker): the refusal is still recorded, by its digest, the answer is unchanged, nothing is appended to the file there and it is not re-permissioned; one stderr line says the refusal is recorded by its digest only and why`, { skip: kind === "symbolic link" && WIN_SKIP_SYMLINK }, async (t) => {
  if (!POSIX && kind === "pre-existing 0644") return; // Windows: synthetic modes; the directory's ACL protects the file (docs/PLATFORMS.md §3)
  for (const path of ["deny", "fenced"]) {
    const f = await perCall(t), observe = prepare(f.log), before = observe();
    if (path === "deny") await f.owner.revoke("read"); else await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
    const from = f.events().length;
    const { value: r, written } = await withStderr(async () => { const answer = await f.g.run("read_incident", { document: "incident" }); await f.g.close(); return answer; });
    assert.equal(r.status, path === "deny" ? "DENIED" : "REFUSED", JSON.stringify(r));
    const added = f.events().slice(from);
    assert.deepEqual(added.map((e) => [e.type, e.data.request.resource]), [["REQUEST_REFUSED", "document:{document}"]], `${kind}, ${path}: recorded by template and digest`);
    assert.deepEqual(observe(), before, `${kind}, ${path}: the file there is untouched`);
    const notices = written.filter((l) => l.includes("recorded by its digest only"));
    assert.equal(notices.length, 1, `${kind}, ${path}: one stderr notice (${written.join("")})`);
    assert.ok(notices[0].includes(added[0].data.refusalId) && reasons[kind].test(notices[0]), `${kind}, ${path}: the notice names the refusal and why: ${notices[0]}`);
  }
});

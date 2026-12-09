// H3 (FABLE-REVIEW-01, MR-212): irontrellis-mcp-ops revoke records the revocation, then its flush meets split-view evidence
// from the remote witness (an asynchronous witness policy: only the flush submits the head statement). The revocation IS
// recorded, so the command reports it as recorded with the finding (COMMITTED_WITH_FINDING, reason WITNESS_SPLIT_VIEW,
// exit 4, as its help text promises), never as a refusal whose effect reads "Nothing was revoked.". MR-220 (N3): the same for
// rollback evidence (the witness holds another head at the revocation's position: ROLLBACK_DETECTED), and the operator text
// says "a check after it", not the internal word "flush". Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer, request as httpRequest } from "node:http";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
// Asynchronous child: the fake witness in this process must be able to answer it.
const ops = (...args) => new Promise((done) => {
  const child = spawn(process.execPath, [OPS, ...args]);
  let stdout = "", stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  child.on("close", (status) => done({ status, stdout, stderr }));
});

/** A pass-through to the witness that turns it into a split view just before the first head statement after arm() reaches
 * it: the revocation's own flush (an asynchronous policy: the owner write does not submit), so the append has happened. */
async function splitAtNextHead(w) {
  let armed = false;
  const target = new URL(w.url);
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (armed && req.method === "POST" && /^\/v1\/histories\/[^/]+\/heads$/.test(new URL(req.url, "http://proxy").pathname)) { armed = false; w.splitView(); }
      const up = httpRequest({ host: target.hostname, port: target.port, path: req.url, method: req.method, headers: req.headers }, (answer) => { res.writeHead(answer.statusCode, answer.headers); answer.pipe(res); });
      up.on("error", () => res.destroy());
      up.end(Buffer.concat(chunks));
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return { url: "http://127.0.0.1:" + server.address().port, arm: () => { armed = true; }, close: () => new Promise((done) => { server.closeAllConnections?.(); server.close(() => done()); }) };
}

test("H3: revoke, then a split view at the flush: COMMITTED_WITH_FINDING (WITNESS_SPLIT_VIEW), exit 4, the revocation recorded, and no sentence says nothing was revoked", { timeout: 120_000 }, async (t) => {
  const w = await startFakeWitness({ name: "h3-revoke-split", seed: 4242 });
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-h3-revoke-"))));
  const proxy = await splitAtNextHead(w);
  t.after(async () => { await proxy.close(); await w.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"));
  await f.owner.addWitness({ url: proxy.url, verifierKey: w.verifierKey }, { mode: "async" });
  await f.owner.flush(); // the witness holds the current head; the side file remembers its checkpoint
  f.owner.close?.();
  proxy.arm();
  const history = f.local.historyFile;
  const before = openHistoryStore(history, { inspect: true, witness: false }).state().events.length;
  const r = await ops("revoke", "--history", history, "--authority", "write");
  const events = openHistoryStore(history, { inspect: true, witness: false }).state().events;
  assert.equal(events.length, before + 1, "the revocation is in the history: " + r.stderr + r.stdout);
  assert.equal(events.at(-1).type, "AUTHORITY_REVOKED");
  assert.doesNotMatch(r.stdout + r.stderr, /Nothing was revoked/i, "no sentence says that nothing was revoked");
  assert.equal(r.status, 4, "exit 4 (recorded, then a finding): " + r.stderr + r.stdout);
  const answer = JSON.parse(r.stdout);
  assert.deepEqual([answer.status, answer.reason, answer.written, answer.authorityId], ["COMMITTED_WITH_FINDING", "WITNESS_SPLIT_VIEW", true, "write"], r.stdout);
  assert.match(answer.detail, /IS recorded/);
  assert.match(answer.detail, /do not revoke again/);
  // MR-220 (N3): operator words, not the internal step name.
  assert.match(answer.detail, /; a check after it found a witness split view \(WITNESS_SPLIT_VIEW\)/, answer.detail);
  assert.doesNotMatch(answer.detail, /flush/i, answer.detail);
});

/**
 * MR-220 (N3): a pass-through to the witness that, in capture(), keeps the head statements it is sent (answering 503, so the
 * witness never sees them) and, after arm(), delivers the kept ones just before the next head statement. A history that
 * wrote a grant (kept back) and was then restored to the copy before it, then revokes, meets at the revocation's flush a
 * witness that holds the grant's head at the revocation's position: a fork, reported as ROLLBACK_DETECTED (WITNESS_FORK).
 */
async function forkAtNextHead(w) {
  let mode = "pass";
  const kept = [];
  const target = new URL(w.url);
  const send = (req, body) => new Promise((done, fail) => {
    const up = httpRequest({ host: target.hostname, port: target.port, path: req.url, method: req.method, headers: req.headers }, done);
    up.on("error", fail);
    up.end(body);
  });
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      try {
        const head = req.method === "POST" && /^\/v1\/histories\/[^/]+\/heads$/.test(new URL(req.url, "http://proxy").pathname);
        if (head && mode === "capture") { kept.push({ req: { url: req.url, method: req.method, headers: req.headers }, body: Buffer.concat(chunks) }); res.writeHead(503); res.end(); return; }
        if (head && mode === "armed") { mode = "pass"; for (const k of kept.splice(0)) { const a = await send(k.req, k.body); a.resume(); } }
        const answer = await send(req, Buffer.concat(chunks));
        res.writeHead(answer.statusCode, answer.headers); answer.pipe(res);
      } catch { res.destroy(); }
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return { url: "http://127.0.0.1:" + server.address().port, kept, capture: () => { mode = "capture"; }, arm: () => { mode = "armed"; },
    close: () => new Promise((done) => { server.closeAllConnections?.(); server.close(() => done()); }) };
}

test("MR-220 (N3): revoke, then rollback evidence at the flush (the witness holds another head at the revocation's position): COMMITTED_WITH_FINDING (ROLLBACK_DETECTED), exit 4, the revocation recorded, and no sentence says nothing was revoked", { timeout: 120_000 }, async (t) => {
  const w = await startFakeWitness({ name: "h3-revoke-fork", seed: 4343 });
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-h3-revoke-"))));
  const proxy = await forkAtNextHead(w);
  t.after(async () => { await proxy.close(); await w.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"));
  await f.owner.addWitness({ url: proxy.url, verifierKey: w.verifierKey }, { mode: "async" });
  await f.owner.flush(); // the witness holds the current head
  const history = f.local.historyFile, dir = join(root, "case"), saved = join(root, "saved");
  const sideFiles = () => readdirSync(dir).filter((n) => n.startsWith("history.jsonl"));
  mkdirSync(saved);
  for (const n of sideFiles()) copyFileSync(join(dir, n), join(saved, n));
  // Another write, whose head statement the witness gets only later (kept by the proxy).
  proxy.capture();
  await f.owner.grant({ id: "grant:fork", to: "worker", actions: ["read-document"], resources: ["document:incident"], expiresAt: Date.now() + 3_600_000 });
  try { await f.owner.flush(); } catch { /* the witness answered 503: the statement is kept */ }
  f.owner.close?.();
  assert.ok(proxy.kept.length >= 1, "the grant's head statement was kept back");
  // The history goes back to the copy before the grant; the revocation then takes the grant's position.
  for (const n of sideFiles()) rmSync(join(dir, n));
  for (const n of readdirSync(saved)) copyFileSync(join(saved, n), join(dir, n));
  proxy.arm();
  const before = openHistoryStore(history, { inspect: true, witness: false }).state().events.length;
  const r = await ops("revoke", "--history", history, "--authority", "write");
  const events = openHistoryStore(history, { inspect: true, witness: false }).state().events;
  assert.equal(events.length, before + 1, "the revocation is in the history: " + r.stderr + r.stdout);
  assert.equal(events.at(-1).type, "AUTHORITY_REVOKED");
  assert.doesNotMatch(r.stdout + r.stderr, /Nothing was revoked/i, "no sentence says that nothing was revoked: " + r.stderr + r.stdout);
  assert.equal(r.status, 4, "exit 4 (recorded, then a finding): " + r.stderr + r.stdout);
  const answer = JSON.parse(r.stdout);
  assert.deepEqual([answer.status, answer.reason, answer.written, answer.authorityId], ["COMMITTED_WITH_FINDING", "ROLLBACK_DETECTED", true, "write"], r.stdout);
  assert.match(answer.detail, /IS recorded/);
  assert.match(answer.detail, /; a check after it found rollback evidence \(ROLLBACK_DETECTED\): do not revoke again/, answer.detail);
  assert.doesNotMatch(answer.detail, /flush/i, answer.detail);
});

// Ordinary, stopped histories and fresh operator stores. No change to a history after its owner closes it.
import "../../../scripts/test-runner-only.mjs";
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createLocalDomain, createLocalOwner } from "../../core/dist/index.js";
import { knownIssueStatuses, knownIssuesCompact } from "../../core/dist/briefing.js";
import { appendOperatorLine, effectiveAccount, ownFileName, LINE_LIMIT } from "../../core/dist/operator-records.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
const isolated = isolateHome();
const previous = process.env.IRONTRELLIS_TEST_F25;
process.env.IRONTRELLIS_TEST_F25 = JSON.stringify({ shared: join(isolated, "shared", "operator-records") });
after(() => {
  if (previous === undefined) delete process.env.IRONTRELLIS_TEST_F25;
  else process.env.IRONTRELLIS_TEST_F25 = previous;
});

const bin = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const issues = JSON.parse(readFileSync(new URL("../known-issues.json", import.meta.url), "utf8"));
const hex = c => "0x" + c.repeat(64);
test("the shipped briefing issue list fits its 352-byte growth allowance", () => {
  const open = issues.entries.filter(e => e.status === "open" || e.status === "partly-resolved");
  const compact = knownIssuesCompact(issues);
  const bytes = Buffer.byteLength(compact);
  assert.ok(bytes > 0 && bytes <= 352, bytes + " bytes, check both long paths before changing the allowance");
  const entries = knownIssueStatuses(compact);
  assert.equal(entries.size, open.length);
  for (const { id, status } of open) assert.equal(entries.get(id), status, "issue " + id);
  // rc.4 split comma-separated id:s pairs. No new range can masquerade as such a pair.
  assert.ok(!compact.includes(":"));
});

const posix = process.platform !== "win32";
function folder(length, pad = "z") {
  let root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-brief-ack-"))));
  while (root.length + 80 < length) root = join(root, "a".repeat(50));
  if (root.length + 1 < length) root = join(root, pad.repeat(length - root.length - 1));
  mkdirSync(root, { recursive: true, mode: 0o700 });
  return root;
}
function saved(file) {
  const lines = readFileSync(file, "utf8").trimEnd().split("\n").filter(s => JSON.parse(s).kind === "briefing-acknowledged");
  assert.ok(lines.length > 0);
  const line = lines.at(-1);
  assert.ok(Buffer.byteLength(line) + 1 <= LINE_LIMIT);
  return JSON.parse(line);
}

// The accepted-change record is a serialization fixture. The two positions and their hashes must both survive.
if (posix) test("35 record shape, a SHORTER mark at a 300-character history path", () => {
  const root = folder(300 - "/h.jsonl".length), history = join(root, "h.jsonl"), home = join(root, "home");
  assert.equal(history.length, 300);
  const through = { position: 3, hash: hex("3"), canonicalTime: Date.now() };
  const acceptedChange = { finding: "SHORTER", oldCursor: { ...through, position: 6, hash: hex("6") },
    newHead: { position: through.position, hash: through.hash } };
  const r = appendOperatorLine("briefing-acknowledged", { history, historyId: hex("1") }, {
    through, ladder: [[2, "2".repeat(16)], [1, "1".repeat(16)]], dirs: [], files: [],
    shown: { digest: hex("c"), items: { attention: 1, open: 0, decisions: 1, rotations: 0, refusals: 0, knownIssuesNew: 0 } },
    openItems: [], knownIssues: { release: issues.release, entries: knownIssuesCompact(issues) },
    logon: { kind: "ssh", source: "logind" }, terminal: false, sessionKey: "session:7", acceptedChange,
  }, { home, surface: "irontrellis", loginAccount: { id: "uid:501", name: "operations" } });
  assert.equal(r.written, true, r.cause);
  const line = saved(r.file);
  assert.deepEqual(line.body.acceptedChange, acceptedChange);
  assert.equal(line.body.ladder.length, 2);
});

async function example(pathLength, agents, others, pad) {
  const root = folder(pathLength - "/h.jsonl".length, pad), historyFile = join(root, "h.jsonl"), home = join(root, "home");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now });
  try {
    for (let i = 0; i < agents; i++) await owner.createAgent({ id: "member-" + i });
    assert.ok(owner.capacity().eventCount > agents);
  } finally { await owner.close(); }
  const records = join(home, "operator-records");
  mkdirSync(records, { recursive: true, mode: 0o700 });
  const own = ownFileName(effectiveAccount());
  writeFileSync(join(records, own), "", { flag: "wx", mode: 0o600 });
  for (let i = 0; i < others; i++) {
    const uid = (process.getuid() + 1 + i) % 100000;
    const line = { version: "irontrellis-operator-record/1", id: "account-" + i, kind: "refusal", at: new Date().toISOString(),
      zone: {}, machine: {}, account: { id: "uid:" + uid }, scope: {}, body: { code: "C" } };
    writeFileSync(join(records, "uid-" + uid + ".jsonl"), JSON.stringify(line) + "\n", { flag: "wx", mode: 0o600 });
  }
  const brief = (...args) => {
    const r = spawnSync(process.execPath, [bin, "--history", historyFile, "brief", "--json", ...args], {
      encoding: "utf8", timeout: 120000, env: { ...process.env, ...homeEnv(home), IRONTRELLIS_HOME: home, NO_COLOR: "1" } });
    assert.equal(r.status, 0, r.stderr || "brief must succeed");
    return JSON.parse(r.stdout);
  };
  brief("--ack");
  const ack = saved(join(records, own));
  assert.equal(ack.scope.history, historyFile);
  assert.equal(ack.body.knownIssues.entries, knownIssuesCompact(issues));
  const next = brief();
  assert.deepEqual(next.knownIssues.new, []);
  assert.equal(next.cursorCheck.status, "OK");
  return ack.body;
}
if (posix) test("M3, a long temporary folder keeps all five file positions and the ladder", async () => {
  const body = await example(176, 5, 4);
  assert.ok(body.ladder?.length >= 2, "missing earlier positions");
  assert.equal(body.files.length, 5);
});
if (posix) test("601 agents on a short path: a briefing above 600 events keeps at least eight earlier positions", { timeout: 180000 }, async () => {
  const body = await example(88, 601, 0);
  assert.ok(body.through.position >= 600);
  assert.ok(body.ladder?.length >= 8, "fewer than eight earlier positions");
});
if (posix) test("the byte budget keeps earlier positions when multibyte file paths must give way", async () => {
  const body = await example(300, 5, 4, "長");
  assert.ok(body.ladder?.length >= 2);
  assert.ok(body.filesLeftOut > 0);
  assert.equal((body.files?.length ?? 0) + body.filesLeftOut, 5);
});

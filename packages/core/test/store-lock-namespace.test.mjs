// A writer lock's PID is judged only in its own PID namespace. A lock recorded in another namespace, and a lock without
// pidNamespace (written by IronTrellis 1.0.0-rc.2.3 or earlier), are never reclaimed by this process, however old: two
// containers sharing a volume and a hostname see each other's live writer as a dead PID. They stay STORE_BUSY with an
// error that says what to check. Before, either was reclaimed once 60 s old with a PID that is dead *here* (these tests
// fail on 1.0.0-rc.2.3). A lock in this namespace, including `none:darwin` / `none:win32` where there are no
// PID namespaces (macOS, Windows), is judged by its PID at once; an unknown namespace (`unknown:<platform>`) never is, even when identical.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { LOCK_PID_NAMESPACE, lockNamespaceJudgeable } = await import("../src/store.ts");
const deadPid = spawnSync(process.execPath, ["-e", ""]).pid;

async function history(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lock-ns-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  await owner.createAgent({ id: "bea" });
  return { historyFile, lock: `${historyFile}.writer-lock` };
}
/** One append attempt: the STORE_BUSY error when the lock holds, else null (the lock was taken; the unsigned event itself is refused later). */
const attempt = (historyFile) => {
  const store = core.openHistoryStore(historyFile);
  try { store.append({ id: "x", type: "AGENT_CREATED", timestamp: 1, data: { agentId: "x", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 } }); return null; }
  catch (e) { return e.code === "STORE_BUSY" ? e : null; }
  finally { store.close?.(); }
};
const plant = (lock, fields, ageMs) => {
  const at = Date.now() - ageMs;
  writeFileSync(lock, JSON.stringify({ pid: deadPid, hostname: hostname(), createdAt: at, ...fields }));
  utimesSync(lock, at / 1000, at / 1000);
};

test("a writer lock recorded in another PID namespace is never reclaimed (fresh, 2 min, 1 h old): STORE_BUSY saying what to check", async (t) => {
  const h = await history(t);
  for (const age of [0, 120_000, 3_600_000]) {
    plant(h.lock, { pidNamespace: "pid:[4026539999]" }, age);
    const busy = attempt(h.historyFile);
    assert.notEqual(busy, null, `held at ${age} ms: a PID from another namespace says nothing here`);
    assert.equal(busy.detail.unjudgeable, "OTHER_PID_NAMESPACE");
    assert.match(busy.message, /in another PID namespace \(pid:\[4026539999\]; this process is in /);
    assert.match(busy.message, /if no IronTrellis process is writing this history there .*, remove .*writer-lock by hand/);
    assert.ok(existsSync(h.lock), "the lock is left in place");
  }
});

test("a writer lock without pidNamespace (1.0.0-rc.2.3 or earlier) is never reclaimed (fresh, 2 min, 1 h old): STORE_BUSY saying what to check", async (t) => {
  const h = await history(t);
  for (const age of [0, 120_000, 3_600_000]) {
    plant(h.lock, {}, age);
    const busy = attempt(h.historyFile);
    assert.notEqual(busy, null, `held at ${age} ms`);
    assert.equal(busy.detail.unjudgeable, "NO_PID_NAMESPACE");
    assert.match(busy.message, /by IronTrellis 1\.0\.0-rc\.2\.3 or earlier, which did not record its PID namespace/);
    assert.ok(existsSync(h.lock));
  }
});

test(`a writer lock recorded in this namespace (${LOCK_PID_NAMESPACE}), dead PID on this host: reclaimed at once where the namespace is known`, async (t) => {
  const h = await history(t);
  plant(h.lock, { pidNamespace: LOCK_PID_NAMESPACE }, 0);
  if (lockNamespaceJudgeable(LOCK_PID_NAMESPACE)) {
    assert.equal(attempt(h.historyFile), null);
    assert.equal(existsSync(h.lock), false);
  } else {
    // This process's own namespace is unknown (unknown:<platform>): even its own lock is never judged by its PID.
    assert.equal(attempt(h.historyFile)?.detail.unjudgeable, "UNKNOWN_PID_NAMESPACE");
  }
});

test("lockNamespaceJudgeable: a PID is judged only when the lock records this same, known namespace; unknown never, even when identical", () => {
  const cases = [
    ["pid:[4026531836]", "pid:[4026531836]", true],
    ["none:darwin", "none:darwin", true],
    ["none:win32", "none:win32", true], // ruled: Windows has no PID namespaces to judge across (containers: distinct hostnames)
    ["pid:[4026531836]", "pid:[4026539999]", false],
    ["unknown:linux", "unknown:linux", false],
    ["unknown:win32", "unknown:win32", false],
    ["none:linux", "none:linux", false], // never written: Linux records its link, or unknown:linux
    ["none:darwin", "pid:[4026531836]", false],
    [undefined, "pid:[4026531836]", false],
    ["pid:[x]", "pid:[x]", false],
  ];
  for (const [recorded, ours, want] of cases) assert.equal(lockNamespaceJudgeable(recorded, ours), want, `${recorded} vs ${ours}`);
  // This process's own value is one of the known forms, or unknown:<platform>.
  assert.match(LOCK_PID_NAMESPACE, /^(pid:\[\d+\]|none:darwin|none:win32|unknown:[a-z0-9]+)$/);
  if (process.platform === "darwin" || process.platform === "win32") assert.equal(LOCK_PID_NAMESPACE, `none:${process.platform}`);
});

test("a writer lock recording an unknown namespace is never reclaimed (fresh, 2 min, 1 h): STORE_BUSY UNKNOWN_PID_NAMESPACE", async (t) => {
  const h = await history(t);
  for (const recorded of ["unknown:linux", "unknown:win32"]) {
    for (const age of [0, 120_000, 3_600_000]) {
      plant(h.lock, { pidNamespace: recorded }, age);
      const busy = attempt(h.historyFile);
      assert.notEqual(busy, null, `${recorded} at ${age} ms`);
      assert.equal(busy.detail.unjudgeable, "UNKNOWN_PID_NAMESPACE");
      assert.match(busy.message, /where the PID namespace is not known/);
    }
  }
});

test("STORE-4: a lock left before a restart whose pid is in use again is kept, and the refusal says how to end it", async (t) => {
  const h = await history(t);
  plant(h.lock, { pid: process.ppid, pidNamespace: LOCK_PID_NAMESPACE }, 40 * 24 * 3_600_000);
  if (!lockNamespaceJudgeable(LOCK_PID_NAMESPACE)) { t.skip("the PID namespace is not known here"); return; }
  const busy = attempt(h.historyFile);
  assert.notEqual(busy, null, "never taken: the pid is alive");
  assert.match(busy.message, /run the command again once that writer has finished/);
  assert.match(busy.message, /its pid in use by another program .*when no IronTrellis process on that host is writing this history, remove .*writer-lock by hand/);
  assert.ok(existsSync(h.lock), "the lock is left in place");
});

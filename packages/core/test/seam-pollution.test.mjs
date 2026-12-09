// TEST-SEAMS-01 (Astra-Sec 20261109T131736Z, finding 1): every test-seam call site in core reads the seam's OWN property only.
// The live seams here are ordinary objects (Object.prototype), so a call site that read through the prototype chain would pick
// up a polluted Object.prototype. A child process (the test condition is inherited through NODE_OPTIONS) poisons
// Object.prototype with every core seam property, then appends, reopens, asks for the agent socket and talks to an absent
// agent: nothing poisoned is read or called. The same actions then run with each seam set as an own property, so every call
// site is shown to be reached (the first half cannot pass vacuously).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";

const CORE = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const CHILD = `
// MR-418: imported by file URL (a bare Windows path is not a URL).
const CORE_URL = ${JSON.stringify(pathToFileURL(CORE).href)};
const seams = await import(CORE_URL + "/test/support/seams-live.mjs");
const core = await import(CORE_URL + "/src/index.ts");
const { mkdtempSync, realpathSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
const live = new Set([seams.POST_APPEND, seams.STORE_CUT, seams.STORE_COUNTERS, seams.AGENT_CONNECTOR]);
const NAMES = ["attestation", "witness", "hook", "count", "connector", "platform"];
const out = { poisoned: {}, own: {} }, read = [], called = [];
const run = async (into) => {
  const dir = mkdtempSync(join(realpathSync(tmpdir()), "seam-pollution-"));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "o", controller: "c", now: () => 1 });
  try { await owner.createAgent({ id: "a" }); into.append = "APPENDED"; } catch (e) { into.append = e.code ?? e.message; }
  owner.close();
  core.openHistoryStore(historyFile, { inspect: true }).close?.();
  into.socket = core.agentSocketPath({}, {}) ?? "none";
  try { await core.listAgentIdentities({ socket: join(dir, "no-agent.sock"), timeoutMs: 2000 }); into.agent = "LISTED"; } catch (e) { into.agent = e.code ?? e.message; }
};

// 1. Poisoned Object.prototype; the counters' own hook is taken away so their call site would have to look up the chain.
const ownCount = seams.STORE_COUNTERS.count;
delete seams.STORE_COUNTERS.count;
for (const name of NAMES) {
  Object.defineProperty(Object.prototype, name, { configurable: true, set(v) { Object.defineProperty(this, name, { value: v, writable: true, enumerable: true, configurable: true }); }, get() {
    if (!live.has(this)) return undefined;
    read.push(name);
    return name === "platform" ? "win32" : (...args) => { called.push(name); if (name === "connector") throw new Error("poisoned connector"); };
  } });
}
await run(out.poisoned);
for (const name of NAMES) delete Object.prototype[name];
out.poisonedRead = [...new Set(read)]; out.poisonedCalled = [...new Set(called)];
read.length = 0; called.length = 0;

// 2. The same actions with each seam as an own property: every call site is reached.
seams.STORE_COUNTERS.count = (name) => { called.push("count"); ownCount(name); };
seams.POST_APPEND.attestation = () => { called.push("attestation"); };
seams.POST_APPEND.witness = () => { called.push("witness"); };
seams.STORE_CUT.hook = () => { called.push("hook"); };
seams.setAgentConnectorForTests(() => { called.push("connector"); throw new Error("own connector"); }, { platform: "win32" });
await run(out.own);
out.ownCalled = [...new Set(called)].sort();
console.log(JSON.stringify(out));
`;

test("TS-POLLUTE-CORE: a polluted Object.prototype supplies no core seam (post-append, store cut, store counters, agent connector and platform); own seams are reached", { skip: process.platform === "win32" ? "the platform seam is shown on POSIX" : false }, () => {
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "seam-pollution-test-")));
  try {
    const file = join(dir, "child.mjs");
    writeFileSync(file, CHILD);
    const r = spawnSyncBounded(process.execPath, ["--conditions=irontrellis-test", "--experimental-strip-types", "--no-warnings", file], { env: { ...process.env, SSH_AUTH_SOCK: "", TMPDIR: dir }, encoding: "utf8", timeout: 120_000 });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout.trim().split("\n").at(-1));
    // Behavior: nothing poisoned was even read, the append committed, no Windows pipe was chosen, the real connector ran.
    assert.deepEqual(out.poisonedRead, [], `poisoned seam properties read: ${out.poisonedRead}`);
    assert.deepEqual(out.poisonedCalled, []);
    assert.equal(out.poisoned.append, "APPENDED");
    assert.equal(out.poisoned.socket, "none");
    assert.notEqual(out.poisoned.agent, "LISTED");
    assert.doesNotMatch(String(out.poisoned.agent), /poisoned/);
    // Control: every call site is reached when the seam is an own property.
    assert.deepEqual(out.ownCalled, ["attestation", "connector", "count", "hook", "witness"]);
    assert.equal(out.own.socket, "\\\\.\\pipe\\openssh-ssh-agent");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

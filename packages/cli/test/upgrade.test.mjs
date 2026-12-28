// `irontrellis upgrade --to 2.2` (UPGRADE-BUILD-PLAN-01): the dry run writes nothing; off a terminal --yes is
// required; the upgrade is one owner-signed event; running it again does nothing; status names the upgrade. Build first.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { appendFileSync, cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
const platform = await import(pathToFileURL(resolve(here, "../../core/dist/platform.js")).href);
const run = (args) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } }, 60_000);
  let value; try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, value };
};
const events = (history) => core.openHistoryStore(history, { inspect: true, witness: false }).state().events;

const terminalCLI = 'Object.defineProperty(process.stdin,"isTTY",{value:true}); await import(process.argv[1])';
function runTerminal(args, options) {
  let script = terminalCLI;
  if (process.platform === "win32") {
    const { ownerOnlyModeEnforced, windowsFileRules } = platform;
    assert.equal(ownerOnlyModeEnforced(), false);
    assert.equal(windowsFileRules(), true);
    // Keep argv[1] as the executable path. Only the ESM specifier needs a URL.
    script = 'import { pathToFileURL } from "node:url"; Object.defineProperty(process.stdin,"isTTY",{value:true}); await import(pathToFileURL(process.argv[1]).href)';
  }
  return spawnSyncBounded(process.execPath, ["--input-type=module", "-e", script, BIN, ...args], options, 60_000);
}

test("upgrade --to 2.2: dry run, --yes required off a terminal, the upgrade, nothing to do again, the status line, verify", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-upgrade-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, versionSet: "2.0" });
  await owner.createAgent({ id: "bea" });
  owner.close();
  const before = events(history).length;

  const dry = run(["upgrade", "--to", "2.2", "--dry-run", "--history", history, "--json"]);
  assert.equal(dry.code, 0, dry.stderr);
  assert.deepEqual([dry.value.dryRun, dry.value.plan.current, dry.value.plan.alreadyAt, dry.value.plan.requiredSignatures], [true, "2.0", false, 1]);
  assert.match(dry.value.plan.readerImpact, /releases 1\.0\.0-rc\.2\.3 and earlier can no longer open this history/);
  const dryHuman = run(["upgrade", "--to", "2.2", "--dry-run", "--history", history]);
  assert.match(dryHuman.stdout, /^DRY RUN {2}nothing was written/m);
  assert.match(dryHuman.stdout, /older releases {4}IronTrellis releases 1\.0\.0-rc\.2\.3 and earlier can no longer open this history/);
  assert.equal(events(history).length, before, "the dry run wrote nothing");

  const unconfirmed = run(["upgrade", "--to", "2.2", "--history", history, "--json"]);
  assert.equal(unconfirmed.code, 1);
  assert.equal(unconfirmed.value.error.code, "UPGRADE_CONFIRMATION_REQUIRED");
  assert.equal(events(history).length, before, "nothing written without --yes");

  const bad = run(["upgrade", "--to", "2.5", "--history", history, "--yes", "--json"]);
  assert.equal(bad.code, 1, bad.stderr);
  assert.equal(bad.value.error.code, "USAGE");

  const done = run(["upgrade", "--to", "2.2", "--yes", "--reason", "refusal accounting (version set 2.2)", "--history", history, "--json"]);
  assert.equal(done.code, 0, done.stderr);
  assert.deepEqual([done.value.upgraded, done.value.from, done.value.to], [true, "2.0", "2.2"]);
  const all = events(history), last = all.at(-1);
  assert.deepEqual([all.length, last.type, last.data.from, last.data.to, last.data.reason], [before + 1, "HISTORY_VERSION_UPGRADED", "2.0", "2.2", "refusal accounting (version set 2.2)"]);

  const again = run(["upgrade", "--to", "2.2", "--yes", "--history", history, "--json"]);
  assert.equal(again.code, 0, again.stderr);
  assert.deepEqual([again.value.upgraded, again.value.reason], [false, "ALREADY_AT_VERSION"]);
  assert.equal(events(history).length, before + 1, "running it again writes nothing");

  const status = run(["status", "--history", history, "--json"]);
  assert.deepEqual(status.value.versionSet, { genesis: "2.0", current: "2.2", upgradedAt: before });
  assert.match(run(["status", "--history", history]).stdout, new RegExp(`version set 2\\.0 \\(upgraded to 2\\.2 at position ${before}\\)`));
  const verify = run(["verify", "--history", history, "--no-remote", "--reason", "test: offline verify after an upgrade", "--json"]);
  assert.equal(verify.code, 0, verify.stdout + verify.stderr);

  // Version set 2.3: a second upgrade, 2.2 → 2.3, keeps the first as `prior`; a third does nothing.
  const dry3 = run(["upgrade", "--to", "2.3", "--dry-run", "--history", history, "--json"]);
  assert.deepEqual([dry3.code, dry3.value.plan.current, dry3.value.plan.to, dry3.value.plan.alreadyAt], [0, "2.2", "2.3", false]);
  assert.match(dry3.value.plan.changes, /OVERRIDE_DISPOSITION_RECORDED/);
  const done3 = run(["upgrade", "--to", "2.3", "--yes", "--history", history, "--json"]);
  assert.equal(done3.code, 0, done3.stderr);
  assert.deepEqual([done3.value.upgraded, done3.value.from, done3.value.to], [true, "2.2", "2.3"]);
  const last3 = events(history).at(-1);
  assert.deepEqual([last3.data.from, last3.data.to, last3.data.reason], ["2.2", "2.3", "version set 2.3 override dispositions"]);
  const again3 = run(["upgrade", "--to", "2.3", "--yes", "--history", history, "--json"]);
  assert.deepEqual([again3.code, again3.value.upgraded, again3.value.reason], [0, false, "ALREADY_AT_VERSION"]);
  assert.equal(run(["verify", "--history", history, "--no-remote", "--reason", "test: offline verify after an upgrade", "--json"]).code, 0);
  const done4 = run(["upgrade", "--to", "2.4", "--yes", "--history", history, "--json"]);
  assert.equal(done4.code, 0, done4.stderr);
  assert.equal(events(history).at(-1).data.reason, "version set 2.4 storage recovery generations and retention policy records");

});

test("upgrade help lists all supported targets and their default reasons", () => {
  const help = run(["upgrade", "--help"]);
  assert.equal(help.code, 0, help.stderr);
  assert.match(help.stdout, /upgrade --to 2\.2\|2\.3\|2\.4/);
  for (const feature of ["2.2 refusal accounting", "2.3 override dispositions", "2.4 storage recovery generations and retention policy"])
    assert.ok(help.stdout.includes(feature), help.stdout);
});

/**
 * The Coordinator's torn-line ruling (on Astra's UPGRADE-REVIEW-01): the upgrade is one append with the guarantees of every
 * append. A torn upgrade line fails closed (INVALID_HISTORY), the command names the documented torn-line procedure, the
 * last-newline cut restores the 2.0 history (same head), and the upgrade then succeeds, equal to a clean upgrade apart
 * from the event id, time and signature.
 */
test("a torn upgrade line: INVALID_HISTORY naming the torn-line procedure; the last-newline cut restores the history; the upgrade then succeeds like a clean one", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-upgrade-torn-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "h", "history.jsonl");
  const { mkdirSync } = await import("node:fs");
  mkdirSync(join(dir, "h"));
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, versionSet: "2.0" });
  await owner.createAgent({ id: "bea" });
  owner.close();
  // The state before, and a clean twin of the whole directory (history, pin, key, caches).
  cpSync(join(dir, "h"), join(dir, "before"), { recursive: true });
  cpSync(join(dir, "h"), join(dir, "clean"), { recursive: true });
  const preHead = core.openHistoryStore(history, { inspect: true, witness: false }).state().head;
  // A real upgrade, then the directory put back as it was before and only the first 32 bytes of its line appended: the
  // exact state of an append that failed after 32 bytes (the pin and the caches never saw it).
  assert.equal(run(["upgrade", "--to", "2.2", "--yes", "--history", history]).code, 0);
  const upgradeLine = readFileSync(history, "utf8").split("\n").filter(Boolean).at(-1);
  rmSync(join(dir, "h"), { recursive: true });
  cpSync(join(dir, "before"), join(dir, "h"), { recursive: true });
  appendFileSync(history, upgradeLine.slice(0, 32));

  const torn = run(["upgrade", "--to", "2.2", "--yes", "--history", history, "--json"]);
  assert.equal(torn.code, 1);
  assert.equal(torn.value.error.code, "INVALID_HISTORY");
  assert.match(JSON.stringify(torn.value.error), /Torn lines and proof-size answers/);
  assert.match(JSON.stringify(torn.value.error), /incomplete record/);

  // The documented last-newline operation (docs/reference/operator-monitoring-incidents.md), then verify.
  const bytes = readFileSync(history);
  writeFileSync(history, bytes.subarray(0, bytes.lastIndexOf(0x0a) + 1));
  assert.deepEqual(core.openHistoryStore(history, { inspect: true, witness: false }).state().head, preHead, "the 2.0 history is back, same head");
  const verified = run(["verify", "--history", history, "--no-remote", "--reason", "test: offline verify after the torn-line cut", "--json"]);
  assert.equal(verified.code, 0, verified.stdout);

  const done = run(["upgrade", "--to", "2.2", "--yes", "--history", history, "--json"]);
  assert.equal(done.code, 0, done.stdout + done.stderr);
  const cleanHistory = join(dir, "clean", "history.jsonl");
  assert.equal(run(["upgrade", "--to", "2.2", "--yes", "--history", cleanHistory]).code, 0);
  const ours = events(history), clean = events(cleanHistory);
  assert.equal(ours.length, clean.length);
  assert.deepEqual(ours.slice(0, -1), clean.slice(0, -1), "the same prefix");
  const strip = (e) => { const { controlAuthorization: _c, ...data } = e.data; return { type: e.type, data }; };
  assert.deepEqual(strip(ours.at(-1)), strip(clean.at(-1)), "the same upgrade apart from its id, time and signature");
});

const recoveryWarning = "Key recovery is impossible on this history until it is upgraded (irontrellis upgrade --to 2.4). Upgrade while you still hold your owner keys.";
async function historyWithVersion(t, versionSet, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upgrade-offer-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const options = { historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "operator",
    now: Date.now, witness: false, nextKey: false, versionSet, ...extra };
  const owner = await core.createLocalOwner(options);
  t.after(() => owner.close());
  return { history, dir, owner, options };
}

for (const version of ["2.0", "2.1", "2.2", "2.3", "2.4"]) {
  for (const cmd of [["status"], ["doctor"], ["verify"], ["verify", "--report-lines"]]) {
    test(`recovery advisory in ${cmd.join(" ")} on ${version}`, async t => {
      const { history } = await historyWithVersion(t, version);
      const before = readFileSync(history);
      for (const format of [[], ["--json"]]) {
        const r = run([...cmd, "--history", history, ...format]);
        const text = format.length ? JSON.stringify(r.value) : r.stdout;
        assert.equal(text.includes(recoveryWarning), ["2.0", "2.1", "2.2"].includes(version), text);
        if (cmd[0] !== "doctor") assert.equal(r.code, 0);
        else if (format.length && version < "2.3") assert.ok(r.value.findings.some(f => f.level === "WARN" && f.message === recoveryWarning));
      }
      assert.deepEqual(readFileSync(history), before);
    });
  }
}

for (const answer of [null, "no", "", "yes"]) {
  test(`owner write on old history, upgrade reply ${JSON.stringify(answer)}`, async t => {
    const { history } = await historyWithVersion(t, "2.2");
    const args = ["agent", "create", "bea", "--history", history];
    const r = answer === null ? run(args) : runTerminal(args,
      { input: answer ? answer + "\n" : "", encoding: "utf8", timeout: 15000 });
    assert.equal(r.code ?? r.status, 0, r.stdout + r.stderr);
    assert.ok(r.stderr.includes(recoveryWarning), r.stderr);
    if (answer !== null) {
      assert.match(r.stderr, /one-way[\s\S]+Upgrade this history to 2\.4/);
      assert.match(r.stderr, /older releases/);
    }
    const log = events(history);
    assert.equal(log.at(-1).type, "AGENT_CREATED");
    assert.equal(log.filter(x => x.type === "HISTORY_VERSION_UPGRADED").length, answer === "yes" ? 1 : 0);
    assert.equal(run(["status","--history",history,"--json"]).value.versionSet.current, answer === "yes" ? "2.4" : "2.2");
  });
}

for (const action of ["owner commit-next-key", "owner rotate-key", "genesis policy", "prepare policy"]) {
  test(`refuse old-history recovery setup: ${action}`, async t => {
    const { history, dir, owner, options } = await historyWithVersion(t, "2.2");
    const before = readFileSync(history), policy = {threshold:1, recovery:"COMMITTED_NEXT_KEYS"};
    if (action === "genesis policy") {
      const target = join(dir, "new.jsonl");
      await assert.rejects(core.createLocalOwner({...options, historyFile:target, ownerPolicy:policy}), { code: "INVALID_INPUT", detail: { reason: "RECOVERY_NEEDS_VERSION_2_3" } });
      assert.equal(existsSync(target), false);
    } else if (action === "prepare policy") {
      await assert.rejects(owner.prepareOwnerPolicyRotation({ownerPolicy:policy}), { code: "INVALID_INPUT", detail: { reason: "RECOVERY_NEEDS_VERSION_2_3" } });
    } else {
      const file = join(dir, "policy.json");
      writeFileSync(file, JSON.stringify(policy));
      const args = action === "owner rotate-key" ? ["--owner-policy", file] : [];
      const r = run([...action.split(" "), ...args, "--history", history, "--json"]);
      assert.equal(r.code, 1, r.stdout);
      assert.equal(r.value.error.code, "INVALID_INPUT");
      assert.equal(r.value.error.context.reason, "RECOVERY_NEEDS_VERSION_2_3");
      assert.equal(existsSync(history + ".owner-next-key.json"), false);
    }
    assert.deepEqual(readFileSync(history), before);
  });
}

test("keyed opens outside the ordinary writer also warn, and a read or preview never offers to sign", async t => {
  const { history } = await historyWithVersion(t, "2.2");
  for (const args of [["repin"], ["verify", "--accept-rollback", "--reason", "scheduled pin check"], ["signer", "test", "--key", "current"], ["checkpoint", "cosign"]]) {
    const r = run([...args, "--history", history, "--json"]);
    assert.ok(r.stderr.includes(recoveryWarning), r.stdout + r.stderr);
    assert.equal(run(["status", "--history", history, "--json"]).value.versionSet.current, "2.2");
  }
  const before = readFileSync(history);
  for (const args of [["status"], ["verify"], ["doctor"], ["upgrade", "--to", "2.4", "--dry-run"]]) {
    const r = runTerminal([...args, "--history", history],
      { input:"yes\n", encoding:"utf8", timeout:15000 });
    if (process.platform === "win32") {
      assert.ifError(r.error);
      assert.ok(r.status === 0 || (args[0] === "doctor" && r.status === 1), r.stdout + r.stderr);
      assert.ok(r.stdout.trim(), r.stderr);
    }
    assert.doesNotMatch(r.stderr, /Upgrade this history to 2\.4 first/);
    assert.deepEqual(readFileSync(history), before);
  }
});

test("signer test on a terminal warns about an old history, offers no upgrade and writes nothing", async t => {
  const { history, dir } = await historyWithVersion(t, "2.2", { nextKey: true });
  const files = () => Object.fromEntries(readdirSync(dir).sort().map(name => [name, readFileSync(join(dir, name), "utf8")]));
  const before = files();
  for (const key of ["current", "next"]) {
    const r = runTerminal(["signer", "test", "--key", key, "--history", history], { input: "yes\n", encoding: "utf8", timeout: 15000 });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(r.stderr.includes(recoveryWarning), r.stderr);
    assert.match(r.stdout, /Nothing was written\./);
    assert.doesNotMatch(r.stderr, /Upgrade this history to 2\.4 first/);
    assert.deepEqual(files(), before);
  }
});

test("checkpoint cosign on a terminal warns about an old history, offers no upgrade, and its pin is valid without one", async t => {
  const { history, owner } = await historyWithVersion(t, "2.2");
  await owner.createAgent({ id: "bea" }); await owner.checkpoint(); await owner.flush(); owner.close();
  const resume = core.openHistoryStore(history, { trust: "CHECKPOINT_RESUME", witness: false }); resume.state(); resume.close(); // writes the snapshot
  const before = [readFileSync(history), readFileSync(history + ".head")];
  const cosign = ["checkpoint", "cosign", "--history", history, "--json"];
  const r = runTerminal(cosign, { input: "yes\n", encoding: "utf8", timeout: 15000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(r.stderr.includes(recoveryWarning), r.stderr);
  assert.doesNotMatch(r.stderr, /Upgrade this history to 2\.4 first/);
  assert.deepEqual([readFileSync(history), readFileSync(history + ".head")], before, "neither the history nor .head is written");
  // The pin is the one a run without a terminal signs, and it qualifies (its signature and roots verify) as a resume root.
  const { keyId, position } = JSON.parse(r.stdout).cosigned, pins = readFileSync(history + ".reader-pins");
  rmSync(history + ".reader-pins");
  assert.equal(run(cosign).code, 0);
  assert.deepEqual(readFileSync(history + ".reader-pins"), pins);
  const reader = run(["checkpoint", "coverage", "--history", history, "--json"]).value.coverage.readers.find(k => k.keyId === keyId);
  assert.deepEqual([reader.result, reader.qualifiedPositions], ["CHECKPOINT_RESUME", [position]]);
  for (const args of [["checkpoint", "verify"], ["verify"]]) assert.equal(run([...args, "--history", history, "--json"]).code, 0);
});

test("explicit consent upgrades before creating a usable next-key commitment", async t => {
  const { history } = await historyWithVersion(t, "2.1");
  const r = runTerminal(["owner", "commit-next-key", "--history", history], { input:"yes\n", encoding:"utf8", timeout:15000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(r.stderr.split("Upgrade this history to 2.4 first").length - 1, 1);
  assert.deepEqual(events(history).slice(-2).map(e => e.type), ["HISTORY_VERSION_UPGRADED", "OWNER_KEYS_ROTATED"]);
  assert.equal(run(["verify", "--history", history, "--json"]).value.ok, true);
});

for (const control of ["--no-upgrade-offer", "IRONTRELLIS_NO_UPGRADE_OFFER"]) {
  test(`a terminal owner write with ${control} keeps the warning and skips the upgrade prompt`, async t => {
    const { history } = await historyWithVersion(t, "2.2");
    const before = events(history).length;
    const env = { ...process.env, IRONTRELLIS_NO_UPGRADE_OFFER: control.startsWith("--") ? "0" : "1" };
    const args = ["agent", "create", "terminal-script", "--history", history, "--json"];
    if (control.startsWith("--")) args.push(control);
    const r = runTerminal(args,
      { env, input: "yes\n", encoding: "utf8", timeout: 15000 });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.ok(r.stderr.includes(recoveryWarning));
    assert.doesNotMatch(r.stderr, /Upgrade this history to 2\.4 first/);
    assert.deepEqual(events(history).slice(before).map(e => e.type), ["AGENT_CREATED"]);
  });
}

test("a declined upgrade quorum explains how to co-sign and names the original owner write", async t => {
  const key = core.generateKeyPair("ed25519", "owner:2");
  const { owner, history } = await historyWithVersion(t, "2.2", { coOwnerKeys: [{ keyId: key.keyId, scheme: key.scheme, credential: key.credential }] });
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const before = readFileSync(history);
  const pinBefore = readFileSync(history + ".head");
  const r = runTerminal(["agent", "create", "from-script", "--history", history, "--json"], { input: "yes\n", encoding: "utf8", timeout: 15000 });
  assert.equal(r.status, 1, r.stderr + r.stdout);
  assert.match(r.stderr, /Upgrade this history to 2\.4 first\?/);
  assert.deepEqual(readFileSync(history), before);
  assert.deepEqual(readFileSync(history + ".head"), pinBefore);
  const error = JSON.parse(r.stdout).error;
  assert.equal(error.code, "CONTROL_AUTHORIZATION_INVALID");
  assert.equal(error.context.reason, "UPGRADE_COSIGNERS_REQUIRED");
  assert.equal(error.context.required, 2);
  assert.equal(error.context.requestedCommand, "agent create");
  assert.match(error.message, /upgrade needs 2 owner signatures/i);
  assert.match(error.message, /Supply --cosign-dir <directory> when running agent create again/i);
  assert.match(error.message, /nothing was written/i);
});

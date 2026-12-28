// MR-539 addendum 04. Compare the label with the ordinary check in a fresh,
// private fixture. Tool inputs are data only. No host, worker or shell runs.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, linkSync, mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { loadConfig } from "../dist/config.js";
import { GuardWait } from "../dist/guard-wait.js";
import { handBackLine } from "../dist/guard-handback-wire.js";
import { accountLocation } from "../dist/guard-account-reader.js";
import { coldGuardFor } from "../dist/guard-screen.js";
import { routeSessionFile } from "../dist/paths.js";
import { ROUTE_SESSION_VERSION } from "../dist/route.js";
import { protection } from "../dist/protect.js";
import { tracked } from "./support/tmp.mjs";
import { checkColdSequence } from "./support/step1b-counts.mjs";
import { guardRequest } from "./support/step1b-outcomes.mjs";
import * as seams from "#test-seams";

const unix = { skip: process.platform === "win32" ? "the resident guard is Unix-only" : false };

// MR-574 (Coordinator, 19 Dec 2026), fixture only. On Linux and macOS both sides of every comparison in this file ask the
// account reader for the account guard directory (src/guard-account-reader.ts accountLocation, from src/protect.ts
// observedTargets): the ordinary check (protection) and the screen (coldGuardFor, through visibleProtection). In a process run
// with the test condition the reader takes the home from the live seam alone (test/support/seams-live.mjs ACCOUNT_START.home),
// which throws while no checkout account home is bound in the process. This file bound none, so the ordinary check answered
// UNCHECKABLE_INPUT ("the account guard directory cannot be determined") and the screen counted a precaution on calls that
// were meant to reach the rule each row names: 14 of the 19 rows failed, and the other 5 met their expected labels for that
// other reason on at least one side (the screen's precaution; in one row the ordinary UNCHECKABLE_INPUT as well).
// On macOS the fixture now binds one private checkout account home in this process, once, the way test/daemon.test.mjs
// boundCheckoutAccount and test/mr545-account-path.test.mjs do: a folder under the test's own temporary directory, never the
// real home. Nothing is published in it: the rows need the location only. No assertion is changed.
// LINUX: the binding is macOS only (packages/core/test/support/seams-live.mjs testRoot; MR-570 (ii) rules a Linux binding
// out), so the rows that need the account are macOS-only at this checkpoint. On Linux each is skipped with the named reason
// below: reported as skipped, never as passed. The skip states its premise and checks it first, the way daemon.test.mjs
// servedHalf does (linuxPremise): if Linux ever answers those calls with anything but the account refusal, the row fails and
// says the skip is stale. Every row of this file is such a row: each drives the screen past its names-only checks, and
// visibleProtection reaches observedTargets on every such call.
const LINUX = process.platform === "linux";
const MR574_LINUX_SKIP = "MR-574: macOS-only at this checkpoint; skipped, not passed. On Linux no checkout account home can be bound in a test process, so neither the ordinary check nor the screen can reach the rule this row compares. Linux does not cover this row.";
let checkoutAccount;
const boundCheckoutAccount = () => {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  if (checkoutAccount === undefined) {
    const directory = tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-h9-account-")));
    checkoutAccount = seams.createAccountHomeForTests(directory);
  }
  assert.equal(accountLocation().home, checkoutAccount.home, "the fixture's checkout account home is the one the account reader gives");
  return checkoutAccount;
};
/** The premise of the MR-574 skip, checked on Linux before a row is skipped: an ordinary allowed call is refused for the unbound account on both sides. */
function linuxPremise() {
  const stale = " If Linux can answer this now, the skip is stale: run the row";
  assert.throws(accountLocation, { message: "No checkout account home is bound in this process." }, "MR-574's premise on Linux: no checkout account home is bound in this process." + stale);
  const { project, env, guard } = fixture();
  const tool_name = "Read", tool_input = { file_path: "notes" };
  const actual = protection(loadConfig(env, project), tool_name, tool_input, project, { ...env, CLAUDE_PROJECT_DIR: project });
  assert.equal(actual?.code, "UNCHECKABLE_INPUT", "MR-574's premise on Linux: the ordinary check refuses an ordinary read (UNCHECKABLE_INPUT); it answered " + JSON.stringify(actual) + "." + stale);
  assert.match(actual.reason, /the account guard directory cannot be determined/, "MR-574's premise on Linux: the reason is the unbound account." + stale);
  const req = guardRequest("local", { cwd: project, env, stdin: { session_id: "fixture", cwd: project, tool_name, tool_input } });
  assert.deepEqual(guard.decline(req), { v: 2, kind: "decline", id: req.id, reason: "PROTECTIVE" }, "MR-574's premise on Linux: the screen declines the same read as protective." + stale);
  assert.match(guard.summary(), /PRECAUTION=1$/, "MR-574's premise on Linux: and counts it as a precaution (the account lookup did not complete)." + stale);
}
/** A row that needs the account: unchanged on macOS; on Linux the premise is checked, then the row is skipped by name. */
const accountRow = (title, options, fn) => test(title, options, (t) => {
  if (!LINUX) return fn(t);
  linuxPremise();
  t.skip(MR574_LINUX_SKIP);
});
function fixture() {
  boundCheckoutAccount(); // MR-574: macOS, the account location both sides need (see above)
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-h9-"))));
  const project = join(root, "app"), home = join(root, "user"), state = join(root, "state");
  for (const dir of [project, home, state]) mkdirSync(dir, { mode: 0o700 });
  const env = { HOME: home, IRONTRELLIS_HOME: state, PATH: "" };
  const config = { history: "ledger", owner: "owner:1", agentId: "claude-code",
    policy: { sideEffecting: [{ tool: "Run", action: "run-shell", resource: "local" }], readOnly: ["Read"] } };
  writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify(config), { flag: "wx", mode: 0o600 });
  const history = join(project, "ledger");
  const guard = coldGuardFor("local", env);
  function check(tool_name, tool_input, code, reason, cwd = project, extra = {}) {
    const sent = { ...env, ...extra };
    const catalog = loadConfig(sent, cwd);
    assert.equal(catalog.project, project);
    const label = tool_name + " " + JSON.stringify(tool_input);
    const actual = protection(catalog, tool_name, tool_input, cwd, { ...sent, CLAUDE_PROJECT_DIR: cwd });
    assert.equal(actual?.code, code, "ordinary hook " + label);
    const stdin = { session_id: "fixture", cwd, tool_name, tool_input };
    const req = guardRequest("local", { cwd, env: sent, stdin });
    const answer = guard.decline(req);
    assert.deepEqual(answer, { v: 2, kind: "decline", id: req.id, reason }, "screen " + label);
    const wait = new GuardWait(req.id);
    assert.equal(wait.beginRequest(1), true);
    assert.equal(wait.receive(handBackLine(answer), 2), "ready");
    assert.deepEqual(wait.finishAction(3), { kind: "run-full-hook" }, "handoff " + label);
    assert.equal(wait.finishAction(4), undefined);
    return actual;
  }
  return { root, project, state, history, env, guard, check };
}

accountRow("H9: the project, cwd, history, state and policy use their physical spellings", unix, () => {
  const { root, project, state, history, guard, check } = fixture();
  const alias = join(root, "alias"), policy = join(root, "policy");
  symlinkSync(project, alias);
  symlinkSync(history, join(project, "record"));
  symlinkSync(state, join(project, "store"));
  symlinkSync(policy, join(project, "link"));
  check("Write", { file_path: join(alias, "ledger") }, "PROTECTED_PATH", "PROTECTIVE");
  check("Write", { file_path: "ledger" }, "PROTECTED_PATH", "PROTECTIVE", alias);
  check("Bash", { command: "cat ledger" }, "PROTECTED_PATH", "PROTECTIVE", alias);
  check("Write", { file_path: "record" }, "PROTECTED_PATH", "PROTECTIVE");
  check("Write", { file_path: "store/note" }, "PROTECTED_PATH", "PROTECTIVE");
  const extra = { IRONTRELLIS_WITNESS_POLICY: policy };
  check("Write", { file_path: "link" }, "PROTECTED_PATH", "PROTECTIVE", project, extra);
  check("Read", { file_path: "book" }, undefined, "WITNESS_POLICY", project, extra);
  check("Write", { file_path: "book", content: history }, undefined, "NO_VERIFIED_HANDLE", alias);
  assert.doesNotMatch(guard.summary(), /PRECAUTION/);
});

accountRow("H9: rule 3 names, commands, directories and ordinary neighbors", unix, () => {
  const { project, guard, check } = fixture();
  for (const file_path of [".claude/settings.json", ".mcp.json", ".claude.json", ".codex/config.toml", ".cursor/hooks.json"])
    check("Write", { file_path }, "PROTECTED_PATH", "PROTECTIVE");
  for (const command of ["git clean -fdx", "git stash -u", "npm install -g foo", "brew upgrade node",
    "rm -rf .", "tar -xf a.tar -C .", "unzip a.zip -d .", "patch -d .", "git checkout main",
    "cp a .", "echo text > .mcp.json", "cd .claude && echo x > note"])
    check("Bash", { command }, "PROTECTED_PATH", "PROTECTIVE");
  check("Run", { command: "git clean -fdx" }, "PROTECTED_PATH", "PROTECTIVE");
  check("Delete", { path: project }, "PROTECTED_PATH", "PROTECTIVE");
  check("move", { path: project }, "PROTECTED_PATH", "PROTECTIVE");
  for (const command of ["git status", "npm view foo", "cat .mcp.json", "ls"])
    check("Bash", { command }, undefined, "NO_VERIFIED_HANDLE");
  check("Read", { file_path: ".claude/settings.json" }, undefined, "NO_VERIFIED_HANDLE");
  check("Write", { file_path: "book" }, undefined, "NO_VERIFIED_HANDLE");
  assert.doesNotMatch(guard.summary(), /PRECAUTION/);
  check("Write", { file_path: "bad\0name" }, "UNCHECKABLE_INPUT", "PROTECTIVE");
});

accountRow("H9: the ordinary hook knows the signer, the screen only counts a precaution", unix, () => {
  for (const suffix of [".owner-key.json", ".owner-next-key.json", ".owner-key.old.retired.json"]) {
    const { project, history, guard, check } = fixture();
    const version = suffix.includes("next") ? "irontrellis-owner-next-key-ref/1" : "irontrellis-owner-key-ref/1";
    const ref = { version, keyId: "owner:1", scheme: "ed25519", publicKey: "0x" + "22".repeat(32),
      signer: { kind: "command", argv: [join(project, "helper")] } };
    writeFileSync(history + suffix, JSON.stringify(ref), { mode: 0o600, flag: "wx" });
    check("Write", { file_path: "helper" }, "PROTECTED_PATH", "PROTECTIVE");
    check("Write", { file_path: "ordinary" }, undefined, "PROTECTIVE");
    check("Write", { file_path: "ledger" }, "PROTECTED_PATH", "PROTECTIVE");
    check("TodoRead", {}, undefined, "NO_VERIFIED_HANDLE");
    writeFileSync(history + ".witness.json", "{}", { flag: "wx" });
    check("TodoRead", {}, undefined, "WITNESS_POLICY");
    assert.equal(guard.summary(), "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=3 WITNESS_POLICY=1 NO_VERIFIED_HANDLE=1" +
      " | withdrawals CHANGED_DURING_DECISION=0 | protective subset PRECAUTION=2");
  }
});

accountRow("H9: custody-specific command names stay precautionary without a signer lookup", unix, () => {
  for (const [command, signer] of [
    ["ssh-add", { kind: "ssh-agent" }],
    ["vault", { kind: "vault-transit", address: "https://vault.invalid:8200", key: "fixture", keyVersion: 1 }],
  ]) {
    const { history, guard, check } = fixture();
    writeFileSync(history + ".owner-key.json", JSON.stringify({
      version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: "0x" + "22".repeat(32), signer,
    }), { mode: 0o600, flag: "wx" });
    check("Bash", { command }, "PROTECTED_COMMAND", "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=1$/);
  }
});

accountRow("H9: healthy settings and pin name programs without converting ordinary writes into precautions", unix, () => {
  const { project, state, guard, check } = fixture();
  mkdirSync(join(project, ".claude"));
  const command = [join(project, "runner"), join(project, "client"), "claude-code", "PreToolUse"].join(" ");
  writeFileSync(join(project, ".claude", "settings.json"), JSON.stringify({
    hooks: { PreToolUse: [{ hooks: [{ command }] }] },
  }), { flag: "wx" });
  writeFileSync(join(state, "plugin-runtime"), join(project, "node") + "\n" + join(project, "hook") + "\n", { flag: "wx" });
  for (const file_path of ["runner", "client", "node", "hook"]) check("Write", { file_path }, "PROTECTED_PATH", "PROTECTIVE");
  check("Write", { file_path: "notes" }, undefined, "NO_VERIFIED_HANDLE");
  check("Read", { file_path: "notes" }, undefined, "NO_VERIFIED_HANDLE");
  check("TodoRead", {}, undefined, "NO_VERIFIED_HANDLE");
  assert.doesNotMatch(guard.summary(), /PRECAUTION/);
});

// Inert, private layouts. Create all names before the first observation.
accountRow("H9: setup layout checks every file including local settings and pending records", unix, () => {
  for (const suffix of [".owner-key.pending.json", ".owner-next-key.pending.json", ".rotation.pending.json"]) {
    const { history, project, state, check, guard } = fixture();
    mkdirSync(join(project, ".claude"));
    writeFileSync(join(state, "plugin-runtime"), "/fixture/node\n/fixture/launcher\n", { flag: "wx" });
    writeFileSync(join(project, ".claude", "settings.json"), "{}", { flag: "wx" });
    writeFileSync(history + suffix, "{}", { flag: "wx", mode: 0o600 });
    symlinkSync(history + suffix, join(project, ".claude", "settings.local.json"));
    check("TodoRead", {}, undefined, "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=1$/);
  }
});

accountRow("H9: setup layout with only pending names keeps the policy label on named inputs", unix, () => {
  const { history, project, check, guard } = fixture();
  mkdirSync(join(project, ".claude"));
  writeFileSync(join(project, ".claude", "settings.json"), "{}", { flag: "wx" });
  for (const suffix of [".owner-key.pending.json", ".owner-next-key.pending.json", ".rotation.pending.json", ".witness.json"])
    writeFileSync(history + suffix, "{}", { flag: "wx", mode: 0o600 });
  check("Write", { file_path: "notes" }, undefined, "WITNESS_POLICY");
  check("Read", { file_path: "notes" }, undefined, "WITNESS_POLICY");
  assert.doesNotMatch(guard.summary(), /PRECAUTION/);
});

accountRow("H9: setup layout distinguishes single links, shared files and the session directory", unix, () => {
  for (const mode of ["absent", "ordinary", "session", "shared", "not-directory"]) {
    const { history, project, root, check, guard } = fixture();
    const folder = history + ".sessions";
    if (mode === "not-directory") writeFileSync(folder, "{}", { flag: "wx" });
    else if (mode !== "absent") mkdirSync(folder);
    mkdirSync(join(project, ".claude"));
    const source = join(mode === "session" ? folder : root, "sample.json");
    writeFileSync(source, "{}", { flag: "wx", mode: 0o600 });
    const settings = join(project, ".claude", "settings.local.json");
    if (mode === "shared" || mode === "absent") linkSync(source, settings);
    else symlinkSync(source, settings);
    const precaution = mode !== "ordinary" && mode !== "absent";
    for (const [tool, input] of [["TodoRead", {}], ["Read", { file_path: "notes" }]]) {
      check(tool, input, undefined, precaution ? "PROTECTIVE" : "NO_VERIFIED_HANDLE");
    }
    if (precaution) assert.match(guard.summary(), /PRECAUTION=2$/);
    else assert.doesNotMatch(guard.summary(), /PRECAUTION/);
  }
});

accountRow("H9: fixed setup checks recognize an absolute policy and the exact settings limit", unix, () => {
  for (const size of [4_194_304, 4_194_305]) {
    const { project, guard, check } = fixture();
    mkdirSync(join(project, ".claude"));
    const path = join(project, ".claude", "settings.json");
    writeFileSync(path, "{}".padEnd(size), { flag: "wx" });
    if (size === 4_194_304) {
      check("TodoRead", {}, undefined, "NO_VERIFIED_HANDLE");
      check("TodoRead", {}, undefined, "PROTECTIVE", project, { IRONTRELLIS_WITNESS_POLICY: path });
    } else check("TodoRead", {}, "UNCHECKABLE_INPUT", "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=1$/);
  }
});

accountRow("H9: failed settings and runtime pin checks also count for read-only and empty calls", unix, () => {
  for (const pin of [false, true]) {
    const { project, state, check, guard } = fixture();
    mkdirSync(join(project, ".claude"));
    const path = pin ? join(state, "plugin-runtime") : join(project, ".claude", "settings.json");
    writeFileSync(path, pin ? "relative\n" : "{", { flag: "wx" });
    check("Read", { file_path: "notes" }, "UNCHECKABLE_INPUT", "PROTECTIVE");
    check("Grep", { pattern: "chapter" }, "UNCHECKABLE_INPUT", "PROTECTIVE");
    check("TodoRead", {}, "UNCHECKABLE_INPUT", "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=3$/);
  }
});

const noNames = [["TodoRead", {}], ["Write", { content: "notes" }]];
accountRow("H9: the key metadata check runs even without a name to inspect", unix, () => {
  for (const suffix of [".owner-key.json", ".owner-next-key.json", ".owner-key.old.retired.json"]) {
    for (const regular of [true, false]) {
      const { history, guard, check } = fixture();
      if (regular) writeFileSync(history + suffix, " ".repeat(65_537), { mode: 0o600, flag: "wx" });
      else mkdirSync(history + suffix);
      for (const [tool, input] of noNames) check(tool, input, "UNCHECKABLE_INPUT", "PROTECTIVE");
      assert.match(guard.summary(), /PRECAUTION=2$/);
    }
  }
});

accountRow("H9: an inaccessible key or unlistable history folder is a precaution for both no-name calls",
  { skip: unix.skip || (process.getuid?.() === 0 && "privileged users can read mode 000") }, () => {
    for (const folder of [true, false]) {
      const { project, history, check, guard } = fixture();
      if (folder) chmodSync(project, 0o300); // search is allowed, listing is not
      else writeFileSync(history + ".owner-key.json", "{}", { mode: 0, flag: "wx" });
      try {
        for (const [tool, input] of noNames) check(tool, input, "UNCHECKABLE_INPUT", "PROTECTIVE");
        assert.match(guard.summary(), /PRECAUTION=2$/);
      } finally { if (folder) chmodSync(project, 0o700); }
    }
  });

const emptyNames = [...noNames, ["Bash", {}], ["Read", {}], ["X", {}], ["Write", { file_path: "" }]];
accountRow("H9: named broken-setup exception, a readable but malformed record and no path", unix, () => {
  for (const suffix of [".owner-key.json", ".owner-next-key.json", ".owner-key.old.retired.json"]) {
    const { history, guard, check } = fixture();
    writeFileSync(history + suffix, "{", { mode: 0o600, flag: "wx" });
    for (const [tool, input] of emptyNames) {
      const result = check(tool, input, "UNCHECKABLE_INPUT", "NO_VERIFIED_HANDLE");
      assert.match(result.reason, /owner key inventory is incomplete/);
    }
    assert.doesNotMatch(guard.summary(), /PRECAUTION/);
    writeFileSync(history + ".witness.json", "{}", { flag: "wx" });
    for (const [tool, input] of emptyNames) {
      const result = check(tool, input, "UNCHECKABLE_INPUT", "WITNESS_POLICY");
      assert.match(result.reason, /owner key inventory is incomplete/);
    }
    check("Write", { file_path: "notes" }, "UNCHECKABLE_INPUT", "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=1$/);
  }
});

accountRow("H9: a setup file that also names a record stays precautionary", unix, () => {
  for (const suffix of ["", ".owner-key.json", ".owner-next-key.json", ".owner-key.old.retired.json"]) {
    const { project, history, guard, check } = fixture();
    mkdirSync(join(project, ".claude"));
    writeFileSync(history + suffix, "{}", { mode: 0o600, flag: "wx" });
    symlinkSync(history + suffix, join(project, ".claude", "settings.json"));
    check("TodoRead", {}, suffix ? "UNCHECKABLE_INPUT" : undefined, "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=1$/);
  }
});

accountRow("H9: a history named through a link: the records beside the real file count too", unix, () => {
  for (const [suffix, tool] of [[".rotation.pending.json", "TodoRead"], [".sessions", "TodoRead"], [".owner-key.json", "Read"]]) {
    const { root, project, history, guard, check } = fixture(), real = join(root, "real");
    mkdirSync(real); mkdirSync(join(project, ".claude"));
    writeFileSync(join(real, "ledger"), "", { mode: 0o600, flag: "wx" });
    symlinkSync(join(real, "ledger"), history);
    const beside = join(real, "ledger" + suffix), settings = join(project, ".claude", "settings.json");
    if (suffix === ".sessions") { mkdirSync(beside); writeFileSync(join(beside, "one.json"), "{}", { mode: 0o600 }); symlinkSync(join(beside, "one.json"), settings); }
    else if (suffix === ".owner-key.json") writeFileSync(beside, JSON.stringify({
      version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: "0x" + "22".repeat(32), signer: { kind: "ssh-agent" },
    }), { mode: 0o600, flag: "wx" });
    else { writeFileSync(beside, "{}", { mode: 0o600, flag: "wx" }); symlinkSync(beside, settings); }
    check(tool, tool === "Read" ? { file_path: "notes" } : {}, undefined, "PROTECTIVE");
    assert.match(guard.summary(), /PRECAUTION=1$/, suffix);
  }
});

accountRow("H9: history pin and witness records are never used as settings or a runtime pin", unix, () => {
  for (const suffix of [".pin", ".witness.json"]) {
    for (const runtime of [true, false]) {
      const { history, project, state, guard, check } = fixture();
      mkdirSync(join(project, ".claude"));
      const file = runtime ? join(state, "plugin-runtime") : join(project, ".claude", "settings.json");
      writeFileSync(history + suffix, runtime ? "/fixture/node\n/fixture/launcher\n" : "{}", { flag: "wx" });
      symlinkSync(history + suffix, file);
      check("TodoRead", {}, undefined, "PROTECTIVE");
      assert.match(guard.summary(), /PRECAUTION=1$/);
    }
  }
});

accountRow("H9: an engine route stop and a precaution count once each alongside a visible reason", unix, () => {
  const { history, check, guard } = fixture();
  writeFileSync(history + ".owner-key.json", JSON.stringify({
    version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: "0x" + "22".repeat(32),
    signer: { kind: "ssh-agent" },
  }), { mode: 0o600, flag: "wx" });
  check("TodoRead", {}, undefined, "PROTECTIVE", undefined, { IRONTRELLIS_CHALLENGE_PROFILE: "other" });
  check("Read", { file_path: "book" }, undefined, "PROTECTIVE");
  check("Write", { file_path: "ledger" }, "PROTECTED_PATH", "PROTECTIVE");
  check("TodoRead", {}, undefined, "NO_VERIFIED_HANDLE");
  writeFileSync(history + ".witness.json", "{}", { flag: "wx" });
  check("TodoRead", {}, undefined, "WITNESS_POLICY");
  assert.equal(guard.summary(), "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=3 WITNESS_POLICY=1 NO_VERIFIED_HANDLE=1" +
    " | withdrawals CHANGED_DURING_DECISION=0 | protective subset PRECAUTION=1 | protective subset ROUTE_STOP=1");
});

accountRow("H9: a program inside a possible checkout counts as a precaution, never an exemption", unix, () => {
  for (const workspace of [true, false]) {
    const { project, state, guard, check } = fixture();
    const name = workspace ? "irontrellis-workspace" : "other-project";
    writeFileSync(join(project, "package.json"), JSON.stringify({ name }), { flag: "wx" });
    writeFileSync(join(state, "plugin-runtime"), join(project, "node_modules", "bin") + "\n" + join(project, "tool") + "\n", { flag: "wx" });
    check("Write", { file_path: "tool" }, workspace ? undefined : "PROTECTED_PATH", "PROTECTIVE");
    check("Write", { file_path: "node_modules/bin" }, "PROTECTED_PATH", "PROTECTIVE");
    check("Write", { file_path: ".mcp.json" }, "PROTECTED_PATH", "PROTECTIVE");
    check("Write", { file_path: "book" }, undefined, "NO_VERIFIED_HANDLE");
    assert.match(guard.summary(), /PRECAUTION=1$/);
  }
});

// Only tool data pass through the real selector. No owner operations or
// client execution. The full agreement run separately compares host replies.
accountRow("H10: the 21-call input shapes give 19 declines including eleven precautions", unix, () => {
  const { history, project, env, guard } = fixture();
  writeFileSync(history + ".owner-key.json", JSON.stringify({
    version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: "0x" + "22".repeat(32),
    signer: { kind: "ssh-agent" },
  }), { mode: 0o600, flag: "wx" });
  const replies = [], afterEach = [], receipts = [], precautionAt = [];
  const tool = (tool_name, tool_input, session_id = "cc-1") => ({ cwd: project, session_id, tool_name, tool_input });
  const list = tool("Bash", { command: "ls" });
  const write = tool("Write", { file_path: join(project, "a.txt"), content: "x" });
  const inputs = [list, tool("Read", { file_path: join(project, "a.txt") }), tool("Deploy", { target: "prod" }),
    tool("Write", { file_path: history, content: "" }), tool("Write", { file_path: join(project, "irontrellis-hook.json"), content: "{}" }),
    tool("Bash", { command: "irontrellis grant g --to claude-code --actions write-file" }),
    tool("Write", { file_path: [join(project, ".claude", "settings.json")], content: "{}" }), write,
    tool("Bash", { command: "ls" }, "cc-unknown"), "not json", "", "[1,2]", { session_id: "cc-1", cwd: project, tool_input: {} },
    tool("Bash", { command: "ls" }, "thr-1"), null, write, write, tool("mcp__github__create_issue", { title: "x" }), list, list, null];
  const count = () => Number(guard.summary().match(/PRECAUTION=(\d+)/)?.[1] ?? 0);
  for (const [i, stdin] of inputs.entries()) {
    const agent = i === 13 ? "codex" : i === 14 ? "gemini" : "claude-code";
    replies.push({ agent, event: i === 20 ? "SessionEnd" : "PreToolUse" });
    if (stdin !== null) {
      const before = count();
      const req = { ...guardRequest("local", { cwd: project, env, stdin }), protocol: agent };
      const answer = guard.decline(req);
      assert.equal(answer.id, req.id);
      receipts.push({ kind: answer.kind, reason: answer.reason });
      if (count() !== before) precautionAt.push(i + 1);
    }
    afterEach.push(receipts.length);
  }
  assert.deepEqual(precautionAt, [1, 2, 3, 8, 9, 14, 16, 17, 18, 19, 20]);
  checkColdSequence(replies, afterEach, receipts, guard.shutdown(), "offline shapes");
});

accountRow("H9: a real config alias on a recorded project is the same admission", unix, () => {
  for (const same of [true, false]) {
    const { project, root, guard, env } = fixture();
    const alias = join(root, "configured");
    symlinkSync(join(project, "irontrellis-hook.json"), alias);
    const record = routeSessionFile(env, "fixture");
    mkdirSync(dirname(record), { recursive: true, mode: 0o700 });
    writeFileSync(record, JSON.stringify({ version: ROUTE_SESSION_VERSION, project, state: "hook",
      config: same ? alias : join(project, "other.json") }), { mode: 0o600, flag: "wx" });
    const stdin = { session_id: "fixture", cwd: project, tool_name: "Read", tool_input: { file_path: "book" } };
    const request = guardRequest("local", { cwd: project, env, stdin });
    assert.equal(guard.decline(request)?.reason, same ? "NO_VERIFIED_HANDLE" : "PROTECTIVE");
  }
});

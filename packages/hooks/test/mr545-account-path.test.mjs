// MR-545 addendum 14 item 1 (Fable F1): the account path. account.json images (reading and writing), the owner-only file
// checks, the tamper, missing and wrong-owner refusals, CONFIGURED-UNREGISTERED, and failOpen taken only from the account record.
//
// Every row here calls the functions directly with the text, uid, home or path as arguments. Since MR-567 two rows also reach
// the account reader's location, so on macOS they bind a private checkout account home through #test-seams (see
// boundCheckoutAccount below; on Linux they are skipped by name, MR-574). No other row uses a seam. The rows that need the real
// account home (readAccount, selectAccountForEvent, install --write, --remove) run unseamed on a disposable account:
// scripts/verify-install.mjs --confirmed-install (MR-545 addenda 03 and 12).
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, lstatSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { ACCOUNT_LIMIT, ACCOUNT_VERSION, AccountNeedsInstall, CAPTURE_NAMES, accountDigest, decodeAccount, installationFailOpen, previewAccount, previewRemoval, previewRevocation } from "../dist/guard-account.js";
import { accountLocation, matchAccount, readApprovedPolicy, readBoundFile, readPolicySource } from "../dist/guard-account-reader.js";
import { approvedHookConfig } from "../dist/guard-account-policy.js";
import { writePrivateFile } from "../dist/paths.js";
import { claudeCode } from "../dist/protocols/claude-code.js";
import { init } from "../dist/setup.js";
import * as seams from "#test-seams";

const accountPlatform = process.platform === "darwin" || process.platform === "linux";
const only = { skip: accountPlatform ? false : "The account path applies to macOS and Linux." };
const REFUSED = "The account hook configuration could not be verified.";
const POLICY_REFUSED = "The approved hook configuration could not be verified.";
const UID = accountPlatform ? userInfo().uid : 0;
const HOME = "/home/account-under-test"; // a name only: the decoder and matcher compare it, nothing opens it
const BACKSLASH = String.fromCharCode(92);

// 19 Dec 2026, fixture only (MR-567). Two rows below reach the account reader's location (src/guard-account-reader.ts
// accountLocation): readPolicySource asks it for the uid of a user policy, and approvedHookConfig asks it for the home and uid.
// In a process run with the test condition the reader takes the home from the live seam alone (test/support/seams-live.mjs
// ACCOUNT_START.home), which throws while no checkout account home is bound in the process. Those two rows therefore bind one
// private checkout account home in this process, once, on macOS, the way test/daemon.test.mjs boundCheckoutAccount does: a
// folder under the test's own temporary directory, never the real home. Nothing is published in it: the rows need the location
// only. No assertion is changed.
// LINUX, MR-574 (Coordinator, 19 Dec 2026): the binding is macOS only (packages/core/test/support/seams-live.mjs testRoot;
// MR-570 (ii) rules a Linux binding out), so the two rows are macOS-only at this checkpoint. On Linux each is skipped with the
// named reason below: reported as skipped, never as passed. The skip states its premise and checks it first, the way
// test/daemon.test.mjs servedHalf does: no checkout account home is bound, and the row's own first call into the account
// reader is refused for that reason. If Linux ever answers that call, the row fails and says the skip is stale.
const LINUX = process.platform === "linux";
const MR574_LINUX_SKIP = "MR-574: macOS-only at this checkpoint; skipped, not passed. On Linux no checkout account home can be bound in a test process, so this row cannot reach the account reader's location. Linux does not cover this row.";
const UNBOUND = "No checkout account home is bound in this process.";
/** On Linux: check the premise of the MR-574 skip with the row's own call, then skip the row. Elsewhere: nothing, returns false. */
const skippedOnLinux = (t, call, message) => {
  if (!LINUX) return false;
  assert.throws(accountLocation, { message: UNBOUND }, "MR-574's premise on Linux: no checkout account home is bound in this process. If one can be bound now, the skip is stale: run the row");
  assert.throws(call, { message }, "MR-574's premise on Linux: the row's call is refused for the unbound account (" + JSON.stringify(message) + "). If Linux answers it now, the skip is stale: run the row");
  t.skip(MR574_LINUX_SKIP);
  return true;
};
let checkoutAccount;
const boundCheckoutAccount = () => {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  if (checkoutAccount === undefined) {
    const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "it-a545-account-"));
    process.once("exit", () => rmSync(directory, { recursive: true, force: true }));
    checkoutAccount = seams.createAccountHomeForTests(directory);
  }
  assert.equal(accountLocation().home, checkoutAccount.home, "the fixture's checkout account home is the one the account reader gives");
  return checkoutAccount;
};

const capture = () => Object.fromEntries(CAPTURE_NAMES.map((name) => [name, null]));
const HEX = (c) => c.repeat(64);
/** One entry in the writer's exact key order (guard-account.ts entry()). */
function entry({ host = "claude-code", route = "hook", scope = "project", project = "/work/app", identity = "1:2", configSha = HEX("a"),
  defaults = "/home/account-under-test/policies/user.json", history = "/state/history.jsonl", historyId = "0x" + HEX("b"), failOpen = false, home = HOME } = {}) {
  const user = scope === "user";
  return {
    host, route, scope, token: route === "plugin" ? "plugin.v1" : user ? "1.user" : "1.project",
    project: user ? null : { path: project, identity, config: { path: join(project, "irontrellis-hook.json"), sha256: configSha } },
    defaults: user ? { path: defaults, sha256: configSha } : null,
    settings: user ? join(home, ".claude", "settings.json") : join(project, ".claude", "settings.json"),
    entriesDigest: HEX("c"), runtime: "/opt/node/bin/node", runtimeIdentity: "3:4",
    launcher: { path: "/opt/pkg/bin/" + (route === "client" ? "irontrellis-hook-client.mjs" : "irontrellis-hook.mjs"), sha256: HEX("d") },
    pluginPin: route === "plugin" ? { path: join(home, ".irontrellis", "guard", "plugin-runtime"), sha256: accountDigest("/opt/node/bin/node\n/opt/pkg/bin/irontrellis-hook.mjs\n") } : null,
    selectors: { capture: capture(), history, historyId, stateHome: join(home, ".irontrellis"), failOpen,
      witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] },
  };
}
const image = (entries, { uid = UID, home = HOME, version = ACCOUNT_VERSION } = {}) => JSON.stringify({ version, uid, home, entries }) + "\n";
const refused = (fn, message = REFUSED) => assert.throws(fn, (error) => {
  assert.equal(error.message, message);
  assert.ok(!(error instanceof AccountNeedsInstall), "a generic refusal, not the reinstall notice");
  return true;
});

// ---------------------------------------------------------------- account.json: reading (the decoder)

test("[pure] account.json reading: the writer's image decodes, for a project entry, a user entry and no entries", only, () => {
  for (const entries of [[], [entry()], [entry({ scope: "user" })], [entry(), entry({ host: "codex", scope: "user" })]]) {
    const account = decodeAccount(image(entries), UID, HOME);
    assert.deepEqual(JSON.parse(JSON.stringify(account)), { version: ACCOUNT_VERSION, uid: UID, home: HOME, entries });
    assert.ok(Object.isFrozen(account) && Object.isFrozen(account.entries) && account.entries.every((row) => Object.isFrozen(row) && Object.isFrozen(row.selectors)));
  }
});

test("[pure] account.json reading: a new entry's failOpen is a boolean in the record and nothing else is accepted", only, () => {
  for (const value of ["true", 1, null, undefined]) {
    const row = entry();
    if (value === undefined) delete row.selectors.failOpen; else row.selectors.failOpen = value;
    refused(() => decodeAccount(image([row]), UID, HOME));
  }
  assert.equal(decodeAccount(image([entry({ failOpen: true })]), UID, HOME).entries[0].selectors.failOpen, true);
  assert.equal(decodeAccount(image([entry()]), UID, HOME).entries[0].selectors.failOpen, false);
});

const good = image([entry()]);
const TAMPERED = {
  "another account's uid (wrong owner recorded)": () => decodeAccount(good, UID + 1, HOME),
  "another home": () => decodeAccount(good, UID, "/home/someone-else"),
  "an unknown version word": () => decodeAccount(image([entry()], { version: "account/1" }), UID, HOME),
  "a trailing space after the image": () => decodeAccount(good + " ", UID, HOME),
  "no final newline": () => decodeAccount(good.slice(0, -1), UID, HOME),
  "a second newline": () => decodeAccount(good + "\n", UID, HOME),
  "pretty-printed JSON": () => decodeAccount(JSON.stringify(JSON.parse(good), null, 2) + "\n", UID, HOME),
  "top-level keys in another order": () => decodeAccount(JSON.stringify({ uid: UID, version: ACCOUNT_VERSION, home: HOME, entries: [entry()] }) + "\n", UID, HOME),
  "an extra top-level key": () => decodeAccount(JSON.stringify({ version: ACCOUNT_VERSION, uid: UID, home: HOME, entries: [entry()], failOpen: true }) + "\n", UID, HOME),
  "a repeated key": () => decodeAccount(good.replace('"entries":', '"entries":[],"entries":'), UID, HOME),
  "a repeated key in an escaped spelling": () => decodeAccount(good.replace('"entries":', '"entr' + BACKSLASH + 'u0069es":[],"entries":'), UID, HOME),
  "an extra key in an entry": () => decodeAccount(image([{ ...entry(), failOpen: true }]), UID, HOME),
  "an extra key in the selectors": () => decodeAccount(image([{ ...entry(), selectors: { ...entry().selectors, extra: 1 } }]), UID, HOME),
  "an extra captured variable": () => decodeAccount(image([{ ...entry(), selectors: { ...entry().selectors, capture: { ...capture(), IRONTRELLIS_EXTRA: "/x" } } }]), UID, HOME),
  "the same entry twice": () => decodeAccount(image([entry(), entry()]), UID, HOME),
  "the user token on a project entry": () => decodeAccount(image([{ ...entry(), token: "1.user" }]), UID, HOME),
  "a project entry that also names an account policy": () => decodeAccount(image([{ ...entry(), defaults: { path: "/p/policy.json", sha256: HEX("a") } }]), UID, HOME),
  "a user entry with no account policy": () => decodeAccount(image([{ ...entry({ scope: "user" }), defaults: null }]), UID, HOME),
  "a project config outside its project": () => decodeAccount(image([{ ...entry(), project: { ...entry().project, config: { path: "/elsewhere/irontrellis-hook.json", sha256: HEX("a") } } }]), UID, HOME),
  "a project config under another file name": () => decodeAccount(image([{ ...entry(), project: { ...entry().project, config: { path: "/work/app/other.json", sha256: HEX("a") } } }]), UID, HOME),
  "a user policy inside a recorded project": () => decodeAccount(image([entry(), entry({ host: "codex", scope: "user", defaults: "/work/app/sub/policy.json" })]), UID, HOME),
  "a user policy that is account.json itself": () => decodeAccount(image([entry({ scope: "user", defaults: join(HOME, ".irontrellis", "guard", "account.json") })]), UID, HOME),
  "a relative project path": () => decodeAccount(image([entry({ project: "work/app" })]), UID, HOME),
  "a settings path with a trailing slash": () => decodeAccount(image([{ ...entry(), settings: "/work/app/.claude/" }]), UID, HOME),
  "a runtime path with dot segments": () => decodeAccount(image([{ ...entry(), runtime: "/opt/node/../node/bin/node" }]), UID, HOME),
  "an uppercase digest": () => decodeAccount(image([entry({ configSha: HEX("A") })]), UID, HOME),
  "a history identity without 0x": () => decodeAccount(image([entry({ historyId: HEX("b") })]), UID, HOME),
  "one project path under two identities": () => decodeAccount(image([entry(), entry({ host: "codex", identity: "1:3" })]), UID, HOME),
  "one identity under two project paths": () => decodeAccount(image([entry(), entry({ host: "codex", project: "/work/other" })]), UID, HOME),
  "a plugin entry for Codex": () => decodeAccount(image([entry({ host: "codex", route: "plugin" })]), UID, HOME),
  "a plugin pin that is not the runtime and launcher pair": () => decodeAccount(image([{ ...entry({ route: "plugin" }), pluginPin: { path: join(HOME, ".irontrellis", "guard", "plugin-runtime"), sha256: HEX("e") } }]), UID, HOME),
  "a hook entry that carries a plugin pin": () => decodeAccount(image([{ ...entry(), pluginPin: entry({ route: "plugin" }).pluginPin }]), UID, HOME),
  "a client entry that names the hook launcher": () => decodeAccount(image([{ ...entry({ route: "client" }), launcher: entry().launcher }]), UID, HOME),
  "a state home that is not the captured or default one": () => decodeAccount(image([{ ...entry(), selectors: { ...entry().selectors, stateHome: "/tmp/state" } }]), UID, HOME),
  "text that is not JSON": () => decodeAccount("not json\n", UID, HOME),
  "an image over the size limit": () => decodeAccount(" ".repeat(ACCOUNT_LIMIT + 1), UID, HOME),
  "a value that is not text": () => decodeAccount(Buffer.from(good), UID, HOME),
};
for (const [name, attempt] of Object.entries(TAMPERED)) {
  test("[pure] account.json reading refuses " + name, only, () => refused(attempt));
}

test("[pure] account.json reading: an older or newer format number asks for a reinstall and grants nothing", only, () => {
  for (const version of ["irontrellis-guard-account/0", "irontrellis-guard-account/3"]) {
    assert.throws(() => decodeAccount(image([entry()], { version }), UID, HOME), (error) => error instanceof AccountNeedsInstall && error.message === REFUSED);
  }
});

// ---------------------------------------------------------------- account.json: writing (the images install publishes)

test("[pure] account.json writing: the install image adds an entry, replaces the same entry in place, and reads back", only, () => {
  const first = previewAccount(undefined, UID, HOME, entry());
  assert.equal(first.replaced, undefined);
  assert.equal(first.document, image([entry()]));
  const second = previewAccount(first.account, UID, HOME, entry({ host: "codex", scope: "user" }));
  assert.equal(second.account.entries.length, 2);
  const again = previewAccount(second.account, UID, HOME, entry({ configSha: HEX("f") }));
  assert.deepEqual(again.replaced, first.account.entries[0]);
  assert.equal(again.account.entries.length, 2);
  assert.equal(again.account.entries[0].project.config.sha256, HEX("f"));
  assert.deepEqual(decodeAccount(again.document, UID, HOME), again.account);
  refused(() => previewAccount(first.account, UID + 1, HOME, entry()));
});

test("[pure] account.json writing: removal takes exactly the named entry, and the last removal leaves a readable account with no entries", only, () => {
  const both = decodeAccount(image([entry(), entry({ host: "codex", scope: "user" })]), UID, HOME);
  const one = previewRemoval(both, { host: "claude-code", route: "hook", scope: "project", location: "/work/app" });
  assert.equal(one.index, 0);
  assert.deepEqual(one.account.entries.map((row) => row.host), ["codex"]);
  const none = previewRemoval(one.account, { host: "codex", route: "hook", scope: "user", location: "/home/account-under-test/policies/user.json" });
  assert.equal(none.document, image([]));
  assert.deepEqual(decodeAccount(none.document, UID, HOME).entries, []);
  for (const target of [
    { host: "cursor", route: "hook", scope: "project", location: "/work/app" },
    { host: "claude-code", route: "plugin", scope: "project", location: "/work/app" },
    { host: "claude-code", route: "hook", scope: "user", location: "/work/app" },
    { host: "claude-code", route: "hook", scope: "project", location: "/work/other" },
    { host: "claude-code", route: "hook", scope: "project", location: "work/app" },
  ]) refused(() => previewRemoval(both, target));
});

test("[pure] account.json writing: revoking fail-open clears that one bit of that one entry", only, () => {
  const prior = decodeAccount(image([entry({ failOpen: true }), entry({ host: "codex", scope: "user", failOpen: true })]), UID, HOME);
  const { image: next, display } = previewRevocation(prior, { host: "claude-code", route: "hook", scope: "project", location: "/work/app" });
  assert.deepEqual(next.account.entries.map((row) => row.selectors.failOpen), [false, true]);
  assert.deepEqual({ changed: display.changed, failOpen: display.failOpen, priorFailOpen: display.priorFailOpen, recordOnly: display.recordOnly }, { changed: true, failOpen: false, priorFailOpen: true, recordOnly: true });
  const expected = JSON.parse(JSON.stringify(prior));
  expected.entries[0].selectors.failOpen = false;
  assert.equal(next.document, JSON.stringify(expected) + "\n");
});

// ---------------------------------------------------------------- failOpen: only from the account record, default refuse

test("[pure] failOpen: a new entry defaults to refuse; only an explicit operator choice or the same prior entry turns it on", only, () => {
  const choice = { host: "claude-code", route: "hook", scope: "project" };
  const project = { path: "/work/app", identity: "1:2", config: { path: "/work/app/irontrellis-hook.json", sha256: HEX("a") } };
  // MR-569 item 1 (M4): the carry-over also needs the same policy digest, so "the same prior entry" names the digest the
  // prior entry recorded (entry() configSha, HEX("a")).
  const binding = { project, policyPath: project.config.path, policySha256: project.config.sha256, history: "/state/history.jsonl", historyId: "0x" + HEX("b") };
  assert.equal(installationFailOpen(undefined, choice, binding), false);
  assert.equal(installationFailOpen(decodeAccount(image([entry()]), UID, HOME), choice, binding), false);
  assert.equal(installationFailOpen(undefined, { ...choice, failOpen: true }, binding), true);
  assert.throws(() => installationFailOpen(undefined, { ...choice, failOpen: "true" }, binding), { message: REFUSED });
  const prior = decodeAccount(image([entry({ failOpen: true })]), UID, HOME);
  assert.equal(installationFailOpen(prior, choice, binding), true, "a reinstall of the same entry keeps the recorded value");
  assert.equal(installationFailOpen(prior, { ...choice, failOpen: false }, binding), false, "--no-fail-open wins over the record");
  assert.equal(installationFailOpen(prior, { ...choice, host: "codex" }, binding), false);
  assert.equal(installationFailOpen(prior, { ...choice, route: "plugin" }, binding), false);
  assert.equal(installationFailOpen(prior, choice, { ...binding, project: { ...project, identity: "1:9" } }), false, "the same path on another directory is a new entry");
  assert.equal(installationFailOpen(prior, choice, { ...binding, project: { ...project, path: "/work/other" } }), false);
  const user = { host: "claude-code", route: "hook", scope: "user" };
  const userBinding = { project: null, policyPath: "/home/account-under-test/policies/user.json", policySha256: HEX("a"), history: "/state/history.jsonl", historyId: "0x" + HEX("b") };
  const priorUser = decodeAccount(image([entry({ scope: "user", failOpen: true })]), UID, HOME);
  assert.equal(installationFailOpen(priorUser, user, userBinding), true);
  assert.equal(installationFailOpen(priorUser, user, { ...userBinding, policyPath: "/home/account-under-test/policies/other.json" }), false);
  assert.equal(installationFailOpen(priorUser, user, { ...userBinding, history: "/state/other.jsonl" }), false);
  assert.equal(installationFailOpen(priorUser, choice, binding), false, "a user entry's choice never carries to a project entry");
});

// ---------------------------------------------------------------- the owner-only file checks

const tmp = () => mkdtempSync(join(realpathSync.native(tmpdir()), "it-a545-"));
function fixture(t) {
  const root = tmp();
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}
const write = (path, text, mode) => { writeFileSync(path, text, { mode }); chmodSync(path, mode); return path; };

test("[pure] owner-only file checks: an owner-only regular file of this account reads back exactly", only, (t) => {
  const root = fixture(t);
  assert.equal(readBoundFile(write(join(root, "account.json"), "exact bytes\n", 0o600), UID, 1024), "exact bytes\n");
  const written = join(root, "guard", "account.json");
  writePrivateFile(written, image([entry()]));
  assert.equal(statSync(written).mode & 0o7777, 0o600, "the installer's writer leaves the file owner-only");
  assert.equal(statSync(join(root, "guard")).mode & 0o7777, 0o700);
  assert.equal(readBoundFile(written, UID, ACCOUNT_LIMIT), image([entry()]));
});

const FILE_REFUSALS = {
  "a file another account owns (wrong owner)": (root) => readBoundFile(write(join(root, "f"), "x\n", 0o600), UID + 1, 1024),
  "a group-readable file (0640)": (root) => readBoundFile(write(join(root, "f"), "x\n", 0o640), UID, 1024),
  "a world-readable file (0644)": (root) => readBoundFile(write(join(root, "f"), "x\n", 0o644), UID, 1024),
  "a group-writable file (0660)": (root) => readBoundFile(write(join(root, "f"), "x\n", 0o660), UID, 1024),
  "an owner-executable file (0700)": (root) => readBoundFile(write(join(root, "f"), "x\n", 0o700), UID, 1024),
  "a symbolic link to a good file": (root) => { write(join(root, "real"), "x\n", 0o600); symlinkSync(join(root, "real"), join(root, "f")); return readBoundFile(join(root, "f"), UID, 1024); },
  "a file reached through a linked directory": (root) => { mkdirSync(join(root, "d")); write(join(root, "d", "f"), "x\n", 0o600); symlinkSync(join(root, "d"), join(root, "l")); return readBoundFile(join(root, "l", "f"), UID, 1024); },
  "a file with a second hard link": (root) => { write(join(root, "f"), "x\n", 0o600); linkSync(join(root, "f"), join(root, "g")); return readBoundFile(join(root, "f"), UID, 1024); },
  "an empty file": (root) => readBoundFile(write(join(root, "f"), "", 0o600), UID, 1024),
  "a file one byte over the limit": (root) => readBoundFile(write(join(root, "f"), "x".repeat(1025), 0o600), UID, 1024),
  "a directory": (root) => { mkdirSync(join(root, "f"), { mode: 0o700 }); return readBoundFile(join(root, "f"), UID, 1024); },
};
for (const [name, attempt] of Object.entries(FILE_REFUSALS)) {
  test("[pure] owner-only file checks refuse " + name, only, (t) => { const root = fixture(t); refused(() => attempt(root)); });
}

test("[pure] owner-only file checks: a missing file and bytes that are not UTF-8 never read as content", only, (t) => {
  const root = fixture(t);
  assert.throws(() => readBoundFile(join(root, "absent"), UID, 1024), { code: "ENOENT" });
  writeFileSync(join(root, "f"), Buffer.from([0x66, 0xff, 0x0a]), { mode: 0o600 });
  assert.throws(() => readBoundFile(join(root, "f"), UID, 1024), { code: "ERR_ENCODING_INVALID_ENCODED_DATA" });
});

test("[pure] policy file checks: a user policy must be this account's, singly linked and not group- or world-writable; no policy is read through a link", only, (t) => {
  boundCheckoutAccount(); // macOS; on Linux the row is skipped by name below (MR-574, see boundCheckoutAccount)
  const root = fixture(t);
  if (skippedOnLinux(t, () => readPolicySource(write(join(root, "ok"), "{}\n", 0o644), "user"), UNBOUND)) return;
  assert.equal(readPolicySource(write(join(root, "ok"), "{}\n", 0o644), "user"), "{}\n");
  assert.equal(readPolicySource(write(join(root, "ok"), "{}\n", 0o600), "project"), "{}\n");
  refused(() => readPolicySource(write(join(root, "gw"), "{}\n", 0o664), "user"));
  refused(() => readPolicySource(write(join(root, "ow"), "{}\n", 0o646), "user"));
  for (const scope of ["user", "project"]) {
    symlinkSync(join(root, "ok"), join(root, "link-" + scope));
    refused(() => readPolicySource(join(root, "link-" + scope), scope));
    refused(() => readPolicySource(write(join(root, "empty"), "", 0o600), scope));
  }
  linkSync(join(root, "ok"), join(root, "ok2"));
  refused(() => readPolicySource(join(root, "ok"), "user"));
});

test("[pure] policy file checks: a project policy has no owner or mode rule of its own (observed at b763f8e8): the recorded digest binds it", only, (t) => {
  // readPolicySource passes no uid for project scope, so checkedRead applies no owner, mode or link-count rule there.
  // What protects a project policy is the digest in account.json (the tamper row below). Recorded so a change shows.
  const root = fixture(t);
  assert.equal(readPolicySource(write(join(root, "gw"), "{}\n", 0o664), "project"), "{}\n");
  assert.equal(readPolicySource(write(join(root, "ow"), "{}\n", 0o646), "project"), "{}\n");
});

// ---------------------------------------------------------------- selection on a real project (init in a temporary folder)

/** A real project, policy file and history made by init under a temporary state home, and the account entry install would record. */
async function realProject(t) {
  const root = fixture(t);
  const project = join(root, "app"), stateHome = join(root, "state"), other = join(root, "other"), policies = join(root, "policies");
  for (const dir of [project, stateHome, other, policies]) mkdirSync(dir, { mode: 0o700 });
  const made = await init({ project, protocol: claudeCode, stateHome, allow: ["write-file"], force: false, acceptSameUserRisk: false, now: Date.now, expiresAt: Date.now() + 86_400_000 });
  const store = openHistoryStore(made.history, { inspect: true, witness: false });
  let historyId;
  try { historyId = store.state().eventHistoryHashes[0]; } finally { store.close(); }
  const st = lstatSync(project, { bigint: true });
  const text = readFileSync(made.configFile, "utf8");
  const row = (over = {}) => entry({ project, identity: st.dev + ":" + st.ino, configSha: accountDigest(text), history: made.history, historyId, ...over });
  return { root, project, other, policies, configFile: made.configFile, text, history: made.history, historyId, row };
}
const projectCall = { host: "claude-code", route: "hook", token: "1.project" };
const userCall = { host: "claude-code", route: "hook", token: "1.user" };

test("[pure] selection: a call inside a recorded project selects that entry and its bound policy text", only, async (t) => {
  const p = await realProject(t);
  const account = decodeAccount(image([p.row()]), UID, HOME);
  mkdirSync(join(p.project, "src", "deep"), { recursive: true });
  for (const cwd of [p.project, join(p.project, "src", "deep")]) {
    const match = matchAccount(account, projectCall, cwd);
    assert.equal(match.invoked, account.entries[0]);
    assert.equal(match.policy, account.entries[0]);
    assert.equal(match.project, p.project);
    assert.equal(match.projectText, p.text);
  }
});

test("[pure] selection: CONFIGURED-UNREGISTERED refuses: an irontrellis-hook.json no entry binds stops the call, even under a user entry", only, async (t) => {
  const p = await realProject(t);
  const policy = write(join(p.policies, "user.json"), p.text, 0o600);
  const userRow = p.row({ scope: "user", defaults: policy });
  const account = decodeAccount(image([p.row(), userRow]), UID, HOME);
  // Contrast first: with no config file of its own, the other folder is covered by the user entry.
  const covered = matchAccount(account, userCall, p.other);
  assert.equal(covered.invoked, account.entries[1]);
  assert.equal(covered.project, null);
  // The same folder with an unbound config file: refused, for both entry forms; the file's content is never the reason.
  for (const body of [p.text, "{}\n", "not json"]) {
    writeFileSync(join(p.other, "irontrellis-hook.json"), body, { mode: 0o600 });
    refused(() => matchAccount(account, userCall, p.other));
    refused(() => matchAccount(account, projectCall, p.other));
    mkdirSync(join(p.other, "sub"), { recursive: true });
    refused(() => matchAccount(account, userCall, join(p.other, "sub")));
  }
  unlinkSync(join(p.other, "irontrellis-hook.json"));
  assert.equal(matchAccount(account, userCall, p.other).invoked, account.entries[1]);
  // An unbound file nearer than the bound one, inside the recorded project.
  mkdirSync(join(p.project, "nested"));
  writeFileSync(join(p.project, "nested", "irontrellis-hook.json"), p.text, { mode: 0o600 });
  refused(() => matchAccount(account, projectCall, join(p.project, "nested")));
  assert.equal(matchAccount(account, projectCall, p.project).project, p.project);
});

test("[pure] selection: with no record for the folder the call is refused (no fallback to discovery)", only, async (t) => {
  const p = await realProject(t);
  const account = decodeAccount(image([p.row()]), UID, HOME);
  refused(() => matchAccount(account, projectCall, p.other));
  refused(() => matchAccount(account, userCall, p.other));
  refused(() => matchAccount(decodeAccount(image([]), UID, HOME), projectCall, p.project));
  refused(() => matchAccount(account, { ...projectCall, host: "codex" }, p.project));
  refused(() => matchAccount(account, userCall, p.project)); // the user entry form on a project record
  refused(() => matchAccount(account, { ...projectCall, route: "plugin", token: "plugin.v1" }, p.project));
  refused(() => matchAccount(account, projectCall, "relative/path"));
  refused(() => matchAccount(account, projectCall, join(p.root, "absent")));
});

test("[pure] selection: a changed, missing or linked bound project config refuses (tamper)", only, async (t) => {
  const p = await realProject(t);
  const account = decodeAccount(image([p.row()]), UID, HOME);
  assert.equal(matchAccount(account, projectCall, p.project).projectText, p.text);
  const changed = JSON.stringify({ ...JSON.parse(p.text), failOpen: true }) + "\n";
  writeFileSync(p.configFile, changed);
  refused(() => matchAccount(account, projectCall, p.project));
  assert.throws(() => readApprovedPolicy(account.entries[0]), { message: POLICY_REFUSED });
  writeFileSync(p.configFile, p.text);
  assert.equal(matchAccount(account, projectCall, p.project).projectText, p.text);
  renameSync(p.configFile, join(p.root, "moved.json"));
  refused(() => matchAccount(account, projectCall, p.project));
  symlinkSync(join(p.root, "moved.json"), p.configFile);
  refused(() => matchAccount(account, projectCall, p.project));
  unlinkSync(p.configFile);
  renameSync(join(p.root, "moved.json"), p.configFile);
  assert.equal(matchAccount(account, projectCall, p.project).projectText, p.text);
});

test("[pure] selection: the recorded project path on another directory (replaced folder) refuses", only, async (t) => {
  const p = await realProject(t);
  const account = decodeAccount(image([p.row()]), UID, HOME);
  renameSync(p.project, join(p.root, "app-original"));
  mkdirSync(p.project, { mode: 0o700 });
  writeFileSync(p.configFile, p.text, { mode: 0o600 });
  refused(() => matchAccount(account, projectCall, p.project));
  refused(() => matchAccount(account, projectCall, join(p.root, "app-original")));
});

test("[pure] selection: with a project entry and a user entry for one host, the project policy decides inside the project", only, async (t) => {
  const p = await realProject(t);
  const policy = write(join(p.policies, "user.json"), p.text, 0o600);
  const account = decodeAccount(image([p.row({ scope: "user", defaults: policy }), p.row()]), UID, HOME);
  const inside = matchAccount(account, projectCall, p.project);
  assert.equal(inside.policy.scope, "project");
  assert.equal(inside.invoked.scope, "project");
  const viaUser = matchAccount(account, userCall, p.project);
  assert.equal(viaUser.invoked.scope, "user");
  assert.equal(viaUser.policy.scope, "project", "the user handler still decides by the project's bound policy");
  assert.equal(matchAccount(account, userCall, p.other).policy.scope, "user");
});

test("[pure] failOpen: the decision config takes failOpen from the account record and never from the policy file", only, async (t) => {
  boundCheckoutAccount(); // macOS; on Linux the row is skipped by name below (MR-574, see boundCheckoutAccount)
  const p = await realProject(t);
  // The policy file says failOpen true; the record says false: refuse on errors.
  const open = JSON.stringify({ ...JSON.parse(p.text), failOpen: true }, null, 2) + "\n";
  writeFileSync(p.configFile, open, { mode: 0o600 });
  const closedRow = decodeAccount(image([p.row({ configSha: accountDigest(open) })]), UID, HOME).entries[0];
  assert.equal(JSON.parse(readApprovedPolicy(closedRow)).failOpen, true);
  if (skippedOnLinux(t, () => approvedHookConfig(closedRow, readApprovedPolicy(closedRow)), "The account policy could not be verified.")) return;
  assert.equal(approvedHookConfig(closedRow, readApprovedPolicy(closedRow)).failOpen, false);
  // The policy file says nothing or false; the record says true: that operator choice is the one that applies.
  for (const value of [undefined, false]) {
    const body = JSON.parse(p.text);
    if (value === undefined) delete body.failOpen; else body.failOpen = value;
    const text = JSON.stringify(body, null, 2) + "\n";
    writeFileSync(p.configFile, text, { mode: 0o600 });
    const openRow = decodeAccount(image([p.row({ configSha: accountDigest(text), failOpen: true })]), UID, HOME).entries[0];
    assert.equal(approvedHookConfig(openRow, text).failOpen, true);
    const defaultRow = decodeAccount(image([p.row({ configSha: accountDigest(text) })]), UID, HOME).entries[0];
    assert.equal(approvedHookConfig(defaultRow, text).failOpen, false);
  }
  // A text that is not the bound one is refused before any of it is used.
  const row = decodeAccount(image([p.row()]), UID, HOME).entries[0];
  assert.throws(() => approvedHookConfig(row, open), { message: "The account policy could not be verified." });
});

// Two project hosts, the readers (Coordinator ruling 20261223T145547Z; Astra's set readers679): the restricted rows. The account
// record in versions 1 and 2, the project walk with real files in a temporary folder, and the generic configuration lookup.
// Every row but the last calls the functions with the text, uid, home and folder as arguments: no account home is bound or read
// and no process is started. The three reserved names must only ever stop a call; which policy decides comes from the account record alone.
import assert from "node:assert/strict";
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { AccountNeedsInstall, CAPTURE_NAMES, PROJECT_CONFIG_NAME, PROJECT_SIBLINGS, accountDigest, decodeAccount, previewAccount, previewRemoval, previewRevocation } from "../dist/guard-account.js";
import { matchAccount } from "../dist/guard-account-reader.js";
import { installMessage } from "../dist/guard-account-publish.js";
import { lookupConfigFile } from "../dist/config.js";
import { choiceProtection } from "../dist/route.js";
import { checks } from "./support/reserved-policy-checks.mjs";
import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
import { disposableAccount, spawnSync } from "./support/spawn-guard.mjs";
import { tracked } from "./support/tmp.mjs";
import * as seams from "#test-seams";

const accountPlatform = process.platform === "darwin" || process.platform === "linux";
const only = { skip: accountPlatform ? false : "The account path applies to macOS and Linux." };
const REFUSED = "The account hook configuration could not be verified.";
const UID = accountPlatform ? userInfo().uid : 0;
const HOME = "/home/account-under-test"; // a name only: nothing opens it
const V1 = "irontrellis-guard-account/1", V2 = "irontrellis-guard-account/2";
const HOSTS = ["claude-code", "codex", "cursor"];
const SETTINGS = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json", cursor: ".cursor/hooks.json" };
const HEX = (c) => c.repeat(64);
const TEXT = Object.fromEntries(["original", ...HOSTS].map((name) => [name, JSON.stringify({ policy: name }) + "\n"]));

function entry(host, { project, identity = "1:2", file = PROJECT_CONFIG_NAME, text = TEXT.original, route = "hook", history = "/state/" + host + ".jsonl", id = String(HOSTS.indexOf(host) + 1) } = {}) {
  const user = project === undefined;
  return {
    host, route, scope: user ? "user" : "project", token: user ? "1.user" : "1.project",
    project: user ? null : { path: project, identity, config: { path: join(project, file), sha256: accountDigest(text) } },
    defaults: user ? { path: HOME + "/policies/" + host + ".json", sha256: HEX("e") } : null,
    settings: join(user ? HOME : project, SETTINGS[host]), entriesDigest: HEX("c"), runtime: "/opt/node/bin/node", runtimeIdentity: "3:4",
    launcher: { path: "/opt/pkg/bin/" + (route === "client" ? "irontrellis-hook-client.mjs" : "irontrellis-hook.mjs"), sha256: HEX("d") }, pluginPin: null,
    selectors: { capture: Object.fromEntries(CAPTURE_NAMES.map((name) => [name, null])), history, historyId: "0x" + HEX(id), stateHome: HOME + "/.irontrellis",
      failOpen: false, witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] },
  };
}
const image = (version, entries) => JSON.stringify({ version, uid: UID, home: HOME, entries }) + "\n";
const decode = (version, entries) => decodeAccount(image(version, entries), UID, HOME);
const refused = (fn, what) => assert.throws(fn, (error) => { assert.equal(error.message, REFUSED, what); assert.ok(!(error instanceof AccountNeedsInstall), what); return true; }, what);
/** What the walk answers: the text of the deciding project policy, "user" for the user policy, "refused" for any refusal. */
function answer(account, host, directory, token = "1.project") {
  let match;
  try { match = matchAccount(account, { host, route: "hook", token }, directory); }
  catch (error) { assert.equal(error.message, REFUSED); return "refused"; }
  assert.equal(match.policy.host, host, "never another host's entry");
  if (match.policy.scope === "user") { assert.equal(match.projectText, null); return "user"; }
  assert.equal(match.project, match.policy.project.path);
  return match.projectText;
}
function folder(t) {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "it-two-hosts-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), sub = join(project, "src", "deep"), aside = join(root, "aside");
  mkdirSync(sub, { recursive: true, mode: 0o700 }); mkdirSync(aside, { mode: 0o700 });
  const st = lstatSync(project, { bigint: true });
  return { root, project, sub, aside, identity: st.dev + ":" + st.ino };
}
let made = 0;
/** One name of the project in one state. The approved bytes are `text`. */
function put(p, name, state, text) {
  const path = join(p.project, name);
  rmSync(path, { recursive: true, force: true });
  if (state === "missing") return;
  if (state === "folder") return mkdirSync(path);
  if (state === "approved" || state === "changed") return writeFileSync(path, state === "approved" ? text : text + " ", { mode: 0o600 });
  const target = join(p.aside, "target-" + (++made));
  if (state !== "dangling") writeFileSync(target, text, { mode: 0o600 });
  if (state === "second link") linkSync(target, path); else symlinkSync(target, path);
}

// ---------------------------------------------------------------- the record

const pair = (over = {}, first = {}) => [entry("claude-code", { project: "/work", ...first }), entry("codex", { project: "/work", file: PROJECT_SIBLINGS.codex, text: TEXT.codex, ...over })];

test("version 2 reads two hosts in either order, one host with two routes, a single host, and user entries beside them", only, () => {
  for (const entries of [pair(), pair().reverse(), [...pair(), entry("codex", { project: "/work", file: PROJECT_SIBLINGS.codex, text: TEXT.codex, route: "client" })],
    pair().slice(0, 1), [...pair(), entry("cursor")], [...pair(), entry("cursor", { project: "/other", identity: "1:9" })], []]) {
    assert.deepEqual(JSON.parse(JSON.stringify(decode(V2, entries))).entries, entries);
  }
});

const BAD = {
  "no original at the root": [pair()[1]],
  "two hosts on the original name": pair({ file: PROJECT_CONFIG_NAME }),
  "another host's sibling name": pair({ file: PROJECT_SIBLINGS.cursor }),
  "a name that is not reserved": pair({ file: "irontrellis-hook.other.json" }),
  "a reserved name in another spelling": pair({ file: "irontrellis-hook.Codex.json" }),
  "one history for both hosts": pair({ history: "/state/claude-code.jsonl" }),
  "one history identity for both hosts": pair({ id: "1" }),
  "two identities for the root": pair({ identity: "1:3" }),
  "two routes of one host with different policies": [...pair(), entry("codex", { project: "/work", file: PROJECT_SIBLINGS.codex, text: TEXT.cursor, route: "client" })],
  "two routes of one host with different histories": [...pair(), entry("codex", { project: "/work", file: PROJECT_SIBLINGS.codex, text: TEXT.codex, route: "client", history: "/state/x.jsonl" })],
  "two routes of one host, one on the original and one on the sibling": [...pair(), entry("claude-code", { project: "/work", file: PROJECT_SIBLINGS["claude-code"], route: "client" })],
};
for (const [name, entries] of Object.entries(BAD)) test("version 2 refuses " + name, only, () => {
  refused(() => decode(V2, entries), name);
  refused(() => decode(V2, [...entries].reverse()), name + ", the other order");
});

test("version 1 never reads a sibling, and no other version is read", only, () => {
  refused(() => decode(V1, pair()));
  refused(() => decode(V1, [pair()[1]]));
  for (const version of ["irontrellis-guard-account/0", "irontrellis-guard-account/3", "irontrellis-guard-account/20"]) assert.throws(() => decode(version, pair()), (error) => error instanceof AccountNeedsInstall);
  for (const version of ["irontrellis-guard-account/2.0", "irontrellis-guard-account/2 ", 2]) refused(() => decode(version, pair()));
});

const damaged = (change) => { const tree = JSON.parse(image(V2, pair())); change(tree, tree.entries[1]); return JSON.stringify(tree) + "\n"; };
const whole = image(V2, pair()), BACKSLASH = "\\";
const DAMAGED = {
  "an unknown field at the top": damaged((tree) => { tree.failOpen = true; }),
  "an unknown field in an entry": damaged((_, row) => { row.failOpen = true; }),
  "an unknown field in the project": damaged((_, row) => { row.project.host = "codex"; }),
  "an unknown field in the policy reference": damaged((_, row) => { row.project.config.host = "codex"; }),
  "an unknown field in the selectors": damaged((_, row) => { row.selectors.extra = 1; }),
  "an unknown captured variable": damaged((_, row) => { row.selectors.capture.IRONTRELLIS_EXTRA = "/x"; }),
  "a missing field in an entry": damaged((_, row) => { delete row.entriesDigest; }),
  "a missing project identity": damaged((_, row) => { delete row.project.identity; }),
  "no entries field": damaged((tree) => { delete tree.entries; }),
  "entries that are not a list": damaged((tree) => { tree.entries = { 0: tree.entries[0] }; }),
  "failOpen as a word": damaged((_, row) => { row.selectors.failOpen = "true"; }),
  "an uppercase policy digest": damaged((_, row) => { row.project.config.sha256 = HEX("A"); }),
  "another account": damaged((tree) => { tree.uid += 1; }),
  "another home": damaged((tree) => { tree.home = "/home/someone-else"; }),
  "a project entry that also names a user policy": damaged((_, row) => { row.defaults = { path: "/p/policy.json", sha256: HEX("e") }; }),
  "a user policy inside the project": image(V2, [...pair(), { ...entry("cursor"), defaults: { path: "/work/sub/policy.json", sha256: HEX("e") } }]),
  "the same entry twice": image(V2, [...pair(), pair()[1]]),
  "a cut-off end": whole.slice(0, -20), "no final newline": whole.slice(0, -1), "a second newline": whole + "\n", "a trailing space": whole + " ", "an empty file": "",
  "other spacing": JSON.stringify(JSON.parse(whole), null, 2) + "\n",
  "a repeated field": whole.replace('"entries":', '"entries":[],"entries":'),
  "a repeated field in an escaped spelling": whole.replace('"entries":', '"entr' + BACKSLASH + 'u0069es":[],"entries":'),
};
for (const [name, text] of Object.entries(DAMAGED)) test("a damaged version 2 record is refused: " + name, only, () => {
  assert.equal(decodeAccount(whole, UID, HOME).entries.length, 2, "control: the undamaged record reads");
  assert.notEqual(text, whole);
  refused(() => decodeAccount(text, UID, HOME), name);
});

test("versions 0 and 3 ask for a reinstall before any entry or failOpen is looked at", only, () => {
  for (const version of ["irontrellis-guard-account/0", "irontrellis-guard-account/3"]) for (const failOpen of [false, true, "true", undefined]) {
    const rows = pair(); rows[0].selectors.failOpen = failOpen;
    assert.throws(() => decode(version, rows), (error) => error instanceof AccountNeedsInstall && error.message === REFUSED);
  }
});

test("nothing writes, changes or removes an entry of a version 2 record", only, () => {
  const prior = decode(V2, pair()), target = { host: "codex", route: "hook", scope: "project", location: "/work" };
  refused(() => previewAccount(prior, UID, HOME, entry("cursor")));
  refused(() => previewAccount(prior, UID, HOME, pair()[0]));
  refused(() => previewRemoval(prior, target));
  refused(() => previewRevocation(prior, target));
  refused(() => previewAccount(undefined, UID, HOME, pair()[1]));
  assert.equal(JSON.parse(previewAccount(undefined, UID, HOME, pair()[0]).document).version, V1);
});

/** A Claude Code plugin entry. All plugin entries of an account name one pin: the Node path and the launcher path. */
function plugin(project, identity, runtime = "/opt/node/bin/node") {
  const row = entry("claude-code", { project, identity, route: "plugin" });
  return { ...row, token: "plugin.v1", runtime, pluginPin: { path: HOME + "/.irontrellis/guard/plugin-runtime", sha256: accountDigest(runtime + "\n" + row.launcher.path + "\n") } };
}
const install = (prior, row) => previewAccount(prior, UID, HOME, row).account;
/** The refusal of a proposed entry, as the install command prints it. */
const told = (prior, row, text) => assert.throws(() => install(prior, row), (error) => { assert.equal(installMessage(error), text); return true; });

test("a plugin entry installed with another Node path while a second plugin entry records the earlier one: refused with the way out named, and that way works", only, () => {
  const MOVED = "/opt/node-2/bin/node";
  const prior = [plugin("/work", "1:2"), plugin("/other", "1:9")].reduce(install, undefined);
  told(prior, plugin("/work", "1:2", MOVED), "Another Node or package path is in use now. The number of other plugin entries that record the earlier one is 1. " +
    "All plugin entries must share one. Remove each of the others with irontrellis-hook install claude-code --remove --plugin, repeat this installation, then install the others again. " +
    "The account record at ~/.irontrellis/guard/account.json lists the recorded paths. Nothing was written.");
  const alone = previewRemoval(prior, { host: "claude-code", route: "plugin", scope: "project", location: "/other" }).account;
  const both = [plugin("/work", "1:2", MOVED), plugin("/other", "1:9", MOVED)].reduce(install, alone);
  assert.deepEqual(both.entries.map((row) => row.runtime), [MOVED, MOVED]);
  // Contrasts: the same path again is no obstacle, and a record that already holds two pins is still damaged.
  assert.equal(install(prior, plugin("/work", "1:2")).entries.length, 2);
  refused(() => decode(V1, [plugin("/work", "1:2"), plugin("/other", "1:9", MOVED)]), "two pins in one record");
});

test("a project directory that is recorded under another path (moved or renamed): refused with the way out named, and that way works", only, () => {
  const prior = install(install(undefined, entry("codex", { project: "/work" })), entry("cursor", { project: "/other", identity: "1:9" }));
  const moved = entry("codex", { project: "/moved" });
  told(prior, moved, "This project directory is recorded under another path. It may have been moved or renamed. " +
    "Remove that entry first with irontrellis-hook install <agent> --remove, the recorded path and the same scope and route. " +
    "The account record at ~/.irontrellis/guard/account.json lists the recorded paths. Nothing was written.");
  const without = previewRemoval(prior, { host: "codex", route: "hook", scope: "project", location: "/work" }).account;
  assert.deepEqual(install(without, moved).entries.map((row) => row.project.path), ["/other", "/moved"]);
  // Contrast: a second host at the recorded path is no obstacle.
  assert.equal(install(prior, entry("cursor", { project: "/work" })).entries.length, 3);
});

// ---------------------------------------------------------------- the walk

const ORIGINAL = ["approved", "changed", "missing", "link", "dangling"];
const SIBLING = ["approved", "changed", "missing", "link", "dangling", "second link", "folder"];
const STRAY = ["missing", "approved", "link", "dangling", "second link", "folder"];
const IRREGULAR = new Set(["link", "dangling", "second link", "folder"]);

test("version 2, every state of the original, the sibling and a stray third name: each host gets its own approved policy or a refusal, never the user policy", only, (t) => {
  const p = folder(t);
  const project = [entry("claude-code", { project: p.project, identity: p.identity }), entry("codex", { project: p.project, identity: p.identity, file: PROJECT_SIBLINGS.codex, text: TEXT.codex })];
  const users = HOSTS.map((host) => entry(host, { history: "/state/user-" + host + ".jsonl" }));
  const accounts = [decode(V2, [...project, ...users]), decode(V2, [...users, ...[...project].reverse()])];
  let allowed = 0, stopped = 0;
  for (const original of ORIGINAL) for (const sibling of SIBLING) for (const stray of STRAY) {
    put(p, PROJECT_CONFIG_NAME, original, TEXT.original); put(p, PROJECT_SIBLINGS.codex, sibling, TEXT.codex); put(p, PROJECT_SIBLINGS.cursor, stray, TEXT.cursor);
    const clean = original === "approved" && stray === "missing" && !IRREGULAR.has(sibling);
    const want = { "claude-code": clean ? TEXT.original : "refused", codex: clean && sibling === "approved" ? TEXT.codex : "refused", cursor: "refused" };
    for (const account of accounts) for (const directory of [p.project, p.sub]) for (const token of ["1.project", "1.user"]) for (const host of HOSTS) {
      const got = answer(account, host, directory, token);
      assert.equal(got, want[host], JSON.stringify({ original, sibling, stray, host, directory, token }));
      if (got === "refused") stopped++; else allowed++;
    }
  }
  assert.ok(allowed > 0 && stopped > 0);
  t.diagnostic(allowed + " calls got their own policy, " + stopped + " were refused");
});

test("version 1, the same files: any sibling name stops every host at the project; without one the answers are those of before", only, (t) => {
  const p = folder(t);
  const account = decode(V1, [entry("claude-code", { project: p.project, identity: p.identity }), ...HOSTS.map((host) => entry(host, { history: "/state/user-" + host + ".jsonl" }))]);
  for (const original of ORIGINAL) for (const name of Object.values(PROJECT_SIBLINGS)) for (const state of STRAY) {
    for (const other of Object.values(PROJECT_SIBLINGS)) put(p, other, "missing");
    put(p, PROJECT_CONFIG_NAME, original, TEXT.original); put(p, name, state, TEXT.codex);
    for (const directory of [p.project, p.sub]) for (const host of HOSTS) {
      const want = state !== "missing" ? "refused" : host === "claude-code" ? (original === "approved" ? TEXT.original : "refused") : original === "missing" ? "user" : "refused";
      assert.equal(answer(account, host, directory, host === "claude-code" ? "1.project" : "1.user"), want, JSON.stringify({ original, name, state, host }));
    }
  }
});

test("a sibling file alone never lets a call through: in a folder only the user policies cover, each name in each state stops all hosts there and below, and nowhere else", only, (t) => {
  const p = folder(t);
  for (const version of [V1, V2]) {
    const account = decode(version, HOSTS.map((host) => entry(host)));
    for (const name of Object.values(PROJECT_SIBLINGS)) for (const state of STRAY) {
      put(p, name, state, TEXT.codex);
      for (const host of HOSTS) {
        for (const directory of [p.project, p.sub]) assert.equal(answer(account, host, directory, "1.user"), state === "missing" ? "user" : "refused", [version, name, state, host].join(" "));
        assert.equal(answer(account, host, p.aside, "1.user"), "user", "the neighbouring folder is not affected");
      }
      put(p, name, "missing");
    }
  }
});

test("a reserved name nearer than the approved project stops the call, and one above the approved project does not reach into it", only, (t) => {
  const p = folder(t);
  put(p, PROJECT_CONFIG_NAME, "approved", TEXT.original); put(p, PROJECT_SIBLINGS.codex, "approved", TEXT.codex);
  const account = decode(V2, [entry("claude-code", { project: p.project, identity: p.identity }), entry("codex", { project: p.project, identity: p.identity, file: PROJECT_SIBLINGS.codex, text: TEXT.codex })]);
  for (const name of Object.values(PROJECT_SIBLINGS)) {
    const nearer = join(p.project, "src", name), above = join(p.root, name);
    writeFileSync(nearer, TEXT.codex);
    for (const host of HOSTS) { assert.equal(answer(account, host, p.sub), "refused", name + " " + host); }
    assert.equal(answer(account, "codex", p.project), TEXT.codex);
    rmSync(nearer);
    writeFileSync(above, TEXT.codex);
    assert.equal(answer(account, "codex", p.sub), TEXT.codex); assert.equal(answer(account, "claude-code", p.sub), TEXT.original);
    rmSync(above);
  }
});

test("aliases: a linked folder leads to the physical project and its own policies; a record that names the linked folder is refused", only, (t) => {
  const p = folder(t), alias = join(p.root, "alias");
  put(p, PROJECT_CONFIG_NAME, "approved", TEXT.original); put(p, PROJECT_SIBLINGS.codex, "approved", TEXT.codex);
  symlinkSync(p.project, alias);
  const rows = (project) => [entry("claude-code", { project, identity: p.identity }), entry("codex", { project, identity: p.identity, file: PROJECT_SIBLINGS.codex, text: TEXT.codex }), entry("cursor")];
  const account = decode(V2, rows(p.project)), linked = decode(V2, rows(alias));
  assert.equal(answer(account, "codex", alias), TEXT.codex);
  assert.equal(answer(account, "claude-code", join(alias, "src")), TEXT.original);
  for (const host of HOSTS) for (const directory of [p.project, alias, p.sub]) assert.equal(answer(linked, host, directory, host === "cursor" ? "1.user" : "1.project"), "refused", host);
});

test("a reserved name in another capitalization stops calls where the file system reads it as the same name", only, (t) => {
  const p = folder(t);
  writeFileSync(join(p.project, "IRONTRELLIS-HOOK.CODEX.JSON"), TEXT.codex);
  if (!existsSync(join(p.project, PROJECT_SIBLINGS.codex))) return t.skip("this file system tells the two spellings apart: another file, which nothing reads. Skipped, not passed; a Mac's usual volume runs the row.");
  for (const version of [V1, V2]) for (const host of HOSTS) assert.equal(answer(decode(version, HOSTS.map((h) => entry(h))), host, p.project, "1.user"), "refused");
});

// ---------------------------------------------------------------- the generic lookup, and the agent's hands off the names

test("the generic lookup names no host's sibling: beside the original it finds the original, without it the lookup stops there", only, (t) => {
  const p = folder(t);
  writeFileSync(join(p.root, PROJECT_CONFIG_NAME), TEXT.original);
  assert.equal(lookupConfigFile(p.sub).path, join(p.root, PROJECT_CONFIG_NAME), "control: nothing nearer, the walk goes on");
  for (const name of Object.values(PROJECT_SIBLINGS)) for (const state of STRAY.filter((s) => s !== "missing")) {
    put(p, name, state, TEXT.codex);
    const stop = lookupConfigFile(p.sub);
    assert.equal(stop.kind, "refused", name + " " + state);
    assert.equal(stop.path, join(p.project, name));
    put(p, PROJECT_CONFIG_NAME, "approved", TEXT.original);
    const beside = lookupConfigFile(p.sub);
    assert.notEqual(beside.kind, "refused", name + " " + state);
    assert.equal(beside.path, join(p.project, PROJECT_CONFIG_NAME));
    put(p, PROJECT_CONFIG_NAME, "missing"); put(p, name, "missing");
  }
});

test("before a route is chosen the agent can create none of the reserved policies, by a file tool or a shell command", only, (t) => {
  const p = folder(t), env = { HOME: p.root, IRONTRELLIS_HOME: join(p.root, "state"), PATH: "/usr/bin:/bin" };
  const said = (tool, input) => choiceProtection(env, tool, input, p.project);
  const setup = said("Write", { file_path: join(p.project, PROJECT_CONFIG_NAME), content: "{}" });
  assert.equal(typeof setup, "string");
  for (const name of Object.values(PROJECT_SIBLINGS)) for (const spelled of [name, name.toUpperCase()]) {
    assert.equal(said("Write", { file_path: join(p.project, spelled), content: "{}" }), setup, spelled);
    assert.equal(said("Write", { file_path: join(p.sub, spelled), content: "{}" }), setup, spelled);
    assert.equal(said("Bash", { command: "printf '{}' > src/" + spelled }), setup, spelled);
  }
  assert.equal(said("Write", { file_path: join(p.project, "irontrellis-hook.other.json"), content: "{}" }), undefined);
  assert.equal(said("Bash", { command: "printf '{}' > src/other.json" }), undefined);
});

const CHECKS = fileURLToPath(new URL("./support/reserved-policy-checks.mjs", import.meta.url));
test("with a policy in force the agent can touch none of the reserved policies: the same refusal as for the original name, in the project, below it, elsewhere and through a link",
  { skip: only.skip || (process.platform === "linux" && !disposableAccount() ? LINUX_ACCOUNT_SKIP : false) }, (t) => {
  // The rules ask for the account's guard folder. On macOS the test process binds a private checkout account home, as
  // test/mr545-account-path.test.mjs does; on a disposable Linux account an ordinary process answers from the account itself.
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "it-two-hosts-p-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let found;
  if (process.platform === "darwin") {
    if (seams.SEAMS_LIVE === true) seams.createAccountHomeForTests(realpathSync.native(tracked(mkdtempSync(join(tmpdir(), "it-two-hosts-account-")))));
    found = checks(root);
  } else {
    const r = spawnSync(process.execPath, [CHECKS, root], { env: { PATH: "/usr/bin:/bin", HOME: process.env.HOME }, encoding: "utf8", timeout: 60_000 });
    assert.equal(r.status, 0, r.stderr);
    found = JSON.parse(r.stdout);
  }
  assert.equal(found.original.length, 15);
  assert.ok(found.original.every((c) => c === "PROTECTED_PATH"), JSON.stringify(found.original));
  assert.deepEqual(found.reserved, Object.fromEntries(Object.values(PROJECT_SIBLINGS).map((name) => [name, found.original])));
  assert.equal(found.otherName, null);
  assert.equal(found.nameInText, null, "naming the file in a text is allowed, as for the original");
});

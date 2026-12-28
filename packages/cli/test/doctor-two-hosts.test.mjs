// Two project hosts, doctor's reader (Coordinator ruling 20261223T145547Z; Astra's set readers679): doctor accepts the version 2
// records the hook accepts and refuses the ones it refuses, and in a project with two policies it reports a FAIL exactly where the
// hook refuses a call. The doctor process gets a throwaway passwd home through a preload (support/doctor-record-home.mjs), so these
// are not unseamed rows. The hook's own answer comes from its account matcher, called here with the same record and folder.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmodSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { accountReportRows } from "../dist/hook-approvals.js";

const ACCOUNT = process.platform === "darwin" || process.platform === "linux";
const only = { skip: ACCOUNT ? false : "doctor reads no account record on this platform (accountPlatform)" };
const { CAPTURE_NAMES, decodeAccount } = await import(new URL("../../hooks/dist/guard-account.js", import.meta.url).href);
const { matchAccount } = await import(new URL("../../hooks/dist/guard-account-reader.js", import.meta.url).href);
const bin = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const PRELOAD = new URL("./support/doctor-record-home.mjs", import.meta.url).href;
const UID = ACCOUNT ? process.getuid() : 0;
const V1 = "irontrellis-guard-account/1", V2 = "irontrellis-guard-account/2", ORIGINAL = "irontrellis-hook.json", CODEX = "irontrellis-hook.codex.json", CURSOR = "irontrellis-hook.cursor.json";
const SETTINGS = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json", cursor: ".cursor/hooks.json" };
const digest = (text) => createHash("sha256").update(text).digest("hex");
const HEX = (c) => c.repeat(64);

function entry(host, home, { project = "/work", identity = "1:2", file = ORIGINAL, text = "{}", history = join(home, host + ".jsonl"), id = host === "codex" ? "2" : host === "cursor" ? "3" : "1", route = "hook" } = {}) {
  return {
    host, route, scope: "project", token: "1.project", project: { path: project, identity, config: { path: join(project, file), sha256: digest(text) } }, defaults: null,
    settings: join(project, SETTINGS[host]), entriesDigest: HEX("c"), runtime: "/opt/node/bin/node", runtimeIdentity: "3:4",
    launcher: { path: "/opt/pkg/bin/" + (route === "client" ? "irontrellis-hook-client.mjs" : "irontrellis-hook.mjs"), sha256: HEX("d") }, pluginPin: null,
    selectors: { capture: Object.fromEntries(CAPTURE_NAMES.map((name) => [name, null])), history, historyId: "0x" + HEX(id), stateHome: join(home, ".irontrellis"),
      failOpen: false, witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] },
  };
}
const image = (version, home, entries) => JSON.stringify({ version, uid: UID, home, entries }) + "\n";

test("doctor and the hook accept and refuse the same project rules of a version 1 and a version 2 record, in both orders", only, () => {
  const home = "/home/operator", claude = (over) => entry("claude-code", home, over), codex = (over) => entry("codex", home, { file: CODEX, ...over });
  const cases = { both: [claude(), codex()], "the original alone": [claude()], "the sibling alone": [codex()], "two originals": [claude(), codex({ file: ORIGINAL })],
    "another host's name": [claude(), codex({ file: CURSOR })], "an unreserved name": [claude(), codex({ file: "irontrellis-hook.other.json" })],
    "one history": [claude(), codex({ history: join(home, "claude-code.jsonl") })], "one history identity": [claude(), codex({ id: "1" })], "two root identities": [claude(), codex({ identity: "1:3" })],
    "two routes that agree": [claude(), codex(), codex({ route: "client" })], "two routes with different policies": [claude(), codex(), codex({ route: "client", text: "[]" })],
    "two routes with different histories": [claude(), codex(), codex({ route: "client", history: join(home, "x.jsonl") })] };
  const takes = (fn) => { try { fn(); return true; } catch { return false; } };
  const accepted = [];
  for (const [name, rows] of Object.entries(cases)) for (const version of [V1, V2, "irontrellis-guard-account/3"]) for (const entries of [rows, [...rows].reverse()]) {
    const text = image(version, home, entries), hook = takes(() => decodeAccount(text, UID, home));
    assert.equal(takes(() => accountReportRows(text, UID, home)), hook, name + ", " + version);
    if (hook && entries === rows) accepted.push(version.at(-1) + " " + name);
  }
  assert.deepEqual(accepted, ["2 both", "1 the original alone", "2 the original alone", "1 two originals", "2 two routes that agree"]);
});

/** doctor accepts a record only under folders that nobody else can write, so under a shared temporary folder the rows are named skips. */
function sharedAncestor(folder) {
  for (let at = folder; ; at = dirname(at)) {
    const st = lstatSync(at);
    if ((st.uid !== UID && st.uid !== 0) || (st.mode & 0o022) !== 0) return at;
    if (at === dirname(at)) return undefined;
  }
}
const shared = ACCOUNT ? sharedAncestor(realpathSync.native(tmpdir())) : undefined;
const REPLACED = { skip: !ACCOUNT ? only.skip : shared !== undefined ? "the temporary folder is under " + shared + ", which others can write or own: doctor stops at the record there. Set TMPDIR to a folder of this account alone. Skipped, not passed." : false };

function place(t) {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "doctor-two-hosts-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), guard = join(home, ".irontrellis", "guard"), project = join(root, "app"), sub = join(project, "src"), aside = join(root, "aside");
  mkdirSync(guard, { recursive: true, mode: 0o700 }); for (const dir of [home, join(home, ".irontrellis"), guard]) chmodSync(dir, 0o700);
  mkdirSync(sub, { recursive: true, mode: 0o700 }); mkdirSync(aside, { mode: 0o700 });
  const st = lstatSync(project, { bigint: true }), identity = st.dev + ":" + st.ino;
  const policy = (host, id) => JSON.stringify({ protocol: host, historyId: "0x" + HEX(id), history: join(home, host + ".jsonl") }) + "\n";
  const text = { [ORIGINAL]: policy("claude-code", "1"), [CODEX]: policy("codex", "2"), [CURSOR]: policy("cursor", "3") };
  const rows = [entry("claude-code", home, { project, identity, text: text[ORIGINAL] }), entry("codex", home, { project, identity, file: CODEX, text: text[CODEX] })];
  const record = (version, entries) => { const body = image(version, home, entries); writeFileSync(join(guard, "account.json"), body, { mode: 0o600 }); return decodeAccount(body, UID, home); };
  let n = 0;
  const put = (name, state) => {
    const path = join(project, name), target = join(aside, "t" + (++n));
    rmSync(path, { recursive: true, force: true });
    if (state === "missing") return;
    if (state === "folder") return mkdirSync(path);
    if (state === "approved" || state === "changed") return writeFileSync(path, text[name] + (state === "changed" ? " " : ""), { mode: 0o600 });
    writeFileSync(target, text[name], { mode: 0o600 });
    if (state === "second link") linkSync(target, path); else symlinkSync(target, path);
  };
  const doctor = (cwd = project) => {
    const proof = join(aside, "proof" + (++n));
    const result = spawnSync(process.execPath, ["--import", PRELOAD, bin, "doctor", "--offline", "--json"], { cwd, encoding: "utf8", timeout: 60_000,
      env: { HOME: home, PATH: "/usr/bin:/bin", TMPDIR: root, IRONTRELLIS_HOME: join(root, "state"), DOCTOR_RECORD_TEST_HOME: home, DOCTOR_RECORD_TEST_PROOF: proof } });
    assert.deepEqual(JSON.parse(readFileSync(proof, "utf8")), { homedir: home }, result.stderr);
    return JSON.parse(result.stdout).findings;
  };
  const refuses = (account, host, cwd = project) => { try { matchAccount(account, { host, route: "hook", token: "1.project" }, cwd); return false; } catch { return true; } };
  return { project, sub, text, rows, record, put, doctor, refuses };
}
const STOPS = new Set(["HOOKS_PROJECT_BLOCKS_HOST", "HOOKS_PROJECT_POLICY_MISSING", "HOOKS_SIBLING_UNAPPROVED", "HOOKS_BOUNDARY_UNVERIFIED", "HOOKS_USER_POLICY_INSIDE"]);
const stopsOf = (findings) => findings.filter((item) => STOPS.has(item.code));

test("two hosts in one project, replaced passwd home (a preload, not an unseamed row): doctor reports a FAIL exactly where the hook refuses one of the two hosts", REPLACED, (t) => {
  const p = place(t), account = p.record(V2, p.rows);
  const states = [];
  for (const original of ["approved", "changed", "missing", "link"]) for (const sibling of ["approved", "changed", "missing", "link", "second link", "folder"]) states.push([original, sibling, "missing"]);
  for (const stray of ["approved", "link", "folder"]) states.push(["approved", "approved", stray]);
  let quiet = 0;
  for (const [original, sibling, stray] of states) {
    p.put(ORIGINAL, original); p.put(CODEX, sibling); p.put(CURSOR, stray);
    for (const cwd of [p.project, p.sub]) {
      const at = JSON.stringify({ original, sibling, stray, below: cwd === p.sub }), refusal = ["claude-code", "codex"].filter((host) => p.refuses(account, host, cwd)), stops = stopsOf(p.doctor(cwd));
      if (refusal.length === 0 && sibling === "missing") { // claude-code goes on; codex cannot
        assert.fail("not reached: a missing sibling refuses codex " + at);
      }
      assert.equal(stops.length > 0, refusal.length > 0, at + " hook refuses " + refusal.join(",") + "; doctor: " + JSON.stringify(stops));
      assert.ok(stops.every((item) => item.level === "FAIL"), at);
      if (stops.length === 0) quiet++;
    }
  }
  assert.equal(quiet, 2, "only the project with both approved files and nothing else is free of a stop, from the root and from below");
});

test("two hosts in one project, replaced passwd home: with both files approved, each host's own policy and history are named", REPLACED, (t) => {
  const p = place(t);
  p.record(V2, p.rows); p.put(ORIGINAL, "approved"); p.put(CODEX, "approved");
  const named = p.doctor().filter((item) => item.code === "HOOKS_POLICY_RECORDED").map((item) => item.message);
  assert.equal(named.length, 2, JSON.stringify(named));
  assert.ok(named.some((m) => m.startsWith("claude-code ") && m.includes(JSON.stringify(join(p.project, ORIGINAL))) && m.includes("0x" + HEX("1"))));
  assert.ok(named.some((m) => m.startsWith("codex ") && m.includes(JSON.stringify(join(p.project, CODEX))) && m.includes("0x" + HEX("2"))));
});

test("a sibling that came with a checkout, replaced passwd home: doctor names the file, says that nobody approved it here and what to do, with a record and with none", REPLACED, (t) => {
  const p = place(t);
  const check = (what) => {
    const found = p.doctor().filter((item) => item.code === "HOOKS_SIBLING_UNAPPROVED");
    assert.equal(found.length, 1, what);
    assert.equal(found[0].level, "FAIL");
    assert.ok(found[0].message.startsWith(JSON.stringify(join(p.project, CURSOR)) + " has no project approval on this account."), found[0].message);
    assert.match(found[0].fix, /Review the file and its origin/);
  };
  p.put(CURSOR, "approved"); check("no record at all");
  p.record(V1, p.rows.slice(0, 1)); p.put(ORIGINAL, "approved"); check("version 1");
  p.record(V2, p.rows); p.put(CODEX, "approved"); check("version 2");
});

test("a recorded Node or hook program that is gone, replaced passwd home: doctor is a FAIL with the install command, only where the entry applies", REPLACED, (t) => {
  const p = place(t), hook = fileURLToPath(new URL("../../hooks/bin/irontrellis-hook.mjs", import.meta.url));
  const [claude, codex] = p.rows, there = { runtime: process.execPath, launcher: { ...claude.launcher, path: hook } };
  const put = (row, over) => { p.record(V2, [{ ...claude, ...there, ...row }, { ...codex, ...there, ...over }]); };
  const gone = (cwd) => p.doctor(cwd).filter((item) => item.code === "HOOKS_REINSTALL_NEEDED");
  p.put(ORIGINAL, "approved"); p.put(CODEX, "approved");
  put(); assert.deepEqual(gone(), [], "both programs are there");
  const node = join(dirname(p.project), "removed node", "bin", "node"), launcher = { ...claude.launcher, path: join(dirname(p.project), "removed", "bin", "irontrellis-hook.mjs") };
  for (const [row, named] of [[{ runtime: node }, [node]], [{ launcher }, [launcher.path]], [{ runtime: node, launcher }, [node, launcher.path]]]) {
    put(row);
    for (const cwd of [p.project, p.sub]) {
      const found = gone(cwd);
      assert.deepEqual(found.map((item) => item.level), ["FAIL"], JSON.stringify(found));
      assert.ok(found[0].message.startsWith("Account entry 1 (claude-code, hook, project) ") && named.every((path) => found[0].message.includes(JSON.stringify(path))), found[0].message);
      assert.ok(found[0].message.endsWith("The hook cannot start. The host decides whether calls proceed. Keep host permissions restrictive until you reinstall and verify the hook."), found[0].message);
      const words = spawnSync("/bin/sh", ["-c", "set -- " + found[0].fix.slice(found[0].fix.lastIndexOf("irontrellis-hook install")) + "; printf '%s\\n' \"$@\""], { encoding: "utf8", env: { PATH: "/usr/bin:/bin" } });
      assert.deepEqual(words.stdout.trimEnd().split("\n"), ["irontrellis-hook", "install", "claude-code", "--scope", "project", "--dir", p.project, "--write"]);
    }
    assert.deepEqual(gone(dirname(p.project)), [], "an entry of another project is not this folder's finding");
  }
});

test("a policy changed after its approval, replaced passwd home: doctor is a FAIL with the install command, as the hook refuses", REPLACED, (t) => {
  const p = place(t), account = p.record(V1, p.rows.slice(0, 1));
  const stale = () => p.doctor().filter((item) => item.code === "HOOKS_CONFIG_STALE");
  p.put(ORIGINAL, "approved");
  assert.deepEqual([p.refuses(account, "claude-code"), stale()], [false, []]);
  p.put(ORIGINAL, "changed");
  assert.equal(p.refuses(account, "claude-code"), true, "the hook refuses the call");
  const found = stale();
  assert.deepEqual(found.map((item) => item.level), ["FAIL"], JSON.stringify(found));
  assert.match(found[0].fix, /^Review the file first\. If the change is yours, approve it by installing again\. If not, restore the reviewed file\. /);
  assert.ok(found[0].fix.endsWith("irontrellis-hook install claude-code --scope project --dir " + p.project + " --write"), found[0].fix);
});

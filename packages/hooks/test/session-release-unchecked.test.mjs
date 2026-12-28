// session list and session release --all name every record that they could not check: a key may still be held in it.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { main } from "../dist/cli.js";
import { loadConfigFile } from "../dist/config.js";
import { sessionFileName } from "../dist/paths.js";
import { admitSession, openOwner } from "../dist/hook.js";
import { cursor } from "../dist/protocols/cursor.js";
import { init } from "../dist/setup.js";

async function prepared(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-unchecked-")), project = join(root, "app"), config = join(project, "irontrellis-hook.json");
  mkdirSync(project, { mode: 0o700 });
  const { history } = await init({ protocol: cursor, project, stateHome: join(root, "state"), allow: [], force: false, acceptSameUserRisk: false, now: Date.now, expiresAt: Date.now() + 86_400_000 });
  const loaded = loadConfigFile(config), folder = history + ".sessions", file = (host) => join(folder, sessionFileName(host));
  await admitSession(openOwner(loaded, Date.now, "admin"), loaded, "readable", Date.now());
  // An earlier session of the same agent, still with its key.
  const other = { ...JSON.parse(readFileSync(file("readable"), "utf8")), sessionId: "session:earlier", hostSessionId: "earlier" };
  writeFileSync(file("earlier"), JSON.stringify(other), { mode: 0o600 });
  t.after(() => { try { chmodSync(folder, 0o700); } catch { /* gone */ } rmSync(root, { recursive: true, force: true }); });
  const run = async (...argv) => {
    const stdout = new PassThrough(), stderr = new PassThrough();
    const code = await main(argv, { stdin: process.stdin, stdout, stderr, env: { IRONTRELLIS_HOOK_CONFIG: config }, cwd: project });
    return { code, out: String(stdout.read() ?? ""), err: String(stderr.read() ?? "") };
  };
  const held = (host) => typeof JSON.parse(readFileSync(file(host), "utf8")).privateKey === "string";
  return { file, folder, run, held };
}
/** A record that is there and cannot be read: no permission, or (Windows) a folder in its place. */
const unreadable = (path) => { if (process.platform === "win32") mkdirSync(path); else { writeFileSync(path, "{}", { mode: 0o600 }); chmodSync(path, 0); } };
const named = (r, path) => assert.ok(r.err.includes("a session key may still be held") && r.err.includes(JSON.stringify(path)), r.err);

test("session list and release --all with a readable, an unreadable and a damaged record: the rest is released, both are named, exit 1", async (t) => {
  const s = await prepared(t);
  assert.deepEqual([(await s.run("session", "list")).code, (await s.run("session", "list")).err], [0, ""]);
  unreadable(s.file("closed"));
  writeFileSync(s.file("damaged"), '{"version":"irontrellis-se', { mode: 0o600 });
  const list = await s.run("session", "list"), json = await s.run("session", "list", "--json"), all = await s.run("session", "release", "--all");
  for (const r of [list, json, all]) { assert.equal(r.code, 1); named(r, s.file("closed")); named(r, s.file("damaged")); }
  assert.match(list.out, /readable/);
  assert.deepEqual(JSON.parse(json.out).map((e) => e.hostSessionId).sort(), ["earlier", "readable"], "the JSON keeps its form");
  assert.match(all.out, /^released readable \(session:readable\)$/m);
  assert.match(all.out, /^released earlier \(session:earlier\)$/m);
  assert.deepEqual([s.held("readable"), s.held("earlier")], [false, false]);
});

test("release of one host session is not held up by another record, and names its own when it cannot be checked", async (t) => {
  const s = await prepared(t);
  writeFileSync(s.file("damaged"), "[]", { mode: 0o600 });
  assert.deepEqual(await s.run("session", "release", "earlier"), { code: 0, out: "released earlier (session:earlier)\n", err: "" });
  const own = await s.run("session", "release", "damaged");
  assert.deepEqual([own.code, own.out], [1, "nothing released\n"]);
  named(own, s.file("damaged"));
  assert.equal(s.held("readable"), true);
});

test("a sessions folder that cannot be read is not an empty list; a missing one is", async (t) => {
  const s = await prepared(t);
  rmSync(s.folder, { recursive: true });
  assert.deepEqual([(await s.run("session", "list")).code, (await s.run("session", "list")).err], [0, ""]);
  writeFileSync(s.folder, "not a folder");
  for (const argv of [["session", "list"], ["session", "release", "--all"]]) {
    const r = await s.run(...argv);
    assert.equal(r.code, 1);
    named(r, s.folder);
    assert.doesNotMatch(r.out, /no session keys held/);
  }
});

test("a record that cannot be rewritten is named, and the others are still reported as released", { skip: process.platform === "win32" ? "folder permissions of POSIX" : process.getuid() === 0 ? "root writes everywhere" : false }, async (t) => {
  const s = await prepared(t);
  chmodSync(s.folder, 0o500);
  const r = await s.run("session", "release", "--all");
  assert.equal(r.code, 1);
  named(r, s.file("readable"));
  assert.match(r.err, /its key could not be removed \(E[A-Z]+\)/);
  assert.equal(r.out, "nothing released\n");
  assert.equal(s.held("readable"), true);
});

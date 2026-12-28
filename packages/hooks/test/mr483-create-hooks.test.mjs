// MR-483 item 4 (the CREATE_NEW finding, hooks): Windows' CREATE_NEW ("wx", O_CREAT|O_EXCL) follows a symbolic link at the
// final name to a missing target and CREATES the target; POSIX O_EXCL never follows. hooks/src/setup.ts made three new files
// with a plain "wx" open: the project-local state folder's .gitignore (a fixed name), the config's temporary file and the
// settings file's temporary file (random names). Each now goes through paths.ts openNewFileAtName: the file at the name or a
// refusal (PRIVATE_FILE_REFUSED) that NAMES the link's target, where Windows may have left an empty file; nothing of ours is
// written into it, and the link is never removed through. CREATE_NEW is modelled on this POSIX host as in
// mr481-paths-strict.test.mjs (createNewFollowsLinks), with the planted link put at the name just before the open (a fixed
// name in a folder the guard has just made, or a random name guessed). Red first at a0ef71ee: the target received the
// .gitignore text, the config or the settings, and the link was renamed into place. Contrast: no link, the files are written.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const here = fileURLToPath(new URL(".", import.meta.url));
const setup = await import("../dist/setup.js");
const { CONFIG_FILE } = await import("../dist/config.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const { homeEnv } = await import("./support/home-env.mjs");
// MR-464: this process's own home is a folder the test made, never the real profile.
const PROCESS_HOME = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483c-home-")));
Object.assign(process.env, homeEnv(PROCESS_HOME));
process.on("exit", () => fs.rmSync(PROCESS_HOME, { recursive: true, force: true }));
const claudeCode = PROTOCOLS["claude-code"];
const launcher = resolve(here, "../bin/irontrellis-hook.mjs");
const SKIP = process.platform === "win32" && "the CREATE_NEW model needs a symbolic link (the symlink privilege on Windows): the r-runs carry the real Windows case";

/**
 * Windows' CREATE_NEW on this POSIX host (as mr481-paths-strict.test.mjs's createNewFollowsLinks): an exclusive-create open
 * ("wx", or O_EXCL in numeric flags) at a name that is a symbolic link opens the link's target instead, creating it. `plantAt`
 * names where the planter's link goes and to what (a missing file): it is made just before that open, as a planter racing
 * to the name. Every other open is the real one.
 */
function createNewFollowsLinks(t, plantAt = () => undefined) {
  const real = fs.openSync;
  const state = { planted: [] };
  fs.openSync = function (p, flags, ...rest) {
    const exclusive = (typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0) || (typeof flags === "string" && flags.includes("x"));
    if (typeof p === "string" && exclusive) {
      const target = plantAt(resolve(p));
      if (target !== undefined && !state.planted.some((x) => x.name === resolve(p))) { fs.symlinkSync(target, p); state.planted.push({ name: resolve(p), target }); }
      let st; try { st = fs.lstatSync(p); } catch { st = undefined; }
      if (st?.isSymbolicLink()) {
        const to = resolve(join(p, ".."), fs.readlinkSync(p));
        return real.call(this, to, typeof flags === "number" ? flags & ~(fs.constants.O_NOFOLLOW ?? 0) : flags, ...rest);
      }
    }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; fs.openSync = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
function scratch(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483c-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(join(root, "victim"), { recursive: true });
  return root;
}
const initOptions = (root, project, history = "history.jsonl") => ({ protocol: claudeCode, project, history, stateHome: join(root, "state"), owner: undefined, controller: undefined,
  agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
/** The refusal, the stray file and the link, as the Coordinator's rule asks: named, empty, left as it was. */
function strayChecks(refusal, name, target) {
  assert.equal(refusal?.code, "PRIVATE_FILE_REFUSED", String(refusal?.message ?? refusal));
  assert.ok(refusal.message.includes(`Windows may have created an empty file at ${target} (named from the link; check it before removing anything)`), refusal.message);
  assert.ok(fs.existsSync(target), "premise: the modelled CREATE_NEW created the target");
  assert.equal(fs.statSync(target).size, 0, "nothing of ours was written into the target");
  assert.ok(fs.lstatSync(name).isSymbolicLink(), "the link is left as it was (never removed through)");
}

test("MR-483 setup.ts init, the state folder's .gitignore (a fixed name): a link planted at it is refused, naming the stray target", { skip: SKIP }, async (t) => {
  const root = scratch(t), project = join(root, "project"), target = join(root, "victim", "ignore");
  fs.mkdirSync(project, { recursive: true, mode: 0o700 });
  const st = createNewFollowsLinks(t, (p) => basename(p) === ".gitignore" ? target : undefined);
  let refusal;
  try { await setup.init(initOptions(root, project, "state/history.jsonl")); } catch (error) { refusal = error; }
  st.restore();
  assert.equal(st.planted.length, 1, "the planter's link was put at the .gitignore name");
  strayChecks(refusal, join(project, "state", ".gitignore"), target);
});

test("MR-483 setup.ts init, the config's temporary file: a link at its name never becomes the config; refused, naming the stray target", { skip: SKIP }, async (t) => {
  const root = scratch(t), project = join(root, "project"), target = join(root, "victim", "config");
  fs.mkdirSync(project, { recursive: true, mode: 0o700 });
  const st = createNewFollowsLinks(t, (p) => dirname(p) === project && basename(p).startsWith(`${CONFIG_FILE}.irontrellis-`) && p.endsWith(".tmp") ? target : undefined);
  let refusal;
  try { await setup.init(initOptions(root, project)); } catch (error) { refusal = error; }
  st.restore();
  assert.equal(st.planted.length, 1, "the planter's link was put at the temporary name");
  strayChecks(refusal, st.planted[0].name, target);
  assert.equal(fs.lstatSync(join(project, CONFIG_FILE), { throwIfNoEntry: false }), undefined, "no config was put in place (a0ef71ee: the link was renamed into place as the config)");
});

test("MR-483 setup.ts install, the settings file's temporary file: a link at its name never becomes the settings; refused, naming the stray target", { skip: SKIP }, (t) => {
  const root = scratch(t), project = join(root, "project"), dir = join(project, ".claude"), target = join(root, "victim", "settings");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(join(dir, "settings.json"), "{\"theirs\": true}\n");
  const before = fs.readFileSync(join(dir, "settings.json"));
  const st = createNewFollowsLinks(t, (p) => dirname(p) === dir && basename(p).startsWith(".settings.json.irontrellis-") ? target : undefined);
  let refusal;
  try { setup.install(claudeCode, project, `${process.execPath} ${launcher}`, true, { exec: [process.execPath, launcher] }); } catch (error) { refusal = error; }
  st.restore();
  assert.equal(st.planted.length, 1, "the planter's link was put at the temporary name");
  strayChecks(refusal, st.planted[0].name, target);
  assert.deepEqual(fs.readFileSync(join(dir, "settings.json")), before, "the settings file is unchanged (a0ef71ee: the link was renamed over it)");
});

test("MR-483 setup.ts contrast: with no link at the names, init writes the .gitignore and the config, and install the settings", { skip: SKIP }, async (t) => {
  const root = scratch(t), project = join(root, "project");
  fs.mkdirSync(project, { recursive: true, mode: 0o700 });
  createNewFollowsLinks(t);
  await setup.init(initOptions(root, project, "state/history.jsonl"));
  assert.ok(fs.lstatSync(join(project, "state", ".gitignore")).isFile());
  assert.ok(fs.lstatSync(join(project, CONFIG_FILE)).isFile());
  setup.install(claudeCode, project, `${process.execPath} ${launcher}`, true, { exec: [process.execPath, launcher] });
  assert.ok(fs.lstatSync(join(project, ".claude", "settings.json")).isFile());
});

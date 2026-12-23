// macOS gives every user a temporary folder under /var/folders, and /var is a link to /private/var. A host can name a project
// there in either spelling. The guard must give the same answers for both, with its state folder and TMPDIR there too.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readlinkSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { events, newProject, runSync } from "./support/step1-harness.mjs";

const PHYSICAL = "/private/var/folders/", cc = events["claude-code"];
const skip = process.platform !== "darwin" ? "macOS only: /var is a link to /private/var there" : false;

test("macOS: a project, its state folder and TMPDIR under /var/folders: an allowed call passes and a call that is not granted is refused, by the physical path and through the /var link", { skip, timeout: 240_000 }, (t) => {
  const p = newProject({ allow: "run-shell" });
  if (!p.root.startsWith(PHYSICAL)) { t.skip("this run's TMPDIR is not under /var/folders: " + p.root); return; }
  assert.equal(readlinkSync("/var"), "private/var", "premise: /var is a link");
  assert.ok(p.home.startsWith(PHYSICAL) && existsSync(p.home), "premise: the state folder is there too");
  const temporary = realpathSync.native(tmpdir());
  assert.ok(temporary.startsWith(PHYSICAL), "premise: this run's TMPDIR is there: " + temporary);
  const linked = (path) => { assert.ok(path.startsWith(PHYSICAL), path); return path.slice("/private".length); };
  for (const [name, dir, tmp] of [["physical", p.dir, temporary], ["through /var", linked(p.dir), linked(temporary)]]) {
    const q = { ...p, dir }, session = "s-" + name.replaceAll(/[^a-z]/g, ""), env = { TMPDIR: tmp };
    const call = (event, payload) => runSync(q, ["claude-code", event], { stdin: JSON.stringify(payload), env });
    const started = call("SessionStart", cc.start(q, session));
    assert.equal(started.code, 0, name + ": the session starts: " + started.stderr);
    const allowed = call("PreToolUse", cc.tool(q, "Bash", { command: "ls" }, session));
    assert.deepEqual([allowed.code, allowed.stdout], [0, ""], name + ": the granted call: " + allowed.stderr);
    assert.match(allowed.stderr, /IronTrellis · ALLOW: claude-code run-shell/, name);
    const refused = call("PreToolUse", cc.tool(q, "Write", { file_path: join(dir, "a.txt"), content: "x" }, session));
    assert.equal(refused.code, 2, name + ": the call that is not granted: " + refused.stderr);
    assert.match(refused.stderr, /IronTrellis · DENY: .*ACTION_NOT_ALLOWED/s, name);
    const own = call("PreToolUse", cc.tool(q, "Write", { file_path: join(dir, "irontrellis-hook.json"), content: "{}" }, session));
    assert.equal(own.code, 2, name + ": IronTrellis's own configuration stays protected: " + own.stderr);
    assert.match(own.stderr, /IronTrellis · DENY: protected: .*\(PROTECTED_PATH\)/, name + ": by the protective rule, not for the missing grant");
    const ended = call("SessionEnd", cc.end(q, session));
    assert.equal(ended.code, 0, name + ": the session ends: " + ended.stderr);
  }
});

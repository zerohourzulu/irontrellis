// A session that ended while its calls were refused keeps its key, and the next session is not admitted. The installation says
// so and prints the release command. The words of the printed line are read by a shell and run from another directory; its variable
// goes to the child in the environment, because the spawn guard refuses one that a command line sets.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { admitSession, init, loadConfigFile, openOwner, PROTOCOLS } from "../dist/index.js";
import { heldSessionText } from "../dist/setup.js";
import { spawnSync } from "./support/spawn-guard.mjs";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const POSIX = { skip: process.platform === "win32" ? "the reviewed installation is for macOS and Linux" : false };

test("an installation names a session key that is still held and its release command, which works from another directory", POSIX, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "held-session-"))));
  const project = join(root, "my app's folder"), stateHome = join(root, "state"), away = join(root, "away");
  for (const dir of [project, stateHome, away]) mkdirSync(dir, { mode: 0o700 });
  const now = Date.now;
  await init({ protocol: PROTOCOLS["claude-code"], project, stateHome, allow: [], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: false, now });
  const file = join(project, "irontrellis-hook.json"), config = loadConfigFile(file);
  assert.equal(heldSessionText(file, now()), undefined, "no session key: nothing to say");
  const type = (line) => {
    const shell = spawnSync("/bin/sh", ["-c", "for word in " + line.replace("IRONTRELLIS_HOOK_CONFIG=", "") + "; do printf '%s\\n' \"$word\"; done"], { encoding: "utf8", env: { ...process.env, HOME: root } });
    const [named, program, ...args] = shell.stdout.trimEnd().split("\n");
    assert.deepEqual([line.startsWith("IRONTRELLIS_HOOK_CONFIG="), named, program], [true, file, "irontrellis-hook"], line + shell.stderr);
    return spawnSync(process.execPath, [BIN, ...args], { cwd: away, encoding: "utf8", timeout: 60_000,
      env: { ...process.env, HOME: root, IRONTRELLIS_HOME: stateHome, IRONTRELLIS_HOOK_CONFIG: named, NO_COLOR: "1" } });
  };

  for (const id of ["review", "Design review"]) {
    assert.equal((await admitSession(openOwner(config, now), config, id, now())).admitted, true);
    const text = heldSessionText(file, now());
    assert.match(text, /^A session key of this agent is still held\. Until it is released or expires, no other session of this agent is admitted\.\nIf that session is still open in the host, leave its key\. /);
    assert.equal((await admitSession(openOwner(config, now), config, "next", now())).admitted, false, "the next session is locked out, as the text says");
    const lines = text.split("\n").slice(2);
    assert.equal(lines.length, 1);
    const released = type(lines[0]);
    assert.deepEqual([released.status, released.stdout.startsWith("released " + id + " ")], [0, true], released.stdout + released.stderr);
    assert.equal(heldSessionText(file, now()), undefined, "released: nothing to say");
  }

  rmSync(config.history);
  const unread = heldSessionText(file, now()).split("\n");
  assert.equal(unread[0], "Could not check whether a session key is still held. Check it with:");
  assert.doesNotMatch(unread.join("\n"), /release /);
});

// L7: exercise runHook's launcher selection and its real warning finalizer with a private, single-owner project.
// This is an integration check of the selected reply, not a front process or deadline measurement.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { init, openOwner, PROTOCOLS, runHook } from "../dist/index.js";
import { FRAME_MAX_BYTES, parseFrame, replyOf, routeOf, sessionFrame, takeFrames, validSessionReply } from "../dist/front.js";
import { tracked } from "./support/tmp.mjs";

test("L7 runHook keeps the session opening and release usable with a final owner warning", async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "l7w-"))));
  const project = join(root, "app"), stateHome = join(root, "state"), home = join(root, "home");
  for (const dir of [project, stateHome, home]) mkdirSync(dir, { mode: 0o700 });
  const protocol = PROTOCOLS["claude-code"], now = Date.now;
  const env = { HOME: home, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: stateHome, NO_COLOR: "1" };
  const previous = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = stateHome;
  try {
    await init({ protocol, project, stateHome, allow: [], expiresAt: now() + 86_400_000,
      force: false, acceptSameUserRisk: false, now });
    const route = { ...routeOf(protocol.id, env, project), kind: "launcher" };
    const base = { session_id: "l7-single-owner", cwd: project, permission_mode: "default" };
    async function event(name, payload, room) {
      // Supply a synthetic diagnostic through HookIo's public warning callback. Only the full reply
      // and the warning *together* exceed L3. Dropping the framed flag or finalize argument loses the reply.
      const warning = "W".repeat(FRAME_MAX_BYTES - room);
      const began = performance.now();
      let owner;
      try {
        const reply = await runHook(protocol, name, { ...base, hook_event_name: name, ...payload }, {
          env, cwd: project, now, route: { ...route, elapsed: () => performance.now() - began },
          ownerFor(c, clock, onWarning) {
            assert.equal(owner, undefined);
            owner = openOwner(c, clock);
            onWarning(warning);
            return owner;
          },
        });
        assert.ok(owner);
        assert.equal(reply.exitCode, 0);
        assert.equal(reply.stderr.split(warning).length, 2, "final warning included exactly once");
        assert.ok(reply.stderr.endsWith(warning + "\n"));
        const bytes = sessionFrame(reply, name === "SessionEnd");
        const { frames, rest } = takeFrames(bytes);
        assert.equal(rest.length, 0);
        assert.equal(frames.length, 1);
        const frame = replyOf(parseFrame(frames[0]));
        assert.ok(validSessionReply(protocol.id, name, frame));
        assert.equal(frame.exitCode, 0, "no frame-level fallback");
        assert.ok(frame.stdout === reply.stdout && frame.stderr === reply.stderr);
        return { stdout: frame.stdout, beforeWarning: frame.stderr.slice(0, -warning.length - 1) };
      } finally { owner?.close(); }
    }
    const start = await event("SessionStart", { source: "startup" }, 465);
    assert.match(start.stdout, /opening context too long/);
    const end = await event("SessionEnd", { reason: "x".repeat(2048) }, 1024);
    assert.match(end.beforeWarning, /summary too long/);
    assert.match(end.beforeWarning, /Session key released\.\n$/);
  } finally {
    if (previous === undefined) delete process.env.IRONTRELLIS_HOME;
    else process.env.IRONTRELLIS_HOME = previous;
  }
});

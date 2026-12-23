// Ordinary sources only. The production C feeder execs the Node frame
// reader in place. No resident process, host delivery or client install.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { createHash } from "node:crypto";
import { closeSync, mkdtempSync, openSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { FRONT_COMBINATIONS, GUARD_EVENTS, frontIsOn } from "../bin/guard-events.mjs";
import { checkClient, observeClient } from "../contrib/check-guard-client.mjs";
import { nodeGuardBudget } from "../dist/guard-clock.js";

const supported = process.platform === "darwin" || process.platform === "linux";
const support = name => fileURLToPath(new URL("./support/step1b-feeder-" + name, import.meta.url));
const digest = buffer => createHash("sha256").update(buffer).digest("hex");

// What Node's own collector makes of /dev/null for one route, run in a process of its OWN. The budget's origin is the
// process's start (src/front.ts:1065-1068 frontOrigin; src/guard-clock.ts:53-56, :70-72), and a complete input is "ready to
// send" only while that age is at most GUARD_LAST_SEND_MS, 1,750 ms (src/guard-input.ts:101; src/guard-wait.ts:16). That is a
// bound on ONE hook call, which is one process. Before, this row asked the collector inside the test process, after the first
// two tests and its own C compile, so "ready" depended on the whole file having taken under 1,750 ms: it failed under load
// (MR586-AC-04 item 8, 22e32d28) and said nothing about the feeder. Now each route gets a fresh process, as a hook call does.
const NODE_NULL = [
  'import { createHash } from "node:crypto";',
  'import { createReadStream } from "node:fs";',
  "const { nodeGuardBudget } = await import(" + JSON.stringify(new URL("../dist/guard-clock.js", import.meta.url).href) + ");",
  "const { collectGuardInput } = await import(" + JSON.stringify(new URL("../dist/guard-input.js", import.meta.url).href) + ");",
  "const { budget } = nodeGuardBudget(process.argv.slice(-2));",
  "const out = { budget: budget !== undefined };",
  "if (budget) {",
  '  const got = await collectGuardInput(createReadStream("/dev/null"), budget);',
  "  out.ageMs = budget.elapsed();",
  "  out.refused = got.refused ?? null;",
  "  out.ready = Buffer.isBuffer(got.input?.requestInput);",
  "  out.requestBytes = got.input?.requestInput?.length ?? null;",
  "  if (got.input) {",
  "    const chunks = [];",
  "    for await (const bytes of got.input.take()) chunks.push(bytes);",
  "    const body = Buffer.concat(chunks);",
  "    out.bytes = body.length;",
  '    out.sha256 = createHash("sha256").update(body).digest("hex");',
  "  }",
  "}",
  "console.log(JSON.stringify(out));",
].join("\n");

function compile(t, source) {
  const tmp = mkdtempSync(join(tmpdir(), "irontrellis-feeder-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  const exe = join(tmp, "program");
  const build = spawnSync("cc", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic",
    source, "-o", exe], { encoding: "utf8", timeout: 30000 });
  if (build.error?.code === "ENOENT") return t.skip("no C compiler on PATH");
  assert.ifError(build.error);
  assert.equal(build.status, 0, build.stderr);
  return exe;
}

test("rc.4 declines native installation on every platform before any preflight", () => {
  const reason = "HOOKS_LAUNCHER_UNSUPPORTED. IronTrellis 1.0.0-rc.4 does not include a C client. Reinstall the ordinary hook.";
  assert.throws(() => checkClient(), { message: reason });
  const file = fileURLToPath(new URL("../contrib/check-guard-client.mjs", import.meta.url));
  const cli = spawnSync(process.execPath, [file], { encoding: "utf8", timeout: 30000 });
  assert.ifError(cli.error);
  assert.equal(cli.status, 1);
  assert.equal(cli.stdout, "");
  assert.equal(cli.stderr, reason + "\n");
});

test("native preflight checks clocks, paired launchers and feeder descriptor access", {
  skip: supported ? false : "native preflight supports macOS and Linux",
}, t => {
  const checker = compile(t, fileURLToPath(new URL("../contrib/guard-check.c", import.meta.url)));
  if (!checker) return;
  const fallback = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
  const observation = observeClient(checker, fallback);
  assert.equal(observation.clocks, "available");
  assert.equal(observation.pair, "matched");
  assert.equal(observation.qualified, false);
  t.diagnostic(observation.key);
});

test("native feeder agrees with Node on /dev/null and complete binary streams", {
  skip: supported ? false : "native feeder supports macOS and Linux",
}, async t => {
  const expectedFront = [
    "claude-code/linux/entry",
    "claude-code/darwin/entry",
    "codex/linux/entry",
    "codex/darwin/entry",
  ];
  assert.equal(Object.isFrozen(FRONT_COMBINATIONS), true);
  assert.deepEqual(FRONT_COMBINATIONS, expectedFront);
  const expectedEvents = {
    "claude-code": ["PreToolUse"],
    codex: ["PreToolUse"],
    cursor: ["beforeShellExecution", "beforeMCPExecution", "preToolUse"],
  };
  assert.deepEqual(GUARD_EVENTS, expectedEvents);
  const pluginCommand = ["plugin", "claude-code", "PreToolUse"];
  assert.equal(frontIsOn(pluginCommand), false);
  const pluginBudget = nodeGuardBudget(pluginCommand);
  assert.equal("budget" in pluginBudget, false);
  assert.equal(pluginBudget.refusal.code, "HOOK_TIME_LIMIT");
  assert.equal(pluginBudget.diagnostic, "time budget could not be established");
  let expectedRoutes = 0;
  for (const [host, events] of Object.entries(expectedEvents)) {
    const enabled = expectedFront.includes([host, process.platform, "entry"].join("/"));
    for (const event of events) {
      const command = [host, event];
      for (const platform of ["linux", "darwin"]) {
        assert.equal(frontIsOn(command, platform), expectedFront.includes([host, platform, "entry"].join("/")));
      }
      assert.equal(frontIsOn(command), enabled);
      if (enabled) {
        expectedRoutes++;
      } else {
        const result = nodeGuardBudget(command);
        assert.equal("budget" in result, false);
        assert.equal(result.refusal.code, "HOOK_TIME_LIMIT");
        assert.equal(result.diagnostic, "time budget could not be established");
      }
    }
  }
  const exe = compile(t, support("bytes.c"));
  if (!exe) return;
  let routes = 0;
  for (const [host, events] of Object.entries(GUARD_EVENTS)) {
    for (const event of events) {
      const args = [host, event];
      if (!frontIsOn(args)) continue;
      // Node's side, in a process of its own per route (see NODE_NULL above): the same collector, the same assertions.
      const node = spawnSync(process.execPath, ["--input-type=module", "-e", NODE_NULL, ...args], { encoding: "utf8", timeout: 30000 });
      assert.ifError(node.error);
      assert.equal(node.status, 0, host + " " + event + " " + node.stderr);
      const collected = JSON.parse(node.stdout);
      assert.equal(collected.budget, true, host + " " + event);
      assert.equal(collected.refused, null, host + " " + event + " at " + collected.ageMs + " ms");
      assert.equal(collected.ready, true, host + " " + event + ": the complete empty input is ready to send (at " + collected.ageMs + " ms of the process)");
      assert.equal(collected.requestBytes, 0);
      assert.equal(collected.bytes, 0);
      const body = Buffer.alloc(0);
      assert.equal(collected.sha256, digest(body));
      const fd = openSync("/dev/null", "r");
      try {
        // MR-586 addendum 18 (S1): the C program becomes Node on a script that imports dist/, so it is a checked start:
        // the test condition and a scratch HOME and nothing else (it was an empty environment through "plain").
        const ret = spawnSync(exe, [process.execPath, support("reader.mjs"), ...args], {
          stdio: [fd, "pipe", "pipe"], env: withTestCondition({ HOME: process.env.HOME }), timeout: 30000, encoding: "utf8",
        });
        assert.ifError(ret.error);
        assert.equal(ret.status, 0, host + " " + event + " " + ret.stderr);
        assert.equal(ret.stderr, "");
        assert.deepEqual(JSON.parse(ret.stdout), { pid: ret.pid, bytes: 0, sha256: digest(body) });
        routes++;
      } finally { closeSync(fd); }
    }
  }
  assert.equal(routes, expectedRoutes);
  const cross = spawnSync(process.execPath, [support("cross.mjs"), exe], {
    encoding: "utf8", timeout: 120000,
  });
  assert.ifError(cross.error);
  assert.equal(cross.status, 0, cross.stderr);
  const { results } = JSON.parse(cross.stdout);
  const resultsPerRoute = 9;
  assert.equal(results.length, expectedRoutes * resultsPerRoute);
  assert.ok(results.every(r => r.equal && r.samePid));
  t.diagnostic(routes + " null-device comparisons and " + results.length + " complete pipe comparisons");
});

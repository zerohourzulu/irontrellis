// Local observations of ordinary installed routes only. The checkout's
// existing timing record gives the front PID, arguments and two starts.
// No preload, hook changes, guard exchange or session timing qualification.
import assert from "node:assert/strict";
import { spawnSync } from "./spawn-guard.mjs";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { HOOK_TIMEOUTS, frontIsOn, isGuardEvent, frontLimitMs } from "../../bin/guard-events.mjs";

const binary = resolve(process.argv[2]);
const root = mkdtempSync(join(resolve(process.argv[3]), "ordinary-"));
const rounds = Number(process.argv[4] ?? 1);
assert.ok(Number.isSafeInteger(rounds) && rounds > 0);
const fallback = realpathSync(fileURLToPath(new URL("../../bin/irontrellis-hook.mjs", import.meta.url)));
const sha = data => createHash("sha256").update(data).digest("hex");
const results = [], eligible = [];
const home = join(root, "home");
mkdirSync(home, { mode: 0o700 });
const env = {
  HOME: home, IRONTRELLIS_HOME: join(home, "state"), IRONTRELLISD_FALLBACK: fallback,
  PATH: dirname(process.execPath) + ":/usr/bin:/bin", TMPDIR: root, NODE_OPTIONS: "--conditions=irontrellis-test", IRONTRELLIS_TEST_RUN: "with-test-seams-v1", // MR-586 addendum 11: every start here carries the test condition
};
const command = spawnSync(binary, ["--version"], { cwd: home, env, input: Buffer.alloc(0), timeout: 15000 });
const version = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url))).version;
assert.equal(command.status, 0);
assert.equal(command.stdout.toString().trim(), version);

function run(program, cwd, args, data) {
  const timing = mkdtempSync(join(root, "timing-"));
  const options = {
    cwd, input: data, timeout: 35000,
    // Fable review A545-06 M3: this tool sets the test condition itself (it is started directly, not through
    // scripts/with-test-seams.mjs), so it sets the runner's marker with it: the live seam modules refuse to load without it.
    env: { ...env, NODE_OPTIONS: "--conditions=irontrellis-test", IRONTRELLIS_TEST_RUN: "with-test-seams-v1", IRONTRELLIS_TEST_HOOK_TIMING: timing },
  };
  const startWall = performance.timeOrigin + performance.now();
  const startMono = Number(process.hrtime.bigint()) / 1e6;
  const p = spawnSync(program, args, options);
  const endMono = Number(process.hrtime.bigint()) / 1e6;
  assert.ifError(p.error);
  assert.equal(p.signal, null);
  assert.ok([0, 1, 2].includes(p.status));
  const entry = JSON.parse(readFileSync(join(timing, "hook-" + p.pid + ".json")));
  assert.equal(entry.pid, p.pid);
  assert.equal(entry.ppid, process.pid);
  assert.equal(entry.dropped, 0);
  assert.deepEqual(entry.argv, [fallback, ...args]);
  const records = entry.records.filter(r => r.kind === "origin" && r.stage === "front");
  assert.equal(records.length, 1);
  const [origin] = records;
  assert.equal(origin.wallStart, entry.timeOrigin - origin.leadMs);
  assert.ok(Number.isFinite(origin.monoStart));
  const codes = [...p.stderr.toString().matchAll(/\[([A-Z][A-Z_0-9]+)\]/g)].map(m => m[1]);
  assert.ok(!codes.some(code => code.startsWith("HOOK_")));
  const output = { codes,
    exit: p.status, stdoutSha256: sha(p.stdout), stderrSha256: sha(p.stderr),
    stdoutBytes: p.stdout.length, stderrBytes: p.stderr.length,
  };
  // The parent sample precedes spawn. frontOrigin floors the monotonic
  // reading to ms AFTER its performance reading, so add 1 ms for rounding.
  // These observations include scheduling. No bound on future calls.
  const observed = {
    pid: p.pid, samePid: true, sameArgs: true, leadMs: origin.leadMs,
    fallback: origin.fallback ?? null, wallGapMs: origin.wallStart - startWall,
    monoGapUpperMs: Math.max(0, origin.monoStart + 1 - startMono),
    wholeCallMs: endMono - startMono,
  };
  return { output, observed };
}

for (const [host, events] of Object.entries(HOOK_TIMEOUTS)) {
  for (const event of Object.keys(events)) {
    for (const plugin of host === "claude-code" ? [false, true] : [false]) {
      const args = plugin ? ["plugin", host, event] : [host, event];
      if (!frontIsOn(args)) continue;
      if (!plugin && isGuardEvent(args)) {
        const p = spawnSync(binary, args, { env, cwd: home, input: Buffer.alloc(0), timeout: 15000 });
        assert.equal(p.status, 0);
        assert.equal(p.stdout.toString(), frontLimitMs(host, event) + "\n");
        eligible.push({ args, limitMs: frontLimitMs(host, event) });
        continue;
      }
      for (let round = 0; round < rounds; ++round) {
        const cwd = mkdtempSync(join(root, "project-"));
        writeFileSync(join(cwd, "irontrellis-hook.json"), JSON.stringify({
          history: "ledger", owner: "owner:1", agentId: host, policy: {
            readOnly: ["Read"], sideEffecting: [{ tool: "Run", action: "run-shell", resource: "local" }],
          },
        }), { flag: "wx", mode: 0o600 });
        const sid = "sample-" + results.length;
        const data = Buffer.from(JSON.stringify({
          session_id: sid, conversation_id: sid, cwd, hook_event_name: event, source: "startup",
          tool_name: "Read", tool_input: { file_path: "café.txt" },
        }) + "\r\n");
        const first = (results.length % 2) === 0 ? "direct" : "native";
        const pair = {};
        for (const method of first === "direct" ? ["direct", "native"] : ["native", "direct"]) {
          pair[method] = run(method === "direct" ? fallback : binary, cwd, args, data);
        }
        assert.deepEqual(pair.native.output, pair.direct.output, args.join(" "));
        results.push({ args, round, first, inputSha256: sha(data), equal: true, output: pair.direct.output,
          native: pair.native.observed, direct: pair.direct.observed });
      }
    }
  }
}
{
  // Each listed host has three session events and one tool event here.
  const expectedFront = [
    "claude-code/linux/entry",
    "claude-code/darwin/entry",
    "codex/linux/entry",
    "codex/darwin/entry",
  ];
  const hosts = ["claude-code", "codex", "cursor"].filter(host => expectedFront.includes([host, process.platform, "entry"].join("/"))).length;
  assert.equal(results.length, hosts * 3 * rounds);
  assert.equal(eligible.length, hosts);
}
console.log(JSON.stringify({ version, node: process.version, uv: process.versions.uv, platform: process.platform,
  arch: process.arch, rounds, eligible, results }, null, 2));

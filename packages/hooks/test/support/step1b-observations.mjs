// Pure checks on the test harness's process receipts and the observed client request.
// No fixture setup, process control, socket or imports from the implementation.
import assert from "node:assert/strict";

export function checkClientOnly(before, after, pid, parent, label, maxHelpers = 1) {
  const previous = new Set(before.map((p) => JSON.stringify([p.pid, p.startedAt, p.timeOrigin])));
  const added = after.filter((p) => !previous.has(JSON.stringify([p.pid, p.startedAt, p.timeOrigin])));
  // The recorder saves process.argv.slice(2), which excludes the launcher's name. Match the actual spawn.
  const client = added.filter((p) => p.pid === pid && p.ppid === parent && p.front && !p.worker);
  assert.equal(client.length, 1, label + ": missing or ambiguous client observation");
  const rest = added.filter((p) => p !== client[0]);
  const helpers = rest.filter((p) => p.ppid === pid && !p.front && !p.worker && /^--helper=[0-9a-f]{32}$/.test(p.argv.at(-1)));
  assert.equal(rest.length, helpers.length, label + ": the client started a second hook, worker or unexpected child");
  assert.ok(helpers.length <= maxHelpers, label + ": unexpected helper count");
}

export function checkV2Request(m, version, start, end, label) {
  assert.ok(m && m.v === 2 && m.kind === "request", label + ": expected one v2 request");
  assert.ok(typeof m.id === "string" && /^[0-9a-f]{32}$/.test(m.id), label + ": missing exchange id");
  assert.equal(m.clientVersion, version, label + ": wrong client build");
  // The parent's wall-clock bracket is a plausibility check, not a measurement of client startup cost.
  assert.ok(Number.isFinite(m.startedAt) && m.startedAt >= start - 100 && m.startedAt <= end + 1, label + ": unexpected client start");
  assert.equal(m.protocol, "claude-code", label);
  assert.equal(m.event, "PreToolUse", label);
  assert.ok(typeof m.stdin === "string" && typeof m.cwd === "string" && m.cwd.length > 0, label + ": missing event fields");
  assert.ok(m.env && typeof m.env === "object" && !Array.isArray(m.env) && Object.values(m.env).every((v) => typeof v === "string"), label + ": invalid environment");
  return m;
}

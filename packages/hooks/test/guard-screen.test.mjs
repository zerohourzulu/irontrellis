// The guard gets observations only. No history, key, live process or socket.
import assert from "node:assert/strict";
import test from "node:test";
import { join, resolve } from "node:path";
import { HookConfigError } from "../dist/config.js";
import { ColdGuard } from "../dist/guard-handback.js";
import { guardScreen } from "../dist/guard-screen.js";
import { guardRequest, policyPrecedence } from "./support/step1b-outcomes.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const version = "fixture";
const project = resolve("/example/project");
const history = join(project, "ledger");
const path = join(project, "irontrellis-hook.json");
const config = { history, path, project, policy: { sideEffecting: [], readOnly: [] } };
const env = { HOME: resolve("/example/user"), IRONTRELLIS_HOME: resolve("/example/state") };
const event = (tool_name, tool_input) => ({ session_id: "s1", cwd: join(project, "child"), tool_name, tool_input });
const normal = event("Read", { file_path: join(project, "a.txt") });
const protective = event("Write", { file_path: history, content: "" });
const make = (stdin, extra = {}) => guardRequest(version, { cwd: project, env: { ...env, ...extra }, stdin });
function fixture({ daemon = {}, route = { kind: "missing" }, visible = false, error } = {}) {
  const seen = [];
  const guard = new ColdGuard(version, guardScreen(daemon, {
    config(sent, cwd, eventCwd) {
      seen.push(["config", cwd, eventCwd, Object.isFrozen(sent)]);
      if (error) throw error;
      return config;
    },
    route(_env, id) { seen.push(["route", id]); return route; },
    canonical: p => p,
    witnessName(h) { seen.push(["name", h]); return typeof visible === "function" ? visible() : visible; },
  }));
  return { guard, seen };
}

test("H3/H9: fixed names and commands stop before a witness lookup, never from file content alone", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const { guard, seen } = fixture({ visible: true });
  for (const input of [protective, event("Write", { file_path: path }), event("Write", { file_path: "../ledger" }),
    event("Write", { file_path: [path] }), event("Bash", { command: "irontrellis grant" })]) {
    assert.equal(guard.decline(make(input))?.reason, "PROTECTIVE");
  }
  assert.equal(seen.filter(r => r[0] === "name").length, 0);
  const ok = event("Write", { file_path: join(project, "a.txt"), content: history });
  assert.equal(guard.decline(make(ok))?.reason, "WITNESS_POLICY");
  assert.deepEqual(seen.at(-1), ["name", history]);
});

test("H3: use the selected project or the event search, with one strict session read", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const { guard, seen } = fixture();
  const pinned = resolve("/example/pinned");
  for (const value of [pinned, "relative", ""]) {
    assert.equal(guard.decline(make(normal, { CLAUDE_PROJECT_DIR: value }))?.reason, "NO_VERIFIED_HANDLE");
    assert.deepEqual(seen.splice(0), [["config", value === pinned ? pinned : project,
      value === pinned ? undefined : normal.cwd, true], ["route", "s1"], ["name", history]]);
  }
});

test("H3: a refused or changed route wins over a visible policy in the same project", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const changed = { kind: "loaded", session: { state: "hook", project, config: join(project, "other.json") } };
  for (const options of [{ route: { kind: "refused", why: "fixture" } }, { route: changed },
    { daemon: { IRONTRELLIS_CHALLENGE_PROFILE: "different" } }, { error: new HookConfigError("fixture") }]) {
    const { guard, seen } = fixture({ ...options, visible: true });
    assert.equal(guard.decline(make(normal))?.reason, "PROTECTIVE");
    assert.ok(seen.every(r => r[0] !== "name"));
  }
  const elsewhere = { ...changed, session: { ...changed.session, project: resolve("/example/other") } };
  assert.equal(fixture({ route: elsewhere }).guard.decline(make(normal))?.reason, "NO_VERIFIED_HANDLE");
  assert.equal(fixture({ error: new Error("unexpected observation") }).guard.decline(make(normal)), undefined);
});

test("H6/H9: either environment policy stops before file metadata, unknown visibility never grants", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const policy = { IRONTRELLIS_WITNESS_POLICY: join(project, "policy") };
  for (const [daemon, sent] of [[{}, policy], [policy, {}], [policy, policy]]) {
    const { guard, seen } = fixture({ daemon });
    assert.equal(guard.decline(make(normal, sent))?.reason, "WITNESS_POLICY");
    assert.ok(seen.every(r => r[0] !== "name"));
  }
  const unknown = fixture({ visible: () => undefined });
  assert.equal(unknown.guard.decline(make(normal))?.reason, "NO_VERIFIED_HANDLE");
  const visible = fixture({ visible: true });
  for (const [req, expected, label] of policyPrecedence(make, protective))
    assert.equal(visible.guard.decline(req)?.reason, expected, label);
  assert.deepEqual(visible.seen, [["config", project, normal.cwd, true], ["route", "s1"]]);
  for (let i = 0; i < 2; i++)
    assert.equal(visible.guard.decline(make(event("Bash", { command: "ls" })))?.reason, "WITNESS_POLICY");
  assert.equal(visible.seen.filter(r => r[0] === "name").length, 2);
});

test("H3/H9: changing the engine settings changes the reason for the same well-formed tool", { skip: LINUX_ACCOUNT_SKIP }, () => {
  // With malformed stdin both calls stop before the engine comparison.
  for (const name of ["SSH_AUTH_SOCK", "IRONTRELLIS_CHALLENGE_PROFILE"]) {
    const same = { [name]: "fixture-one" }, different = { [name]: "fixture-two" };
    const { guard, seen } = fixture({ daemon: same });
    assert.equal(guard.decline(make("not json", different))?.reason, "MALFORMED_INPUT");
    assert.equal(guard.decline(make("not json", same))?.reason, "MALFORMED_INPUT");
    const request = make(normal, different);
    assert.equal(guard.decline(request)?.reason, "PROTECTIVE");
    assert.deepEqual(seen, []);
    assert.equal(guard.decline(make(normal, same))?.reason, "NO_VERIFIED_HANDLE");
    assert.deepEqual(seen, [["config", project, normal.cwd, true], ["route", "s1"], ["name", history]]);
    assert.equal(guard.summary(),
      "declines CLIENT_VERSION=0 MALFORMED_INPUT=2 PROTECTIVE=1 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=1 | withdrawals CHANGED_DURING_DECISION=0" +
        " | protective subset ROUTE_STOP=1");
  }
});

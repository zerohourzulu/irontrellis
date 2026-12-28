import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { claudeManagedHookReview, claudePluginSelection, pluginUnverified } from "@ramex-labs/irontrellis/internal-operator";
import { accountDigest, installationFailOpen } from "../dist/guard-account.js";

const layer = (scope, path, data) => ({ scope, path, text: JSON.stringify(data) });
const enabled = { enabledPlugins: { "irontrellis@irontrellis": true } };
const managed = (value) => layer("managed", "managed-settings.json", { allowManagedHooksOnly: value });
const select = (...layers) => claudePluginSelection(layers, "2.1.309");

test("a managed-only policy takes precedence over Claude Code plugin enablement", () => {
  const user = layer("user", "settings.json", enabled);
  const source = { scope: "managed", path: "managed-settings.json" };
  const result = select(user, managed(true));
  assert.equal(result.choice.enabled, true);
  assert.deepEqual(result.disabled, source);
  assert.equal(result.cachedOff, undefined);
  assert.deepEqual(select(managed(true), layer("managed", "enabled.json", enabled)).disabled, source);
  assert.equal(select(user, managed(false)).disabled, undefined);
  assert.equal(select(user, managed(true), layer("managed", "later.json", { allowManagedHooksOnly: false })).disabled, undefined);
  const unknown = select(user, managed("true"));
  assert.equal(unknown.localFilesComplete, false);
  assert.equal(unknown.warning, pluginUnverified);
});

test("a local cache can signal a restriction but cannot cancel a managed-only rule", () => {
  const cache = value => layer("cache", "remote-settings.json", { allowManagedHooksOnly: value });
  const local = select(layer("user", "settings.json", enabled), cache(true));
  assert.deepEqual(local.cachedOff, { scope: "cache", path: "remote-settings.json" });
  assert.equal(local.disabled, undefined);
  assert.equal(local.warning, pluginUnverified);
  const policy = select(managed(true), cache(false));
  assert.deepEqual(policy.disabled, { scope: "managed", path: "managed-settings.json" });
  assert.equal(policy.cachedOff, undefined);
});

test("the direct hook review reports a cached managed-only rule as disabled and unverified", {
  skip: process.platform !== "darwin" && process.platform !== "linux",
}, t => {
  const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "managed-hooks-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  writeFileSync(join(directory, "remote-settings.json"), JSON.stringify({ allowManagedHooksOnly: true }),
    { mode: 0o600, flag: "wx" });
  const review = claudeManagedHookReview(directory);
  assert.equal(review.disabled, true);
  assert.equal(review.unverified, true);
});

test("a user installation carries fail-open only for the same policy bytes and history", () => {
  const choice = { host: "claude-code", route: "plugin", scope: "user" };
  const policy = { path: "/policies/claude.json", sha256: accountDigest('{"protocol":"claude-code"}') };
  const history = "/records/history.jsonl", historyId = accountDigest("first history");
  const entry = { ...choice, project: null, defaults: policy, selectors: { history, historyId, failOpen: true } };
  const prior = { entries: [entry] };
  const binding = { project: null, policyPath: policy.path, policySha256: policy.sha256, history, historyId };
  const carry = (fields, options = {}) => installationFailOpen(prior, { ...choice, ...options }, { ...binding, ...fields });
  // A formatting-only change is enough to distinguish the two policies.
  const formatted = { policySha256: accountDigest('{ "protocol": "claude-code" }') };
  assert.equal(installationFailOpen(undefined, choice, binding), false);
  assert.equal(carry({}), true);
  assert.equal(carry(formatted), false);
  assert.equal(carry({ policyPath: "/policies/other.json" }), false);
  assert.equal(carry({ history: "/records/other.jsonl" }), false);
  assert.equal(carry({ historyId: accountDigest("second history") }), false);
  assert.equal(carry({}, { route: "hook" }), false);
  assert.equal(carry({}, { failOpen: false }), false);
  assert.equal(carry(formatted, { failOpen: true }), true);
});

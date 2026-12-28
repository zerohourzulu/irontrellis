import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { accountDigest, installationFailOpen } from "../dist/guard-account.js";

const choice = { host: "claude-code", route: "hook", scope: "project" };
const config = { path: "/work/app/irontrellis-hook.json", sha256: accountDigest('{"protocol":"claude-code"}') };
const project = { path: "/work/app", identity: "1:22", config };
const history = "/records/history.jsonl", historyId = accountDigest("first history");
const entry = { ...choice, project, defaults: null, selectors: { history, historyId, failOpen: true } };
const prior = { entries: [entry] };
const binding = { project, policyPath: config.path, policySha256: config.sha256, history, historyId };
const carry = (fields, options = {}) => installationFailOpen(prior, { ...choice, ...options }, { ...binding, ...fields });
const formatted = { ...config, sha256: accountDigest('{ "protocol": "claude-code" }') };

test("project fail-open requires the same installation and directory", () => {
  assert.equal(carry({}), true);
  assert.equal(installationFailOpen(undefined, choice, binding), false);
  const off = { ...entry, selectors: { ...entry.selectors, failOpen: false } };
  assert.equal(installationFailOpen({ entries: [off] }, choice, binding), false);
  assert.equal(carry({}, { host: "cursor" }), false);
  assert.equal(carry({}, { route: "plugin" }), false);
  assert.equal(carry({ project: null }, { scope: "user" }), false);
  assert.equal(carry({ project: null }), false);
  assert.equal(carry({ project: { ...project, path: "/work/other" } }), false);
  assert.equal(carry({ project: { ...project, identity: "1:23" } }), false);
});

test("project fail-open requires the same configuration and history", () => {
  const moved = { ...config, path: "/work/other/irontrellis-hook.json" };
  assert.equal(carry({ project: { ...project, config: moved }, policyPath: moved.path }), false);
  assert.equal(carry({ project: { ...project, config: formatted }, policySha256: formatted.sha256 }), false);
  assert.equal(carry({ project: { ...project, config: moved } }), false);
  assert.equal(carry({ project: { ...project, config: formatted } }), false);
  assert.equal(carry({ policyPath: moved.path }), false);
  assert.equal(carry({ policySha256: formatted.sha256 }), false);
  assert.equal(carry({ history: "/records/other.jsonl" }), false);
  assert.equal(carry({ historyId: accountDigest("second history") }), false);
});

test("an explicit project choice takes precedence over the previous entry", () => {
  assert.equal(carry({}, { failOpen: false }), false);
  assert.equal(carry({ project: { ...project, config: formatted }, policySha256: formatted.sha256 }, { failOpen: true }), true);
});

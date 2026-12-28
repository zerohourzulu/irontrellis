import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { ACCOUNT_VERSION, CAPTURE_NAMES, decodeAccount, entryToken } from "../dist/guard-account.js";

const home = "/home/operator", uid = 501;
const original = "irontrellis-hook.json";
function projectEntry(host, name, digit) {
  const sha256 = digit.repeat(64);
  return {
    host, route: "hook", scope: "project", token: entryToken("project"),
    project: { path: "/work", identity: "1:20", config: { path: "/work/" + name, sha256 } },
    defaults: null, settings: "/work/." + host + "/hooks.json", entriesDigest: sha256,
    runtime: "/opt/node", runtimeIdentity: "1:21",
    launcher: { path: "/opt/bin/irontrellis-hook.mjs", sha256 }, pluginPin: null,
    selectors: {
      capture: Object.fromEntries(CAPTURE_NAMES.map(key => [key, null])),
      history: home + "/histories/" + host + ".jsonl", historyId: "0x" + sha256,
      stateHome: home + "/.irontrellis", failOpen: false, witnessPolicy: null,
      ownerReference: null, nextReference: null, retiredReferences: [],
    },
  };
}

test("account reader preserves the recorded version and per-host history", { skip: process.platform === "win32" }, () => {
  const first = projectEntry("codex", original, "1");
  const second = projectEntry("cursor", "irontrellis-hook.cursor.json", "2");
  assert.equal(ACCOUNT_VERSION, "irontrellis-guard-account/1");
  for (const [version, entries] of [[ACCOUNT_VERSION, [first]], ["irontrellis-guard-account/2", [first, second]]]) {
    const document = { version, uid, home, entries };
    const account = decodeAccount(JSON.stringify(document) + "\n", uid, home);
    assert.deepEqual(account, document);
    assert.ok(Object.isFrozen(account.entries));
  }
});

import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { hookRoute } from "../src/doctor.ts";
import { accountSnippet, handlersOf } from "../../hooks/src/guard-account-host.ts";
import { ACCOUNT_REFUSAL } from "../../hooks/src/guard-entry.ts";
import { protocolFor } from "../../hooks/src/protocols/index.ts";

const posix = process.platform === "darwin" || process.platform === "linux";

for (const [host, count] of [["codex", 8], ["cursor", 12]]) {
  test("doctor recognizes every complete " + host + " account command", { skip: !posix }, () => {
    const runtime = "/opt/Node Runtime/bin/node";
    const launcher = { path: "/opt/IronTrellis Hooks/bin/irontrellis-hook.mjs" };
    let checked = 0;
    for (const scope of ["project", "user"]) {
      const row = { host, scope, route: "hook", runtime, launcher };
      const { content } = accountSnippet(protocolFor(host), "/home/operator", row);
      for (const [event, groups] of Object.entries(content.hooks)) {
        const [group] = groups;
        const [entry] = handlersOf(group);
        const route = hookRoute("hooks.json", host, event, entry, group);
        assert.equal(route?.supported, true, host + " " + event + " " + scope);
        assert.equal(route.launcher, launcher.path);
        assert.equal(route.client, false);
        const text = entry.command.replaceAll("'\\''", "'");
        assert.ok(text.includes('[ "$#" -eq 4 ] || { printf "%s\\n" "' + ACCOUNT_REFUSAL + '" >&2; exit 2; }; case "$3"'));
        // Parse the complete command without running it or starting a host.
        const parsed = spawnSync("/bin/sh", ["-n", "-c", entry.command], { encoding: "utf8" });
        assert.ifError(parsed.error);
        assert.equal(parsed.status, 0);
        assert.equal(parsed.stdout, "");
        assert.equal(parsed.stderr, "");
        checked++;
      }
    }
    assert.equal(checked, count);
  });
}

import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, spawnSync } from "./support/spawn-guard.mjs";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const file = fileURLToPath(new URL("../../../plugins/irontrellis/scripts/launch.sh", import.meta.url));
const shell = "/bin/sh";
const supported = process.platform === "darwin" || process.platform === "linux";
const clean = { PATH: "/usr/bin:/bin", LC_ALL: "C" };
const outer = { PATH: "/bin", LC_ALL: "C", NODE_OPTIONS: "--no-warnings" };
const options = { skip: supported ? UNSEAMED_START_SKIP : "The plugin launcher requires macOS or Linux." }; // MR-586 addendum 11: both rows start launch.sh, which drops its environment

// An unknown event stops before account lookup, even on a regression.
function literal() {
  const text = readFileSync(file, "utf8");
  const start = "#!/bin/sh\nexec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '";
  const end = "' \"$0\" \"$@\"\n";
  assert.ok(text.startsWith(start) && text.endsWith(end));
  return text.slice(start.length, -end.length).replaceAll("'\"'\"'", "'");
}

function result(args, env) {
  const child = spawnSync(shell, [...args, "UnknownEvent"], { encoding: "utf8", env, timeout: 5000 });
  assert.ifError(child.error);
  assert.equal(child.signal, null);
  assert.equal(child.stdout, "");
  return child;
}

test("the plugin scrubs the first pass before dispatching the literal program", options, () => {
  for (const child of [result([file], outer), result(["-c", literal(), file], clean)]) {
    assert.equal(child.status, 1);
    assert.equal(child.stderr, "");
  }
});

test("the plugin second pass refuses a changed PATH and NODE_OPTIONS before dispatch", options, () => {
  for (const env of [outer, { ...clean, PATH: "/bin" }, { ...clean, NODE_OPTIONS: "" },
    { ...clean, EXTRA_SETTING: "on" }, { ...clean, LC_ALL: "POSIX" }]) {
    const child = result(["-c", literal(), file], env);
    assert.equal(child.status, 2);
    assert.equal(child.stderr,
      "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n");
  }
});

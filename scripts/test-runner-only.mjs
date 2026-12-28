// A test file starts through its package's runner (scripts/with-test-seams.mjs or scripts/with-tmp-guard.mjs, "pnpm test" in the
// package) and not otherwise. The runner gives the tests an empty temp folder and an IronTrellis home of their own; a file
// started by hand ("node --test test/x.test.mjs", "node test/x.test.mjs") had neither, and 33 CLI files then wrote approvals and
// operator records into the caller's own ~/.irontrellis. Every test file of the packages imports this module, itself or through
// its support modules, before its first test (scripts/check-test-runner-guard.mjs checks that and adds the import). Without a
// runner's marker the import throws, so no test is registered and nothing the file does after its imports happens.
//
// Only a process whose program is a test file is stopped: a child that a test starts with an environment of its own, and that
// loads a support module, is not a test file. About 120 files stop even earlier: they import names that exist only under the
// runner's --conditions=irontrellis-test, and Node refuses to load them without it. The marker is the runners' and guards
// against accidents: anyone who sets it by hand has chosen to.
import { readFileSync } from "node:fs";
import { basename, dirname, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const RUNNERS = ["with-test-seams-v1", "with-tmp-guard-v1"];
const program = process.argv[1] ?? "";

if ((program.endsWith(".test.mjs") || process.execArgv.includes("--test")) && !RUNNERS.includes(process.env.IRONTRELLIS_TEST_RUN)) {
  const packages = fileURLToPath(new URL("../packages/", import.meta.url));
  const inside = relative(packages, program).split(sep); // ["cli", "test", "x.test.mjs"]
  let how = "run \"pnpm test\" in the file's package";
  try {
    const script = JSON.parse(readFileSync(new URL("../packages/" + inside[0] + "/package.json", import.meta.url), "utf8")).scripts.test;
    const start = /^node \.\.\/\.\.\/scripts\/with-(?:test-seams|tmp-guard)\.mjs --test(?: --experimental-strip-types)?/.exec(script)[0];
    how = "in packages/" + inside[0] + " run: " + start + " " + inside.slice(1).join("/");
  } catch { /* the sentence above */ }
  const error = new Error("TEST_RUNNER_REQUIRED: " + basename(program || dirname(packages)) + " was not started by its package's test runner, so none of its tests ran. "
    + "On its own it could write into your ~/.irontrellis. Instead, " + how);
  error.code = "TEST_RUNNER_REQUIRED";
  error.stack = "Error: " + error.message + "\n    at " + (program || packages); // the reader needs the sentence, not where it was thrown
  throw error;
}

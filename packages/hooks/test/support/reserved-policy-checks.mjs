// TEST ONLY. What the protective rules answer for every way to touch a project policy, for the original name and the three
// reserved names. Calls the built product's protection() and starts no tool. A test process on macOS calls checks() itself, with a private
// account home bound first. On Linux no account home can be bound, so the row starts this file as an ordinary process, without
// the test condition, on a disposable account:  node test/support/reserved-policy-checks.mjs <empty folder>  prints the JSON.
import { mkdirSync, symlinkSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { PROJECT_CONFIG_NAME, PROJECT_SIBLINGS } from "../../dist/guard-account.js";
import { protection, validateConfig } from "../../dist/index.js";

export function checks(root) {
  const project = join(root, "app"), sub = join(project, "src", "deep"), aside = join(root, "aside");
  mkdirSync(sub, { recursive: true, mode: 0o700 }); mkdirSync(aside, { mode: 0o700 });
  mkdirSync(join(root, "state"), { mode: 0o700 }); // the history's folder is listed for owner keys; a missing one leaves that list unknown
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [], unmapped: "deny" } }, join(project, PROJECT_CONFIG_NAME));
  const code = (tool, input) => { const found = protection(config, tool, input, project); return found === undefined ? null : found.code === "UNCHECKABLE_INPUT" ? found.reason : found.code; };
  const attempts = (name, n) => {
    const link = join(aside, "link-" + n); symlinkSync(join(project, name), link);
    return [project, sub, aside].flatMap((dir) => [code("Write", { file_path: join(dir, name), content: "{}" }), code("Edit", { file_path: join(dir, name), old_string: "a", new_string: "b" }), code("Read", { file_path: join(dir, name) }),
      code("Bash", { command: "cp x.json " + join(dir, name) })]).concat(code("Write", { file_path: link, content: "{}" }), code("Bash", { command: "rm " + name }),
      code("apply_patch", { command: "*** Begin Patch\n*** Add File: " + name + "\n+{}\n*** End Patch" }));
  };
  return {
    original: attempts(PROJECT_CONFIG_NAME, 0),
    reserved: Object.fromEntries(Object.values(PROJECT_SIBLINGS).map((name, n) => [name, attempts(name, n + 1)])),
    otherName: code("Write", { file_path: join(project, "irontrellis-notes.json"), content: "{}" }),
    nameInText: code("Write", { file_path: join(project, "README.md"), content: "see irontrellis-hook.codex.json" }),
  };
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.stdout.write(JSON.stringify(checks(process.argv[2])) + "\n");

// The protective rules after the 3 Nov 2026 security re-check: a file tool's path under a key the rules did not know is
// checked (rule 1 and the guarded-project rule), and an input past the inspection limits (deeper than 16 levels, more
// than 4,096 strings) is refused as UNCHECKABLE_INPUT instead of checked only in part. A file whose content merely
// mentions IronTrellis can still be written: content and prose fields are not paths.
import { test } from "node:test";
import assert from "node:assert/strict";
import { protection, validateConfig } from "../dist/index.js"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
const check = (tool, input) => protection(config, tool, input, "/p");
const nest = (depth, leaf) => { let v = leaf; for (let i = 0; i < depth; i += 1) v = { [`l${i}`]: v }; return v; };
const MENTION = "notes on /s/h.jsonl.owner-key.json and ~/.irontrellis/projects/x/history.jsonl";

test("a file tool's path under a key the rules do not know is checked (filePath, targetPath, …)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  for (const tool of ["Write", "Edit", "MultiEdit", "NotebookEdit", "Delete"]) {
    for (const key of ["filePath", "targetPath", "file", "dest"]) {
      assert.equal(check(tool, { [key]: "/s/h.jsonl" })?.code, "PROTECTED_PATH", `${tool} ${key}`);
      assert.equal(check(tool, { [key]: "/s/h.jsonl.owner-key.json" })?.code, "PROTECTED_PATH", `${tool} ${key} owner key`);
    }
    // Beside a harmless declared path, too.
    assert.equal(check(tool, { file_path: "/p/ok.txt", filePath: "/s/h.jsonl" })?.code, "PROTECTED_PATH", `${tool} both`);
  }
});

test("a file whose content merely mentions IronTrellis can still be written (content and prose are not paths)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  assert.equal(check("Write", { file_path: "/p/notes.md", content: MENTION }), undefined);
  assert.equal(check("Write", { file_path: "/p/notes.md", content: MENTION, description: MENTION }), undefined);
  assert.equal(check("Edit", { file_path: "/p/notes.md", old_string: MENTION, new_string: `${MENTION} (updated)`, replace_all: false }), undefined);
  assert.equal(check("MultiEdit", { file_path: "/p/notes.md", edits: [{ old_string: MENTION, new_string: "x" }] }), undefined);
  assert.equal(check("NotebookEdit", { notebook_path: "/p/n.ipynb", new_source: MENTION, cell_id: "c1", cell_type: "markdown", edit_mode: "replace" }), undefined);
  // The declared path itself is still checked.
  assert.equal(check("Write", { file_path: "/s/h.jsonl", content: "x" })?.code, "PROTECTED_PATH");
});

test("an input nested past 16 levels, or holding more than 4,096 strings, is refused as UNCHECKABLE_INPUT", () => {
  const deep = check("mcp__fs__read", { args: nest(18, "/s/h.jsonl.connector.json") });
  assert.equal(deep?.code, "UNCHECKABLE_INPUT");
  assert.match(deep.reason, /deeper than 16 levels or holds more than 4096 strings/);
  assert.equal(check("mcp__fs__read", { args: nest(18, "/p/readme.md") })?.code, "UNCHECKABLE_INPUT", "refused whatever lies past the limit");
  assert.equal(check("mcp__fs__read", { paths: [...Array(4100).fill("x"), "/p/irontrellis-hook.json"] })?.code, "UNCHECKABLE_INPUT");
  assert.equal(check("Read", { file_path: "/p/a.txt", extra: nest(20, "y") })?.code, "UNCHECKABLE_INPUT");
  // An apply_patch input is walked too.
  assert.equal(check("apply_patch", { input: "x", meta: nest(19, "z") })?.code, "UNCHECKABLE_INPUT");
});

test("inputs within the limits are checked as before: ordinary ones pass, protected ones are PROTECTED_PATH", { skip: LINUX_ACCOUNT_SKIP }, () => {
  assert.equal(check("mcp__fs__read", { path: "/p/readme.md" }), undefined);
  assert.equal(check("mcp__fs__read", { args: nest(14, "/p/readme.md") }), undefined, "deep but inside the limit");
  assert.equal(check("mcp__fs__read", { args: nest(14, "/s/h.jsonl") })?.code, "PROTECTED_PATH", "inside the limit and protected");
  assert.equal(check("mcp__fs__read", { paths: Array(4000).fill("/p/x") }), undefined, "many strings, under the limit");
  // A number one level past the limit, under objects inside it: no string goes unread. (Objects past the limit are
  // refused even around a number: their keys are strings the check would not read.)
  assert.equal(check("mcp__fs__read", { args: nest(16, 7) }), undefined, "only a number past the limit: nothing to miss");
  assert.equal(check("mcp__fs__read", { args: nest(30, 7) })?.code, "UNCHECKABLE_INPUT", "keys past the limit are strings too");
  assert.equal(check("Bash", { command: "ls -la", description: "list files" }), undefined);
  // A file tool's own fields are top level: a deep content field does not make it uncheckable.
  assert.equal(check("Write", { file_path: "/p/a.json", content: JSON.stringify(nest(40, "v")) }), undefined);
});

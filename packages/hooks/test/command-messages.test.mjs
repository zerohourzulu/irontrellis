import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { inventory, punctuated } from "./support/command-messages.mjs";

test("command messages keep punctuation off computed commands and final arguments", t => {
  const root = fileURLToPath(new URL("../../../", import.meta.url));
  const { files, messages, findings, references } = inventory(root);
  for (const name of ["packages/hooks/src/hook.ts", "packages/cli/src/custody.ts",
    "packages/cli/src/commands.ts", "packages/hooks/src/route.ts",
    "packages/core/src/briefing.ts", "plugins/irontrellis/scripts/launch.sh",
    "python/src/irontrellis/__main__.py"]) assert.ok(files.includes(name), name);
  for (const prefix of ["irontrellis-hook session release ", "irontrellis signer ref ",
    "irontrellis signer test --ref ", "irontrellis anchor --complete ", "ssh-add "])
    assert.ok(messages.some(row => row.text.startsWith(prefix)), prefix);
  for (const suffix of [".", ",", ";", ")", "!"]) {
    assert.ok(punctuated("irontrellis-hook session release review" + suffix));
    assert.ok(punctuated("¤" + suffix));
    assert.ok(punctuated("irontrellis signer ref --out §" + suffix));
    assert.ok(punctuated("irontrellis-hook session release §" + suffix));
  }
  assert.equal(punctuated("irontrellis-hook session release §"), false);
  t.diagnostic([files.length, "files,", messages.length, "command candidates,", references.length, "literal references for wording review"].join(" "));
  assert.deepEqual(findings, []);
});

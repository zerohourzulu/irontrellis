// scripts/check-workflows.py finds a workflow file that GitHub would refuse, before it is pushed.
//   node --test scripts/check-workflows.test.mjs        (needs python3 with PyYAML; without it every row is skipped by name)
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CHECK = join(ROOT, "scripts", "check-workflows.py");
// The system's own python3 has PyYAML where the one on PATH may not (actions/setup-python).
const PYTHON = ["python3", "/usr/bin/python3"].find((p) => spawnSync(p, ["-I", "-c", "import yaml"]).status === 0);
const opts = { skip: PYTHON === undefined ? "no python3 with PyYAML on this machine; run it where the push is prepared" : process.platform === "win32" ? "bash and python3 as on Linux and macOS" : false };
const run = (...args) => spawnSync(PYTHON, ["-I", CHECK, ...args], { encoding: "utf8", timeout: 60_000 });

const GOOD = [
  "name: CI", "on:", "  push:", "    branches: [main]", "env:", "  NO: 1", "jobs:", "  one:", "    runs-on: ubuntu-latest", "    steps:",
  "      - uses: actions/checkout@0000000000000000000000000000000000000000", "      - id: a", "        name: Say it", "        if: ${{ always() && '}}' != '' }}",
  "        run: |", "          node scripts/there.mjs", "          if [ \"${{ github.ref }}\" = x ]; then echo yes; fi",
  "  two:", "    needs: [one]", "    runs-on: windows-latest", "    steps:", "      - run: if ($env:X) { exit 1 }", ""];

test("the repository's own workflow files are in order", opts, () => {
  const r = run();
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(r.stdout, "check-workflows: " + readdirSync(join(ROOT, ".github", "workflows")).length + " files, 0 findings\n");
});

test("each slip is found with its file and line, and the file without it is in order", opts, () => {
  const root = mkdtempSync(join(tmpdir(), "itwf-"));
  try {
    mkdirSync(join(root, ".github", "workflows"), { recursive: true });
    mkdirSync(join(root, "scripts"));
    writeFileSync(join(root, "scripts", "there.mjs"), "");
    const of = (lines) => { writeFileSync(join(root, ".github", "workflows", "x.yml"), lines.join("\n")); const r = run("--root", root); return [r.status, r.stdout.split("\n").slice(0, -2)]; };
    assert.deepEqual(of(GOOD), [0, []], "guard: the plain file is in order");
    const change = (from, to) => { const at = GOOD.indexOf(from); assert.ok(at >= 0, from); return [...GOOD.slice(0, at), ...[to].flat(), ...GOOD.slice(at + 1)]; };
    for (const [lines, line, text] of [
      [change("  NO: 1", "\tNO: 1"), 6, /^not YAML: found character '\\t' that cannot start any token$/],
      [change("  NO: 1", ["  NO: 1", "  NO: 2"]), 7, /^the key 'NO' is given twice$/],
      [change("env:", "envs:"), 5, /^the workflow has a key GitHub does not know: 'envs'$/],
      [change("    needs: [one]", "    need: [one]"), 19, /^job two has a key GitHub does not know: 'need'$/],
      [change("    needs: [one]", "    needs: [other]"), 19, /^job two needs 'other', which is no job of this workflow$/],
      [change("        name: Say it", "        nme: Say it"), 13, /^job one, step 2 has a key GitHub does not know: 'nme'$/],
      [change("      - id: a", ["      - id: a", "        uses: x/y@z"]), 12, /^job one, step 2 \(Say it\) must have one of run and uses$/],
      [change("      - uses: actions/checkout@0000000000000000000000000000000000000000", ["      - id: a", "        uses: x/y@z"]), 13, /^job one, step 2 \(Say it\): the id 'a' is used twice$/],
      [change("        if: ${{ always() && '}}' != '' }}", "        if: ${{ always()"), 14, /^an expression is opened with \$\{\{ and not closed$/],
      [change("          node scripts/there.mjs", "          node scripts/gone.mjs"), 15, /^job one, step 2 \(Say it\) names scripts\/gone\.mjs, which is not in the repository$/],
      [change("          node scripts/there.mjs", "          if true; then"), 15, /^job one, step 2 \(Say it\): bash cannot parse the script: .*syntax error/],
      [change("    runs-on: windows-latest", "    timeout-minutes: 5"), 19, /^job two has no runs-on$/],
    ]) {
      const [status, found] = of(lines);
      assert.equal(status, 1, String(text));
      assert.equal(found.length, 1, "one finding: " + found.join(" | "));
      const said = /^FAIL \.github\/workflows\/x\.yml:(\d+): (.*)$/.exec(found[0]);
      assert.equal(Number(said?.[1]), line, found[0]);
      assert.match(said[2], text);
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("a folder without workflow files is exit 2, not a pass", opts, () => {
  const root = mkdtempSync(join(tmpdir(), "itwf-"));
  try { const r = run("--root", root); assert.deepEqual([r.status, r.stdout], [2, ""]); assert.match(r.stderr, /^check-workflows: no workflow files in /); }
  finally { rmSync(root, { recursive: true, force: true }); }
});

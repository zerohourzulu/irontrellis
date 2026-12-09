// node --test scripts/refusal-render-python-skip.test.mjs        (after pnpm -r build)
//
// MR-212 (L12): when python3 is missing, the render harness (refusal-render.test.mjs) does not drop the Python rows
// silently: each row it would have rendered is listed by name as a skip, with the reason. The harness runs in a child
// process with a stand-in python3 first on PATH that always fails (as a missing python3 does), and its TAP output is read.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const RENDER = join(ROOT, "scripts", "refusal-render.test.mjs");
const REASON = "python3 is not available on this machine: this Python row is not rendered or judged here";

test("L12: with python3 missing, every Python row of the render harness is listed by name as a skip with its reason", { skip: process.platform === "win32" && "the stand-in python3 is a POSIX shell script", timeout: 1_800_000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "render-python-skip-"));
  try {
    const bin = join(dir, "bin"), tmp = join(dir, "tmp");
    mkdirSync(bin); mkdirSync(tmp);
    writeFileSync(join(bin, "python3"), "#!/bin/sh\necho 'python3: not available (stand-in for a machine without python3)' >&2\nexit 127\n", { mode: 0o755 });
    const env = { ...process.env, PATH: bin + delimiter + (process.env.PATH ?? ""), TMPDIR: tmp, REFUSAL_RENDER_OUT: join(dir, "render.json") };
    delete env.NODE_TEST_CONTEXT;
    const child = spawnSync(process.execPath, ["--test", "--test-reporter=tap", "--test-skip-pattern=f22 effect rule", "--test-skip-pattern=f22 parity", RENDER],
      { cwd: ROOT, env, encoding: "utf8", timeout: 1_700_000, maxBuffer: 256 * 1024 * 1024 });
    assert.equal(child.error, undefined, String(child.error));
    const out = child.stdout + child.stderr;
    const skips = out.split("\n").filter((line) => /^\s*ok \d+ - Python row /.test(line) && line.includes("# SKIP " + REASON));
    // The rows the Python table gives (python/src/irontrellis/refusals.py ROWS, less the two the harness renders as errno and
    // internal errors), and the record defect without a code.
    const source = readFileSync(join(ROOT, "python", "src", "irontrellis", "refusals.py"), "utf8");
    const codes = [...(/^ROWS[^=]*= \{\n([\s\S]*?)^\}/m.exec(source)?.[1] ?? "").matchAll(/^ {4}"([A-Z_]+)": \{/gm)].map((m) => m[1]).filter((c) => c !== "FILE_UNAVAILABLE" && c !== "INTERNAL_ERROR");
    assert.ok(codes.length >= 5, "the Python table was read: " + codes.join(","));
    const missing = [...codes.map((c) => "StoreError " + c + " "), "StoreError (no code) "].filter((name) => !skips.some((line) => line.includes("Python row " + name)));
    assert.deepEqual(missing, [], "each Python row is listed by name as a skip with its reason; named skips found: " + skips.length + "\n" + out.split("\n").filter((l) => /python/i.test(l)).slice(0, 40).join("\n"));
    assert.ok(skips.some((line) => / Error ENOENT /.test(line)), "the file-error rows of the Python surface are listed too");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

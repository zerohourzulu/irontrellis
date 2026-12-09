/**
 * f22 step 6 (LAYER-DESIGN-02 §8.5, INVENTORY §5): the test exclusions that skip a refusal-shape check, each kept with its
 * reason and its count asserted, so none can be added or widened unseen. The unjustified ones (#2, #3, #4, #6, #16, #17, #20)
 * were removed or rewritten in f22 steps 3 and 6 (positive assertions; #16 and #17 now name their reason); #14 is a skip.
 * A row counts the exclusion's own text in its file (never a line number).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const EXCLUSIONS = Object.freeze([
  { inventory: 1, file: "packages/mcp-gateway/test/public-refusals-table.test.mjs", pattern: /if \(ALLOWLIST\.has\(row\.name\)\) return;/g, count: 1,
    reason: "ALLOWLIST: a row in it skips every assertion; empty today, and its size is asserted (0) by the test \"the allow-list of exceptions is empty\"" },
  { inventory: 5, file: "packages/mcp-gateway/test/public-refusals-table.test.mjs", pattern: /for \(const command of \['snapshot', 'verify', 'inspect'\]\)/g, count: 2,
    reason: "scope note: the hand rows are rendered through the mapping functions for snapshot, verify and inspect only; every surface and operation is rendered through its real output step by scripts/refusal-render.test.mjs" },
  { inventory: 7, file: "packages/mcp-gateway/test/operations.test.mjs", pattern: /if \(process\.platform !== "win32"\) assert\.throws\(\(\) => inspectCase/g, count: 1,
    reason: "Windows: mode bits are synthetic and not checked (docs/PLATFORMS.md §3); the size check applies everywhere" },
  { inventory: 8, file: "packages/mcp-gateway/test/operations.test.mjs", pattern: /if \(process\.platform !== "win32"\) \{ \/\/ Windows: mode bits are synthetic and not checked/g, count: 1,
    reason: "Windows: mode bits are synthetic and not checked (docs/PLATFORMS.md §3)" },
  { inventory: 9, file: "packages/mcp-gateway/test/operations.test.mjs", pattern: /skip: process\.platform === "win32" && "Windows has no POSIX modes: the directory's ACL protects it/g, count: 1,
    reason: "Windows has no POSIX modes: the directory's ACL protects it (docs/PLATFORMS.md §3)" },
  { inventory: 10, file: "packages/mcp-gateway/test/packed-unreadable.test.mjs", pattern: /skip: asRoot \? 'root ignores the directory mode'/g, count: 1,
    reason: "root ignores a directory mode of 000, so an unreadable packed/ cannot be made" },
  { inventory: 11, file: "packages/mcp-gateway/test/relay-recorded-command-storage-first.test.mjs", pattern: /t\.skip\('native mode privacy is not enforced on this platform'\)/g, count: 1,
    reason: "a non-private storage mode cannot be made where native mode privacy is not enforced" },
  { inventory: 12, file: "packages/mcp-gateway/test/snapshot2.test.mjs", pattern: /skip: nonPrivateAncestor\(\) !== undefined/g, count: 9,
    reason: "snapshot route A refuses every run when the machine's temporary directory has a non-private ancestor; the skip names the ancestor" },
  { inventory: 13, file: "packages/mcp-gateway/test/snapshot2.test.mjs", pattern: /'needs root to give a directory to another uid: runs in the root VM job at the final head/g, count: 1,
    reason: "a foreign-owner ancestor needs a second account: run only as root" },
  { inventory: 14, file: "packages/cli/test/refusal-bucket-status.test.mjs", pattern: /t\.skip\("Windows: synthetic modes and no O_NOFOLLOW/g, count: 1,
    reason: "Windows: synthetic modes and no O_NOFOLLOW (docs/PLATFORMS.md §3); f22 step 6: reported as a skip, no longer a return that reads as a pass" },
  { inventory: 15, file: "packages/core/test/signer-anchor.test.mjs", pattern: /skip: process\.platform === "win32" && "no POSIX modes"/g, count: 1,
    reason: "Windows has no POSIX modes for a key file" },
  { inventory: 16, file: "packages/core/test/dispositions.test.mjs", pattern: /skip: process\.platform === "win32" && "Windows has no FIFOs at a file path/g, count: 1,
    reason: "Windows has no FIFOs at a file path; f22 step 6 gave the skip its reason string" },
  { inventory: 17, file: "packages/core/test/custody.test.mjs", pattern: /if \(process\.platform === "win32"\) t\.diagnostic\("Windows: SIGNER_FAILED \{NO_AGENT\} not asserted/g, count: 1,
    reason: "Windows: the ssh-agent is a named pipe that needs no SSH_AUTH_SOCK, so this \"no agent\" case is not reachable there; f22 step 6 says so in a diagnostic" },
  { inventory: 18, file: "packages/hooks/test/lock-reclaim.test.mjs", pattern: /skip: !oursKnown && `this process's PID namespace is unknown/g, count: 2,
    reason: "a crashed writer's lock is reclaimed only when this process's PID namespace is known" },
  { inventory: 19, file: "packages/hooks/test/route.test.mjs", pattern: /if \(process\.platform !== "linux"\) s\.denied\(/g, count: 1,
    reason: "a case variant is the same file only where the file system folds case (macOS, Windows); on Linux it is another file, which Claude Code does not read" },
  { inventory: 21, file: "packages/witness/test/e2e-network.test.mjs", pattern: /t\.skip\(`\$\{PYTHON\} with the irontrellis package is not available/g, count: 1,
    reason: "the Python CLI cross-check needs python3 with the irontrellis package; the skip names what is missing" },
]);

test("each kept refusal-shape exclusion is where the inventory says, with its reason and its asserted count", () => {
  for (const e of EXCLUSIONS) {
    const text = readFileSync(join(ROOT, e.file), "utf8");
    assert.equal((text.match(e.pattern) ?? []).length, e.count, "inventory #" + e.inventory + " in " + e.file);
    assert.ok(e.reason.length > 30, "inventory #" + e.inventory + " has a reason");
  }
  assert.equal(EXCLUSIONS.length, 16);
  assert.equal(EXCLUSIONS.reduce((n, e) => n + e.count, 0), 26);
});

test("the rewritten exclusions stay rewritten (INVENTORY §5 #2, #3, #4, #6, #20)", () => {
  const read = (f) => readFileSync(join(ROOT, f), "utf8");
  const table = read("packages/mcp-gateway/test/public-refusals-table.test.mjs");
  assert.doesNotMatch(table, /if \(row\.errorReason !== undefined\) assert\.equal\(view\.errorReason/, "#2: errorReason is asserted on every row");
  assert.match(table, /assert\.notEqual\(view\.nextStep, DEFAULT_STEP/, "#3: every row's next step is specific");
  assert.match(table, /const generic = completeRefusal\(error, \{operation: 'verify'\}\)/, "#4: the generic form is asserted");
  assert.doesNotMatch(read("packages/mcp-gateway/test/refusal-parity.test.mjs"), /inSession\.reason !== 'STORAGE_UNAVAILABLE'/, "#6: no storage exclusion");
  for (const f of ["packages/core/test/g2-rulings.test.mjs", "packages/core/test/reader-pins-resume.test.mjs", "packages/core/test/continuity-directory.test.mjs"])
    assert.doesNotMatch(read(f), /\(e\) => e\.code !== "[A-Z_]+"( && e\.code !== "[A-Z_]+")?(\)| &&| ,)/, "#20: no negative-only predicate in " + f);
  assert.doesNotMatch(read("packages/cli/test/refusal-bucket-status.test.mjs"), /if \(process\.platform === "win32"\) return;/, "#14: a skip, not a return");
});

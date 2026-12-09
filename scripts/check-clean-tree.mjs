#!/usr/bin/env node
/**
 * Clean-tree gate: the checks a contributor runs leave the checkout as they found it.
 *
 *   node scripts/check-clean-tree.mjs    # exit 0 when clean, 1 otherwise
 *
 * Run it last, after the build, tests and conformance checks. A finding is
 *  - a tracked file that changed or went missing, or an untracked file git does not ignore;
 *  - any file inside the frozen trees (conformance/legacy, v1, inputs-ref, v2, packages/reference-0.2 and 0.3),
 *    even an ignored one: `*.jsonl.head` and the other store scratch names are in .gitignore, so `git status` alone
 *    would miss them. Installed dependencies and Python caches are not findings.
 */
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FROZEN = ["conformance/legacy", "conformance/v1", "conformance/inputs-ref", "conformance/v2", "packages/reference-0.2", "packages/reference-0.3"];
const ALLOWED = /(^|\/)(node_modules|__pycache__)(\/|$)|\.pyc$/;
const git = (...args) => execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).split("\n").filter((line) => line !== "");

const problems = [
  ...git("status", "--porcelain", "--untracked-files=all"),
  ...git("ls-files", "--others", "--ignored", "--exclude-standard", "--", ...FROZEN).filter((path) => !ALLOWED.test(path)).map((path) => `!! ${path}`),
];
if (problems.length === 0) {
  console.log("check-clean-tree: ok");
} else {
  console.error(`check-clean-tree: FAIL — the checks left ${problems.length} change(s) in the checkout (?? untracked, !! ignored inside a frozen tree):`);
  for (const line of problems) console.error(`  ${line}`);
}
process.exit(problems.length === 0 ? 0 : 1);

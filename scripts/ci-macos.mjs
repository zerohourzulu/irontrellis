#!/usr/bin/env node
/**
 * Writes the three macOS workflows from ci.yml: the suites on Node 24, the suites on Node 22, and the install check on both.
 *
 * Why workflows of their own: a run's failed jobs can be started again only once the whole run has ended (GitHub's users report it;
 * its documentation does not state the rule). In the CI of 1.0.0-rc.4 a macOS job got a machine in 6 of 23 tries, and most tries
 * had to wait for the jobs beside it. Why one install job: it takes 8 minutes for each Node version, and a job more is a machine more.
 * Why generated: the steps are written once, in ci.yml. CI runs `--check`, so the files cannot drift.
 *
 *   node scripts/ci-macos.mjs            writes the files
 *   node scripts/ci-macos.mjs --check    exits 1 when a file is not what ci.yml gives
 */
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const SOURCE = new URL("../.github/workflows/ci.yml", import.meta.url);
export const TARGETS = [
  { file: "ci-macos-24.yml", name: "CI macOS (node 24)", job: "test", node: "24" },
  { file: "ci-macos-22.yml", name: "CI macOS (node 22)", job: "test", node: "22" },
  { file: "ci-macos-install.yml", name: "CI macOS (install)", job: "verify-install" },
];
const OS = /^        os: \[ubuntu-latest\]( #.*)?$/;
/** The Node versions each job runs on in ci.yml. A version added there must be given a place here. */
const NODES = { test: "        node: [24, 22]", "verify-install": '        node: [24, "22.18.0"]' };
const INSTALL_NODES = ["24", "22.18.0"], NODE = "${{ matrix.node }}";

/** The one line of `lines` that passes `test`, by its index. */
function only(lines, what, test) {
  const found = lines.flatMap((line, i) => (test(line) ? [i] : []));
  if (found.length !== 1) throw new Error(`ci.yml: expected one ${what}, found ${found.length}`);
  return found[0];
}

/** The install job for one macOS machine: what both runs share once, then each Node version's own steps, each named after it. */
function installJob(body) {
  const from = only(body, "steps: of the install job", (l) => l === "    steps:"), head = body.slice(0, from);
  const strategy = only(head, "strategy: of the install job", (l) => l === "    strategy:");
  if (head.slice(strategy + 1).some((l) => !/^ {6,}/.test(l))) throw new Error("ci.yml: the install job's strategy must be its last setting before steps:");
  const timeout = only(head, "timeout-minutes of the install job", (l) => /^    timeout-minutes: \d+$/.test(l));
  const steps = [];
  for (const line of body.slice(from + 1)) {
    if (line.startsWith("      - ")) steps.push([line]);
    else if (steps.length === 0) throw new Error("ci.yml: the install job's steps cannot be read");
    else if (line !== "") steps.at(-1).push(line);
  }
  const own = (step) => step.some((l) => l.includes(NODE)) || step[0].startsWith("      - name: ");
  const name = `    name: verify install (node ${INSTALL_NODES.join(" and ")} on macos-latest)`;
  return [...head.slice(0, strategy).map((l, i) => (i === timeout ? "    timeout-minutes: " + INSTALL_NODES.length * Number(l.split(": ")[1])
    : /^    name:/.test(l) ? name : /^    runs-on:/.test(l) ? "    runs-on: macos-latest" : l)), "    steps:",
  [...steps.filter((s) => !own(s)), ...INSTALL_NODES.flatMap((node, i) => [
    ...(i === 0 ? [] : [["      - name: Start afresh for Node " + node, "        run: git clean -ffdxq"]]),
    ...steps.filter(own).map((s) => s.map((l) => (l.startsWith("      - name: ") ? `${l} (node ${node})` : l.replace(NODE, () => `"${node}"`))))])]
    .map((s) => s.join("\n")).join("\n\n")];
}

/** The text of one macOS workflow for this text of ci.yml. Throws when ci.yml no longer has the shape this relies on. */
export function macosWorkflow(ci, target) {
  const lines = ci.split("\n");
  const on = only(lines, "top-level on:", (l) => l === "on:"), jobs = only(lines, "top-level jobs:", (l) => l === "jobs:");
  const start = only(lines, `job ${target.job}`, (l) => l === `  ${target.job}:`);
  let end = start + 1;
  while (end < lines.length && !/^ {0,2}[^ #]/.test(lines[end])) end += 1;
  const body = lines.slice(start, end);
  while (body.at(-1) === "") body.pop();
  const os = only(body, `line "os: [ubuntu-latest]" in job ${target.job}`, (l) => OS.test(l));
  const node = only(body, `line "${NODES[target.job].trim()}" in job ${target.job}`, (l) => l === NODES[target.job]);
  const job = target.job === "verify-install" ? installJob(body)
    : body.map((l, i) => (i === os ? "        os: [macos-latest]" : i === node ? `        node: [${target.node}]` : l));
  return ["# Generated from ci.yml by scripts/ci-macos.mjs. Do not edit: change ci.yml, then run the script.",
    "name: " + target.name, "", ...lines.slice(on, jobs + 1), ...job, ""].join("\n");
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== "--check")) { console.error("usage: ci-macos.mjs [--check]"); process.exit(2); }
  const ci = readFileSync(SOURCE, "utf8");
  let bad = false;
  for (const target of TARGETS) {
    const at = new URL("../.github/workflows/" + target.file, import.meta.url), want = macosWorkflow(ci, target);
    if (args.length === 0) { writeFileSync(at, want); console.log("wrote " + target.file); continue; }
    let have;
    try { have = readFileSync(at, "utf8"); } catch (error) { have = undefined; console.error(`${target.file} cannot be read: ${error.code}`); }
    if (have === want) console.log(target.file + " matches ci.yml");
    else { bad = true; console.error(target.file + " is not what ci.yml gives. Run: node scripts/ci-macos.mjs"); }
  }
  if (bad) process.exit(1);
}

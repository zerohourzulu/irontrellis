import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { TARGETS, macosWorkflow } from "./ci-macos.mjs";

const folder = new URL("../.github/workflows/", import.meta.url);
const read = (file) => readFileSync(new URL(file, folder), "utf8");
const ci = read("ci.yml"), [suite24, suite22, install] = TARGETS;
/** The commands of a job's steps, in order, without the names. */
const commands = (text) => [...text.slice(text.indexOf("    steps:\n")).matchAll(/^ {6}(?:- | {2})(run|uses): (.*)$/gm)].map((m) => m[1] + " " + m[2]);
const jobOf = (name) => ci.slice(ci.indexOf("\n  " + name + ":\n") + 1).split(/\n(?=  [a-z-]+:\n)/)[0];

test("each committed macOS workflow is what ci.yml gives, and there is no other", () => {
  for (const target of TARGETS) assert.equal(read(target.file), macosWorkflow(ci, target), target.file);
  assert.deepEqual(readdirSync(folder).filter((n) => n.startsWith("ci-macos")).sort(), TARGETS.map((t) => t.file).sort());
});

test("the suites run every Node version of ci.yml on macOS with the same steps, and ci.yml runs no macOS job", () => {
  assert.match(jobOf("test"), /^        node: \[24, 22\]$/m);
  for (const [target, node] of [[suite24, "24"], [suite22, "22"]]) {
    const text = read(target.file);
    assert.deepEqual([text.match(/^        os: .*$/gm), text.match(/^        node: .*$/gm)], [["        os: [macos-latest]"], [`        node: [${node}]`]], target.file);
    assert.deepEqual(commands(text), commands(jobOf("test")), target.file);
  }
  assert.doesNotMatch(ci, /^        os: .*\[.*macos.*\]|^    runs-on: macos/m);
});

test("the one install job runs every step of ci.yml's install job on both Node versions, each from a clean checkout and each by its own name", () => {
  const text = read(install.file), linux = commands(jobOf("verify-install"));
  assert.match(jobOf("verify-install"), /^        node: \[24, "22\.18\.0"\]$/m);
  assert.deepEqual([...text.matchAll(/^          node-version: (.*)$/gm)].map((m) => m[1]), ['"24"', '"22.18.0"']);
  assert.deepEqual([...text.matchAll(/^      - name: (.*)$/gm)].map((m) => m[1]), [
    "Install (node 24)", "Build, pack, install from the tarballs and run the quickstarts (node 24)", "Start afresh for Node 22.18.0",
    "Install (node 22.18.0)", "Build, pack, install from the tarballs and run the quickstarts (node 22.18.0)"]);
  const ran = commands(text), start = ran.indexOf("run git clean -ffdxq");
  const shared = linux.filter((c) => /checkout@|action-setup@|setup-python@/.test(c)), own = linux.filter((c) => !shared.includes(c));
  assert.equal(shared.length + own.length, 6, "the steps of ci.yml's job were read");
  assert.deepEqual([ran.slice(0, start), ran.slice(start + 1)], [[...shared, ...own], own]);
  assert.doesNotMatch(text, /matrix/);
  assert.match(text, /^    timeout-minutes: 60$/m);
});

test("no later push to main cancels a run on main: each has a group of its own, in ci.yml and in the macOS workflows", () => {
  for (const file of ["ci.yml", ...TARGETS.map((t) => t.file)])
    assert.match(read(file), /^  group: ci-\$\{\{ github\.workflow \}\}-\$\{\{ github\.ref == 'refs\/heads\/main' && github\.run_id \|\| github\.ref \}\}$/m, file);
});

test("a changed step in ci.yml changes the result, so --check reports it", () => {
  assert.notEqual(macosWorkflow(ci.replace("run: pnpm -r lint", () => "run: pnpm -r lint --changed"), suite24), read(suite24.file));
  assert.notEqual(macosWorkflow(ci.replace("run: node scripts/verify-install.mjs", () => "run: node scripts/verify-install.mjs --changed"), install), read(install.file));
});

test("a ci.yml it cannot read is refused, not guessed at", () => {
  assert.throws(() => macosWorkflow(ci.replace("\n  verify-install:\n", () => "\n  verify-installs:\n"), install), /expected one job verify-install, found 0/);
  assert.throws(() => macosWorkflow(ci.replace("os: [ubuntu-latest]", () => "os: [ubuntu-latest, macos-latest]"), suite24), /expected one line "os: \[ubuntu-latest\]" in job test, found 0/);
  assert.throws(() => macosWorkflow(ci.replace("node: [24, 22]", () => "node: [26, 24, 22]"), suite24), /in job test, found 0/);
  assert.throws(() => macosWorkflow(ci.replace('node: [24, "22.18.0"]', () => 'node: [26, 24, "22.18.0"]'), install), /in job verify-install, found 0/);
});

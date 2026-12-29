// What the workflows that publish refuse, tried with the commands that stand in the workflow files.
//   node --test scripts/release-workflow.test.mjs        (needs bash, git and openssl; no network)
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const opts = { skip: process.platform === "win32" ? "the publishing jobs run on Linux; bash and git as on Linux and macOS" : false };
const textIn = (file) => readFileSync(new URL("../.github/workflows/" + file, import.meta.url), "utf8");
/** The text of one job, from the line with its id to the next job. */
function jobIn(file, id) {
  const found = textIn(file).split(/\n(?=  [a-z][a-z-]*:\n)/).filter((text) => text.startsWith("  " + id + ":\n    name: "));
  assert.equal(found.length, 1, "one job " + id + " in " + file);
  return found[0];
}
const VERIFY = jobIn("release.yml", "verify"), PUBLISH = jobIn("release.yml", "publish"), IMAGE = jobIn("docker-witness.yml", "publish");

/** The steps of a job, each as its text without the comments that stand before the next one. */
const stepsIn = (job) => job.slice(job.indexOf("    steps:\n") + 11).split(/^(?=      - )/m).filter((s) => s.startsWith("      - ")).map((s) => s.replace(/(\n(      #.*)?)+$/, ""));
const stepIn = (job, name) => { const found = stepsIn(job).filter((s) => s.startsWith("      - name: " + name + "\n")); assert.equal(found.length, 1, "one step " + name); return found[0]; };
/** The script of a step, as GitHub hands it to bash. */
function scriptOf(step) {
  const [, script] = step.split("\n        run: |\n");
  assert.ok(script !== undefined && !script.includes("${{") && script.split("\n").every((l) => l === "" || l.startsWith("          ")), "the script ends the step and holds no expression");
  return script.replace(/^ {10}/gm, "");
}
function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "it-release-workflow-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const ON_MAIN = "The tag's commit is on main";
/** GitHub starts a step's bash with these two. Without them bash can read ~/.bashrc here (its input is a socket, as Node makes it), and what that file prints is not from the step. */
const SHELL = ["--noprofile", "--norc"];
const GIT = { PATH: process.env.PATH, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid" };

/** A repository with two commits on main and one beside it, and a clone of it as actions/checkout leaves it, at `commit`. */
function checkout(t, { at, tag, shallow = false }) {
  const dir = scratch(t), origin = join(dir, "origin"), clone = join(dir, "clone");
  const git = (cwd, ...args) => execFileSync("git", ["-C", cwd, ...args], { encoding: "utf8", env: GIT, stdio: ["ignore", "pipe", "pipe"] }).trim();
  git(dir, "init", "-q", "-b", "main", "origin");
  const commit = (text) => { writeFileSync(join(origin, "file"), text); git(origin, "add", "file"); git(origin, "commit", "-q", "-m", text); return git(origin, "rev-parse", "HEAD"); };
  const commits = { earlier: commit("one"), tip: commit("two") };
  git(origin, "checkout", "-q", "-b", "beside", commits.earlier);
  commits.beside = commit("three");
  git(origin, "checkout", "-q", "main");
  git(origin, "tag", tag ?? "v1.0.0", commits[at]);
  git(dir, "init", "-q", "clone");
  git(clone, "remote", "add", "origin", "file://" + origin);
  if (shallow) git(clone, "fetch", "-q", "--depth=1", "--no-tags", "origin", "+refs/tags/v1.0.0:refs/tags/v1.0.0");
  else git(clone, "fetch", "-q", "--tags", "origin", "+refs/heads/*:refs/remotes/origin/*");
  git(clone, "checkout", "-q", "--detach", shallow ? "refs/tags/v1.0.0" : commits[at]);
  const run = spawnSync("bash", [...SHELL, "-e", "-c", scriptOf(stepIn(VERIFY, ON_MAIN))], { cwd: clone, env: GIT, encoding: "utf8", timeout: 30_000 });
  return { commit: commits[at], status: run.status, stderr: run.stderr };
}

test("a release tag on main goes on, on its newest commit and on an earlier one", opts, (t) => {
  for (const at of ["tip", "earlier"]) { const r = checkout(t, { at }); assert.deepEqual([r.status, r.stderr], [0, ""], at); }
});
test("a release tag on a commit that is not on main is refused", opts, (t) => {
  const r = checkout(t, { at: "beside" });
  assert.deepEqual([r.status, r.stderr], [1, `the tag's commit ${r.commit} is not on main (or main could not be read): nothing is released from it\n`]);
});
test("a tag called origin/main does not pass for main", opts, (t) => {
  const r = checkout(t, { at: "beside", tag: "origin/main" });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /is not on main/);
});
test("a checkout that does not hold main is refused, not passed", opts, (t) => {
  const r = checkout(t, { at: "tip", shallow: true });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /main could not be read/);
});
test("the check stands right after a checkout of the whole history, always runs, and publishing waits for its job", () => {
  // The witness image is published by a workflow of its own, which starts on the same tag: its publish job holds the same step.
  for (const job of [VERIFY, IMAGE]) {
    const [first, second] = stepsIn(job);
    assert.match(first, /^      - uses: actions\/checkout@[0-9a-f]{40} # v\S+\n        with:\n          fetch-depth: 0(?: +#.*)?$/);
    assert.equal(second, stepIn(VERIFY, ON_MAIN));
    assert.deepEqual([...second.matchAll(/^        ([\w-]+):/gm)].map((m) => m[1]), ["run"], "no condition and no continue-on-error");
    assert.doesNotMatch(job, /^    continue-on-error:/m);
  }
  assert.doesNotMatch(VERIFY, /^    (?:if|continue-on-error):/m);
  assert.match(PUBLISH, /^    needs: \[verify, test\]$/m);
  assert.doesNotMatch(PUBLISH, /^    (?:if|continue-on-error):/m);
});

const NPM = "npm CLI 11.21.1 (trusted publishing for publish and dist-tag)";
/** Runs the step that installs npm. `served` is what the registry answers; curl and npm are stand-ins that write down their calls. */
function installNpm(t, { served, integrity }) {
  const dir = scratch(t), bin = join(dir, "bin"), calls = join(dir, "calls"), answer = join(dir, "answer");
  mkdirSync(bin);
  writeFileSync(answer, served);
  const command = (name, ...lines) => writeFileSync(join(bin, name), ["#!/bin/sh", ...lines, ""].join("\n"), { mode: 0o755 });
  command("curl", 'echo "curl $*" >> "$CALLS"', 'while [ "$1" != -o ]; do shift; done', 'cp "$ANSWER" "$2"');
  command("npm", 'if [ "$1" = --version ]; then echo 11.21.1; else echo "npm $*" >> "$CALLS"; fi');
  const run = spawnSync("bash", [...SHELL, "-e", "-c", scriptOf(stepIn(PUBLISH, NPM))], { encoding: "utf8", timeout: 30_000,
    env: { PATH: bin + ":" + dirname(process.execPath) + ":" + process.env.PATH, HOME: dir, RUNNER_TEMP: dir, CALLS: calls, ANSWER: answer, NPM_VERSION: "11.21.1", NPM_INTEGRITY: integrity } });
  return { status: run.status, stderr: run.stderr, calls: existsSync(calls) ? readFileSync(calls, "utf8").split("\n").slice(0, -1) : [], file: join(dir, "npm-11.21.1.tgz") };
}
const integrityOf = (text) => "sha512-" + createHash("sha512").update(text).digest("base64");
const FETCH = (file) => "curl -fsSL --retry 3 -o " + file + " https://registry.npmjs.org/npm/-/npm-11.21.1.tgz";

test("the npm that publishes is installed from the checked file, and nothing else is fetched", opts, (t) => {
  const r = installNpm(t, { served: "the known npm", integrity: integrityOf("the known npm") });
  assert.deepEqual([r.status, r.stderr, r.calls], [0, "", [FETCH(r.file), "npm install -g --offline --ignore-scripts " + r.file]]);
});
test("an npm with another sha512 is refused before it is installed", opts, (t) => {
  const known = integrityOf("the known npm"), r = installNpm(t, { served: "another npm", integrity: known });
  assert.deepEqual([r.status, r.stderr, r.calls], [1, `npm 11.21.1: the registry served ${integrityOf("another npm")}, not ${known}; it was not installed\n`, [FETCH(r.file)]]);
});
test("without a known sha512 nothing is fetched", opts, (t) => {
  const known = integrityOf("the known npm");
  for (const integrity of ["sha512-NOT-FILLED-IN", "", known.slice(0, -1), known + "\n" + known, known.replace("sha512", "sha1")]) {
    const r = installNpm(t, { served: "the known npm", integrity });
    assert.deepEqual([r.status, r.stderr, r.calls], [1, "NPM_INTEGRITY holds no sha512 of npm 11.21.1: fill it in before a release (CHECKLIST.md, section C)\n", []], integrity);
  }
});
test("the publish job installs npm in that step only, always runs it, and names one version", () => {
  const step = stepIn(PUBLISH, NPM), installs = /\b(?:npm|pnpm|npx|corepack|yarn)\s+(?:install|i|ci|add|exec|x|dlx|update|up|enable)\b.*|\bnpx\b.*/g;
  const commands = (text) => text.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  assert.deepEqual(commands(PUBLISH).match(installs), ['npm install -g --offline --ignore-scripts "$file"']);
  assert.deepEqual([...step.matchAll(/^        ([\w-]+):/gm)].map((m) => m[1]), ["env", "run"], "no condition and no continue-on-error");
  assert.deepEqual(/^          NPM_VERSION: (\S+)$/m.exec(step)?.[1], "11.21.1");
  assert.match(step, /^          NPM_INTEGRITY: sha512-[A-Za-z0-9+/]{86}==$/m);
});

test("the jobs that publish use no cache that another run can write", () => {
  // The two docker setup actions restore a cache of their own unless these inputs say no.
  const cached = (text) => text.split("\n").filter((l) => !/^\s*#/.test(l) && /cache/i.test(l)).map((l) => l.trim());
  assert.deepEqual(cached(IMAGE), ["cache-image: false", "cache-binary: false"]);
  for (const [action, input] of [["docker/setup-qemu-action", "cache-image"], ["docker/setup-buildx-action", "cache-binary"]]) {
    const uses = stepsIn(IMAGE).filter((s) => s.includes("uses: " + action + "@"));
    assert.equal(uses.length, 1, action);
    assert.match(uses[0], new RegExp("^        with:\\n(?:          .*\\n)*          " + input + ": false$", "m"), action);
  }
  assert.deepEqual(cached(textIn("release.yml")), [], "release.yml");
});

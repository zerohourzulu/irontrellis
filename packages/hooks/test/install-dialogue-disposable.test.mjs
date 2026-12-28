// Builder rows for the second look at an installation review and for one JSON document on standard output.
// A mistyped phrase during install --write leads to a second question. Only the word "review" there shows the same proposal
// again; nothing but the exact phrase, typed at the first question, approves. A proposal that changed meanwhile stops.
// With --json, standard output holds exactly one JSON document; the review, the warning and the questions are on standard error.
//
// The product writes the account record in the OS account's own home whatever HOME says, so these rows run only on a DISPOSABLE
// Linux account. Elsewhere each one is a named skip: skipped, not passed. Every install made here is removed again, and the last
// row checks that the record holds as many entries as before.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { DISPOSABLE_SELECTION, disposableAccount, spawnSync } from "./support/spawn-guard.mjs";
import { realInstall } from "./support/step1-real-install.mjs";

const SKIP = disposableAccount() ? false
  : "types into a real install on a real account record: only on a disposable Linux account, selected by " + DISPOSABLE_SELECTION + ". Skipped, not passed";
const DRIVER = fileURLToPath(new URL("./support/install-dialogue.py", import.meta.url));
const ASK = "Type (install [0-9a-f]{12}|fail-open hook [0-9a-f]{64}|remove claude-code project) to confirm this change[.] ";
const AGAIN = "The phrase did not match[.] Nothing was written[.] Type review to see the same proposal again, or press Enter to cancel[.] ";
const CANCELED = "Canceled. Nothing was written.";
const CHANGED = "The proposal changed. Nothing was written. Run install again and review the new proposal.";
const END_OF_INPUT = "\x04", INTERRUPT = "\x03";
const count = (text, part) => text.split(part).length - 1;

const real = SKIP ? undefined : realInstall();
const base = SKIP ? undefined : mkdtempSync(join(real.home, "install-dialogue-"));
const entriesBefore = SKIP ? 0 : real.entries().length;
const made = [];
// A row that failed half way must leave no entry behind: an entry for a folder that is gone can make another row red, because
// the next folder may get the same inode. The product's own removal is used, and only for what these rows installed.
after(() => {
  if (base === undefined) return;
  try { for (const p of made) if (p.recorded() > 0) p.type([[ASK, "remove claude-code project\r"]], "--remove", "--json"); }
  finally { rmSync(base, { recursive: true, force: true }); }
});

/** A new project made by init, and one install command typed into. */
function project(name) {
  const root = join(base, name), dir = join(root, "app"), stateHome = join(root, "ith"), policy = join(dir, "irontrellis-hook.json");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const env = real.operatorEnv(stateHome);
  const run = (args) => spawnSync(real.node, [real.launcher, ...args], { cwd: dir, env, encoding: "utf8", timeout: 120_000 });
  const init = run(["init", "--agent", "claude-code", "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"]);
  assert.equal(init.status, 0, init.stderr);
  const words = ["install", "claude-code", "--scope", "project", "--dir", dir];
  const preview = (...more) => { const r = run([...words, "--json", ...more]); assert.deepEqual([r.status, r.stderr], [0, ""]); return JSON.parse(r.stdout); };
  const type = (steps, ...more) => {
    const r = spawnSync("python3", [DRIVER, JSON.stringify(steps), "90", real.node, real.launcher, ...words, "--write", ...more], { cwd: dir, env, encoding: "utf8", timeout: 120_000, maxBuffer: 64 * 1024 * 1024 });
    assert.equal(r.error, undefined);
    assert.equal(r.status, 0, r.stderr);
    const report = JSON.parse(r.stdout);
    assert.equal(report.timedOut, false, report.stderr);
    assert.equal(report.answered, steps.length, "every question was asked: " + report.stderr);
    return report;
  };
  const digest = (file) => existsSync(file) ? createHash("sha256").update(readFileSync(file)).digest("hex") : "absent";
  const settings = join(dir, ".claude", "settings.json");
  const state = () => ({ account: digest(real.account), settings: digest(settings) });
  const recorded = () => real.entries().filter(e => e.host === "claude-code" && e.project?.path === dir).length;
  const p = { dir, policy, settings, preview, type, run, words, state, recorded };
  made.push(p);
  return p;
}

test("a mistyped phrase, then review: the same proposal is shown again and only the exact phrase installs", { skip: SKIP }, () => {
  const p = project("again"), phrase = "install " + p.preview().review.slice(0, 12);
  const r = p.type([[ASK, "install 000000000000\r"], [AGAIN, "review\r"], [ASK, phrase + "\r"]], "--json");
  assert.equal(r.code, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { written: true, settings: p.settings }, "standard output is one JSON document");
  assert.equal(count(r.stderr, '"written": false'), 2, "the review is on standard error twice");
  assert.equal(p.recorded(), 1);

  const off = p.run([...p.words, "--no-fail-open", "--record-only", "--write", "--json"]);
  assert.equal(off.status, 1, "without a terminal a write is refused");
  assert.ok(off.stderr.includes("Run install --write in your own terminal outside the host session."), off.stderr);
  assert.equal(off.stdout, "");
  const again = p.type([], "--no-fail-open", "--record-only", "--json");
  const report = JSON.parse(again.stdout);
  assert.deepEqual([again.code, report.changed, report.written], [0, false, false], "fail-open is off already: no question and one document");

  const gone = p.type([[ASK, "remove claude-code project\r"]], "--remove", "--json");
  assert.equal(gone.code, 0, gone.stderr);
  assert.equal(JSON.parse(gone.stdout).written, true, "the removal is one JSON document on standard output");
  assert.equal(p.recorded(), 0);
});

test("without --json the review stays on standard output and the questions on standard error", { skip: SKIP }, () => {
  const p = project("plain"), before = p.state();
  const r = p.type([[ASK, "\r"]]);
  assert.equal(r.code, 1);
  assert.equal(count(r.stdout, '"written": false'), 1);
  assert.equal(count(r.stderr, '"written": false'), 0);
  assert.ok(r.stderr.includes(CANCELED));
  assert.deepEqual(p.state(), before);
});

for (const [name, steps] of [
  ["Enter at the first question", () => [[ASK, "\r"]]],
  ["the word cancel at the first question", () => [[ASK, " Cancel \r"]]],
  ["end of input at the first question", () => [[ASK, END_OF_INPUT]]],
  ["an interrupt at the first question", () => [[ASK, INTERRUPT]]],
  ["Enter at the second question", () => [[ASK, "yes\r"], [AGAIN, "\r"]]],
  ["another spelling of review", () => [[ASK, "yes\r"], [AGAIN, "Review\r"]]],
  ["the exact phrase at the second question", phrase => [[ASK, "yes\r"], [AGAIN, phrase + "\r"]]],
  ["end of input at the second question", () => [[ASK, "yes\r"], [AGAIN, END_OF_INPUT]]],
  ["an interrupt at the second question", () => [[ASK, "yes\r"], [AGAIN, INTERRUPT]]],
  ["the phrase with a space before it", phrase => [[ASK, " " + phrase + "\r"], [AGAIN, "\r"]]],
  ["review, then a second mistyped phrase", () => [[ASK, "yes\r"], [AGAIN, "review\r"], [ASK, "yes\r"], [AGAIN, "\r"]]],
]) {
  test("nothing is written after " + name, { skip: SKIP }, () => {
    const p = project("stop-" + name.replace(/[^a-z]+/gi, "-")), before = p.state(), phrase = "install " + p.preview().review.slice(0, 12);
    const r = p.type(steps(phrase), "--json");
    assert.equal(r.code, 1, r.stderr);
    assert.equal(r.stdout, "", "a cancelled install prints no document");
    assert.ok(r.stderr.includes(CANCELED), r.stderr);
    assert.equal(p.recorded(), 0);
    assert.deepEqual(p.state(), before, "the account record and the host settings are as they were");
  });
}

test("a policy that changes between the two looks stops the installation", { skip: SKIP }, () => {
  const p = project("changed"), before = p.state();
  const r = p.type([[ASK, "yes\r"], [AGAIN, "review\r", p.policy]], "--json");
  assert.equal(r.code, 1);
  assert.equal(r.stdout, "");
  assert.ok(r.stderr.includes(CHANGED), r.stderr);
  assert.equal(p.recorded(), 0);
  assert.deepEqual(p.state(), before);
});

test("a policy that changes while the phrase is typed is not installed", { skip: SKIP }, () => {
  const p = project("late"), before = p.state(), phrase = "install " + p.preview().review.slice(0, 12);
  const r = p.type([[ASK, phrase + "\r", p.policy]], "--json");
  assert.equal(r.code, 1, r.stderr);
  assert.equal(r.stdout, "");
  assert.equal(p.recorded(), 0);
  assert.deepEqual(p.state(), before);
});

test("a second look at a fail-open proposal shows the warning again and asks for the longer phrase", { skip: SKIP }, () => {
  const p = project("open"), before = p.state(), short = "install " + p.preview("--fail-open").review.slice(0, 12);
  const r = p.type([[ASK, short + "\r"], [AGAIN, "review\r"], [ASK, "\r"]], "--fail-open", "--json");
  assert.equal(r.code, 1);
  assert.equal(r.stdout, "", "the warning is on standard error too");
  const warning = r.stderr.slice(0, r.stderr.indexOf("{")).trim();
  assert.ok(warning.length > 20, "a warning stands before the review");
  assert.equal(count(r.stderr, "\n" + warning + "\n{") + (r.stderr.startsWith(warning + "\n{") ? 1 : 0), 2, "the warning stands before the review at both looks");
  assert.equal(p.recorded(), 0);
  assert.deepEqual(p.state(), before);
});

// A reserved policy name beside the original stops an installation, at the preview, at the second look and just before the first
// write; it never stops the removal of what is installed.
const SIBLING = "irontrellis-hook.codex.json";
const stoppedBySibling = (text, file) => {
  assert.ok(text.includes(JSON.stringify(file) + " is reserved for another project policy."), text);
  assert.ok(text.includes("Nothing was written to the account record or host settings."), text);
};

test("a reserved policy that appears while the phrase is typed stops the installation before the first write", { skip: SKIP }, () => {
  const p = project("sibling-late"), before = p.state(), file = join(p.dir, SIBLING), phrase = "install " + p.preview().review.slice(0, 12);
  const r = p.type([[ASK, phrase + "\r", file]], "--json");
  assert.equal(r.code, 1, r.stderr);
  assert.equal(r.stdout, "");
  stoppedBySibling(r.stderr, file);
  assert.equal(p.recorded(), 0);
  assert.deepEqual(p.state(), before);
});

test("a reserved policy that appears before the second look stops the installation", { skip: SKIP }, () => {
  const p = project("sibling-look"), before = p.state(), file = join(p.dir, SIBLING);
  const r = p.type([[ASK, "yes\r"], [AGAIN, "review\r", file]], "--json");
  assert.equal(r.code, 1, r.stderr);
  assert.equal(r.stdout, "");
  stoppedBySibling(r.stderr, file);
  assert.equal(p.recorded(), 0);
  assert.deepEqual(p.state(), before);
});

test("an installed project with a reserved policy beside it cannot be installed again, and can be removed", { skip: SKIP }, () => {
  const p = project("sibling-installed"), file = join(p.dir, SIBLING), unrelated = { theme: "dark" };
  mkdirSync(join(p.dir, ".claude"), { recursive: true });
  writeFileSync(p.settings, JSON.stringify(unrelated) + "\n", { mode: 0o600 });
  const phrase = "install " + p.preview().review.slice(0, 12);
  assert.equal(p.type([[ASK, phrase + "\r"]], "--json").code, 0);
  assert.equal(p.recorded(), 1);
  writeFileSync(file, "{}\n", { flag: "wx", mode: 0o600 });
  const policy = readFileSync(p.policy, "utf8"), history = JSON.parse(policy).history, events = readFileSync(history), installed = p.state();
  for (const more of [[], ["--dry-run"]]) {
    const again = p.run([...p.words, "--json", ...more]);
    assert.deepEqual([again.status, again.stdout], [1, ""], again.stderr);
    stoppedBySibling(again.stderr, file);
  }
  assert.deepEqual(p.state(), installed, "the refused previews changed nothing");
  const preview = p.run([...p.words, "--remove", "--json"]);
  assert.equal(preview.status, 0, preview.stderr);
  const plan = JSON.parse(preview.stdout);
  assert.deepEqual([plan.action, plan.written, plan.removed.project.path, plan.hostChange.action], ["remove", false, p.dir, "remove recorded handlers"]);
  const gone = p.type([[ASK, "remove claude-code project\r"]], "--remove", "--json");
  assert.equal(gone.code, 0, gone.stderr);
  assert.equal(JSON.parse(gone.stdout).written, true);
  assert.equal(p.recorded(), 0);
  const left = JSON.parse(readFileSync(p.settings, "utf8"));
  assert.equal(left.theme, unrelated.theme, "the unrelated setting is intact");
  assert.ok(!JSON.stringify(left).includes("irontrellis"), "no recorded handler is left in the host settings");
  assert.equal(readFileSync(p.policy, "utf8"), policy);
  assert.equal(readFileSync(file, "utf8"), "{}\n");
  assert.deepEqual(readFileSync(history), events);
});

test("the account record holds as many entries as before these rows", { skip: SKIP }, () => {
  assert.equal(real.entries().length, entriesBefore);
});

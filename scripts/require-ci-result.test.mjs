import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { MAY_SKIP, WORKFLOWS, jobsOf, report, requireCi } from "./require-ci-result.mjs";

const commit = "a".repeat(40), other = "b".repeat(40), repository = "zerohourzulu/irontrellis";
const LINUX = "node 24 on ubuntu-latest", VAULT = "vault transit (node 24 on ubuntu)", WINDOWS = "windows (node 24)";
const BENCH = "Quick benchmark against its budgets", MACOS = WORKFLOWS.filter((w) => w.file.startsWith("ci-macos-")), INSTALL = MACOS.find((w) => w.file === "ci-macos-install.yml");
const step = (name, conclusion = "success") => ({ name, status: "completed", conclusion });
const FOLDER = new URL("../.github/workflows/", import.meta.url), textIn = (file) => readFileSync(new URL(file, FOLDER), "utf8");
const allowed = (job, name) => MAY_SKIP.some((m) => m.step === name && m.jobs.includes(job));

/** GitHub's answers, and the workflow files, of a commit where everything passed and skipped what it may; `change` edits both. */
function github(change = () => {}) {
  let next = 1000;
  const state = WORKFLOWS.map((workflow, i) => {
    const id = 100 + i;
    return { file: workflow.file,
      runs: [{ id, run_attempt: 1, path: ".github/workflows/" + workflow.file, head_sha: commit, event: "push", head_branch: "main", status: "completed", conclusion: "success",
        repository: { full_name: repository }, head_repository: { full_name: repository } }],
      attempts: [jobsOf(textIn(workflow.file)).map(({ name, steps }) => ({ id: next++, run_id: id, run_attempt: 1, head_sha: commit, name, status: "completed", conclusion: "success",
        steps: [step("Set up job"), ...steps.map((s) => step(s, allowed(name, s) ? "skipped" : "success")), step("Complete job")] }))] };
  });
  const served = { state, looks: {}, total: (n) => n, fail: undefined, secondLook: () => {}, texts: Object.fromEntries([...WORKFLOWS.map((w) => w.file), "release.yml"].map((file) => [file, textIn(file)])) };
  /** Starts a workflow again: every job is listed anew and passes. */
  served.rerun = (w = state[0]) => {
    const attempt = w.runs[0].run_attempt += 1;
    w.attempts.push(w.attempts.at(-1).map((j) => ({ ...j, id: next++, run_attempt: attempt, status: "completed", conclusion: "success", steps: j.steps.map((s) => step(s.name)) })));
  };
  change(served);
  const textOf = (file) => served.texts[file];
  return { textOf, get: async (path) => {
    if (served.fail?.test(path)) throw new Error("GitHub answered HTTP 503");
    const url = new URL("https://api.github.test" + path), page = Number(url.searchParams.get("page"));
    const list = (key, items) => ({ total_count: served.total(items.length, page, key), [key]: items.slice((page - 1) * 100, page * 100) });
    const runs = /\/workflows\/([^/]+)\/runs$/.exec(url.pathname), jobs = /\/runs\/(\d+)\/attempts\/(\d+)\/jobs$/.exec(url.pathname);
    if (runs) {
      assert.equal(url.searchParams.get("head_sha"), commit);
      const w = state.find((x) => x.file === runs[1]);
      if (page === 1 && (served.looks[w.file] = (served.looks[w.file] ?? 0) + 1) === 2) served.secondLook(w);
      return list("workflow_runs", w.runs);
    }
    if (jobs) return list("jobs", state.find((w) => w.runs[0]?.id === Number(jobs[1])).attempts[Number(jobs[2]) - 1]);
    throw new Error("unexpected path " + path);
  } };
}
const judge = (change, options) => requireCi({ commit, repository, ...github(change), ...options });
const jobOf = (s, name) => s.state.flatMap((w) => w.attempts[0]).find((j) => j.name === name);
const drop = (s, name) => { for (const w of s.state) w.attempts[0] = w.attempts[0].filter((j) => j.name !== name); };
const of = (s, file) => s.state.find((w) => w.file === file);

test("a commit whose every workflow passed is accepted, and each run is named", async () => {
  const result = await judge();
  assert.deepEqual([result.problems, result.earlier], [[], []]);
  assert.deepEqual(result.runs.map((r) => r.file), ["ci.yml", "ci-macos-24.yml", "ci-macos-22.yml", "ci-macos-install.yml"]);
  assert.match(report({ commit, ...result }), new RegExp("^CI passed on " + commit));
});
test("a Windows job may end in failure, and then the run's own conclusion must say failure", async () => {
  const failed = (s) => { jobOf(s, WINDOWS).conclusion = "failure"; };
  assert.deepEqual((await judge((s) => { failed(s); s.state[0].runs[0].conclusion = "failure"; })).problems, []);
  assert.deepEqual((await judge(failed)).problems, ['ci.yml: "the run" ended success; its jobs explain failure']);
});

// The four ways a macOS result can be absent, for each of the three workflows: none of them is a pass.
for (const { file, jobs } of MACOS) {
  const [name] = Object.keys(jobs);
  for (const [what, change, wanted] of [
    ["missing: no run on this commit", (s) => { of(s, file).runs = []; }, "expected one run for a push of " + commit + " to main, found 0"],
    ["missing: a run without its job", (s) => { drop(s, name); }, `"${name}" is listed 0 times`],
    ["skipped", (s) => { jobOf(s, name).conclusion = "skipped"; }, `"${name}" ended skipped`],
    ["cancelled", (s) => { Object.assign(jobOf(s, name), { conclusion: "cancelled", steps: [] }); of(s, file).runs[0].conclusion = "cancelled"; }, `"${name}" ended cancelled`],
    ["still waiting for a machine", (s) => { Object.assign(of(s, file).runs[0], { status: "queued", conclusion: null }); }, "the run has not ended (queued)"],
    ["listed as ended while its job still waits", (s) => { Object.assign(jobOf(s, name), { status: "queued", conclusion: null }); }, `"${name}" has not ended (queued)`],
  ]) test(`refused: ${file} ${what}`, async () => {
    const { problems } = await judge(change);
    assert.ok(problems.includes(`${file}: ${wanted}`), JSON.stringify(problems));
    assert.ok(problems.every((p) => p.startsWith(file + ": ")), "only this workflow is refused: " + JSON.stringify(problems));
  });
}
for (const node of ["24", "22.18.0"]) for (const [what, change] of [
  ["missing", (steps, i) => { steps.splice(i, 1); }], ["skipped", (steps, i) => { steps[i].conclusion = "skipped"; }],
]) test(`refused: the macOS install check with its Node ${node} run ${what}`, async () => {
  const [name] = Object.keys(INSTALL.jobs), wanted = `Build, pack, install from the tarballs and run the quickstarts (node ${node})`;
  const { problems } = await judge((s) => { const { steps } = jobOf(s, name); change(steps, steps.findIndex((x) => x.name === wanted)); });
  assert.deepEqual(problems, [`ci-macos-install.yml: "${name}" required step "${wanted}" did not run and pass once`]);
});

for (const [what, change, reason] of [
  ["a run of another commit", (s) => { s.state[0].runs[0].head_sha = other; }, /expected one run .* found 0/],
  ["a manual run, not a push", (s) => { s.state[0].runs[0].event = "workflow_dispatch"; }, /expected one run .* found 0/],
  ["a push to another branch", (s) => { s.state[0].runs[0].head_branch = "try"; }, /expected one run .* found 0/],
  ["a run from a fork", (s) => { s.state[0].runs[0].head_repository.full_name = "someone/irontrellis"; }, /expected one run .* found 0/],
  ["another workflow file", (s) => { s.state[0].runs[0].path = ".github/workflows/other.yml"; }, /expected one run .* found 0/],
  ["two runs for the commit", (s) => { s.state[0].runs.push({ ...s.state[0].runs[0], id: 999 }); }, /expected one run .* found 2/],
  ["a required job failed", (s) => { jobOf(s, LINUX).conclusion = "failure"; }, /"node 24 on ubuntu-latest" ended failure/],
  ["a required job twice", (s) => { s.state[0].attempts[0].push({ ...jobOf(s, LINUX), id: 1 }); }, /"node 24 on ubuntu-latest" is listed 2 times/],
  ["a job nobody named, even when it passed", (s) => { s.state[0].attempts[0].push({ ...jobOf(s, LINUX), id: 1, name: "new job" }); }, /"new job" is not a job this check knows/],
  ["a Windows job cancelled, not failed", (s) => { jobOf(s, WINDOWS).conclusion = "cancelled"; }, /"windows \(node 24\)" ended cancelled/],
  ["a Windows job missing", (s) => { drop(s, WINDOWS); }, /"windows \(node 24\)" is listed 0 times/],
  ["the Test step skipped inside a passing job", (s) => { jobOf(s, LINUX).steps.find((x) => x.name === "Test").conclusion = "skipped"; }, /required step "Test" did not run and pass once/],
  ["the Test step renamed", (s) => { jobOf(s, LINUX).steps.find((x) => x.name === "Test").name = "Tests"; }, /required step "Test" did not run and pass once/],
  ["the Test step passed but not ended", (s) => { jobOf(s, LINUX).steps.find((x) => x.name === "Test").status = "in_progress"; }, /step "Test" ended in_progress\/success/],
  ["a step failed inside a passing job", (s) => { jobOf(s, "bench (quick)").steps.find((x) => x.name === BENCH).conclusion = "failure"; }, /step "Quick benchmark against its budgets" ended completed\/failure/],
  ["a job without steps", (s) => { jobOf(s, "bench (quick)").steps = []; }, /"bench \(quick\)" lists no steps/],
  ["a job of another run", (s) => { jobOf(s, LINUX).run_id = 5; }, /belongs to another run, commit or attempt/],
  ["a job of another attempt", (s) => { jobOf(s, LINUX).run_attempt = 2; }, /belongs to another run, commit or attempt/],
  ["a run conclusion the jobs do not explain", (s) => { s.state[0].runs[0].conclusion = "failure"; }, /"the run" ended failure; its jobs explain success/],
  ["a run started again after it was judged, while the others are read", (s) => { s.secondLook = (w) => { if (w === s.state[0]) Object.assign(w.runs[0], { run_attempt: 2, status: "in_progress", conclusion: null }); }; }, /ci\.yml: the run has not ended/],
  ["a run started again and ended before the last look", (s) => { s.secondLook = (w) => { if (w === s.state[0]) w.runs[0].run_attempt = 2; }; }, /ci\.yml: the run changed while CI was read/],
  ["a second run of the commit that appears while CI is read", (s) => { s.secondLook = (w) => { if (w === s.state[0]) w.runs.push({ ...w.runs[0], id: 999 }); }; }, /ci\.yml: expected one run .* found 2/],
  ["an incomplete list", (s) => { s.total = (n) => n + 1; }, /the list of workflow_runs is incomplete/],
  ["a list whose total changes between pages", (s) => { many(s); s.total = (n, page) => (page === 1 ? n + 1 : n); }, /the list of workflow_runs changed while it was read/],
  ["a list that repeats an id", (s) => { many(s); s.state[0].runs[100].id = s.state[0].runs[1].id; }, /an item of workflow_runs has no id, or the same id/],
  ["an earlier attempt that cannot be read", (s) => { s.rerun(); s.fail = /\/attempts\/1\//; }, /GitHub answered HTTP 503/],
  ["GitHub not answering", (s) => { s.fail = /\/jobs/; }, /GitHub answered HTTP 503/],
]) test("refused: " + what, async () => {
  const { problems, ...rest } = await judge(change);
  assert.ok(problems.some((p) => reason.test(p)), JSON.stringify(problems));
  assert.match(report({ commit, problems, ...rest }), /^CI result: refused for /);
});
/** 100 manual runs of the commit after the real one, so that the list has a second page. */
function many(s) { for (let i = 1; i <= 100; i += 1) s.state[0].runs.push({ ...s.state[0].runs[0], id: 5000 + i, event: "workflow_dispatch" }); }

for (const [what, before, wanted] of [
  ["a job that failed", (s) => { jobOf(s, LINUX).conclusion = "failure"; }, `"${LINUX}" ended failure`],
  ["a job that was cancelled before it had a machine", (s) => { Object.assign(jobOf(s, VAULT), { conclusion: "cancelled", steps: [] }); }, `"${VAULT}" ended cancelled`],
  ["a missing job", (s) => { drop(s, VAULT); }, `"${VAULT}" is listed 0 times`],
]) test("a run started again is accepted, and what its earlier attempt held is reported: " + what, async () => {
  const result = await judge((s) => {
    s.rerun();
    before(s);
  });
  assert.deepEqual([result.problems, result.earlier], [[], ["ci.yml, attempt 1: " + wanted]]);
  assert.match(report({ commit, ...result }), /READ BEFORE RELEASING/);
});
// The publish job refuses these too, but only once the tag is public.
const PIN = /^          NPM_INTEGRITY: (.*)$/m;
for (const [what, change] of [
  ["an empty value", () => "          NPM_INTEGRITY:"],
  ["an empty text", () => '          NPM_INTEGRITY: ""'],
  ["a placeholder", () => "          NPM_INTEGRITY: sha512-NOT-FILLED-IN"],
  ["a value cut short", (line) => line.slice(0, -1)],
  ["a value with a character more", (line) => line.replace("sha512-", "sha512-A")],
  ["a value that 64 bytes cannot give", (line) => line.slice(0, -3) + "B=="],
  ["another algorithm", (line) => line.replace("sha512", "sha256")],
  ["a value in a comment only", (line) => "          # " + line.trim()],
  ["two values", (line) => line + "\n" + line],
]) test("refused before the tag: NPM_INTEGRITY with " + what, async () => {
  const { problems, ...rest } = await judge((s) => {
    const was = s.texts["release.yml"];
    s.texts["release.yml"] = was.replace(PIN, change);
    assert.notEqual(s.texts["release.yml"], was);
  });
  assert.deepEqual(problems, ["release.yml: NPM_INTEGRITY must be given once and be a sha512, as npm view prints it (CHECKLIST.md, section C)"]);
  assert.match(report({ commit, problems, ...rest }), /^CI result: refused for /);
});
test("what GitHub sends cannot change the terminal", () => {
  const text = report({ commit, problems: ['ci.yml: "\x1b[2Jpassed" ended failure'], runs: [], earlier: [] });
  assert.ok(!text.includes("\x1b"));
});

// A passing job may skip only what MAY_SKIP names, in the jobs it names, and holds every step of its workflow file.
const [ASYNC] = MAY_SKIP, each = (work) => Promise.all(WORKFLOWS.flatMap(({ file, jobs }) => jobsOf(textIn(file)).flatMap(({ name, steps }) =>
  [...new Set(steps)].filter((s) => !jobs[name].includes(s)).map((s) => work(file, name, s, steps)))));
test("each step that may be skipped has a reason, and passes both when it is skipped and when it ran", async () => {
  assert.ok(MAY_SKIP.every((m) => m.reason.length > 0 && m.jobs.length > 0));
  assert.ok(WORKFLOWS.every(({ jobs }) => MAY_SKIP.every((m) => m.jobs.every((j) => !jobs[j]?.includes(m.step)))), "a required step may not be skipped");
  for (const { step: name, jobs } of MAY_SKIP) for (const job of jobs) for (const conclusion of ["skipped", "success"])
    assert.deepEqual((await judge((s) => { jobOf(s, job).steps.find((x) => x.name === name).conclusion = conclusion; })).problems, [], `${job}: ${name}: ${conclusion}`);
});
test("every other step must run: skipped in a passing job, it is refused by name", () => each(async (file, job, name) => {
  if (allowed(job, name)) return;
  const { problems } = await judge((s) => { for (const x of jobOf(s, job).steps) if (x.name === name) x.conclusion = "skipped"; });
  assert.deepEqual(problems, [`${file}: "${job}" step "${name}" was skipped, and MAY_SKIP does not allow it in this job`]);
}));
test("a step that may be skipped on macOS must run on Linux", async () => {
  for (const job of ["node 24 on ubuntu-latest", "node 22 on ubuntu-latest"]) {
    const { problems } = await judge((s) => { jobOf(s, job).steps.find((x) => x.name === ASYNC.step).conclusion = "skipped"; });
    assert.deepEqual(problems, [`ci.yml: "${job}" step "${ASYNC.step}" was skipped, and MAY_SKIP does not allow it in this job`]);
  }
});
test("every step of the workflow file must be listed, as often as the file has it: a missing one is refused by name", () => each(async (file, job, name, steps) => {
  const count = steps.filter((s) => s === name).length;
  const { problems } = await judge((s) => { const list = jobOf(s, job).steps; list.splice(list.findIndex((x) => x.name === name), 1); });
  assert.deepEqual(problems, [`${file}: "${job}" step "${name}" of the workflow file is listed ${count - 1} times, not ${count}`]);
}));
test("the list of steps that may be skipped cannot go stale: an entry whose step or job is gone is refused", async () => {
  const [job] = ASYNC.jobs, gone = await judge((s) => {
    s.texts["ci-macos-24.yml"] = s.texts["ci-macos-24.yml"].replace("      - name: " + ASYNC.step, () => "      - name: Renamed");
    jobOf(s, job).steps.find((x) => x.name === ASYNC.step).name = "Renamed";
  });
  assert.ok(gone.problems.includes(`MAY_SKIP is out of date: "${job}" has no step "${ASYNC.step}"`), JSON.stringify(gone.problems));
  const { problems } = await judge(undefined, { maySkip: [...MAY_SKIP, { step: ASYNC.step, jobs: ["no such job"], reason: "x" }] });
  assert.deepEqual(problems, [`MAY_SKIP is out of date: "no such job" has no step "${ASYNC.step}"`]);
});
test("a commit whose workflow file cannot be read is refused", async () => {
  const { problems } = await judge(undefined, { textOf: () => { throw new Error("no such commit here"); } });
  for (const { file } of WORKFLOWS) assert.ok(problems.includes(file + ": no such commit here"), JSON.stringify(problems));
});

test("reading a workflow's jobs: any job id is seen, and a shape that cannot be read is refused", () => {
  const read = (body) => jobsOf("on:\n\njobs:\n" + body).map((j) => j.name);
  const steps = "    steps:\n      - name: s\n";
  assert.deepEqual(read("  a:\n    name: one\n" + steps + "  extra_2:\n    name: two\n" + steps), ["one", "two"]);
  assert.throws(() => read("  a:\n    name: one\n  b: { name: two }\n"), /cannot read the job line/);
  assert.throws(() => read("  a:\n    uses: ./other.yml\n"), /a job needs one name line/);
  assert.throws(() => read("  a:\n    name: n ${{ matrix.os }}\n    strategy:\n      matrix:\n        os: [x]\n        include:\n          - os: y\n"), /cannot read the matrix line/);
});
test("reading a job's steps: each is named as GitHub names it, and a shape that cannot be read is refused", () => {
  const read = (body) => jobsOf("on:\n\njobs:\n  a:\n    name: one\n" + body)[0].steps;
  assert.deepEqual(read("    steps:\n      # why\n      - uses: a/b@1 # v1\n        with:\n          name: x\n      - name: Two (x: y)\n        run: |\n          - z\n"), ["Run a/b@1", "Two (x: y)"]);
  assert.throws(() => read(""), /a job needs its steps/);
  for (const line of ["      - run: x", "      - name: \"x\"", "      - name: x # y", "      - name: x ${{ matrix.y }}", "      - { name: x }"])
    assert.throws(() => read("    steps:\n" + line + "\n"), /cannot read the step line/, line);
  const nameFirst = /a step's name must come first/;
  assert.throws(() => read("    steps:\n      - uses: a/b@1\n        name: x\n"), nameFirst);
  assert.throws(() => read("    steps:\n      - name: x\n    env:\n"), /cannot read what follows the steps/);
});
test("the required names are the ones the workflow files give, so a renamed or added job, step or macOS workflow shows here", () => {
  assert.deepEqual(readdirSync(FOLDER).filter((n) => /^ci.*\.ya?ml$/.test(n)).sort(), WORKFLOWS.map((w) => w.file).sort());
  for (const { file, jobs, mayFail } of WORKFLOWS) {
    const text = textIn(file), read = jobsOf(text);
    assert.deepEqual(read.map((j) => j.name).sort(), Object.keys(jobs).sort(), file);
    assert.ok(mayFail.every((name) => Object.hasOwn(jobs, name) && name.startsWith("windows ")), file + ": only a Windows job may fail");
    // GitHub reports a failed step with this setting as passed.
    assert.doesNotMatch(text, /^\s*(- )?continue-on-error:/m, file + ": no step or job may hide a failure");
    for (const [name, steps] of Object.entries(jobs)) for (const required of steps)
      assert.equal(read.find((j) => j.name === name).text.split("\n").filter((l) => l === "      - name: " + required).length, 1, `${file}: ${name}: ${required}`);
  }
});

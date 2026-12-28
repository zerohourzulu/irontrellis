#!/usr/bin/env node
/**
 * Requires that CI passed on exactly this commit, read from GitHub's Actions API. Run it before a release tag is made.
 *   node scripts/require-ci-result.mjs --commit <40 hex>
 * GITHUB_REPOSITORY (owner/name) names another repository than ours. GITHUB_TOKEN is optional: without it GitHub allows 60 requests an hour.
 *
 * Exit 0 only when, for each workflow in WORKFLOWS: exactly one run of that file for a push of this commit to main in this
 * repository, ended; its latest attempt lists exactly the named jobs, each once; every job passed, with no step failed and its
 * required steps run and passed (only a `mayFail` job may end in failure); and the run's conclusion agrees. At the end all runs are
 * selected afresh and must be the same. Anything else, an unreadable or incomplete answer included, exits 1 and says why. So a
 * workflow, job or step that is missing, skipped, cancelled or still waiting is not passed. The steps that must be there are those
 * of the workflow file in that same commit, read with git; the only ones that may be skipped are in MAY_SKIP.
 * It also refuses when NPM_INTEGRITY in that commit's release.yml is not one sha512: the publish job would refuse only after the tag
 * is public. Whether it is the right one, only the publish job sees.
 * Limit: this is a snapshot. A run that someone starts again after that last look is not seen.
 *
 * A run that was started again is accepted. What did not pass in an earlier attempt is printed, for whoever releases.
 */
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const SUITE = ["Install", "Build", "Test", "Conformance (IronTrellis node adapter, legacy and format-1 vectors)",
  "Conformance (legacy vectors, frozen reference adapter)", "Old histories read as the release that wrote them recorded (conformance/history-corpus)"];
const INSTALL = "Build, pack, install from the tarballs and run the quickstarts";
/** Each workflow's jobs, each with the steps that must have run and passed. The test compares the names with the workflow files. */
export const WORKFLOWS = [
  { file: "ci.yml", jobs: { "node 24 on ubuntu-latest": SUITE, "node 22 on ubuntu-latest": SUITE,
    "verify install (node 24 on ubuntu-latest)": [INSTALL], "verify install (node 22.18.0 on ubuntu-latest)": [INSTALL],
    "vault transit (node 24 on ubuntu)": [], "core full scale (node 24 on ubuntu-latest)": [], "bench (quick)": [], "commit identity": [],
    "python 3.11 (no node)": [], "python 3.13 (no node)": [], "windows (node 24)": [], "windows (node 22)": [] },
    mayFail: ["windows (node 24)", "windows (node 22)"] },
  { file: "ci-macos-24.yml", jobs: { "node 24 on macos-latest": SUITE }, mayFail: [] },
  { file: "ci-macos-22.yml", jobs: { "node 22 on macos-latest": SUITE }, mayFail: [] },
  { file: "ci-macos-install.yml", jobs: { "verify install (node 24 and 22.18.0 on macos-latest)": [INSTALL + " (node 24)", INSTALL + " (node 22.18.0)"] }, mayFail: [] },
];

const MACOS_SUITES = ["node 24 on macos-latest", "node 22 on macos-latest"];
/**
 * The only steps a passing job may skip: each in the named jobs and nowhere else, with the reason. Every other skipped step refuses, so
 * a step whose `if:` stops holding (a file it looks for has moved) shows here. An entry whose job no longer has the step refuses too.
 */
export const MAY_SKIP = [
  { step: "Test with asynchronous-only signers (IRONTRELLIS_TEST_ASYNC_SIGNERS=1)", jobs: MACOS_SUITES, reason: "runs on Linux only" },
  { step: "Two OS users (doctor --as-agent and planted references, as root with the agent as uid 65534)", jobs: MACOS_SUITES, reason: "runs on Linux only" },
  { step: "Nothing to run yet", jobs: ["python 3.11 (no node)", "python 3.13 (no node)"], reason: "it only says that python/ is absent" },
];

/**
 * The jobs of one workflow file as { name, text, steps }, matrix names written out and each step named as GitHub's answer names it.
 * Throws on any shape it cannot read, so no job or step is overlooked.
 */
export function jobsOf(text) {
  const lines = text.slice(text.indexOf("\njobs:\n") + 7).split("\n"), blocks = [];
  for (const line of lines) {
    if (/^ {0,2}[^ #]/.test(line)) {
      if (!/^  [A-Za-z_][\w-]*:$/.test(line)) throw new Error("cannot read the job line: " + line);
      blocks.push([]);
    } else if (blocks.length > 0) blocks.at(-1).push(line);
  }
  return blocks.flatMap((block) => {
    const names = block.filter((l) => /^    name:/.test(l)), at = block.indexOf("      matrix:");
    if (names.length !== 1) throw new Error("a job needs one name line");
    if (at === -1 && block.some((l) => /matrix:/.test(l))) throw new Error("cannot read the matrix");
    let made = [names[0].slice("    name: ".length)];
    for (let i = at + 1; at !== -1 && /^ {8}/.test(block[i]); i += 1) {
      const found = /^        ([a-z]+): \[([^\]]*)\](?: #.*)?$/.exec(block[i]);
      if (found === null) throw new Error("cannot read the matrix line: " + block[i]);
      made = made.flatMap((name) => found[2].split(",").map((v) => name.replace("${{ matrix." + found[1] + " }}", () => v.trim().replaceAll('"', ""))));
    }
    if (made.some((name) => name.includes("${{")) || new Set(made).size !== made.length) throw new Error("cannot write out the job names: " + made.join(", "));
    const steps = stepsOf(block);
    return made.map((name) => ({ name, text: block.join("\n"), steps }));
  });
}
/** The step names of one job, in order: a `name`, or "Run <action>" for a step that only uses one. */
function stepsOf(block) {
  const at = block.indexOf("    steps:"), names = [];
  if (at === -1) throw new Error("a job needs its steps");
  for (const line of block.slice(at + 1)) {
    if (/^ {0,4}[^ #]/.test(line)) throw new Error("cannot read what follows the steps: " + line);
    if (/^        name:/.test(line)) throw new Error("a step's name must come first: " + line);
    if (!/^ {5,7}[^ #]/.test(line)) continue; // inside a step, or a comment
    const found = /^      - (?:name: ([^\s"'].*)|uses: (\S+)(?: #.*)?)$/.exec(line), name = found?.[1] ?? (found?.[2] && "Run " + found[2]);
    if (name === undefined || / #|\$\{\{|\s$/.test(name)) throw new Error("cannot read the step line: " + line);
    names.push(name);
  }
  return names;
}

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isId = (v) => Number.isSafeInteger(v) && v > 0;

/** Every page of a list. The total must stay the same, and no id may repeat. */
async function all(get, path, key) {
  const items = new Map();
  let total;
  for (let page = 1; page <= 20; page += 1) {
    const body = await get(`${path}${path.includes("?") ? "&" : "?"}per_page=100&page=${page}`);
    if (!isObject(body) || !Number.isSafeInteger(body.total_count) || !Array.isArray(body[key])) throw new Error("malformed list of " + key);
    total ??= body.total_count;
    if (body.total_count !== total) throw new Error(`the list of ${key} changed while it was read`);
    for (const item of body[key]) {
      if (!isObject(item) || !isId(item.id) || items.has(item.id)) throw new Error(`an item of ${key} has no id, or the same id as another`);
      items.set(item.id, item);
    }
    if (items.size === total) return [...items.values()];
    if (body[key].length === 0 || items.size > total) break;
  }
  throw new Error(`the list of ${key} is incomplete`);
}

/** The one ended run of this file for a push of this commit to main; throws when there is not exactly one. */
async function selectRun(get, file, commit, repository) {
  const runs = (await all(get, `/repos/${repository}/actions/workflows/${file}/runs?head_sha=${commit}`, "workflow_runs")).filter((r) =>
    typeof r.path === "string" && r.path.split("@")[0] === ".github/workflows/" + file && r.head_sha === commit && r.event === "push" &&
    r.head_branch === "main" && r.repository?.full_name === repository && r.head_repository?.full_name === repository);
  if (runs.length !== 1) throw new Error(`expected one run for a push of ${commit} to main, found ${runs.length}`);
  if (!isId(runs[0].run_attempt)) throw new Error("the run has no attempt number");
  if (runs[0].status !== "completed") throw new Error(`the run has not ended (${runs[0].status})`);
  return runs[0];
}

/** Why one attempt's jobs are not a full pass, as { job, text }: none means they are. The same rule for every attempt. */
function attemptProblems(listed, attempt, run, { jobs, mayFail }, written, maySkip) {
  const problems = [], say = (job, text) => problems.push({ job, text });
  for (const job of listed) if (!Object.hasOwn(jobs, String(job.name))) say(String(job.name), "is not a job this check knows");
  for (const [name, required] of Object.entries(jobs)) {
    const found = listed.filter((j) => j.name === name), [job] = found;
    if (found.length !== 1) { say(name, `is listed ${found.length} times`); continue; }
    if (job.run_id !== run.id || job.head_sha !== run.head_sha || job.run_attempt !== attempt) say(name, "belongs to another run, commit or attempt");
    if (job.status !== "completed") { say(name, `has not ended (${job.status})`); continue; }
    if (mayFail.includes(name) && job.conclusion === "failure") continue;
    if (job.conclusion !== "success") { say(name, `ended ${job.conclusion}`); continue; }
    if (!Array.isArray(job.steps) || job.steps.length === 0 || !job.steps.every(isObject)) { say(name, "lists no steps"); continue; }
    // A step that failed inside a job that passed (continue-on-error), or never ended.
    for (const s of job.steps) if (s.status !== "completed" || !["success", "skipped"].includes(s.conclusion)) say(name, `step "${s.name}" ended ${s.status}/${s.conclusion}`);
    for (const step of required) {
      const steps = job.steps.filter((s) => s.name === step);
      if (steps.length !== 1 || steps[0].conclusion !== "success") say(name, `required step "${step}" did not run and pass once`);
    }
    const others = (names) => new Set(names.filter((step) => !required.includes(step)));
    for (const step of others(job.steps.filter((s) => s.conclusion === "skipped").map((s) => s.name)))
      if (!maySkip.some((m) => m.step === step && m.jobs.includes(name))) say(name, `step "${step}" was skipped, and MAY_SKIP does not allow it in this job`);
    const expected = written.find((j) => j.name === name)?.steps;
    if (expected === undefined) { say(name, "is not in the workflow file of this commit"); continue; }
    for (const step of others(expected)) {
      const want = expected.filter((s) => s === step).length, have = job.steps.filter((s) => s.name === step).length;
      if (have !== want) say(name, `step "${step}" of the workflow file is listed ${have} times, not ${want}`);
    }
  }
  return problems;
}

/** Reads and judges every workflow. `get(path)` answers GitHub's JSON for an API path; `textOf(file)` gives a workflow file of that commit. */
export async function requireCi({ commit, repository, get, textOf, workflows = WORKFLOWS, maySkip = MAY_SKIP }) {
  const result = { problems: [], runs: [], earlier: [] };
  const guarded = async (file, work) => { try { await work(); } catch (error) { result.problems.push(`${file}: ${error.message}`); } };
  const has = new Map();
  for (const workflow of workflows) await guarded(workflow.file, async () => {
    const written = jobsOf(textOf(workflow.file));
    for (const job of written) has.set(job.name, job.steps);
    const run = await selectRun(get, workflow.file, commit, repository), base = `/repos/${repository}/actions/runs/${run.id}/attempts/`;
    result.runs.push({ file: workflow.file, id: run.id, attempt: run.run_attempt, conclusion: run.conclusion });
    const attempts = [];
    for (let n = 1; n <= run.run_attempt; n += 1) attempts.push(await all(get, `${base}${n}/jobs`, "jobs"));
    const latest = attempts.at(-1), found = attemptProblems(latest, run.run_attempt, run, workflow, written, maySkip);
    const want = latest.some((j) => workflow.mayFail.includes(j.name) && j.conclusion === "failure") ? "failure" : "success";
    if (run.conclusion !== want) found.push({ job: "the run", text: `ended ${run.conclusion}; its jobs explain ${want}` });
    result.problems.push(...found.map((p) => `${workflow.file}: "${p.job}" ${p.text}`));
    attempts.slice(0, -1).forEach((jobs, i) => result.earlier.push(...attemptProblems(jobs, i + 1, run, workflow, written, maySkip).map((p) => `${workflow.file}, attempt ${i + 1}: "${p.job}" ${p.text}`)));
  });
  for (const { step, jobs } of maySkip) for (const job of jobs)
    if (!has.get(job)?.includes(step)) result.problems.push(`MAY_SKIP is out of date: "${job}" has no step "${step}"`);
  await guarded("release.yml", async () => {
    const pins = textOf("release.yml").split("\n").filter((l) => /^\s*(?:- )?NPM_INTEGRITY\s*:/.test(l));
    // The last character before == can only be one of four in 64 bytes.
    if (pins.length !== 1 || !/^ {10}NPM_INTEGRITY: sha512-[A-Za-z0-9+/]{85}[AQgw]==$/.test(pins[0]))
      throw new Error("NPM_INTEGRITY must be given once and be a sha512, as npm view prints it (CHECKLIST.md, section C)");
  });
  // Someone may have started a run again, or pushed the commit again, while the others were read.
  for (const was of result.runs) await guarded(was.file, async () => {
    const now = await selectRun(get, was.file, commit, repository);
    if (now.id !== was.id || now.run_attempt !== was.attempt || now.conclusion !== was.conclusion) throw new Error("the run changed while CI was read");
  });
  return result;
}

/** What is printed. Names come from GitHub: characters that could change a terminal are replaced. */
export function report({ commit, problems, runs, earlier }) {
  const plain = (v) => String(v).replace(/[^\w .,:;()/"=+-]/g, "?").slice(0, 300);
  if (problems.length > 0) return ["CI result: refused for " + commit, ...problems.map((p) => "  " + plain(p))].join("\n");
  return ["CI passed on " + commit, ...runs.map((r) => plain(`  ${r.file}: run ${r.id}, attempt ${r.attempt}, ${r.conclusion}`)),
    ...(earlier.length === 0 ? ["No required job failed in an earlier attempt, or there was none. A Windows job may fail; that is not listed here."]
      : ["READ BEFORE RELEASING: what did not pass in an earlier attempt", ...earlier.map((e) => "  " + plain(e))])].join("\n");
}

/** A workflow file as it is in the commit. The commit must be in this clone. */
const fromGit = (commit) => (file) => execFileSync("git", ["show", `${commit}:.github/workflows/${file}`],
  { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });

async function githubGet(path) {
  const response = await fetch("https://api.github.com" + path, { redirect: "error", signal: AbortSignal.timeout(30_000),
    headers: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "irontrellis-release",
      ...(process.env.GITHUB_TOKEN ? { authorization: "Bearer " + process.env.GITHUB_TOKEN } : {}) } });
  if (response.status !== 200) throw new Error("GitHub answered HTTP " + response.status);
  return response.json();
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [flag, commit, ...rest] = process.argv.slice(2), repository = process.env.GITHUB_REPOSITORY || "zerohourzulu/irontrellis";
  if (flag !== "--commit" || !/^[0-9a-f]{40}$/.test(commit ?? "") || rest.length > 0 || !/^[\w.-]+\/[\w.-]+$/.test(repository)) {
    console.error("usage: require-ci-result.mjs --commit <40 hex>   (GITHUB_REPOSITORY and GITHUB_TOKEN are optional)");
    process.exit(2);
  }
  const result = await requireCi({ commit, repository, get: githubGet, textOf: fromGit(commit) });
  console.log(report({ commit, ...result }));
  if (result.problems.length > 0) process.exitCode = 1;
}

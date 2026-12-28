// Ordinary command usage only. Compare the entire project and local
// state before and after each refusal, including files outside settings.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { assertUsage, scoped } from "./support/command-usage.mjs";
import { COMMAND_GRAMMAR, configurationProblem, parse } from "../src/argv.ts";
import { main, hookHeapRaisePlan } from "../src/cli.ts";
import { PROTOCOL_IDS } from "../src/protocols/index.ts";

const examples = new Map([
  ["init", ["init", "--agent", "codex", "--allow", "write-file", "--expires", "+7d"]],
  ["install", scoped ? ["install", "codex", "--scope", "project", "--dir", "project", "--write"]
    : ["install", "codex", "--write"]],
  ["check", ["check", "claude-code", "Read", "--input", "{}"]],
  ["session list", ["session", "list", "--json"]],
  ["session release", ["session", "release", "--all"]],
  ["choose", ["choose", "--decline"]],
  ["statusline", ["statusline"]],
  ["pin-runtime", ["pin-runtime"]],
  ["daemon", ["daemon"]],
  ["help", ["help"]],
  ["version", ["version"]],
]);
const problem = argv => configurationProblem(parse(argv));
const files = dir => {
  const tree = {};
  for (const f of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, f.name);
    tree[f.name] = f.isDirectory() ? files(path) : createHash("sha256").update(readFileSync(path)).digest("hex");
  }
  return tree;
};

test("every command has an example and accepts its documented words", () => {
  assert.deepEqual([...COMMAND_GRAMMAR.keys()], [...examples.keys()]);
  for (const argv of examples.values()) assert.equal(problem(argv), undefined);
  for (const host of PROTOCOL_IDS) {
    if (scoped) {
      const project = ["install", host, "--scope", "project", "--dir", "project"];
      const user = ["install", host, "--scope", "user", "--account-policy", "policy.json"];
      for (const args of [project, user]) {
        for (const flags of [[], ["--dry-run"], ["--write"]]) assert.equal(problem([...args, ...flags]), undefined);
        assert.equal(problem([...args, "--write", "--dry-run"]), "choose either --dry-run or --write");
        assert.equal(problem([...args, "--command=custom"]), "unknown option --command");
      }
      for (const target of [["--scope", "user", "--account-policy", "/example/approval.json"],
        ["--scope", "project", "--dir", "/example/project"]]) {
        const base = ["install", host, "--remove", ...target];
        for (const route of [[], ["--client"], ...(host === "claude-code" ? [["--plugin"]] : [])]) {
          for (const mode of [[], ["--dry-run", "--json"], ["--write"]])
            assert.equal(problem([...base, ...route, ...mode]), undefined);
        }
        for (const option of ["--record-only", "--no-fail-open", "--fail-open", "--break-stale-lock"])
          assert.ok(problem([...base, option]));
        assert.ok(problem([...base, "--plugin", "--client"]));
        assert.ok(problem([...base, "--dry-run", "--write"]));
        assert.ok(problem(["install", host, "--client", ...target]));
      }
      assert.ok(problem([...project, "--remove"]));
      assert.ok(problem([...user, "--remove"]));
      assert.equal(problem(["install", host, "--write"]), "install requires --scope project or --scope user");
    } else {
      assert.equal(problem(["install", host, "--write", "--dry-run"]), undefined);
    }
    assert.equal(problem(["init","--agent="+host]),undefined);
  }
  for (const argv of [["init","--allow","write-file","--expires","+7d"],["session","release","one","--dir","project"],["choose","2","--verbose"],
    ["daemon","--socket=local.sock"],["choose","--status","--json"],["--help"],["--version"]]) {
    assert.equal(problem(argv),undefined);
  }
});

test("--help and --version beside another argument: nothing is done, exit 2; alone they answer with exit 0",async()=>{
  const said=async argv=>{
    const stdout=[],stderr=[],stream=bytes=>new Writable({write(chunk,_encoding,done){bytes.push(chunk);done();}});
    const exit=await main(argv,{cwd:tmpdir(),env:{},stdin:Readable.from([]),stdout:stream(stdout),stderr:stream(stderr)});
    return [exit,Buffer.concat(stdout).toString(),Buffer.concat(stderr).toString()];
  };
  for(const argv of [["--help"],["check","--help"],["session","release","--help"],["--version"]])assert.equal((await said(argv))[0],0,argv.join(" "));
  for(const argv of [["check","claude-code","PreToolUse","--help"],["check","claude-code","PreToolUse","--version"],["session","release","one","--help"],["session","list","--dir","p","--version"]]){
    const [exit,out,err]=await said(argv);
    assert.deepEqual([exit,out],[2,""],argv.join(" "));assert.match(err,/\nnothing was done: --help and --version stand alone\./);
  }
});

async function rejectUsage(command, argv, cwd, env, before) {
  assert.equal(hookHeapRaisePlan(argv,env,cwd),undefined);
  const stdout=[],stderr=[];
  const stream = bytes => new Writable({write(chunk,_encoding,done){bytes.push(chunk);done();}});
  const exit = await main(argv,{cwd,env,stdin:Readable.from([]),stdout:stream(stdout),stderr:stream(stderr)});
  assert.equal(exit,1,JSON.stringify(argv));
  assert.equal(Buffer.concat(stdout).length,0);
  assertUsage(command, stderr);
  assert.deepEqual(files(cwd),before);
}

for (const [command, spec] of COMMAND_GRAMMAR) {
  test(command+" validates names, position, count, switches and values before writes",async t=>{
    const cwd=mkdtempSync(join(tmpdir(),"it-commands-"));
    t.after(()=>rmSync(cwd,{recursive:true,force:true}));
    const env={HOME:cwd,IRONTRELLIS_HOME:join(cwd,"state")};
    for (const name of [".claude/settings.json",".cursor/hooks.json",".codex/hooks.json","state/route-choices.json"]) {
      const [dir]=name.split("/");
      mkdirSync(join(cwd,dir));
      writeFileSync(join(cwd,name),"{}\n",{flag:"wx"});
    }
    const before=files(cwd), args=examples.get(command);
    const matrix=[[...args,"--not-an-option"],[...args,"extra"],["--help",...args],[...args,"--help","--help"]];
    for(const flag of spec.switches)matrix.push([...args,"--"+flag+"=true"],[...args,"--"+flag,"--"+flag]);
    for(const value of spec.values)matrix.push([...args,"--"+value],[...args,"--"+value+"="],[...args,"--"+value+"=first","--"+value+"=second"]);
    for (const argv of matrix) {
      assert.ok(problem(argv),JSON.stringify(argv));
      await rejectUsage(command, argv, cwd, env, before);
    }
    assert.deepEqual(files(cwd),before);
  });
}

test("release targets and command-specific values are unambiguous",()=>{
  for (const argv of [
    ["session","release","one","--all"],["session","release","--all","one"],["session","release"],
    ["session","list","--all"],["session","release","one","--json"],["session","--dir","p","list"],
    ["choose","2","--status"],["install","--write","codex"],["install","codex","--write","--dryrun"],
    ["install","codex","--write","--dry-run=true"],["install","codex","--scope","user"],
    ["init","--agent","unknown"],["init","--allow","write-file,"],["init","--expires","soon"],["init","--expires","+7d"],["init","--agent","codex","--expires=2030-01-01"],
    ["init","--expires","+999999999999999999999999d"],["check","codex"],["daemon","--json"],
    ["pin-runtime","--dir","p"],["--unknown","choose","2"],["uninstall","codex"],
  ]) assert.ok(problem(argv),JSON.stringify(argv));
});

// MR-464 (P1): an input named on the command line as /dev/stdin is standard input on every platform (core platform.ts
// readInputFileSync reads descriptor 0; docs/reference/history-storage.md). On Windows path.resolve("/dev/stdin") is
// <drive>:\dev\stdin, so every caller resolves through resolveInputPath (and checks presence through inputPathExists), never
// path.resolve itself. The sweep below finds every readInputFileSync caller in the package sources; the runs read /dev/stdin for
// --owner-policy, --checklist, --tsa-chain and --expect-owner-keys; a real file named dev/stdin under the working directory,
// given by its relative name, is read as that file.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { inputPathExists, resolveInputPath, STDIN_INPUT } from "@ramex-labs/irontrellis/platform";
import { BIN, childEnv, freshHistory, workDir } from "./support/heap-b-harness.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const PACKAGES = fileURLToPath(new URL("../../", import.meta.url));
const GATEWAY = join(PACKAGES, "mcp-gateway/dist/cli.js");
const cli = (args, env, opts = {}) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", env, input: opts.input ?? "", cwd: opts.cwd, timeout: 120000 });
  let json; try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { ...r, json };
};
const forcedPlatform = (platform, body) => {
  const was = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: platform, configurable: true });
  try { return body(); } finally { Object.defineProperty(process, "platform", was); }
};

test("P1 sweep: every readInputFileSync caller in the package sources takes its path from resolveInputPath (or checks it with inputPathExists), never path.resolve", () => {
  const callers = [];
  for (const pkg of readdirSync(PACKAGES)) {
    const src = join(PACKAGES, pkg, "src");
    if (!existsSync(src) || pkg.startsWith("reference-")) continue;
    for (const name of readdirSync(src, { recursive: true })) {
      if (!/\.(ts|mts|js|mjs)$/.test(name) || /\.d\.m?ts$/.test(name)) continue;
      const text = readFileSync(join(src, name), "utf8"), lines = text.split("\n");
      lines.forEach((line, i) => {
        for (const m of line.matchAll(/(?<![\w.])readInputFileSync\(([^)]*\)?)/g)) {
          if (/export function readInputFileSync/.test(line)) continue;
          const arg = m[1].trim(), before = lines.slice(Math.max(0, i - 12), i + 1).join("\n");
          const ident = /^(\w+)\)?$/.exec(arg)?.[1];
          const ok = arg.startsWith("resolveInputPath(") || ident === "STDIN_INPUT" || (ident !== undefined && (new RegExp("\\b" + ident + " = resolveInputPath\\(").test(before) || new RegExp("inputPathExists\\(" + ident + "\\)").test(before)));
          callers.push({ at: pkg + "/src/" + name.split("\\").join("/") + ":" + (i + 1), arg, ok });
        }
      });
    }
  }
  // MR-467: the trust anchors (--tsa-chain, --log-key, --expect-owner-keys) now read through readTrustedFile (trusted-file.ts),
  // which reads /dev/stdin itself (STDIN_INPUT); the other operator-named inputs stay here.
  assert.ok(callers.length >= 5, "the sweep finds the callers: " + JSON.stringify(callers));
  assert.deepEqual(callers.filter((c) => !c.ok), [], "callers that resolve an input path themselves");
  assert.deepEqual(callers.filter((c) => /resolve\(/.test(c.arg) && !c.arg.startsWith("resolveInputPath(")), []);
});

test("P1 resolveInputPath and inputPathExists: /dev/stdin unchanged and present on every platform (forced win32 and this one); any other name resolved", () => {
  assert.equal(STDIN_INPUT, "/dev/stdin");
  assert.notEqual(win32.resolve("C:\\work", "/dev/stdin"), "/dev/stdin", "the premise: Windows resolution moves /dev/stdin to a drive");
  // Under a forced platform only the platform-free facts are asserted (no path is built from the host's rules there).
  for (const platform of ["win32", "linux"]) {
    forcedPlatform(platform, () => {
      assert.equal(resolveInputPath("/dev/stdin"), "/dev/stdin", platform);
      assert.notEqual(resolveInputPath("dev/stdin"), STDIN_INPUT, platform + ": a relative dev/stdin is not standard input");
      assert.notEqual(resolveInputPath("\\dev\\stdin"), STDIN_INPUT, platform + ": only the exact name /dev/stdin is standard input");
    });
  }
  // This platform, unforced: any other name is resolved against the working directory.
  assert.equal(resolveInputPath("dev/stdin"), resolve("dev/stdin"));
  assert.equal(resolveInputPath(join("a", "..", "b.json")), resolve("b.json"));
  assert.equal(forcedPlatform("win32", () => inputPathExists("/dev/stdin")), true, "win32: standard input is always there to read");
  const absent = join(workDir("p1-absent"), "no-such-input.json");
  for (const platform of ["win32", "linux"]) assert.equal(forcedPlatform(platform, () => inputPathExists(absent)), false, platform + ": a missing file is missing");
});

test("P1 --owner-policy /dev/stdin reads the piped policy; a real file named dev/stdin under the working directory is read as that file", async () => {
  const { dir, historyFile } = await freshHistory("p1-policy");
  const env = childEnv(dir);
  const piped = JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  const r = cli(["owner", "rotate-key", "--owner-policy", "/dev/stdin", "--reason", "P1 piped", "--history", historyFile], env, { input: piped });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(readFileSync(historyFile, "utf8").includes("COMMITTED_NEXT_KEYS"), "the policy read from standard input is recorded");
  // The contrast: a file dev/stdin under the working directory, named relatively, with a policy standard input does not carry.
  for (const name of process.platform === "win32" ? ["dev/stdin", "dev\\stdin"] : ["dev/stdin"]) {
    const f = await freshHistory("p1-file");
    mkdirSync(join(f.dir, "dev"), { recursive: true });
    writeFileSync(join(f.dir, "dev", "stdin"), JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }));
    const viaFile = cli(["owner", "rotate-key", "--owner-policy", name, "--reason", "P1 file", "--history", f.historyFile], childEnv(f.dir), { cwd: f.dir, input: "{ standard input is not JSON" });
    assert.equal(viaFile.status, 0, name + ": the file is read, not standard input: " + viaFile.stdout + viaFile.stderr);
    assert.ok(readFileSync(f.historyFile, "utf8").includes("COMMITTED_NEXT_KEYS"), name + ": the file's policy is recorded");
  }
});

test("P1 --tsa-chain /dev/stdin and --expect-owner-keys /dev/stdin read standard input (the content is judged, not a missing file)", async () => {
  const { dir, historyFile } = await freshHistory("p1-verify");
  const env = childEnv(dir);
  const tsa = cli(["verify", "--tsa-chain", "/dev/stdin", "--history", historyFile], env, { input: "not a certificate\n" });
  assert.notEqual(tsa.status, 0);
  assert.equal(tsa.json?.error?.message, "--tsa-chain: the file needs the TSA's leaf certificate and its root, leaf first (PEM)", tsa.stdout + tsa.stderr);
  const keys = cli(["verify", "--expect-owner-keys", "/dev/stdin", "--history", historyFile], env, { input: "not-a-key\n" });
  assert.notEqual(keys.status, 0);
  assert.notEqual(keys.json?.error?.code, "FILE_NOT_FOUND", keys.stdout + keys.stderr);
  assert.match(JSON.stringify(keys.json?.error ?? {}), /PUBLIC_KEY_INVALID|expect-owner-keys/, keys.stdout + keys.stderr);
});

test("P1 duty dispose --checklist /dev/stdin reads and records the piped checklist", () => {
  const dir = workDir("p1-checklist"), caseDir = join(dir, "case");
  const plain = childEnv(dir);
  const made = spawnSyncBounded(process.execPath, [GATEWAY, "setup", caseDir, "--investigation"], { encoding: "utf8", env: plain }, 120_000);
  assert.equal(made.status, 0, made.stdout + made.stderr);
  const history = join(caseDir, "history.jsonl"), env = { ...plain, IRONTRELLIS_HISTORY: history };
  const it = (args, input = "") => cli(args, env, { input });
  const session = ["--session", "worker:1", "--session-key", join(caseDir, "worker.key")];
  const selection = ["--incident", join(caseDir, "incident.txt"), "--attester-role", "analyst"];
  const described = it(["duty", "describe", "duty:incident-42", ...selection, ...session]);
  assert.equal(described.status, 0, described.stdout + described.stderr);
  assert.equal(it(["grant", "duty:activate", "--to", "worker", "--actions", "ACTIVATE_DUTY_POLICY", "--resources", described.json.activationResource, "--expires", "+1h"]).status, 0);
  assert.equal(it(["duty", "activate", "investigation", "--duty", "duty:incident-42", ...selection, "--authority", "duty:activate", ...session]).status, 0);
  for (const [grant, action] of [["duty:attest", "ATTEST_DUTY_FINDING"], ["duty:dispose", "RECORD_DUTY_DISPOSITION"]])
    assert.equal(it(["grant", grant, "--to", "worker", "--actions", action, "--resources", described.json.findingResource, "--expires", "+1d"]).status, 0);
  const checklist = JSON.stringify(Object.fromEntries(["SOURCE_REVIEWED", "HISTORY_REVIEWED", "FINDING_RECORDED", "CONTROL_REVIEWED"].map((k) => [k, { state: "SATISFIED", reason: "P1 piped checklist " + k }])));
  const disposed = it(["duty", "dispose", "first", "--duty", "duty:incident-42", "--disposition", "COMPLETED_UNDER_POLICY", "--report-digest", "0x" + "d".repeat(64), "--checklist", "/dev/stdin",
    "--attestation-authority", "duty:attest", "--disposition-authority", "duty:dispose", ...session], checklist);
  assert.equal(disposed.status, 0, disposed.stdout + disposed.stderr);
  assert.ok(readFileSync(history, "utf8").includes("P1 piped checklist CONTROL_REVIEWED"), "the checklist read from standard input is recorded");
});

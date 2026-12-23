// MR-461: the hooks guard's content keys (pinned), the Windows realpath failure (fail closed, through a seam), heredocs
// (a body is content only when a data command reads it; a shell's body is inspected as commands; any other reader is
// refused), and the inspection limit (65,536 characters read word by word per call; measured, mr461-inspect-bench.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { protection, validateConfig } from "../dist/index.js";
import * as protect from "../dist/protect.js";
import { tracked } from "./support/tmp.mjs";
import { dirLink, fileLinkOrPremise } from "./support/links.mjs";
import { homeEnv } from "./support/home-env.mjs"; import { LINUX_ACCOUNT_SKIP, withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { FORCED_WIN32_ARM, FORCED_WIN32_SKIP } from "./support/forced-win32-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const WINDOWS = process.platform === "win32";
const HOOKS_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const DIST_CLI = join(HOOKS_ROOT, "dist", "cli.js");
// MR-464: the limit of the platform the call is read as (inside asPlatform: the forced one), read when used, never the host's.
const CAP = () => (process.platform === "win32" ? protect.INSPECT_MAX_VALUE_WINDOWS : protect.INSPECT_MAX_VALUE_POSIX);
const fmt = (n) => n.toLocaleString("en-US");
const UNCHECKABLE = /^protected: .*, so IronTrellis cannot check all of what the call touches$/;

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr461-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project");
  mkdirSync(join(project, ".claude"), { recursive: true }); mkdirSync(join(root, "state"));
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: "" };
  return { root, project, call: (tool, input, fs) => protection(config, tool, input, project, env, fs) };
}
const bash = (w, command) => w.call("Bash", { command });

// ---- (i) the exact content keys and heredoc lists, pinned (a new key or program must be added here on purpose)
test("MR-461 (i): the content keys, the heredoc data commands and the heredoc shells are exactly these", () => {
  assert.deepEqual([...protect.CONTENT_KEYS].sort(), ["body", "content", "contents", "data", "description", "edits", "explanation", "instructions", "new_source", "new_str", "new_string", "old_str", "old_string", "patch", "reason", "text"]);
  assert.deepEqual([...protect.HEREDOC_DATA_SINKS].sort(), ["base64", "cat", "cut", "egrep", "fgrep", "grep", "head", "jq", "sort", "tail", "tee", "tr", "uniq", "wc"]);
  assert.deepEqual([...protect.HEREDOC_SHELLS].sort(), [".", "bash", "cmd", "dash", "fish", "ksh", "powershell", "pwsh", "sh", "source", "zsh"]);
});
test("MR-461 (i): a long value under a content key is content (allowed), under any other key it is refused; the path beside it is checked", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const w = world(t), long = "z".repeat(CAP() + 10), path = join(w.project, "notes.txt");
  for (const key of protect.CONTENT_KEYS) assert.equal(w.call("mcp__fs__write_file", { path, [key]: long }), undefined, key);
  for (const key of ["note", "path2", "args", "query"]) assert.equal(w.call("mcp__fs__write_file", { path, [key]: long })?.code, "UNCHECKABLE_INPUT", key);
  assert.match(w.call("mcp__fs__write_file", { path: join(w.project, ".claude", "settings.json"), content: long })?.reason ?? "", /Claude Code('s)? configuration/);
});

// ---- (ii) the Windows realpath failure: fail closed (the seam makes realpath throw)
test("MR-461 (ii) forced win32: a path whose existing part cannot be resolved (realpath throws) is refused UNCHECKABLE_INPUT", { skip: FORCED_WIN32_SKIP }, async (t) => {
  const w = world(t);
  const throwing = { realpath: () => { throw Object.assign(new Error("EPERM: operation not permitted"), { code: "EPERM" }); } };
  await asPlatform("win32", () => {
    for (const [tool, input] of [["Bash", { command: `echo x > ${join(w.project, "notes.txt")}` }], ["Write", { file_path: join(w.project, "notes.txt"), content: "x" }], ["mcp__fs__read_file", { path: join(w.project, "src") }]]) {
      const p = w.call(tool, input, throwing);
      assert.equal(p?.code, "UNCHECKABLE_INPUT", `${tool}: ${JSON.stringify(p)}`);
      assert.equal(p.reason, "protected: a path in the tool input could not be resolved on this computer, so IronTrellis cannot check all of what the call touches");
    }
    assert.equal(w.call("Write", { file_path: join(w.project, "notes.txt"), content: "x" }), undefined, "the real realpath resolves it: allowed");
  });
});
test("MR-461 (ii) POSIX contrast: the realpath seam is not used on POSIX (a path the OS cannot resolve fails the operation itself)", withLinuxAccountSkip({ skip: WINDOWS ? "POSIX contrast" : false }), (t) => {
  const w = world(t);
  assert.equal(w.call("Write", { file_path: join(w.project, "notes.txt"), content: "x" }, { realpath: () => { throw new Error("never called"); } }), undefined);
});

// ---- (iii) heredocs
// MR-586 addendum 8: the six UNCHECKABLE_INPUT rows run on every host, as before (a test that passed is not turned into a skip). Their own rule is reached only where the account lookup answers: the POSIX arm on macOS (a test account is bound above) and on Windows; the forced-win32 arm on a Windows host. Elsewhere the product refuses earlier, for the account, with the same code: the row then states THAT reason word for word in a check whose name says the rule is not reached (addendum 9 (c)).
const REACHES_RULE = (platform) => WINDOWS || (platform === "posix" && process.platform === "darwin"), NO_ACCOUNT = "protected: the account guard directory cannot be determined, so IronTrellis cannot check all of what the call touches";
const READ_BY = (who) => `protected: a heredoc is read by ${who}, which may run it as code IronTrellis cannot check, so IronTrellis cannot check all of what the call touches`; const BODY_NAMING = (w) => `see .claude/settings.json and ${DIST_CLI}`;
const HEREDOC = [
  // [label, command(w), expected: "allowed" | RegExp for the reason | "UNCHECKABLE_INPUT"]
  ["a long heredoc (past the limit) to an ordinary file is allowed", (w) => `cat <<'EOF' > ${join(w.project, "notes.txt")}\n${"z".repeat(CAP() + 100)}\nEOF`, "allowed"],
  ["a heredoc whose body names guarded paths stays content (cat > ordinary file)", (w) => `cat <<'EOF' > ${join(w.project, "notes.txt")}\n${BODY_NAMING(w)}\nEOF`, "allowed"],
  ["<<EOF, unquoted word, body naming a guarded path: content", (w) => `cat <<EOF > notes.txt\n${BODY_NAMING(w)}\nEOF`, "allowed"],
  ['<<"EOF": content', (w) => `cat <<"EOF" > notes.txt\n${BODY_NAMING(w)}\nEOF`, "allowed"],
  ["<<\\EOF: content", (w) => `cat <<\\EOF > notes.txt\n${BODY_NAMING(w)}\nEOF`, "allowed"],
  ["<<-EOF with tab-indented terminator: content", (w) => `cat <<-EOF > notes.txt\n\t${BODY_NAMING(w)}\n\tEOF`, "allowed"],
  ["cat <<EOF > .claude/settings.json is refused (the redirection target)", (w) => "cat <<'EOF' > .claude/settings.json\n{}\nEOF", /Claude Code('s)? configuration/],
  ["tee .claude/x <<EOF is refused (the path the command names)", (w) => "tee .claude/x <<EOF\nx\nEOF", /Claude Code('s)? configuration/],
  ["bash <<'EOF' with rm -rf .claude is refused (a shell's body is commands)", (w) => "bash <<'EOF'\nrm -rf .claude\nEOF", /Claude Code('s)? configuration/],
  ["sudo sh <<EOF writing the guard's dist/cli.js is refused", (w) => `sudo sh <<EOF\necho x > ${DIST_CLI}\nEOF`, /the installed IronTrellis guard/],
  ["cat <<EOF | bash: the body reaches a shell, inspected as commands", (w) => "cat <<'EOF' | bash\nrm -rf .claude\nEOF", /Claude Code('s)? configuration/],
  ["python <<EOF is UNCHECKABLE_INPUT", (w) => "python <<EOF\nprint(1)\nEOF", "UNCHECKABLE_INPUT", () => READ_BY("python")],
  ["node <<EOF is UNCHECKABLE_INPUT", (w) => "node <<'EOF'\nconsole.log(1)\nEOF", "UNCHECKABLE_INPUT", () => READ_BY("node")],
  ["an unknown program reading a heredoc is treated as an interpreter (UNCHECKABLE_INPUT)", (w) => "frobnicate --apply <<EOF\nanything\nEOF", "UNCHECKABLE_INPUT", () => READ_BY("frobnicate")],
  ["cat <<EOF | python3: the body reaches an interpreter (UNCHECKABLE_INPUT)", (w) => "cat <<'EOF' | python3\nprint(1)\nEOF", "UNCHECKABLE_INPUT", () => READ_BY("python3")],
  ["a heredoc captured by an unquoted $(...) goes to a program not seen (UNCHECKABLE_INPUT)", (w) => "x=$(cat <<EOF\nrm -rf .claude\nEOF\n)", "UNCHECKABLE_INPUT", () => READ_BY("a program IronTrellis cannot name")],
  ["an unterminated heredoc is not delimited exactly: past the limit it is refused", (w) => `cat <<EOF > notes.txt\n${"z".repeat(CAP() + 100)}`, "UNCHECKABLE_INPUT", () => `protected: a value in the tool input is longer than ${fmt(CAP())} characters, so IronTrellis cannot check all of what the call touches`],
];
for (const [label, command, expected, rule] of HEREDOC) {
  for (const platform of ["posix", "win32"]) {
    test(`MR-461 (iii) heredoc, ${platform === "win32" ? "forced win32" : "POSIX reading"}: ${label}`, (platform === "win32" ? { skip: FORCED_WIN32_SKIP } : expected === "UNCHECKABLE_INPUT" ? { skip: WINDOWS ? "POSIX reading" : false } : withLinuxAccountSkip({ skip: WINDOWS ? "POSIX reading" : false })), async (t) => {
      const w = world(t);
      let p;
      const call = () => { p = bash(w, command(w)); };
      if (platform === "win32") await asPlatform("win32", call); else call();
      if (expected === "allowed") assert.equal(p, undefined, JSON.stringify(p)?.slice(0, 300));
      else if (expected === "UNCHECKABLE_INPUT") {
        // MR-586 addendum 9 (c): what the call reached is the NAME of the check, so a report never reads an account refusal as
        // this row's rule. The rule is reached where the account lookup answers (REACHES_RULE). On Linux (no test account can
        // be bound) and in a forced-win32 arm off Windows, the product refuses earlier, for the account, with the same code:
        // the check then asserts THAT refusal word for word and says in its name that the rule is not reached. MR-586 addendum 11 (5): the forced-win32 arm is no longer run off Windows at all (a named Windows-only skip above, counted as Windows debt by ID), so the only "not reached" check left is the Linux one.
        const reaches = REACHES_RULE(platform);
        const name = reaches ? "reaches this row's own rule" : (platform === "win32" ? "forced win32 off Windows" : "Linux") + ": the account refusal only; this row's rule is NOT reached here (MR-586 addendum 9 (c))";
        await t.test(name, () => {
          assert.equal(p?.code, "UNCHECKABLE_INPUT", JSON.stringify(p)?.slice(0, 300));
          assert.match(p.reason, UNCHECKABLE);
          assert.equal(p.reason, reaches ? rule() : NO_ACCOUNT, reaches ? "the reason is this row's own rule" : "the call stops at the account refusal, which is UNCHECKABLE_INPUT too");
        });
      } else { assert.equal(p?.code, "PROTECTED_PATH", JSON.stringify(p)?.slice(0, 300)); assert.match(p.reason, expected); }
    });
  }
}

// ---- (iii) the limit, on both sides
test("MR-461 guards: the limit is pinned: 65,536 on POSIX and on Windows (one limit, the Coordinator's ruling)", () => {
  assert.equal(protect.INSPECT_MAX_VALUE_POSIX, 65_536);
  assert.equal(protect.INSPECT_MAX_VALUE_WINDOWS, 65_536);
});
for (const platform of ["posix", "win32"]) {
  test(`MR-461 guards, ${platform === "win32" ? "forced win32" : "POSIX"}: the limit's boundary (the limit inspected, one more refused)`, (platform === "win32" ? { skip: FORCED_WIN32_SKIP } : withLinuxAccountSkip({ skip: WINDOWS ? "POSIX" : false })), async (t) => {
    const w = world(t);
    const limit = platform === "win32" ? protect.INSPECT_MAX_VALUE_WINDOWS : protect.INSPECT_MAX_VALUE_POSIX;
    const check = () => {
      assert.equal(bash(w, `echo ${"y".repeat(limit - 5)}`), undefined, "at the limit: inspected");
      const p = bash(w, `echo ${"y".repeat(limit - 4)}`);
      assert.equal(p?.code, "UNCHECKABLE_INPUT");
      assert.equal(p.reason, `protected: a value in the tool input is longer than ${fmt(limit)} characters, so IronTrellis cannot check all of what the call touches`);
    };
    if (platform === "win32") await asPlatform("win32", check); else check();
  });
}
test("MR-461 (iii): the limit: a command of exactly the limit is read word by word; one more character is refused", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const w = world(t);
  const at = `echo ${"y".repeat(CAP() - 5)}`, over = `echo ${"y".repeat(CAP() - 4)}`;
  assert.equal(at.length, CAP()); assert.equal(over.length, CAP() + 1);
  assert.equal(bash(w, at), undefined, "at the limit: inspected, nothing protected");
  assert.match(bash(w, `echo ${"y".repeat(CAP() - 200)} > .claude/x`)?.reason ?? "", /Claude Code('s)? configuration/, "just under the limit a protected write is still refused by name");
  assert.equal(bash(w, over)?.code, "UNCHECKABLE_INPUT");
  assert.equal(bash(w, over).reason, `protected: a value in the tool input is longer than ${fmt(CAP())} characters, so IronTrellis cannot check all of what the call touches`);
});
test("MR-461 (iii): the limit is per call: values read word by word count together (keys and content do not)", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const w = world(t);
  const part = (n) => "q".repeat(n);
  const third = Math.floor(CAP() / 3);
  assert.equal(w.call("mcp__x__run", { a: part(third), b: part(third) }), undefined, "two thirds of the limit in all: inspected");
  const p = w.call("mcp__x__run", { a: part(third * 2), b: part(third * 2) });
  assert.equal(p?.code, "UNCHECKABLE_INPUT");
  assert.equal(p.reason, `protected: the tool input holds more than ${fmt(CAP())} characters to check word by word, so IronTrellis cannot check all of what the call touches`);
  assert.equal(w.call("mcp__x__run", { a: part(third * 2), content: "c".repeat(third * 2) }), undefined, "content past the limit is checked as written, not refused");
});

// ---- MR-461 (performance): a resolver that keeps a name's spelling (a case-sensitive folder: Linux, or a Windows folder marked
// case-sensitive) must get the same answer cached and uncached: a name that differs from an entry only in case is not that entry.
test("MR-461 (performance), forced win32: a name that differs from an entry only in case is the system resolver's to answer, cached or not (opt91 Linux red)", async (t) => {
  const { physicalPathChecked, newResolveCache } = await import("../dist/paths.js");
  const { writeFileSync: wf } = await import("node:fs");
  const w = world(t);
  mkdirSync(join(w.project, "src", "deep"), { recursive: true }); wf(join(w.project, "src", "deep", "b.txt"), "x");
  const keepsSpelling = (p) => p; // as a case-sensitive volume answers: the name as given
  await asPlatform("win32", () => {
    for (const raw of ["SRC/Deep/B.TXT", "src/DEEP/b.txt", "Src/deep", "src/deep/b.txt"]) {
      assert.equal(physicalPathChecked(raw, w.project, keepsSpelling, newResolveCache()), physicalPathChecked(raw, w.project, keepsSpelling), raw);
    }
  });
});

// ---- MR-461 (performance): the call's cached resolution gives exactly the uncached answer (forced win32 uses it on this host)
test("MR-461 (performance), forced win32: the cached resolver answers exactly as the uncached one (links, dangling links, a file used as a folder, missing parts, case, 8.3-like names)", async (t) => {
  const { physicalPathChecked, newResolveCache } = await import("../dist/paths.js");
  const { writeFileSync: wf } = await import("node:fs");
  const w = world(t);
  const p = (...xs) => join(w.project, ...xs);
  mkdirSync(p("src", "deep"), { recursive: true }); wf(p("src", "a.txt"), "x"); wf(p("src", "deep", "b.txt"), "x");
  // MR-464: links any account can make (junctions on Windows; a dangling file link only where the account may make one).
  dirLink(p("src", "deep"), p("link")); fileLinkOrPremise(p("nowhere", "x"), p("dangling")); dirLink(join(w.root, "state"), p("state-link"));
  const raws = ["src/a.txt", "src/deep/b.txt", "SRC/Deep/B.TXT", "src/a.txt/inside", "link/b.txt", "link/../a.txt", "dangling", "dangling/more", "state-link/h.jsonl", "missing/x/y", "src/missing.txt",
    "src/./a.txt", "src/deep/../a.txt", "PROGRA~1/x", "src/a.txt.", "src/a.txt ", "src/con", "src/a.txt:stream", p("src", "a.txt"), w.root, "/", ".", ".claude/settings.json", "~/x"];
  await asPlatform("win32", () => {
    for (const raw of raws) {
      const cache = newResolveCache();
      assert.equal(physicalPathChecked(raw, w.project, undefined, cache), physicalPathChecked(raw, w.project), raw);
      assert.equal(physicalPathChecked(raw, w.project, undefined, cache), physicalPathChecked(raw, w.project), raw + " (cached twice)");
    }
    const shared = newResolveCache();
    for (const raw of raws) assert.equal(physicalPathChecked(raw, w.project, undefined, shared), physicalPathChecked(raw, w.project), raw + " (one cache for all)");
  });
});

// MR-463 (2), (3): an unquoted heredoc body is expanded by the shell that runs the command before any program reads it, so
// it is content only when its delimiter is quoted in some part ('EOF', "EOF", \EOF, E'O'F) or it expands nothing (no $, no
// backquote). Its command substitutions are inspected as shell commands; a parameter or arithmetic expansion, a substitution
// not read to its end and a line the shell joins to the next are refused (UNCHECKABLE_INPUT). And a heredoc piped through
// more data commands than the reading follows is refused, never taken as content.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { protection, validateConfig } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { FORCED_WIN32_ARM, FORCED_WIN32_SKIP } from "./support/forced-win32-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const WINDOWS = process.platform === "win32";
const CONFIG_REASON = /Claude Code('s)? configuration/;
const ADVICE = "(quote the delimiter, as in <<'EOF', to keep the body as written)";
const TAIL = ", so IronTrellis cannot check all of what the call touches";
const VARIABLE = "protected: a heredoc whose delimiter is not quoted expands a variable ($NAME or ${...}) in its body, which IronTrellis cannot resolve " + ADVICE + TAIL;
const ARITHMETIC = "protected: a heredoc whose delimiter is not quoted expands an arithmetic expression ($((...))) in its body, which IronTrellis cannot resolve " + ADVICE + TAIL;
const JOINED = "protected: a heredoc whose delimiter is not quoted has a line ending in a backslash, which the shell joins to the next line " + ADVICE + TAIL;
const UNREAD = "protected: a heredoc whose delimiter is not quoted runs a command substitution IronTrellis cannot read to its end " + ADVICE + TAIL;
const PIPE = "protected: a heredoc's body is piped through more than 64 data commands (IronTrellis follows a pipe that far to find what reads it)" + TAIL;

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr463-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project");
  mkdirSync(join(project, ".claude"), { recursive: true }); mkdirSync(join(root, "state"));
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: "" };
  return (command) => protection(config, "Bash", { command }, project, env);
}
const show = (p) => JSON.stringify(p)?.slice(0, 300);
const refused = (p, label) => { assert.equal(p?.code, "PROTECTED_PATH", label + ": " + show(p)); assert.match(p.reason, CONFIG_REASON, label); };
const uncheckable = (p, reason, label) => { assert.equal(p?.code, "UNCHECKABLE_INPUT", label + ": " + show(p)); assert.equal(p.reason, reason, label); };
const allowed = (p, label) => assert.equal(p, undefined, label + ": " + show(p));
const QUOTED = ["'EOF'", '"EOF"', "\\EOF", "E'O'F", 'E"OF"', "EO\\F"];
const cats = (n, tail) => "cat <<EOF " + Array(n - 1).fill("| cat").join(" ") + tail + "\nrm -rf .claude\nEOF";

const CASES = [
  ["$( ) in an unquoted body is inspected as shell commands (refused); under a quoted delimiter, in any part, the same body is content (allowed)", (call) => {
    refused(call("cat <<EOF > notes.txt\n$(rm -rf .claude)\nEOF"), "unquoted, cat");
    refused(call("tee notes.txt <<EOF\nx $(rm -rf .claude) y\nEOF"), "unquoted, tee");
    refused(call("cat <<EOF > notes.txt\n'$(rm -rf .claude)'\nEOF"), "single quotes are characters in a body: they do not stop the substitution");
    refused(call('cat <<EOF > notes.txt\n$(echo "$(rm -rf .claude)")\nEOF'), "a nested substitution");
    refused(call("cat <<EOF > notes.txt\n$(echo x # )\nrm -rf .claude)\nEOF"), "a comment inside $( ) does not close it");
    QUOTED.forEach((word, i) => allowed(call("cat <<" + word + " > notes.txt\n$(rm -rf .claude)\nEOF"), "quoted delimiter " + i + " " + word));
    allowed(call("cat <<EOF > notes.txt\ntoday: $(date)\nEOF"), "a substitution that touches nothing guarded");
  }],
  ["backquotes in an unquoted body are inspected as shell commands (refused); quoted: content", (call) => {
    refused(call("cat <<EOF > notes.txt\n`rm -rf .claude`\nEOF"), "backquotes");
    refused(call("cat <<EOF | tee notes.txt\nnow `rm -rf .claude` done\nEOF"), "backquotes, piped to tee");
    allowed(call("cat <<'EOF' > notes.txt\n`rm -rf .claude`\nEOF"), "quoted");
  }],
  ["a variable or arithmetic expansion in an unquoted body is UNCHECKABLE_INPUT (with the advice); quoted, plain or escaped bodies are content", (call) => {
    uncheckable(call("cat <<EOF > notes.txt\n${HOME}/.claude\nEOF"), VARIABLE, "variable HOME in braces, then .claude");
    for (const v of ["$HOME/x", "$1", "$@", "$?", "${X:-y}", "$_x"]) uncheckable(call("cat <<EOF > notes.txt\nv=" + v + "\nEOF"), VARIABLE, v);
    uncheckable(call("cat <<EOF > notes.txt\n$((1+2))\nEOF"), ARITHMETIC, "$((1+2))");
    uncheckable(call("bash <<EOF\necho $X > notes.txt\nEOF"), VARIABLE, "a shell's unquoted body is expanded first too");
    allowed(call("cat <<'EOF' > notes.txt\n${HOME}/.claude $((1+2))\nEOF"), "quoted");
    allowed(call("bash <<'EOF'\necho $X > notes.txt\nEOF"), "a shell's quoted body: its commands");
    allowed(call("cat <<EOF > notes.txt\nsee .claude/settings.json; 'quotes' and \"more\" (plain)\nEOF"), "plain unquoted body: no $, no backquote");
    allowed(call("cat <<EOF > notes.txt\n\\$(rm -rf .claude) \\`x\\` costs \\$5, 5 $ each\nEOF"), "escaped \\$, \\` and a lone $ expand nothing");
  }],
  ["a line ending in a backslash in an unquoted body is UNCHECKABLE_INPUT (the shell joins it to the next line, so the body may end elsewhere)", (call) => {
    uncheckable(call("cat <<EOF > notes.txt\nhello\nEO\\\nF\nrm -rf .claude\nEOF"), JOINED, "EO\\ + F is the terminator to the shell");
    uncheckable(call("cat <<EOF > notes.txt\nfoo\\\nEOF\nrm -rf .claude\nEOF"), JOINED, "foo\\ + EOF is not");
    allowed(call("cat <<EOF > notes.txt\nfoo\\\\\nEOF"), "an escaped backslash ends no line early");
    allowed(call("cat <<'EOF' > notes.txt\nfoo\\\nEOF"), "quoted: no joining");
  }],
  ["a command substitution this reading cannot follow to its end is UNCHECKABLE_INPUT", (call) => {
    uncheckable(call("cat <<EOF > notes.txt\n$(case x in x) rm -rf .claude;; esac)\nEOF"), UNREAD, "a case statement inside");
    uncheckable(call("cat <<EOF > notes.txt\n$(cat <<X\n)\nX\n)\nEOF"), UNREAD, "a heredoc inside");
    uncheckable(call("cat <<EOF > notes.txt\n$(echo $'a\\'b)' ; rm -rf .claude)\nEOF"), UNREAD, "$'...'");
    uncheckable(call("cat <<EOF > notes.txt\n$(echo unterminated\nEOF"), UNREAD, "unterminated $(");
    uncheckable(call("cat <<EOF > notes.txt\n`echo unterminated\nEOF"), UNREAD, "unterminated backquote");
  }],
  ["the reader budget: a heredoc followed through 64 data commands is read; past 64 it is UNCHECKABLE_INPUT, never the last program seen", (call) => {
    allowed(call(cats(64, " > notes.txt")), "64 data commands, then a file");
    refused(call(cats(64, " | sh")), "64 data commands, then a shell: inspected");
    uncheckable(call(cats(65, " | sh")), PIPE, "65 data commands, then a shell");
    uncheckable(call(cats(65, " > notes.txt")), PIPE, "65 data commands, then a file");
  }],
];
for (const [label, check] of CASES) {
  for (const platform of ["posix", "win32"]) {
    test("MR-463 heredoc, " + (platform === "win32" ? "forced win32" : "POSIX reading") + ": " + label, (platform === "win32" ? { skip: FORCED_WIN32_SKIP } : withLinuxAccountSkip({ skip: WINDOWS ? "POSIX reading" : false })), async (t) => {
      const call = world(t);
      if (platform === "win32") await asPlatform("win32", () => check(call)); else check(call);
    });
  }
}

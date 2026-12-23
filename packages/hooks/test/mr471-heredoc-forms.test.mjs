// MR-471 (Astra at 4202564b, HIGH 2): bash's bracket arithmetic $[...] in an unquoted heredoc body is UNCHECKABLE_INPUT, as
// $((...)) is; and every $ form this reading does not know (zsh's $= $~ $^ $+, any other character) is UNCHECKABLE too. A $ stays
// a character only before what /bin/bash and /bin/zsh both leave alone in such a body (checked on macOS: mr471/heredoc-forms).
// ~, =(...), <(...), >(...), !! and $'...' / $"..." are not expanded in a heredoc body by either shell (checked the same way).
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

const ADVICE = "(quote the delimiter, as in <<'EOF', to keep the body as written)";
const TAIL = ", so IronTrellis cannot check all of what the call touches";
const BRACKET = "protected: a heredoc whose delimiter is not quoted expands an arithmetic expression ($[...]) in its body, which IronTrellis cannot resolve " + ADVICE + TAIL;
const VARIABLE = "protected: a heredoc whose delimiter is not quoted expands a variable ($NAME or $" + "{...}) in its body, which IronTrellis cannot resolve " + ADVICE + TAIL;
const UNKNOWN = (form) => "protected: a heredoc whose delimiter is not quoted has a $ form IronTrellis does not read in its body (" + JSON.stringify(form) + "), which the shell may expand " + ADVICE + TAIL;

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr471h-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project");
  mkdirSync(join(project, ".claude"), { recursive: true }); mkdirSync(join(root, "state"));
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: "" };
  return (body, word = "EOF") => protection(config, "Bash", { command: "cat <<" + word + " > notes.txt\n" + body + "\nEOF" }, project, env);
}
const show = (p) => JSON.stringify(p)?.slice(0, 300);
const uncheckable = (p, reason, label) => { assert.equal(p?.code, "UNCHECKABLE_INPUT", label + ": " + show(p)); assert.equal(p.reason, reason, label); };
const allowed = (p, label) => assert.equal(p, undefined, label + ": " + show(p));

const CASES = [
  ["$[ ] (bash and zsh: arithmetic) is UNCHECKABLE in an unquoted body, content under a quoted delimiter; plain constants stay content", (call) => {
    uncheckable(call("x = $[1+1]"), BRACKET, "$[1+1]");
    uncheckable(call("$[0]"), BRACKET, "$[0]");
    allowed(call("x = $[1+1]", "'EOF'"), "quoted");
    allowed(call("x = 2, [1+1] and 1+1 as text"), "plain constants");
  }],
  ["zsh's parameter forms ($= $~ $^ $+) and any other unknown $ form are UNCHECKABLE; indirect and length forms are variables", (call) => {
    for (const form of ["$=HOME", "$~HOME", "$^HOME", "$+HOME", "$=", "$\xe9x"]) uncheckable(call("v=" + form), UNKNOWN(form.slice(0, 2)), form);
    uncheckable(call("$" + "{!HOME}"), VARIABLE, "indirect"); uncheckable(call("$" + "{#HOME}"), VARIABLE, "length");
    allowed(call("v=$=HOME $~HOME", "'EOF'"), "quoted");
  }],
  ["what bash and zsh both leave alone in an unquoted body stays content: dollar-quotes, tilde, process-substitution text, history, and a $ before punctuation, space or the end", (call) => {
    allowed(call("$'a\\tb' $\"hello\" ~/x =(echo EQ) <(echo P) >(echo Q) !! $. $, $/ $: $% $] $} $) $; $< $> $| $& $\\n $ x x$"), "literal forms");
  }],
];
for (const [label, check] of CASES) {
  for (const platform of ["posix", "win32"]) {
    test("MR-471 heredoc, " + (platform === "win32" ? "forced win32" : "POSIX reading") + ": " + label, (platform === "win32" ? { skip: FORCED_WIN32_SKIP } : withLinuxAccountSkip({ skip: process.platform === "win32" ? "POSIX reading" : false })), async (t) => {
      const call = world(t);
      if (platform === "win32") await asPlatform("win32", () => check(call)); else check(call);
    });
  }
}

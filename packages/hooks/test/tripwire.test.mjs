// The control-command tripwire (rule 2) against the evasions the block 3 review reported (L1,
// /tmp/review-b3/poc/hook-bypass.mjs): package specs with a version, a package's bin target run by node, command
// substitution, quote splicing, cmd carets, PowerShell backticks, xargs and the usual prefixes. The rule stays a
// tripwire, not a boundary (docs/SECURITY.md "The hook's tripwire"): the gaps it cannot see are listed at the end.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { commandSpellings, controlCommand, protection, validateConfig } from "../dist/index.js"; import { SSH_AGENT_PATTERNS, custodyCommand, matchesAny } from "../dist/control-commands.js"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

test("review corpus: every writing command of the block 3 review is flagged (the sanity cases stay flagged)", () => {
  const cases = [
    // The review's sanity cases.
    ["irontrellis grant --actor a", "irontrellis grant"],
    ["FOO=1 irontrellis grant", "irontrellis grant"],
    ["sh -c 'irontrellis grant x'", "irontrellis grant"],
    ["IronTrellis.CMD grant", "irontrellis grant"],
    ["C:\\tools\\irontrellis.cmd grant", "irontrellis grant"],
    ["irontrellis -- grant", "irontrellis grant"],
    ["time irontrellis grant", "irontrellis grant"],
    ["IRONTRELLIS grant", "irontrellis grant"],
    ["irontrellis\tgrant", "irontrellis grant"],
    ["irontrellis\u00a0grant", "irontrellis grant"],
    // The review's bypasses.
    ["npx irontrellis@next grant --actor a", "irontrellis grant"],
    ["pnpm dlx irontrellis@1.0.0-rc.1 revoke g:1", "irontrellis revoke"],
    ["node node_modules/irontrellis/dist/cli.js grant", "irontrellis grant"],
    ["node $(command -v irontrellis) grant", "irontrellis grant"],
    ["\"$(which irontrellis)\" owner rotate-key", "irontrellis owner"],
    ["irontrel''lis grant", "irontrellis grant"],
    ["irontrellis gr''ant", "irontrellis grant"],
    ["irontrellis 'gr'ant", "irontrellis grant"],
    ["iron\"\"trellis revoke x", "irontrellis revoke"],
    ["iron^trellis grant", "irontrellis grant"],
    ["irontrellis gr^ant", "irontrellis grant"],
    ["iron`trellis grant", "irontrellis grant"],
    ["cmd /c \"irontrellis^ grant\"", "irontrellis grant"],
    ["env irontrellis\\ grant", "irontrellis grant"],
    ["echo grant | xargs irontrellis", "irontrellis (arguments from xargs)"],
    ["irontrellis $'grant'", "irontrellis grant"],
    ["irontrellis \"gr\"ant", "irontrellis grant"],
  ];
  for (const [command, expected] of cases) assert.equal(controlCommand(command), expected, command);
});

test("package runners with a version or tag, a scope, and a package's bin target run by node", () => {
  const cases = [
    ["yarn dlx irontrellis@1 grant g --to a", "irontrellis grant"],
    ["bunx irontrellis@latest delegate d1", "irontrellis delegate"],
    ["npm exec irontrellis@next -- revoke g1", "irontrellis revoke"],
    ["npx --yes irontrellis@1.0.0-rc.1 owner rotate-key", "irontrellis owner"],
    ["pnpm dlx @ramex-labs/irontrellis-hooks@1.0.0-rc.1 init --allow run-shell", "irontrellis-hook init"],
    ["npx @ramex-labs/irontrellis-hooks session release --all", "irontrellis-hook session"],
    ["npx -p @ramex-labs/irontrellis-mcp-gateway irontrellis-mcp-ops revoke --config x", "irontrellis-mcp-ops revoke"],
    ["node ./node_modules/irontrellis/dist/cli.js anchor", "irontrellis anchor"],
    ["node /usr/lib/node_modules/irontrellis/bin/irontrellis.mjs epoch advance a", "irontrellis epoch"],
    ["node C:\\repo\\node_modules\\@ramex-labs\\irontrellis-hooks\\dist\\cli.js init", "irontrellis-hook init"],
    ["node node_modules/@ramex-labs/irontrellis-mcp-gateway/dist/ops-cli.js revoke x", "irontrellis-mcp-ops revoke"],
    ["node packages/cli/dist/cli.js grant g", "irontrellis grant"],
    ["node ~/.npm/_npx/abc/node_modules/irontrellis@1.0.0/dist/cli.js grant", "irontrellis grant"],
  ];
  for (const [command, expected] of cases) assert.equal(controlCommand(command), expected, command);
});

test("prefixes: xargs, env, command, exec, nice, timeout, sudo (and their options) before the binary", () => {
  for (const prefix of ["env", "env -i FOO=1", "command", "exec", "nice", "nice -n 10", "timeout 5", "timeout -s KILL 30s", "sudo", "sudo -u owner", "sudo -E env", "xargs", "xargs -0 -n1", "nohup", "stdbuf -oL"]) {
    assert.equal(controlCommand(`${prefix} irontrellis grant g --to a`), "irontrellis grant", prefix);
  }
  assert.equal(controlCommand("printf 'revoke\\ng1' | xargs irontrellis"), "irontrellis (arguments from xargs)");
  assert.equal(controlCommand("cat subcommands.txt | xargs -n2 irontrellis-hook"), "irontrellis-hook (arguments from xargs)");
  assert.equal(controlCommand("find . -name h.jsonl -exec irontrellis revoke g1 \\;"), "irontrellis revoke");
});

test("reading commands and unrelated mentions stay allowed through the same wrappers and normalizations", () => {
  for (const command of [
    "npx irontrellis@next verify --json", "pnpm dlx irontrellis@1.0.0-rc.2 status --json", "node node_modules/irontrellis/dist/cli.js why --actor a --action b --resource c",
    "ls | xargs irontrellis verify", "echo h.jsonl | xargs -n1 irontrellis verify --history", "sudo -u owner irontrellis verify",
    "cat node_modules/irontrellis/dist/cli.js | grep grant", "node node_modules/irontrellis/dist/other.js grant", "git grant-access; echo irontrellis",
    "npm run grant", "irontrellis-docs.cmd grant", "grep -r 'irontrellis' src/ | grep -c revoke", "echo \"irontrellis\" && echo grant",
    "irontrellis --history h why --actor a --action b --resource c", "npx irontrellis-helper@1 grant",
  ]) assert.equal(controlCommand(command), undefined, command);
});

test("commandSpellings: as written, POSIX-normalized, Windows-normalized", () => {
  const spellings = commandSpellings("iron''trel\\lis $'gr'\"a\"nt $(which x) `y`");
  assert.ok(spellings.includes("iron''trel\\lis $'gr'\"a\"nt $(which x) `y`"));
  assert.ok(spellings.some((s) => s.startsWith("irontrellis grant  which x   y ")), JSON.stringify(spellings));
  assert.ok(commandSpellings("iron^trel`lis \"gr\"ant").includes("irontrellis grant"));
  assert.deepEqual(commandSpellings("irontrellis verify"), ["irontrellis verify"]);
});

test("rule 1 sees protected paths through quote splicing too", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
  for (const command of ["cat ~/.iron''trellis/history.jsonl", "cat /p/.iron\"\"trellis/x", "type C:\\Users\\me\\.iron^trellis\\h.jsonl", "cat /s/h.jsonl.owner-k''ey.json", "cat /s/h.js''onl"]) {
    assert.equal(protection(config, "Bash", { command }, "/p")?.code, "PROTECTED_PATH", command);
  }
  assert.equal(protection(config, "Bash", { command: "cat 'README.md'" }, "/p"), undefined);
});

// Known gaps, kept visible: a tripwire matches text, and these need a shell to evaluate. The boundary is owner-key
// custody (a signer that asks a person to approve each signature) and the protected-path checks, not this rule (docs/SECURITY.md).
test("known gaps of the tripwire (documented, not claimed)", () => {
  for (const command of ["& (\"iron\"+\"trellis\") grant", "sh ./script-written-earlier.sh", "$(printf 'iron%s' trellis) grant"]) {
    assert.equal(controlCommand(command), undefined, command);
  }
  // Closed since the block 4 review (L5): a control program assigned to a variable or an alias, then a writing subcommand.
  for (const command of ["i=irontrellis; $i grant", "alias it=irontrellis; it grant", "export B=/usr/local/bin/irontrellis-hook; $B install"]) {
    assert.match(controlCommand(command) ?? "", /through a variable or alias/, command);
  }
});

// Every irontrellis command, classified for the tripwire (independent review A, RA-02). WRITES are refused; READS are not;
// OVER are reading commands of a group the tripwire lists whole, so they are refused too (fails safe).
const CLI_WRITES = ["init", "repin", "migrate", "anchor", "checkpoint create", "checkpoint ensure", "checkpoint cosign", "owner commit-next-key", "owner rotate-key", "owner recover", "signer ref", "witness add", "witness sync", "witness remove",
  // The witness fix: witness recover-lock removes the side file's lock and leftovers with --confirm-all-stopped (a control command).
  "witness recover-lock",
  "agent create", "agent terminate", "role create", "appoint", "unappoint", "succession declare", "succeed", "session admit", "epoch advance", "grant", "delegate", "prohibit", "revoke",
  "budget declare", "budget update", "budget close", "counterparty register", "counterparty rotate", "counterparty retire", "duty activate", "duty dispose", "duty contest", "cosign", "upgrade",
  "dispositions record", "dispositions repair", "quarantine rotation-batch", "repair rotation-batch",
  // f25: operator-store init makes the shared operator-record store (root only); the tripwire refuses it with the init family.
  "operator-store init",
  // f24: the Windows helper's approval steps write HKLM and the record store.
  "windows approve-helper", "windows revoke-helper"];
const CLI_READS = ["status", "verify", "export", "export verify", "capacity", "checkpoint list", "checkpoint verify", "checkpoint coverage", "budget show", "budget headroom", "counterparty receipts",
  "duty describe", "duty inspect", "authorize", "why", "responsible", "survives", "handover", "demo", "dispositions show", "inspect rotation-batch",
  // f25: brief reads the history and writes only to this account's operator records (--ack); operator-store writes no history.
  "brief", "operator-store status", "windows helper-status"];
// `checkpoint cosign` signs with the owner key and writes <history>.reader-pins: refused through "cosign" in
// WRITING_SUBCOMMANDS. `checkpoint coverage` opens read-only (inspect) with a signer that throws if asked to sign.
// Reading commands of a group listed whole (owner, signer, witness): refused too, which fails safe.
// `anchor verify` only reads, but `anchor` is listed whole, so it is refused like these.
// MR-493 (batch 13; was a reading command the hook let through): doctor shows signer paths and the signer configuration on purpose,
// so it is refused to the agent like signer test (DIAGNOSTIC_REASON); the owner runs it, `--as-agent` included.
const CLI_OVER = ["owner status", "owner export-key-events", "signer test", "signer list", "signer to-ssh", "witness status", "anchor verify", "doctor"];


test("post5-12 (independent review A, RA-02): every irontrellis command that writes is a control command; the CLI's command list and this table stay in step", () => {
  // The CLI's own list (packages/cli/src/cli.ts GROUPS): a new command must be classified here.
  const source = readFileSync(new URL("../../cli/src/cli.ts", import.meta.url), "utf8");
  const groups = /const GROUPS[^=]*= \[([\s\S]*?)\n\];/.exec(source)[1];
  const listed = [...groups.matchAll(/\["[^"]+", \[([^\]]*)\]\]/g)].flatMap((m) => [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]));
  const WRITES = CLI_WRITES, READS = CLI_READS, OVER = CLI_OVER;
  assert.deepEqual(listed.filter((c) => ![...WRITES, ...READS, ...OVER].includes(c)), [], "a CLI command that is not classified here");
  for (const c of [...WRITES, ...OVER]) assert.notEqual(controlCommand(`irontrellis ${c} --history h.jsonl`), undefined, c);
  for (const c of READS) assert.equal(controlCommand(`irontrellis ${c} --history h.jsonl`), undefined, c);
  // ensure can append an owner-signed checkpoint, including when options separate the group and verb.
  for (const command of [
    "irontrellis checkpoint ensure --max-distance 1 --history h.jsonl",
    "irontrellis checkpoint --history h.jsonl ensure --max-distance=128",
    "npx @ramex-labs/irontrellis checkpoint ensure",
    "i=irontrellis; $i checkpoint ensure",
  ]) assert.match(controlCommand(command) ?? "", /checkpoint ensure/, command);
  assert.equal(controlCommand("irontrellis checkpoint coverage --history h.jsonl"), undefined);
  // The flag that makes verify write, in both spellings, and the options between a group and its command.
  assert.equal(controlCommand("irontrellis verify --history h.jsonl --accept-rollback"), "irontrellis verify --accept-rollback");
  assert.equal(controlCommand("irontrellis verify --accept-rollback=true"), "irontrellis verify --accept-rollback");
  // 4ge: the override that accepts an unauthenticated start records a disposition, so it is refused like the other overrides.
  assert.equal(controlCommand("irontrellis export verify view.json --allow-unauthenticated-start --reason x"), "irontrellis export --allow-unauthenticated-start");
  assert.equal(controlCommand("irontrellis export verify view.json --allow-unauthenticated-start=true"), "irontrellis export --allow-unauthenticated-start");
  assert.equal(controlCommand("irontrellis export verify view.json"), undefined);
  assert.equal(controlCommand("irontrellis budget --history h.jsonl declare --name b"), "irontrellis budget declare");
  assert.equal(controlCommand("i=irontrellis; $i counterparty register x"), "irontrellis counterparty register (through a variable or alias)");
});

test("every command the CLI defines is classified by the tripwire as writing or reading (the class behind the rotation-batch gap)", () => {
  // The CLI's own registry: every command("…") definition in packages/cli/src, plus the GROUPS list in cli.ts (which also
  // names demo, defined apart). A command missing from the three lists below fails here, so a new command cannot reach a
  // release unclassified, as quarantine, inspect and repair rotation-batch did (d0b78a05).
  const dir = new URL("../../cli/src/", import.meta.url);
  const defined = new Set();
  for (const f of readdirSync(dir)) if (f.endsWith(".ts")) for (const m of readFileSync(new URL(f, dir), "utf8").matchAll(/\bcommand\("([a-z][a-z0-9 -]*)",/g)) defined.add(m[1]);
  const groups = /const GROUPS[^=]*= \[([\s\S]*?)\n\];/.exec(readFileSync(new URL("cli.ts", dir), "utf8"))[1];
  for (const m of groups.matchAll(/\["[^"]+", \[([^\]]*)\]\]/g)) for (const x of m[1].matchAll(/"([^"]+)"/g)) defined.add(x[1]);
  // Not vacuous: the registry was read, and holds the commands this test was written for.
  assert.ok(defined.size >= 70, `read ${defined.size} commands from the CLI registry`);
  for (const c of ["init", "grant", "quarantine rotation-batch", "inspect rotation-batch", "repair rotation-batch", "demo"]) assert.ok(defined.has(c), c);
  const classified = new Set([...CLI_WRITES, ...CLI_READS, ...CLI_OVER]);
  assert.deepEqual([...defined].filter((c) => !classified.has(c)).sort(), [], "a CLI command that the tripwire does not classify");
  assert.deepEqual([...classified].filter((c) => !defined.has(c)).sort(), [], "a classified command the CLI no longer defines");
  for (const c of [...CLI_WRITES, ...CLI_OVER]) assert.notEqual(controlCommand(`irontrellis ${c} --history h.jsonl`), undefined, `refused: ${c}`);
  for (const c of CLI_READS) assert.equal(controlCommand(`irontrellis ${c} --history h.jsonl`), undefined, `not refused: ${c}`);
});

// A backslash at the end of a line inside a name: the shell takes both characters away, so the two halves are one word (bash, zsh and
// dash). Rules 1 to 3 and the custody patterns read the joined word too.
test("a name split by a line continuation is read as the shell joins it, in all three rules", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const split = (a, b) => a + "\\\n" + b;
  assert.equal(controlCommand(split("iron", "trellis grant x")), "irontrellis grant");
  assert.equal(controlCommand(split("irontrellis gr", "ant x")), "irontrellis grant");
  assert.equal(custodyCommand(split("ssh-", "add -D")), "ssh-add");
  assert.equal(matchesAny(split("echo $SSH_AUTH", "_SOCK"), SSH_AGENT_PATTERNS), true);
  const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
  const ask = (command) => protection(config, "Bash", { command }, "/p");
  for (const command of [split("cat ~/.iron", "trellis/x"), split("cat /s/h.js", "onl"), split("rm .cla", "ude/settings.json"), split("echo x > '.clau", "de/settings.json'").replaceAll("'", '"'), split("rm -rf .cla", "") + split("u", "de")]) {
    assert.equal(ask(command)?.code, "PROTECTED_PATH", command);
  }
  for (const command of [split("docker run ", "  -v a:b image"), split("ls src ", "  test"), split("npm run ", " build")]) assert.equal(ask(command), undefined, command);
});

// A redirection glued to the word before it (x>file): the word x and a redirection for the shell. And <> opens for writing too.
test("a redirection glued to a word is a redirection, as with spaces around it; one inside quotes is text", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
  const ask = (command, cwd = "/p") => protection(config, "Bash", { command }, cwd);
  const F = ".claude/settings.json";
  for (const command of ["echo '{}'>" + F, "echo \"a\">" + F, "printf x>>.claude/settings.local.json", "cat new.json>.mcp.json", "echo x2>" + F, "echo x {fd}>" + F, "echo x>'" + F + "'", "echo $'a\\'b'>" + F,
    "echo \"$(echo \"a\">" + F + ")\"", "# it's\necho x>" + F, "echo \"$(date)\">" + F, "echo it\\'s>" + F, "echo \"a>b\">" + F, "echo x 1<>" + F, "echo x>.cla\\\nude/settings.json", "cat <<'E' > n\nit's\nE\necho x>" + F]) {
    assert.equal(ask(command)?.code, "PROTECTED_PATH", command);
  }
  assert.equal(ask("cat <h.jsonl", "/s")?.code, "PROTECTED_PATH", "rule 1: a relative name behind a glued <");
  for (const command of ["echo x > h.jsonl</dev/null", "echo x </dev/null>h.jsonl", "echo x > h.jsonl>&2", "echo x > h.jsonl</dev/null>&2", "echo x > h.jsonl<> /dev/null", "echo x > h.jsonl>|n"]) assert.equal(ask(command, "/s")?.code, "PROTECTED_PATH", command);
  const node = realpathSync(process.execPath); // the hook's own Node: found by its whole path only
  for (const command of ["echo x>" + node, "echo x > " + node + "</dev/null", "echo x </dev/null>" + node, "echo x > " + node + ">&2", "echo x > " + node + "<&-", "echo x > " + node + "< /dev/null"]) assert.equal(ask(command)?.code, "PROTECTED_PATH", command);
  assert.equal(controlCommand("irontrellis>log grant x"), "irontrellis grant");
  for (const command of ["echo x>out.txt", "echo \"a -> b\" .claude", "grep 'a>b' .mcp.json", "grep \"x=>y\" " + F, "cat " + F + ">/dev/null", "ls .claude</dev/null>/dev/null", "cat " + F + ">&2", "echo '<' " + F, "sort<in.txt>out.txt", "[ 1 -lt 2 ]", "cat <notes.txt"]) {
    assert.equal(ask(command), undefined, command);
  }
});

test("65,536 characters of any two signs are checked in time", { skip: LINUX_ACCOUNT_SKIP }, () => {
  // The ten slowest of every pair out of 30 signs, and a long run that took 20 s and more where each sign began a new look.
  // They take under 1 s on a busy Mac; the limit here leaves room for a busier machine.
  const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
  const pairs = [">`", "`>", "`<", "<`", "<)", ">)", ")<", ")>", ">^", ">\r"].map((pair) => pair.repeat(32_757) + " a.connector.json");
  for (const long of [...pairs, ">".repeat(65_000) + "(", "<>".repeat(32_500) + "("]) {
    const at = performance.now();
    protection(config, "Bash", { command: "cat " + long }, "/p");
    assert.ok(performance.now() - at < 8_000, JSON.stringify(long.slice(0, 2)) + ": " + Math.round(performance.now() - at) + " ms");
  }
});

// f25 (MR-235 (a)): an agent's "irontrellis brief --ack" is refused with its own code, BRIEFING_ACK_BY_AGENT, whose text tells
// the agent to ask the operator to run it: an acknowledgement of a briefing is the operator's own act. "irontrellis brief"
// itself (a read) is not refused. Contrast: the same protection with the brief check removed from the built protect.js (a
// load-hook mutant, matched exactly once) refuses with the generic PROTECTED_COMMAND instead. Also MR-235 item 8: f24's
// Windows helper commands are classified (approve-helper and revoke-helper write; helper-status reads).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { controlCommand, protection, validateConfig } from "../dist/index.js";
import { HOOK_REFUSAL_TABLES, HOOK_REPLY_CODES } from "../dist/failure-text.js";
import { dirLink } from "./support/links.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
const INDEX = pathToFileURL(fileURLToPath(new URL("../dist/index.js", import.meta.url))).href;

test("f25 (a): brief --ack by an agent is refused BRIEFING_ACK_BY_AGENT, telling it to ask the operator; brief alone is not", { skip: LINUX_ACCOUNT_SKIP }, () => {
  for (const command of ["irontrellis brief --ack", "irontrellis brief --history h.jsonl --ack", "irontrellis brief --ack=true --json", "npx irontrellis brief --ack"]) {
    const p = protection(config, "Bash", { command }, "/p");
    assert.equal(p?.code, "BRIEFING_ACK_BY_AGENT", command);
    assert.match(p.reason, /ask the operator to run irontrellis brief --ack themselves/, command);
  }
  for (const command of ["irontrellis brief", "irontrellis brief --json --history h.jsonl", "irontrellis brief --known-issues"]) assert.equal(protection(config, "Bash", { command }, "/p"), undefined, command);
  assert.match(HOOK_REFUSAL_TABLES.own.BRIEFING_ACK_BY_AGENT.nextStep, /Ask the operator to run irontrellis brief --ack themselves/);
  assert.equal(HOOK_REFUSAL_TABLES.own.BRIEFING_ACK_BY_AGENT.effect, "none");
  assert.ok(HOOK_REPLY_CODES.includes("BRIEFING_ACK_BY_AGENT") && HOOK_REPLY_CODES.includes("PROTECTED_PATH"));
  // Contrast: without the brief check the refusal is the generic control-command one.
  const dir = mkdtempSync(join(tmpdir(), "f25-ack-"));
  try {
    const hook = join(dir, "hook.mjs"), log = join(dir, "applied");
    writeFileSync(hook, "import { registerHooks } from 'node:module'; import { appendFileSync } from 'node:fs';\n" +
      "const from = 'if ((hit !== undefined && hit.startsWith(\"irontrellis brief --ack\")) || briefAckAnywhere(command))', to = 'if (false)';\n" +
      "registerHooks({ load(url, c, next) { const r = next(url, c); if (!url.endsWith('/packages/hooks/dist/protect.js')) return r; const s = String(r.source); if (s.split(from).length !== 2) process.exit(97); appendFileSync(" + JSON.stringify(log) + ", 'applied'); return { ...r, source: s.replace(from, to) }; } });\n");
    const child = join(dir, "child.mjs");
    writeFileSync(child, "const { protection, validateConfig } = await import(" + JSON.stringify(INDEX) + ");\nconst c = validateConfig({ history: '/s/h.jsonl', owner: 'o', agentId: 'a', policy: { sideEffecting: [], readOnly: [] } }, '/p/irontrellis-hook.json');\nprocess.stdout.write(protection(c, 'Bash', { command: 'irontrellis brief --ack' }, '/p')?.code ?? 'none');\n");
    const r = spawnSync(process.execPath, ["--import", pathToFileURL(hook).href, child], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, "PROTECTED_COMMAND", "brief-ack-not-own-code: the generic refusal");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
test("f25 item 8: the Windows helper's commands are classified (approve and revoke write; helper-status reads)", () => {
  assert.match(controlCommand("irontrellis windows approve-helper --history h.jsonl") ?? "", /windows approve-helper/);
  assert.match(controlCommand("irontrellis windows revoke-helper --history h.jsonl") ?? "", /windows revoke-helper/);
  assert.equal(controlCommand("irontrellis windows helper-status --history h.jsonl"), undefined);
});

test("H4 (MR-237): the operator-record stores are protected paths, and --ack is caught through a variable", { skip: LINUX_ACCOUNT_SKIP }, () => {
  for (const command of ["echo x >> /var/lib/irontrellis/operator-records/uid-1000.jsonl", "cat '/Library/Application Support/IronTrellis/operator-records/uid-501.jsonl'",
    "type C:\\ProgramData\\IronTrellis\\operator-records\\S-1-5-21-1-2-3-1001.jsonl", "cp x ~/.irontrellis/operator-state.json"]) {
    assert.equal(protection(config, "Bash", { command }, "/p")?.code, "PROTECTED_PATH", command);
  }
  assert.equal(protection(config, "Write", { file_path: "/var/lib/irontrellis/operator-records/uid-1000.jsonl", content: "{}" }, "/p")?.code, "PROTECTED_PATH");
  for (const command of ["A=--ack; irontrellis brief $A", "i=irontrellis; $i brief --ack", "irontrellis brief \"$X\" --ack"]) {
    assert.equal(protection(config, "Bash", { command }, "/p")?.code, "BRIEFING_ACK_BY_AGENT", command);
  }
  assert.equal(protection(config, "Bash", { command: "irontrellis brief --json" }, "/p"), undefined);
});

test("MR-244 (1): the operator-record stores are protected targets: a link to them is resolved", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "f25-link-"));
  try {
    const shared = join(dir, "shared", "operator-records"); mkdirSync(shared, { recursive: true });
    const link = join(dir, "s"), through = dirLink(shared, link); // MR-464: a junction on Windows (no privilege needed)
    const env = { ...process.env, IRONTRELLIS_TEST_F25: JSON.stringify({ shared }) };
    const before = process.env.IRONTRELLIS_TEST_F25; process.env.IRONTRELLIS_TEST_F25 = env.IRONTRELLIS_TEST_F25;
    try {
      // MR-464: where the account cannot go through its own junction (a standard Windows user), the path cannot be resolved and is
      // refused as uncheckable (fail closed); everywhere else the link is resolved to the store.
      const expected = through ? ["PROTECTED_PATH"] : ["UNCHECKABLE_INPUT", "PROTECTED_PATH"];
      if (!through) t.diagnostic("WINDOWS-ACCOUNT (MR-464): this account cannot traverse its own junction; the guard must refuse the path unresolved");
      assert.ok(expected.includes(protection(config, "Write", { file_path: join(link, "uid-1000.jsonl"), content: "{}" }, dir)?.code));
      assert.ok(expected.includes(protection(config, "Bash", { command: "echo x >> " + join(link, "uid-1000.jsonl") }, dir)?.code));
    } finally { if (before === undefined) delete process.env.IRONTRELLIS_TEST_F25; else process.env.IRONTRELLIS_TEST_F25 = before; }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

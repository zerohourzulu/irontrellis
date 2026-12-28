/** The first refusals a new user of the hook reads: each says who acts next and with what, and gives the agent no path it did not have. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLocalDomain, createLocalOwner, IronTrellisError } from "@ramex-labs/irontrellis";
import { admitSession, decideTool, openOwner, validateConfig } from "../dist/index.js";
import { hookFailureText } from "../dist/failure-text.js";
import { PrivateFileError } from "../dist/paths.js";
import { tracked } from "./support/tmp.mjs";
import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

/** The hook's answer to one write on doc:1, on a real history that `prepare` has set up, `later` ms after the session was admitted. */
async function refusedWrite(t, prepare = async () => {}, later = 0) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-first-warnings-"))), history = join(dir, "history.jsonl"), domain = createLocalDomain();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const owner = await createLocalOwner({ historyFile: history, domain, owner: "ops", controller: "operator", now: () => Date.now(), witness: false });
  await owner.createAgent({ id: "bot" });
  await prepare(owner);
  const config = validateConfig({ history, owner: "ops", controller: "operator", domain, agentId: "bot", protocol: "claude-code", sessionTtlMs: 1_800_000,
    policy: { sideEffecting: [{ tool: "Write", action: "write", resource: "doc:1" }], readOnly: [] } }, join(dir, "irontrellis-hook.json"));
  assert.equal((await admitSession(openOwner(config, Date.now), config, "host-1", Date.now())).admitted, true);
  const event = { kind: "tool", sessionId: "host-1", cwd: dir, toolName: "Write", toolInput: { file_path: join(dir, "x"), content: "x" }, toolUseId: "t", canAsk: true, mcpServer: undefined, deferTo: undefined };
  const handle = openOwner(config, Date.now);
  t.after(() => handle.close());
  const decision = decideTool(handle, config, event, Date.now() + later);
  assert.equal(decision.verdict, "deny", decision.reason);
  return { reason: decision.reason, history };
}

test("a private file that is refused: it stays where it is, and the operator checks it", () => {
  const line = hookFailureText(new PrivateFileError("the session key is not a regular file", "/case/session.key"));
  assert.match(line, /the session key is not a regular file\. \[PRIVATE_FILE_REFUSED\] \(path: "\/case\/session\.key"\) Nothing was changed\. Next: Leave the file or directory named in the path field in place\. Ask the operator to check its path, owner and access rights /);
  assert.match(line, /run irontrellis doctor <history> --offline in their own terminal\.$/); assert.doesNotMatch(line, /aside/);
});

test("no permission: the refusal says whom to ask, and names no file and no command", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const { reason, history } = await refusedWrite(t);
  assert.match(reason, /^IronTrellis · DENY: bot may not write on doc:1 \(NO_AUTHORITY; write on doc:1; head \d+\) The hook refused this call\. Ask the owner; the steps are in docs\/reference\/REFUSALS\.md under NO_AUTHORITY\.$/);
  assert.ok(!reason.includes(history), "the agent does not read where the history is");
});

test("a used-up budget: the refusal names its cause and whom to ask", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const { reason, history } = await refusedWrite(t, async (owner) => {
    await owner.grant({ id: "g", to: "bot", actions: ["write"], resources: ["doc:1"], expiresAt: Date.now() + 3_600_000 });
    await owner.declareBudget({ budgetId: "budget:writes", subjects: { actorIds: ["bot"], roleIds: null, actions: null, resources: null }, metric: null, period: { kind: "NONE" }, amountCap: null, countCap: 0, perOperationCap: null, notBefore: null, expiresAt: null });
  });
  assert.match(reason, /BUDGET_COUNT_EXCEEDED.*; head \d+\) The hook refused this call because the budget has too few operations left\. Ask the owner; the steps are in docs\/reference\/REFUSALS\.md under BUDGET_COUNT_EXCEEDED\.$/);
  assert.ok(!reason.includes(history));
});

test("an expired session: the refusal keeps the expiry and says who arranges the next one", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const { reason } = await refusedWrite(t, undefined, 3_600_000);
  assert.match(reason, /^IronTrellis · DENY: session:host-1 expired at \d{4}-[^ ]+Z\. The hook refused this call\. Ask the operator; the steps are in docs\/reference\/REFUSALS\.md under SESSION_EXPIRED \(SESSION_EXPIRED\)$/);
});

test("a writer lock that is held: the refusal does not say that the history was changed", () => {
  const line = hookFailureText(new IronTrellisError("HISTORY_CONFLICT", false, undefined, { lockPath: "/case/history.jsonl.lock" }));
  assert.match(line, /Another writer changed the history, or held its writer lock, while the hook was running\. \[HISTORY_CONFLICT\]/); assert.ok(!line.includes("/case/"));
});

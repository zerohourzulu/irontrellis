/**
 * f22 step 7 (LAYER-DESIGN-02 §10): docs/reference/REFUSALS.md is current with the refusal tables, it sits outside the
 * documentation word budget, and the operator pages link to it.
 *   node --test scripts/generate-refusals.test.mjs    (after pnpm -r build)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { PAGE, ROWS_DATA, render, renderRowsData, renderWorkSpace, tables } from "./generate-refusals.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

test("docs/reference/REFUSALS.md is the page the tables generate (node scripts/generate-refusals.mjs rewrites it)", async () => {
  assert.equal(readFileSync(PAGE, "utf8"), render(await tables()) + "\n");
});

test("packages/core/src/refusal-rows-data.ts is the rows data the tables generate (f25: irontrellis brief reads it)", async () => {
  assert.equal(readFileSync(ROWS_DATA, "utf8"), renderRowsData(await tables()));
});

// A command can choose a more exact next step while it runs than the row of its code (error-output.ts, refusal-complete.ts), so the
// page's first paragraph must send the reader to the printed step. Two real cases show that the two differ.
test("REFUSALS.md: its first paragraph says that the step a command prints counts before the one on the page", async () => {
  const load = (pkg, file) => import(pathToFileURL(join(ROOT, "packages", pkg, "dist", file)).href);
  const [{ writeCliError }, { completeRefusal }, { IronTrellisError }, t] = await Promise.all([load("cli", "error-output.js"), load("mcp-gateway", "refusal-complete.js"), load("core", "index.js"), tables()]);
  const page = readFileSync(PAGE, "utf8"), printed = [];
  writeCliError(new IronTrellisError("TRANSITION_REJECTED", false, undefined, { reason: "NAME_ALREADY_USED", position: 3 }), { argv: ["grant"], json: true,
    style: undefined, io: { stdout: (text) => printed.push(text), stderr: () => {} }, commandName: () => "grant" });
  const used = JSON.parse(printed.join("")).error.nextStep;
  assert.match(used, /a name that was never used/);
  assert.notEqual(used, t.coreMessageRows.TRANSITION_REJECTED.nextStep);
  const folder = completeRefusal(Object.assign(new Error("x"), { code: "EISDIR", syscall: "read" }), { operation: "inspect" });
  assert.equal(folder.reason, "FILE_UNAVAILABLE");
  assert.notEqual(folder.nextStep, t.gatewayRows.FILE_UNAVAILABLE.nextStep);
  for (const step of [used, folder.nextStep]) assert.ok(!page.includes(step), "the page does not show this step: " + step);
  assert.match(page.split("\n\n", 2)[1].replace(/\s+/g, " "), /When the step it prints differs from this page, follow the printed one\.$/);
});

// The page gives the step of a rejected history, which its INVALID_HISTORY rows (one for each code) do not have.
test("REFUSALS.md: HISTORY_REJECTED has its own next step, the one the commands print", async () => {
  const { historyRejectedStep } = await tables();
  assert.match(historyRejectedStep, /^Stop writers\. Keep the original and its side files\. Verify a private copy on another trusted computer/);
  assert.ok(readFileSync(PAGE, "utf8").includes("For `HISTORY_REJECTED` the next step is: " + historyRejectedStep));
  assert.ok(readFileSync(join(ROOT, "python/src/irontrellis/refusals.py"), "utf8").includes(historyRejectedStep), "the Python verifier's copy is the same");
});

// One event over its bound is not a full history, and a budget is not the limit of a permission: the words must not send the reader
// to a new history, to a larger budget or to closing the budget that still limits the work.
test("REFUSALS.md: one event that is too large, the limit of a permission and a budget are told apart", async () => {
  const { coreRefusals, coreMessages, hook: { replies } } = await tables();
  assert.equal(coreRefusals.CAPACITY_EVENT_LIMIT + ".", coreMessages.CAPACITY_EVENT_LIMIT.replace(/^The/, "the"));
  for (const code of ["AMOUNT_EXCEEDED", "CUMULATIVE_AMOUNT_EXCEEDED"]) assert.match(replies[code].nextStep, /Changing a budget does not change this limit\.$/, code);
  for (const code of ["BUDGET_AMOUNT_EXCEEDED", "BUDGET_COUNT_EXCEEDED", "BUDGET_PER_OPERATION_EXCEEDED", "BUDGET_PERIOD_UNDEFINED"]) assert.match(replies[code].nextStep, /what is left of each; it reserves nothing\.$/, code);
  assert.match(replies.BUDGET_SET_TOO_LARGE.nextStep, /Closing ends that budget's limit for good while the permissions stay/);
});

// MR-453: the work-space causes section lists every WORK_SPACE_UNAVAILABLE token with the gateway's own Windows text (WORK_SPACE_ROWS:
// WINDOWS_CAUSES and the shared text), under its own heading. A text that changes in the gateway and not on the page fails the
// check (red case below), and the gateway table section that E-M34 v3 pins does not depend on it.
test("MR-453: the work-space causes table is the gateway's WORK_SPACE_ROWS, outside the pinned gateway section, and drift fails the check", async () => {
  const t = await tables(), page = readFileSync(PAGE, "utf8");
  const rows = t.workSpace;
  // MR-583: the page shows a placeholder such as <name> as inline code (with a path separator before it inside the span), so
  // that a Markdown reader prints it; the words are the gateway's own. A span the text already carries stays as it is.
  const shown = (text) => text.replace(/`[^`]*`|\\*<[A-Za-z][A-Za-z0-9.-]*>/g, (part) => part.startsWith("`") ? part : "`" + part + "`");
  assert.equal(shown("NT SERVICE\\<name> or `<kept>`"), "NT SERVICE`\\<name>` or `<kept>`");
  for (const token of ["EACCES", "EACCOUNT", "EBUSY", "ENOFOLLOW", "ENOSPC", "ENOSYS", "ENOTSUP", "EPERM"]) {
    assert.ok(rows[token], token + ": a row in the gateway's table");
    assert.ok(page.includes("| `" + token + "` | " + shown(rows[token].detail) + " | " + shown(rows[token].nextStep) + " |"), token + ": its row on the page, word for word");
  }
  assert.doesNotMatch(rows.ENOFOLLOW.nextStep, /[Ff]ree space/, "ENOFOLLOW: no free-space step");
  // Red: the gateway's ENOFOLLOW step changed, the page not regenerated: the page is no longer what the tables generate.
  const drifted = { ...t, workSpace: { ...rows, ENOFOLLOW: { ...rows.ENOFOLLOW, nextStep: rows.ENOFOLLOW.nextStep + " (changed)" } } };
  assert.notEqual(render(drifted) + "\n", page, "a changed WORK_SPACE_ROWS text fails the check");
  // The gateway table section (cut as E-M34's check-functional.py cuts it) is the same with or without this table.
  const section = (text) => text.split("\n## irontrellis-mcp-ops and irontrellis-mcp-gateway\n", 2)[1].split("\n## ", 1)[0];
  assert.equal(section(render(drifted)), section(render(t)));
  assert.equal(section(page), section(render(t).replace(renderWorkSpace(rows).join("\n") + "\n", "")), "the gateway section does not include the work-space table");
});

// Every code a hook can answer a tool call with has an entry in the page's irontrellis-hook section, with a meaning (the hook's own
// codes have none) and a next step. The codes come from the hook's own list, from the literals of the two files that deny, and from
// the engine's DenialCode and IndeterminateCode types, so a code added in any of the four needs an entry or a reason here.
const NOT_IN_A_HOOK_REPLY = new Map([
  ["DOMAIN_MISMATCH", "the domain is read from the history itself (observation.ts authorize)"],
  ["POLICY_MISMATCH", "the policy version is read from the history itself (observation.ts authorize)"],
  ["INVALID_REQUEST", "the action and the resource are identifiers before the engine is asked (policy.ts mapTool, observation.ts actionRequest)"],
  ["INVALID_AMOUNT", "a hook sends no amount (hook.ts decideTool)"],
  ...["SESSION_CREDENTIAL_REQUIRED", "SESSION_CREDENTIAL_INVALID", "STALE_EPOCH", "ROLE_TENURE_NOT_CURRENT", "INTENT_REQUIRED", "INTENT_NOT_DECLARED"]
    .map((code) => [code, "only for a request with a session binding, which a hook does not send (observation.ts authorize: consequential false)"]),
]);
test("REFUSALS.md: every code a hook can send to an agent has an entry with a next step in the irontrellis-hook section", async () => {
  const t = await tables(), source = (file) => readFileSync(join(ROOT, "packages", file), "utf8");
  const union = (name) => [...new RegExp("export type " + name + " =([^;]*);").exec(source("core/src/types.ts").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, ""))[1].matchAll(/"([A-Z][A-Z0-9_]+)"/g)].map((m) => m[1]);
  const literals = (file) => [...source(file).matchAll(/\bcode: "([A-Z][A-Z0-9_]+)"|denyText\([^\n]*, "([A-Z][A-Z0-9_]+)"\)/g)].map((m) => m[1] ?? m[2]);
  const lists = { "HOOK_REPLY_CODES": t.hookReplyCodes, "hook.ts": literals("hooks/src/hook.ts"), "protect.ts": literals("hooks/src/protect.ts"),
    "DenialCode": union("DenialCode"), "IndeterminateCode": union("IndeterminateCode") };
  // Each source is really read: one known code of each.
  for (const [name, code] of [["HOOK_REPLY_CODES", "UNMAPPED"], ["hook.ts", "SESSION_EXPIRED"], ["hook.ts", "PROTECTION_FAILED"], ["protect.ts", "PROTECTED_COMMAND"], ["DenialCode", "AMOUNT_OVERFLOW"], ["IndeterminateCode", "EVIDENCE_DISPUTED"]])
    assert.ok(lists[name].includes(code), name + " is read: " + code);
  const codes = [...new Set(Object.values(lists).flat())].filter((code) => !NOT_IN_A_HOOK_REPLY.has(code)).sort();
  const missing = (page) => {
    const section = page.split("\n## irontrellis-hook\n", 2)[1].split("\n## ", 1)[0];
    return codes.filter((code) => { const cells = section.split("\n").find((line) => line.startsWith("| `" + code + "` | "))?.split(" | "); return cells === undefined || cells.slice(1, 3).some((text) => text.replace(/\|\s*$/, "").trim() === ""); });
  };
  assert.deepEqual(missing(readFileSync(PAGE, "utf8")), []);
  for (const code of NOT_IN_A_HOOK_REPLY.keys()) assert.ok(!t.hookReplyCodes.includes(code), code + " is in the hook's list, so it needs an entry");
  // A code is explained once in the section, and the table holds no code a hook cannot send.
  assert.deepEqual(Object.keys(t.hook.replies).filter((code) => Object.hasOwn(t.hook.own, code) || Object.hasOwn(t.hook.core, code) || !codes.includes(code)), []);
  // Red: each entry taken out of the table, and a next step left empty, is found.
  for (const code of Object.keys(t.hook.replies)) {
    const { [code]: row, ...rest } = t.hook.replies;
    assert.deepEqual(missing(render({ ...t, hook: { ...t.hook, replies: rest } })), [code]);
    assert.deepEqual(missing(render({ ...t, hook: { ...t.hook, replies: { ...rest, [code]: { ...row, nextStep: "" } } } })), [code]);
  }
});

test("REFUSALS.md is outside the 36,000-word documentation budget, by name (scripts/check-coherence.mjs runs its gate on import, so its source is read)", () => {
  const gate = readFileSync(join(ROOT, "scripts/check-coherence.mjs"), "utf8");
  assert.match(gate, /export const GENERATED_OUTSIDE_BUDGET = new Map\(\[\s*\["reference\/REFUSALS\.md", "generated by scripts\/generate-refusals\.mjs/);
  assert.match(gate, /export const docsBudgetFiles = \(names\) => names\.filter\(\(n\) => n\.endsWith\("\.md"\) && !WORD_CAP_EXCLUDED\.has\(n\) && !GENERATED_OUTSIDE_BUDGET\.has\(n\)/);
  assert.match(gate, /files: \(\) => docsBudgetFiles\(readdirSync\(join\(ROOT, "docs"\)\)\)/, "the budget counts the top-level names of docs/ only");
  assert.ok(!readdirSync(join(ROOT, "docs")).includes("REFUSALS.md"), "the page is not a top-level docs page");
});

test("OPERATOR.md and the gateway's OPERATIONS.md link to it", () => {
  assert.match(readFileSync(join(ROOT, "docs/OPERATOR.md"), "utf8"), /\(reference\/REFUSALS\.md\)/);
  assert.match(readFileSync(join(ROOT, "packages/mcp-gateway/docs/OPERATIONS.md"), "utf8"), /\(\.\.\/\.\.\/\.\.\/docs\/reference\/REFUSALS\.md\)/);
});

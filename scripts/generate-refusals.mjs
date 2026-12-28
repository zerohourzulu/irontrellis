#!/usr/bin/env node
/**
 * docs/reference/REFUSALS.md: the refusal tables of every IronTrellis command, for operators (LAYER-DESIGN-02 §10).
 *
 *   node scripts/generate-refusals.mjs           # rewrite the page (after pnpm -r build: it reads the built tables)
 *   node scripts/generate-refusals.mjs --check   # exit 1 when the page differs from the tables
 *
 * The whole page is generated from the tables the commands print from (packages/cli/src/messages.ts,
 * packages/mcp-gateway/src/refusal-rows.ts and gateway.ts, packages/hooks/src/failure-text.ts and reply-rows.ts,
 * packages/witness/src/refusal-steps.ts, packages/mcp-evidence/src/server.ts) and the closed subreasons of
 * scripts/refusal-registry.json. scripts/generate-refusals.test.mjs runs the same check. The page sits in docs/reference/,
 * outside the 36,000-word documentation budget (scripts/check-coherence.mjs GENERATED_OUTSIDE_BUDGET names it).
 *
 * f25 (SPEC-F25-02 P8): the same rows are also written as data, packages/core/src/refusal-rows-data.ts (REFUSAL_ROWS,
 * REFUSAL_ROWS_BY_SURFACE, REFUSAL_CODES), so that irontrellis brief can explain a code another package raised. Core ships it
 * loaded through the internal subpath @ramex-labs/irontrellis/internal-operator (loadBriefingModule, then loadRefusalRows; no public export). --check compares it too. Run
 * pnpm -r build again after a rewrite, so that Core's dist carries the new rows.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const PAGE = join(ROOT, "docs/reference/REFUSALS.md");
export const ROWS_DATA = join(ROOT, "packages/core/src/refusal-rows-data.ts");
const dist = (pkg, file) => import(pathToFileURL(join(ROOT, "packages", pkg, "dist", file)).href);

const EFFECT_WORDS = { none: "Nothing changed", possible: "May have written: check first", recorded: "Recorded" };
// A bare placeholder such as <history> becomes an HTML tag. Include a preceding path separator so it cannot escape the opening backtick.
const cell = (text) => String(text ?? "").replaceAll("|", "\\|").replace(/\s+/g, " ").trim()
  .replace(/`[^`]*`|\\*<[A-Za-z][A-Za-z0-9.-]*>/g, (part) => part.startsWith("`") ? part : "`" + part + "`");
const table = (head, rows) => ["| " + head.join(" | ") + " |", "|" + head.map(() => "---").join("|") + "|", ...rows.map((r) => "| " + r.map(cell).join(" | ") + " |")];
const sorted = (o) => Object.keys(o).sort();

/** The page, from the tables. */
export function render(t) {
  const L = [];
  L.push("# Refusals: what each one means and what to do next", "",
    "When an IronTrellis command refuses, it says why with a short code, an optional subreason, a sentence, a next step and",
    "what the refusal did to your files. This page lists those for every command, so you can look a code up and see what",
    "it asks of you. It is generated from the tables the commands print from. For some codes the command picks a more exact",
    "step while it runs, from what it found. When the step it prints differs from this page, follow the printed one.", "",
    "Each table has the same columns:", "",
    "- **Code**: the value a script can branch on (`reason`, `code` or `error.code`, depending on the command).",
    "- **Meaning**: the sentence the command prints when the refusal has no more specific text.",
    "- **Next step**: what to do. Some refusals give a more specific step for a subreason; those rows follow the code.",
    "- **Effect**: what happened to your files. *Nothing changed* means the refusal came before any write. *May have",
    "  written: check first* means a write may have reached a file; follow the next step before you try again. *Recorded*",
    "  means the change is in the history and only a later step failed; do not repeat it.", "",
    "A command never prints an internal message, a stack trace or a file path as its only explanation. A path the refusal",
    "names is printed as its own field (`path`, `target` and so on), so you can copy it without parsing a sentence.", "",
    // f25 (SPEC-F25-02 P1, P4, P9): refusals are also kept in the operator-record store for the next operator's briefing.
    "The command tries to record each refusal for the operator, as one line in the operator-record store on this computer, so that",
    "the next operator's briefing (`irontrellis brief`) can show it. Above the daily limit it can count a refusal without adding a line.",
    "Usage errors, unknown commands, `--help` and a confirmation you",
    "declined yourself are not recorded. The line holds the code, the subreason, the effect, the command and the history's path,",
    "never a sentence or anything you typed. The Effect column speaks of the history and its files; that line is not one of",
    "them. The store is advisory and not signed: see [sign-in briefings](operator-briefings.md).", "");

  L.push("## How each command shows a refusal", "");
  L.push(...table(["Command", "Where it goes", "Fields"], [
    ["irontrellis", "stderr (text) or stdout (--json)", "Text: `error: CODE [SUBREASON] — sentence` and a `Next:` line. JSON: error.code, error.message, error.context, error.nextStep, error.outcome, error.fields"],
    ["irontrellis-mcp-ops (inspect, verify, snapshot and the others)", "stderr, one JSON line", "status, reason, errorReason, detail, nextStep, and any path fields"],
    ["irontrellis-mcp-ops relay-*", "stdout, one JSON line", "status, reason, errorReason, written, relay, message, nextStep"],
    ["irontrellis-mcp-gateway start", "stderr, one JSON line", "status, reason, code, errorReason, detail, nextStep"],
    ["MCP client of the gateway", "the tool call's answer", "status, reason, mayHaveCommitted, detail, nextStep, outcome; storageReason and remedy for storage refusals"],
    ["irontrellis-hook", "stderr, and the reply to the agent", "`irontrellis-hook: message [CODE SUBREASON] effect Next: step`"],
    ["irontrellis-witness", "stderr (text) or stdout (--json)", "Text: `message [CODE]` and a `Next:` line. JSON: error.code, error.message, error.errorReason, error.nextStep, error.outcome"],
    ["irontrellis-evidence", "stderr (start) or the tool call's answer", "status, reason, code, errorReason, detail, nextStep, outcome"],
  ]), "");

  L.push("## irontrellis", "", "The command's own codes:", "");
  L.push(...table(["Code", "Meaning", "Next step", "Effect"], sorted(t.cliRows).map((c) => [`\`${c}\``, t.cliRows[c].sentence, t.cliRows[c].nextStep, EFFECT_WORDS[t.cliRows[c].effect]])), "");
  L.push("Codes from the IronTrellis library, as this command explains them:", "");
  L.push(...table(["Code", "Meaning", "Next step", "Effect"], sorted(t.coreMessageRows).map((c) => [`\`${c}\``, t.coreMessages[c], t.coreMessageRows[c].nextStep, EFFECT_WORDS[t.coreMessageRows[c].effect]])), "");
  // f24 (SPEC-F24-06 section 6): the Windows key-rotation publication refusal, by token and stage (Core's own table).
  L.push("To check a Windows helper approval, run `irontrellis doctor <history> --offline` with the affected history.", "");
  L.push("A key rotation with signed dispositions on Windows that cannot be published is `READ_UNAVAILABLE` with the subreason",
    "`ROTATION_PUBLICATION_BLOCKED`, a token and a stage (`preparation`: before any witness is asked; `publication`: after the",
    "witnesses accepted it). Every surface (the irontrellis command, its --json, the SDK error) carries the token and the stage:", "");
  L.push(...table(["Token", "Stage", "Meaning", "Next step", "Effect"], sorted(t.windowsRotation.text).flatMap((token) => (["preparation", "publication"]).flatMap((stage) => {
    const row = t.windowsRotation.text[token], text = stage === "publication" ? row.publication : row.preparation;
    if (text === undefined) return [];
    const next = stage === "publication" && row.nextPublication !== undefined ? row.nextPublication : row.nextPreparation;
    return [[`\`${token}\``, stage, text, next, token === "ID_NOT_EXACT" && stage === "preparation" && t.windowsRotation.idPrepEffect !== undefined ? t.windowsRotation.idPrepEffect : t.windowsRotation.effect[stage]]];
  }))), "");
  // MR-260 A: the EPERM variant that names PowerShell's language mode (the helper's first check; class 20, error 1 to 3).
  if (t.windowsRotation.language !== undefined) {
    L.push("When the helper finds Windows PowerShell outside full language mode (`ConstrainedLanguage`, `RestrictedLanguage` or",
      "`NoLanguage`; `<mode>` below), the `EPERM` refusal names the mode and carries it as `languageMode`:", "");
    L.push(...table(["Token", "Stage", "Meaning", "Next step", "Effect"], (["preparation", "publication"]).map((stage) =>
      ["`EPERM` (`languageMode`)", stage, t.windowsRotation.language[stage], t.windowsRotation.language.next, t.windowsRotation.effect[stage]])), "");
  }
  L.push("When an interactive run of the irontrellis command (a terminal on standard input and standard error) cannot write that",
    "line, it adds one more line after the refusal: `note: this refusal could not be recorded for the next operator's briefing",
    "(<cause>).` Nothing else changes: a run without a terminal, `--json` output and every other command print exactly what",
    "they would print without it, and `irontrellis doctor <history> --offline` reports how many refusals could not be recorded.", "");
  L.push("Flag values that do not parse are usage refusals (`USAGE`) with one of these subreasons, followed by the parser's",
    "closed cause in brackets:", "");
  L.push(...table(["Subreason", "Sentence"], sorted(t.inputRows).map((r) => [`\`${r}\``, t.inputRows[r]])), "");
  // M3 (FABLE-REVIEW-01, MR-212): the effect of the two unproven buckets depends on the command.
  L.push("`FILE_UNAVAILABLE` (a system file error) and `INTERNAL_ERROR` say *Nothing changed* only on a command that only reads (" + t.cliReadOnly.map((c) => `\`${c}\``).join(", ") + ").",
    "On a command that writes they may have stopped after a write, so they say *May have written: check first*, unless a test proves the refusal comes",
    "before any write. A disk error a write gives (" + t.writeErrno.map((e) => `\`${e}\``).join(", ") + ") says *May have written: check first* on every command.", "");

  L.push("## irontrellis-mcp-ops and irontrellis-mcp-gateway", "",
    "*Effect* says what the refusal itself does. If the answer has `mayHaveCommitted: true`, or its `outcome` says that the call may",
    "have been sent or committed, that comes first, for every code: check before you repeat.", "",
    "The gateway's own codes:", "");
  const gwRows = [];
  for (const c of sorted(t.gatewayRows)) {
    const row = t.gatewayRows[c];
    gwRows.push([`\`${c}\``, row.sentence ?? "", row.nextStep, EFFECT_WORDS[row.effect]]);
    for (const r of sorted(row.reasons ?? {})) gwRows.push([`\`${c}\` with \`${r}\``, row.reasons[r].sentence ?? "", row.reasons[r].nextStep ?? row.nextStep, EFFECT_WORDS[row.reasons[r].effect ?? row.effect]]);
  }
  L.push(...table(["Code", "Meaning", "Next step", "Effect"], gwRows), "");
  L.push("Codes from the IronTrellis library, as the gateway explains them. The last column is what an MCP client of the",
    "gateway is told: it is addressed to the gateway's operator, never a command for the agent to run.", "");
  L.push(...table(["Code", "Meaning", "Next step", "Effect", "MCP client is told"], sorted(t.coreRefusalRows).map((c) => [`\`${c}\``, t.coreRefusals[c], t.coreRefusalRows[c].nextStep, EFFECT_WORDS[t.coreRefusalRows[c].effect], t.coreRefusalRows[c].clientStep])), "");
  L.push("Gateway codes an MCP client may see, and what it is told. These steps are for an answer with status `REFUSED` that doesn't say that",
    "the call may have been sent or committed. If it says so, and always with status `OUTCOME_UNKNOWN`, don't send the work again before",
    "you have checked with the provider. `OUTCOME_UNKNOWN` can also give the reason `UPSTREAM_TIMEOUT`: the server gave no answer within",
    "`timeoutMs`. [Reading a repeat](../../packages/mcp-gateway/docs/RECOVERY.md#reading-a-repeat) lists the reasons.", "");
  L.push(...table(["Code", "MCP client is told"], sorted(t.clientSteps).map((c) => [`\`${c}\``, t.clientSteps[c]])), "");
  L.push("A system file error is `FILE_UNAVAILABLE`, with the error number as its subreason (one of " + t.errno.map((e) => `\`${e}\``).join(", ") + ", else `OTHER`). The refusal names the file's role (the history, gateway.json, the record directory), never its path.", "");
  // M3 and H2 (FABLE-REVIEW-01, MR-212).
  L.push("`FILE_UNAVAILABLE` and `OPERATION_UNAVAILABLE` say *Nothing changed* only on " + t.opsReadOnly.map((c) => `\`${c}\``).join(", ") + ". On the commands that write",
    "they say *May have written: check first*, unless a test proves the refusal comes before any write, and a disk error a write gives (" + t.writeErrno.map((e) => `\`${e}\``).join(", ") + ")",
    "says so on every command. An MCP client is told \"Nothing was dispatched.\" only when the gateway knows that the call's request was not sent. Once it",
    "was sent, the client is told that the call reached the upstream tool and not to repeat it before the operator has checked what it did.", "");
  // MR-453: the WORK_SPACE_UNAVAILABLE tokens, under their own heading, after the gateway section (E-M34 pins that section).
  L.push("## Checking an earlier MCP job",
    "",
    "A refusal can describe only the current request. An earlier attempt may have reached the provider even if the latest request sent nothing.",
    "Keep the original job name and business key. From a session with inspection permission, call `irontrellis_status` for that job.",
    "If inspection is refused or the outcome is unclear, check with the operator and provider before doing the work another way.",
    "");
  L.push("## When `gateway.json` and the history don't match",
    "",
    "When the gateway starts, `PROFILE_MISMATCH` names the part that doesn't match: the domain, the owner, the history's policy version,",
    "its format (a gateway needs format 2), or that the history was not made for a gateway, and for most of them the next step.",
    "For the last one, use a history from `irontrellis-mcp-gateway create <new-folder>` or `irontrellis init --for gateway`.",
    "");
  L.push(...renderWorkSpace(t.workSpace));

  L.push("## irontrellis-hook", "",
    "**Read the message as well as the code.** The `HOOK_NO_ANSWER` row below describes a tool check that",
    "returned no usable answer before a write. The same code can appear if the hook could not finish sending",
    "its reply. For example, Cursor may receive an incomplete reply on standard output and `HOOK_NO_ANSWER`",
    "on standard error even when the hook had already decided to refuse the call with `HOOK_TIME_LIMIT`.",
    "",
    "If the message says work may still finish, check the history with `irontrellis status --history <file>`",
    "before retrying a tool call. For a session event, check the [session status](operator-integrations-platforms.md#inspect-and-release-session-keys).",
    "A missing reply does not tell you whether a session key was released.",
    "",
    "An experimental client that may have sent a request to a version 2 guard can also report",
    "`HOOK_NO_ANSWER` with the following warning.",
    "",
    "> Some files may have been written; check the history with irontrellis status.",
    "",
    "Check before retrying. Any operator line for this guard case records `possible`. A missing answer alone",
    "does not establish whether the history changed.", "",
    "Use the ordinary `irontrellis-hook` for host events. This version does not offer the client route.",
    "If your host uses a local C build, switch to the ordinary hook before upgrading.", "",
    "The hook's own codes:", "");
  L.push(...table(["Code", "Next step", "Effect"], sorted(t.hook.own).map((c) => [`\`${c}\``, t.hook.own[c].nextStep, EFFECT_WORDS[t.hook.own[c].effect]])), "");
  L.push("Codes from the IronTrellis library, as the hook explains them to you and to the agent:", "");
  L.push(...table(["Code", "Meaning", "Next step", "Effect"], sorted(t.hook.core).map((c) => [`\`${c}\``, t.hook.core[c].sentence, t.hook.core[c].nextStep, EFFECT_WORDS[t.hook.core[c].effect]])), "");
  // The codes of a hook reply that no table above explains (packages/hooks/src/reply-rows.ts): the reply prints the facts and the code only.
  L.push("### Why a tool call was denied", "",
    "When the hook denies a tool call, the reply gives the facts and a code, for example",
    "`IronTrellis · DENY: claude-code may not write files in app (ACTION_NOT_ALLOWED; write-file on repo:/work/app; head 8)`.",
    "It gives no next step, so look the code up here. `irontrellis-hook check` can answer with the same codes. The sentences below",
    "stand only on this page. The denied call changed no permission. The history can hold a record of the refusal:",
    "see [refusal records](../../packages/hooks/README.md#refusal-records).", "",
    "A hook asks about an action and a resource, never about an amount or a declared intent. The codes about amounts and",
    "intents are listed because the hook passes on what the permission check answers.", "");
  L.push(...table(["Code", "Meaning", "Next step"], sorted(t.hook.replies).map((c) => [`\`${c}\``, t.hook.replies[c].sentence, t.hook.replies[c].nextStep])), "");
  // Item 17 step 1 (1.0.0-rc.4), STEP-1-DESIGN-05-r3 L15: the session start's own rendering of STORE_BUSY, before it opens the history.
  if (t.startBusy !== undefined) {
    L.push("On Linux and macOS a session start can also answer `STORE_BUSY` before it opens the history, when earlier work of its", "session, or the history's writer lock, could still be in use after its wait. It then changes nothing of the history or of", "the session's admission, and says which of three things it saw:", "");
    const SEEN = { pending: "A mark of an earlier tool call of the session, which may still be recording", unresolved: "Something it could not judge: a slot, a holder or a lock, or a look it could not finish", writer: "The history's writer lock, busy at its last check" };
    L.push(...table(["What the start saw", "The line"], Object.keys(t.startBusy).map((o) => [SEEN[o] ?? o, "`" + t.startBusyLine(o) + "`"])), "");
  }

  L.push("## irontrellis-witness", "", "The command's own codes:", "");
  L.push(...table(["Code", "Next step", "Effect"], sorted(t.witnessCommand).map((c) => [`\`${c}\``, t.witnessCommand[c].nextStep, EFFECT_WORDS[t.witnessCommand[c].effect]])), "");
  // FABLE-REVIEW-01 M3 (follow-up): the witness command's FILE_UNAVAILABLE depends on the command.
  L.push("`FILE_UNAVAILABLE` says *Nothing changed* only on the commands that only read (" + t.witnessReadOnly.map((c) => `\`${c}\``).join(", ") + "). On the commands that",
    "write it says *May have written: check first*, and a disk error a write gives (" + t.witnessWriteErrno.map((e) => `\`${e}\``).join(", ") + ") says so on every command.", "");
  L.push("The witness service's HTTP refusals (`error.code` in the response body) and the next step each names:", "");
  L.push(...table(["Code", "Next step"], sorted(t.witnessHttp).map((c) => [`\`${c}\``, t.witnessHttp[c]])), "");

  L.push("## irontrellis-evidence", "");
  L.push(...table(["Code", "Next step", "Effect"], sorted(t.evidence).map((c) => [`\`${c}\``, t.evidence[c].nextStep, EFFECT_WORDS[t.evidence[c].effect]])), "");
  L.push("## The Python verifier", "", "The Python verifier (`python -m irontrellis`) keeps its own table, in",
    "`python/src/irontrellis/refusals.py`. Where it shares a code with the irontrellis command, the sentence and the effect",
    "are the same (checked by scripts/refusal-python-parity.test.mjs). The Python verifier only reads: it records no refusal",
    "for a briefing and is outside the operator-record store.", "");

  L.push("## Subreasons", "", "The closed subreasons a refusal can carry, by code (`errorReason`, `error.context.reason`, or the",
    "bracketed word after the code). The list is generated from the refusal sites that name their subreason",
    "directly. Some sites choose it while the command runs, so a command can print a subreason that is not listed here.", "");
  const subs = {};
  for (const codes of Object.values(t.pairs)) for (const [code, reasons] of Object.entries(codes)) for (const r of reasons) if (/^[A-Z][A-Z0-9_]{1,63}$/.test(r)) (subs[code] ??= new Set()).add(r);
  // A setting check with no code of its own (registered under its class, "(Error)") is named in words.
  const codeCell = (c) => c.startsWith("(") ? "No code: a setting check the irontrellis command reports as `USAGE` with this subreason" : `\`${c}\``;
  L.push(...table(["Code", "Subreasons"], sorted(subs).map((c) => [codeCell(c), [...subs[c]].sort().map((r) => `\`${r}\``).join(", ")])), "");
  // MR-342: what each INVALID_HISTORY subreason means (every code of Core's closed set, in its order). MR-346: the sentence
  // claims what the guard and the surfaces enforce (test/invalid-history-closed-codes.test.mjs; error-output.ts, refusal-complete.ts,
  // snapshot-public-error.ts).
  L.push("### What each `INVALID_HISTORY` subreason means", "", "Every `INVALID_HISTORY` that Core raises gives one of these as `detail.reason`. The `irontrellis` command (`[SUBREASON]`, and `error.context.reason` with `--json`), the gateway's `snapshot`, `verify` and `inspect` and the ops commands (`errorReason`) show a subreason only when it is one of these. For `HISTORY_REJECTED`, `detail.code` names the rejection (`rejectionCode` on the gateway's `snapshot`, `verify` and `inspect`).", "");
  L.push(...table(["Subreason", "Meaning"], Object.entries(t.historyReasons).map(([c, m]) => [`\`${c}\``, m])), "",
    "For `HISTORY_REJECTED` the next step is: " + t.historyRejectedStep, "");
  return L.join("\n");
}

/**
 * MR-453: the work-space causes section: every token a WORK_SPACE_UNAVAILABLE refusal can carry, with its Windows cause and next
 * step exactly as the gateway words them (mcp-gateway/src/snapshot-public-error.ts WORK_SPACE_ROWS: WINDOWS_CAUSES and the shared
 * text of the other tokens). Its own heading, so the gateway table section before it keeps its bytes.
 */
export function renderWorkSpace(rows) {
  return ["## Work-space causes (`WORK_SPACE_UNAVAILABLE` tokens)", "",
    "A `READ_UNAVAILABLE` refusal with the subreason `WORK_SPACE_UNAVAILABLE` means the command could not make the private temporary",
    "file it keeps part of its working data in, and nothing was written to the case. irontrellis-mcp-ops (`inspect`, `verify`,",
    "`snapshot`) also gives a `token` for the cause, with the cause's own text and next step. The texts below are the Windows ones.",
    "The tokens without a cause of their own share one text; off Windows only those occur, and their next step names `TMPDIR`",
    "instead of `TEMP`.", "",
    ...table(["Token", "Cause", "Next step"], sorted(rows).map((token) => [`\`${token}\``, rows[token].detail, rows[token].nextStep])), ""];
}

const EFFECT_SENTENCES = Object.freeze({ none: "Nothing changed.", possible: "It may have written: check first.", recorded: "The change was recorded." });
const CODE = /^[A-Z][A-Z0-9_]{2,63}$/;
/** f25 (SPEC-F25-02 P8): the rows of the page as data, per surface (the surface names a store line carries). */
export function rowsBySurface(t) {
  const row = (meaning, next, effect) => ({ ...(typeof meaning === "string" && meaning !== "" ? { meaning } : {}), next: String(next ?? ""), effect: EFFECT_SENTENCES[effect] ?? EFFECT_SENTENCES.none });
  const table = (pairs) => Object.fromEntries(pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  // A command's own row wins over Core's where both have one (the irontrellis command's messageRow() reads them so).
  const merge = (core, own) => table([...Object.entries(core).filter(([c]) => !Object.hasOwn(own, c)), ...Object.entries(own)]);
  const irontrellis = merge(Object.fromEntries(sorted(t.coreMessageRows).map((c) => [c, row(t.coreMessages[c], t.coreMessageRows[c].nextStep, t.coreMessageRows[c].effect)])),
    Object.fromEntries(sorted(t.cliRows).map((c) => [c, row(t.cliRows[c].sentence, t.cliRows[c].nextStep, t.cliRows[c].effect)])));
  const gateway = merge(Object.fromEntries(sorted(t.coreRefusalRows).map((c) => [c, row(t.coreRefusals[c], t.coreRefusalRows[c].nextStep, t.coreRefusalRows[c].effect)])),
    Object.fromEntries(sorted(t.gatewayRows).map((c) => [c, row(t.gatewayRows[c].sentence, t.gatewayRows[c].nextStep, t.gatewayRows[c].effect)])));
  const clientSteps = table(Object.keys(gateway).flatMap((c) => { const s = t.clientSteps[c] ?? t.coreRefusalRows[c]?.clientStep; return typeof s === "string" && s !== "" ? [[c, s]] : []; }));
  const hook = merge(Object.fromEntries(sorted(t.hook.core).map((c) => [c, row(t.hook.core[c].sentence, t.hook.core[c].nextStep, t.hook.core[c].effect)])),
    Object.fromEntries(sorted(t.hook.own).map((c) => [c, row(undefined, t.hook.own[c].nextStep, t.hook.own[c].effect)])));
  const witness = table(sorted(t.witnessCommand).map((c) => [c, row(undefined, t.witnessCommand[c].nextStep, t.witnessCommand[c].effect)]));
  const evidence = table(sorted(t.evidence).map((c) => [c, row(undefined, t.evidence[c].nextStep, t.evidence[c].effect)]));
  return { irontrellis, gateway, clientSteps, hook, witness, evidence };
}
/** Every code a refusal of this release can carry: the rows, the witness service's HTTP codes and the registry's codes. */
export function refusalCodes(t) {
  const s = rowsBySurface(t), codes = new Set();
  for (const rows of [s.irontrellis, s.gateway, s.hook, s.witness, s.evidence]) for (const c of Object.keys(rows)) codes.add(c);
  for (const c of Object.keys(t.witnessHttp)) codes.add(c);
  // f25 G3 (MR-235 (b)): the codes a hook reply to an agent carries (protection, grants, the hook's own refusals), so the
  // agent's paragraph can name them.
  for (const c of t.hookReplyCodes ?? []) codes.add(c);
  for (const pkg of Object.values(t.pairs)) for (const c of Object.keys(pkg)) if (CODE.test(c)) codes.add(c);
  return [...codes].sort();
}
/** The data file (one row per line, so a change reads as one line of the diff). */
export function renderRowsData(t) {
  const s = rowsBySurface(t);
  const map = (name, type, rows) => ["const " + name + ": " + type + " = frozen({", ...Object.keys(rows).map((c) => " " + JSON.stringify(c) + ": " + JSON.stringify(rows[c]) + ","), "});"];
  return ["/**",
    " * The refusal rows of every IronTrellis command, as data: the same rows as docs/reference/REFUSALS.md. GENERATED by",
    " * scripts/generate-refusals.mjs from the tables the commands print from and scripts/refusal-registry.json; do not edit.",
    " * node scripts/generate-refusals.mjs rewrites it and --check compares it. irontrellis brief reads it through the internal",
    " * subpath internal-operator (loadBriefingModule, loadRefusalRows; no public export), so that a briefing can explain a code another",
    " * package raised. REFUSAL_ROWS_BY_SURFACE is keyed by the surface a store line names; REFUSAL_ROWS takes, for each code, the",
    " * first row of irontrellis, the gateway, the hook, the witness command and evidence, in that order. REFUSAL_CODES is every",
    " * code a refusal of this release can carry (the rows, the witness service's HTTP codes and the registry's codes).",
    " */",
    "export type RefusalRow = Readonly<{ meaning?: string; next: string; effect: string }>;",
    "type Rows = Readonly<Record<string, RefusalRow>>;",
    "const frozen = <T>(value: T): T => { if (value !== null && typeof value === \"object\") { for (const v of Object.values(value)) frozen(v); Object.freeze(value); } return value; };",
    "/** The effect sentence for each effect a refusal can state (a store line carries its own effect). */",
    "export const EFFECT_SENTENCES: Readonly<Record<\"none\" | \"possible\" | \"recorded\", string>> = frozen(" + JSON.stringify(EFFECT_SENTENCES) + ");",
    ...map("IRONTRELLIS", "Rows", s.irontrellis),
    ...map("GATEWAY", "Rows", s.gateway),
    "/** What an MCP client of the gateway is told, where it differs from the gateway operator's next step. */",
    ...map("CLIENT_STEPS", "Readonly<Record<string, string>>", s.clientSteps),
    ...map("HOOK", "Rows", s.hook),
    ...map("WITNESS", "Rows", s.witness),
    ...map("EVIDENCE", "Rows", s.evidence),
    "const CLIENT: Rows = frozen(Object.fromEntries(Object.entries(GATEWAY).map(([c, r]) => [c, Object.hasOwn(CLIENT_STEPS, c) ? { ...r, next: CLIENT_STEPS[c]! } : r])));",
    "export const REFUSAL_ROWS_BY_SURFACE: Readonly<Record<string, Rows>> = frozen({ irontrellis: IRONTRELLIS, \"irontrellis-mcp-ops\": GATEWAY, \"irontrellis-mcp-gateway\": GATEWAY,",
    "  \"mcp-client\": CLIENT, \"irontrellis-hook\": HOOK, \"irontrellis-witness\": WITNESS, \"irontrellis-evidence\": EVIDENCE });",
    "const merged: Record<string, RefusalRow> = {};",
    "for (const rows of [IRONTRELLIS, GATEWAY, HOOK, WITNESS, EVIDENCE]) for (const [c, r] of Object.entries(rows)) if (!Object.hasOwn(merged, c)) merged[c] = r;",
    "export const REFUSAL_ROWS: Rows = frozen(merged);",
    "export const REFUSAL_CODES: readonly string[] = frozen([",
    ...refusalCodes(t).map((c) => " " + JSON.stringify(c) + ","),
    "]);",
    ""].join("\n");
}

/** The tables, read from the built packages and the registry. */
export async function tables() {
  const [messages, inputRows, rows, gateway, hooks, witness, evidence, shape, cliErrors, complete, windowsRotation, replies] = await Promise.all([dist("cli", "messages.js"), dist("cli", "input-rows.js"), dist("mcp-gateway", "refusal-rows.js"),
    dist("mcp-gateway", "gateway.js"), dist("hooks", "failure-text.js"), dist("witness", "refusal-steps.js"), dist("mcp-evidence", "server.js"), dist("cli", "refusal-shape.js"),
    dist("cli", "error-output.js"), dist("mcp-gateway", "refusal-complete.js"), dist("core", "windows-rotation.js"), dist("hooks", "reply-rows.js")]);
  // MR-453: the work-space causes (Windows texts), from the gateway's own table.
  const workSpace = (await dist("mcp-gateway", "snapshot-public-error.js")).WORK_SPACE_ROWS;
  // MR-342: the closed INVALID_HISTORY subreasons with their meanings (Core history-reader-text.ts).
  const { INVALID_HISTORY_REASON_MEANINGS: historyReasons, HISTORY_REJECTED_STEP: historyRejectedStep } = await dist("core", "history-reader-text.js");
  const registry = JSON.parse(readFileSync(join(ROOT, "scripts/refusal-registry.json"), "utf8"));
  return { cliRows: messages.CLI_MESSAGE_ROWS, coreMessageRows: messages.CORE_MESSAGE_ROWS, coreMessages: messages.CORE_MESSAGES, inputRows: inputRows.INPUT_ROWS,
    gatewayRows: rows.GATEWAY_REFUSAL_ROWS, coreRefusalRows: rows.CORE_REFUSAL_ROWS, coreRefusals: gateway.CORE_REFUSALS, clientSteps: rows.CLIENT_STEPS,
    hook: { ...hooks.HOOK_REFUSAL_TABLES, replies: replies.HOOK_REPLY_ROWS }, hookReplyCodes: [...(hooks.HOOK_REPLY_CODES ?? [])].sort(), startBusy: hooks.START_BUSY_OBSERVATIONS, startBusyLine: hooks.startBusyLine, witnessCommand: witness.WITNESS_COMMAND_ROWS, witnessHttp: witness.WITNESS_NEXT_STEPS, evidence: evidence.EVIDENCE_REFUSAL_ROWS,
    errno: [...shape.refusalShape.FILE_ERRNO], pairs: registry.pairs,
    witnessReadOnly: [...witness.WITNESS_READ_ONLY].sort(), witnessWriteErrno: [...witness.WITNESS_WRITE_ERRNO],
    cliReadOnly: [...cliErrors.READ_ONLY].sort(), opsReadOnly: [...complete.READ_ONLY_OPS].sort(), writeErrno: [...complete.WRITE_ERRNO],
    windowsRotation: { text: windowsRotation.ROTATION_BLOCKED_TEXT, effect: windowsRotation.ROTATION_BLOCKED_EFFECT, idPrepEffect: windowsRotation.ID_NOT_EXACT_PREP_EFFECT, language: windowsRotation.ROTATION_LANGUAGE_TEXT },
    historyReasons, historyRejectedStep, workSpace };
}

const isMain = process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  const t = await tables();
  const page = render(t) + "\n", data = renderRowsData(t);
  if (process.argv.includes("--check")) {
    const read = (file) => { try { return readFileSync(file, "utf8"); } catch { return ""; /* absent: differs */ } };
    let failed = false;
    if (read(PAGE) !== page) { process.stderr.write("docs/reference/REFUSALS.md differs from the refusal tables: run node scripts/generate-refusals.mjs\n"); failed = true; }
    if (read(ROWS_DATA) !== data) { process.stderr.write("packages/core/src/refusal-rows-data.ts differs from the refusal tables: run node scripts/generate-refusals.mjs, then pnpm -r build\n"); failed = true; }
    if (failed) process.exit(1);
    process.stdout.write("docs/reference/REFUSALS.md and packages/core/src/refusal-rows-data.ts match the refusal tables\n");
  } else {
    writeFileSync(PAGE, page); writeFileSync(ROWS_DATA, data);
    process.stdout.write("wrote docs/reference/REFUSALS.md and packages/core/src/refusal-rows-data.ts (run pnpm -r build again)\n");
  }
}

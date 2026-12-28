/**
 * f22 step 1 (LAYER-DESIGN-02 §8.2): the refusal render harness. f22 step 6: ENFORCING. Every rendered row must pass a-e,
 * or match exactly one entry of ACCEPTED_ROWS below (each with a reason and an asserted count); a failing row outside it,
 * or an entry whose count changed, fails the test with the row's surface, operation, code{reason} and file:line.
 *
 * For every surface x code (the refusal-site scan, scripts/refusal-scan.mjs, plus the existing tables: CORE_MESSAGES,
 * CLI_MESSAGES, CORE_REFUSALS, SAFE_CODES, RELAY_CODES) x reason x operation, it builds the error as its site throws it
 * (the site's class, code, reason, mayHaveCommitted and its own text, with canaries in place of interpolated values and of
 * Core/internal messages), runs it through the surface's REAL output function (the exported catch of each bin), and records
 * the rendered public object and text, judgments a-e of LAYER-DESIGN-02 "Rule", and the rendered effect sentence (MR-175:
 * the TEXT the operator reads, not a field).
 *
 *   node --test scripts/refusal-render.test.mjs        (after pnpm -r build)
 *   REFUSAL_PATHS=<refusal-paths.json>   reuse a scan output instead of scanning again
 *   REFUSAL_RENDER_OUT=<file>            where the rows go (default: a file in the test's own temporary folder, removed after the run)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { scanRefusals } from "./refusal-scan.mjs";

// f25 (regression item 2): the output functions run here record each refusal for the operator's briefing; they write into a
// temporary IronTrellis home, removed after the file, never into the real one.
import { mkdtempSync as f25MkdtempSync, rmSync as f25RmSync } from "node:fs";
import { tmpdir as f25Tmpdir } from "node:os";
import { after as f25After } from "node:test";
const f25Home = f25MkdtempSync(join(f25Tmpdir(), "f25-render-home-"));
process.env.IRONTRELLIS_HOME = f25Home;
f25After(() => f25RmSync(f25Home, { recursive: true, force: true }));

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const distUrl = (pkg, rel) => pathToFileURL(join(ROOT, "packages", pkg, "dist", rel)).href;

export const CANARY_MESSAGE = "core-internal-message-that-must-not-leave";
export const CANARY_PATH = "/cases/x/";
const CANARY_VALUE = "canary-value";
/** Stands for a site detail computed at run time (describeError(inner), a passed-on message): its text is unknown here. */
export const CANARY_COMPUTED = "computed-detail-canary";
const CODE_TOKEN = /^[A-Z][A-Z0-9_]{2,63}$/;
/** The closed errno list of LAYER-DESIGN-02 §7. */
export const ERRNO = Object.freeze(["ENOENT", "EACCES", "EPERM", "EISDIR", "ENOTDIR", "ELOOP", "EMFILE", "ENFILE", "ENOSPC", "EIO", "EROFS", "EBUSY"]);
const ERRNO_LIKE = new Set([...ERRNO, "EEXIST", "EAGAIN", "EINVAL", "ENAMETOOLONG", "EXDEV", "ENOTEMPTY", "ETIMEDOUT", "ECONNREFUSED", "ECONNRESET", "EPIPE"]);
/** Fallback reasons a surface substitutes for a specific code. */
// f22 step 4: INTERNAL_ERROR (the irontrellis command's and the hook's name for an unexpected error) is generic too; a generic
// code passes (a) only when the specific code is carried as the errorReason.
const GENERIC = new Set(["OPERATION_UNAVAILABLE", "FAILED", "INTERNAL", "INTERNAL_ERROR", "GATEWAY_UNAVAILABLE", "GATEWAY_CONFIGURATION_UNAVAILABLE"]);
/** Classes whose message is Core's or the runtime's own text: it never leaves (LAYER-DESIGN-02 §5); rendered with the canary. */
const INTERNAL_MESSAGE_PACKAGES = new Set(["core", "cli", "mcp-gateway"]);
const AUTHORED_CLASSES = new Set(["GatewayError", "CliError", "UsageError", "InputError", "ConfigError", "DataError", "HttpError", "NoteError", "HookConfigError"]);

export const OPS_OPERATIONS = Object.freeze(["inspect", "verify", "snapshot", "snapshot-after-target", "revoke", "pack", "recover-storage", "reconcile-fenced", "recover-dead-host", "relay-queue", "relay-cancel"]);
export const CLI_OPERATIONS = Object.freeze(["status", "verify", "grant", "owner rotate-key", "doctor"]);
const MULTI_STEP = new Set(["pack", "recover-storage", "reconcile-fenced", "snapshot-after-target", "owner rotate-key"]);
// MR-175 (f22 step 3): DISPOSITION_NOT_RECORDED is recorded too: Core's own sentence says the override's event was written and
// stays recorded (cli/src/messages.ts CORE_MESSAGES.DISPOSITION_NOT_RECORDED); step 1 judged it as "none".
const RECORDED_CODES = new Set(["WRITTEN_UNATTESTED", "COMMITTED_WITH_FINDING", "WRITTEN_PENDING", "DISPOSITION_NOT_RECORDED"]);
// f22 step 4 (MR-175): the irontrellis command's own codes whose throw site says something was kept or may have changed:
// ANCHOR_RECORD_PENDING "The verified Rekor receipt is retained" (commands.ts:2243), ANCHOR_DISCLOSURE_SUPERSEDE_FAILED "its
// prepared request could not be marked superseded ... Remove <file>" (commands.ts:2105), DISPOSITION_LOG_BINDING_UNCERTAIN
// "was replaced by the new one ... but its folder could not be synced" (overrides.ts:225).
// COSIGN_TIMEOUT: a ceremony's deadline can pass after some of its steps committed ("1 of 2 steps committed", cli-cosign.test.mjs:404).
// MR-190 item 3: the irontrellis command's WITNESS_UNAVAILABLE row is "possible" (a queued head statement may have been
// written; no no-write proof covers every reason); see CLI_POSSIBLE below.
// OUTCOME_UNKNOWN: on the operator's commands and the gateway's start the call may have been sent, so "nothing" would be wrong. The MCP
// client is rendered in its before-dispatch form, where the call site proves "Nothing was dispatched." (see M3 below).
const UNKNOWN_POSSIBLE = new Set(["ops", "gateway-start"]);
const POSSIBLE_CODES = new Set(["WRITE_UNCONFIRMED", "COSIGN_TIMEOUT", "ANCHOR_RECORD_PENDING", "ANCHOR_DISCLOSURE_SUPERSEDE_FAILED", "DISPOSITION_LOG_BINDING_UNCERTAIN"]);
// f22 steps 4-5 (MR-175): an unexpected (internal) error (the harness's internal rows, or any error the surface itself reports
// as INTERNAL_ERROR / INTERNAL) may stop a command that writes after it wrote: "possible" on the
// irontrellis command's writing operations, the hook and the witness; the read-only operations stay "none".
const INTERNAL_POSSIBLE = new Set(["grant", "owner rotate-key", "hook", "witness"]);
// M3 (FABLE-REVIEW-01, MR-212; the MR-183 rule): a raw file error (FILE_UNAVAILABLE) or an error with no closed code proves
// nothing about the step it stopped: "possible" on the ops and irontrellis commands that write (outside these read-only
// operations), and a write-class errno on every operation of those surfaces. snapshot states its phase's own outcome. The
// evidence tool's flattened GATEWAY_UNAVAILABLE is "possible" too; the MCP gateway is rendered in its before-dispatch form
// (publicError(error, "NOT_DISPATCHED")), where "Nothing was dispatched." is proven by the call site.
const M3_READ_ONLY = new Set(["inspect", "verify", "relay-queue", "status", "doctor"]);
// Follow-up: the hook (no read-only step: every failure line may follow a write) and the witness command (rendered with no
// command named, which counts as a writing one) too.
const M3_SURFACES = new Set(["ops", "gateway-start", "cli", "hook", "witness"]);
const WRITE_ERRNO = new Set(["ENOSPC", "EIO", "EROFS", "EDQUOT", "EFBIG"]);
const NONE_VERB = { inspect: "changed", verify: "verified", snapshot: "copied", revoke: "revoked", "recover-dead-host": "changed", "relay-queue": "changed", "relay-cancel": "recorded",
  status: "changed", grant: "recorded", doctor: "changed", python: "changed", start: "started", "tools/call": "dispatched", hook: "changed", witness: "changed", "evidence-start": "started", "evidence-tool": "dispatched" };
const CHECK_WHERE = { pack: "irontrellis-mcp-ops inspect --config <gateway.json>", "recover-storage": "irontrellis-mcp-ops inspect --config <gateway.json>", "reconcile-fenced": "irontrellis-mcp-ops inspect --config <gateway.json>",
  "snapshot-after-target": "the snapshot directory", "owner rotate-key": "irontrellis owner status", grant: "the history with irontrellis status", witness: "the witness data directory", hook: "the history with irontrellis status", revoke: "irontrellis-mcp-ops inspect", "tools/call": "irontrellis-mcp-ops inspect", "relay-cancel": "irontrellis-mcp-ops relay-queue" };

/** The effect a row must state (LAYER-DESIGN-02 §3; MR-175: the sentence is what the operator reads). */
export function expectedEffect(spec, operation, view = {}) {
  if (spec.code !== null && RECORDED_CODES.has(spec.code)) return { effect: "recorded", sentence: "The change was recorded." };
  // Astra 20261213T041451Z section C (the effect decision, upheld 043836Z): WITNESS_STATE_CONFLICT is "possible" by default, every
  // reason included, behind the recorded outcomes above. The side file may have been replaced (OUTSIDE_CHANGE, WITNESS_LOCK_LOST,
  // RELEASE_FAILED, ALREADY_RELEASED, an unknown reason: witness-state.ts has sites before and after the replace); an undo that
  // was declined (UNDO_DECLINED) leaves the call's earlier, published edit in place; and POLICY_CHANGED says only that this policy
  // change was not applied, not that the operation's earlier steps wrote nothing (F1: the new witness got its registration POST
  // first). A narrower "none" needs a proven no-write path for the whole operation; none is proven here.
  if (spec.code === "WITNESS_STATE_CONFLICT") return { effect: "possible", sentence: "Some files may have been written; check " + (CHECK_WHERE[operation] ?? "the history with irontrellis status") + "." };
  // f22 step 3 (MR-175): a USAGE refusal is raised from the command line before the command does anything, a multi-step one
  // included (heap-b-ops.test.mjs AR-F1 shows gateway.json is never opened): its "nothing" sentence is true.
  // f22 step 4: UNKNOWN_COMMAND likewise (no command has started).
  if (spec.code === "USAGE" || spec.code === "UNKNOWN_COMMAND") return { effect: "none", sentence: "Nothing was " + (NONE_VERB[operation] ?? "changed") + "." };
  // MR-183: a multi-step refusal proven pre-write by a no-write test (rso-1-recover-storage-order.test.mjs "MR-183 no-write").
  // and the irontrellis command's owner rotate-key OWNER_WRITE_HEAP_TOO_SMALL (cli/test/f5-q-early-refusal.test.mjs:21, every side file unchanged).
  // MR-190 item 5: cli/test/f22-rotation-prewrite.test.mjs proves these rotate-key refusals pre-write (each with a contrast).
  if (spec.mayHaveCommitted !== true && ((operation === "recover-storage" && spec.code === "FORMAT_READ_ONLY" && spec.reason === "STORAGE_GENERATION_REQUIRED") || (operation === "owner rotate-key" && (spec.code === "OWNER_WRITE_HEAP_TOO_SMALL" || spec.code === "NEXT_KEY_NOT_FOUND" || (spec.code === "KEY_UNAVAILABLE" && spec.reason === "NEXT_KEY_REQUIRED")))))
    return { effect: "none", sentence: "Nothing was changed." };
  if (M3_SURFACES.has(view.surface) && !operation.startsWith("snapshot") && (spec.kind === "errno" || spec.kind === "internal" || view.code === "FILE_UNAVAILABLE" || view.code === "OPERATION_UNAVAILABLE")
    && (WRITE_ERRNO.has(spec.code) || !M3_READ_ONLY.has(operation)))
    return { effect: "possible", sentence: "Some files may have been written; check " + (CHECK_WHERE[operation] ?? "the history with irontrellis status") + "." };
  if (view.surface === "evidence-tool" && view.code === "GATEWAY_UNAVAILABLE") return { effect: "possible", sentence: "The call may have been recorded; repeat the same operationId and arguments to learn its outcome." };
  if (spec.mayHaveCommitted === true || (spec.code !== null && POSSIBLE_CODES.has(spec.code)) || (spec.code === "WITNESS_UNAVAILABLE" && view.surface === "cli") || (spec.code === "OUTCOME_UNKNOWN" && UNKNOWN_POSSIBLE.has(view.surface)) || MULTI_STEP.has(operation) || ((spec.kind === "internal" || view.code === "INTERNAL_ERROR" || view.code === "INTERNAL") && INTERNAL_POSSIBLE.has(operation)))
    return { effect: "possible", sentence: "Some files may have been written; check " + (CHECK_WHERE[operation] ?? "the history with irontrellis status") + "." };
  return { effect: "none", sentence: "Nothing was " + (NONE_VERB[operation] ?? "changed") + "." };
}
// MR-190: the explicit "possible" sentence is read before the "recorded" phrases ("events already recorded stay recorded").
// f22 step 6: "may have been recorded" (the evidence tool's outcome) and "was not confirmed" (a write the hook made was not
// confirmed: refusalShape.statesEffect's own rule) are "possible" sentences.
const EFFECT_PATTERNS = [
  ["possible", /\b(some files may have been written[^.]*\.|check what was done with[^.]*\.|may have (been )?committed[^.]*|may have been recorded[^.]*|was not confirmed[^.]*|inspect the history before[^.]*|the snapshot directory was started and is not complete\.|the snapshot directory may or may not be complete\.|creation of the snapshot directory was not confirmed\.)/i],
  // f22 step 4: "nothing was recorded" / "is not recorded" are "none" sentences, not "recorded" ones (the step-1 pattern read them as recorded).
  // f22 step 6: "recorded" names what was recorded (the change, the event, the revocation, the closure, the anchor, the write):
  // "a receipt is recorded" in a next step and "this override is recorded in the signed history" say nothing about this refusal.
  ["recorded", /\b(?<!nothing )(?<!not )(the change was recorded|already recorded stay recorded|(?:event|events|change|revocation|closure|anchor|write)\b(?:(?!\bnothing\b|\bnot\b)[^.;]){0,80}?\b(?:is|was|stays|stay|are) recorded)\b[^.]*\.?/i],
  ["none", /\b(nothing was [a-z]+\.?|nothing is (written|changed)[^.]*|no [a-z]+ (was|is) (created|written|changed|recorded|sent|dispatched|deleted)\.?)/i],
];
/** The effect sentence the rendered TEXT carries, if any. */
export function renderedEffect(text) {
  for (const [effect, re] of EFFECT_PATTERNS) { const m = re.exec(text); if (m) return { effect, sentence: m[0].trim() }; }
  return { effect: null, sentence: null };
}
/** Whether the text carries a sentence of this effect (f22 step 6: any of its sentences, not only the first one found). */
export const carriesEffect = (text, effect) => EFFECT_PATTERNS.find(([e]) => e === effect)[1].test(text);

/** MR-185: the public object without its named path fields (the text (e) and (d) judge), or the raw text when none parsed. */
const REFUSAL_FIELDS = ["path", "target", "storageDirectory", "leaseDirectory"];
const withoutFields = (obj, raw) => obj === null || obj === undefined || !REFUSAL_FIELDS.some((k) => Object.hasOwn(obj, k)) ? raw
  : raw.split("\n").filter((l) => !l.trim().startsWith("{")).join("\n") + JSON.stringify(Object.fromEntries(Object.entries(obj).filter(([k]) => !REFUSAL_FIELDS.includes(k))));
const sink = () => {
  const chunks = [];
  const stream = new Writable({ write(chunk, _enc, cb) { chunks.push(Buffer.from(chunk)); cb(); } });
  return { stream, text: () => Buffer.concat(chunks).toString("utf8") };
};
const lastJson = (text) => {
  const lines = text.split("\n").filter((l) => l.trim().startsWith("{"));
  try { return lines.length === 0 ? null : JSON.parse(lines.at(-1)); } catch { return null; }
};
// f22 step 6: an ALL_CAPS constant (MAX_DIR_NAMES), a choice between string literals (a flag word) and a .name (a witness's or
// an anchor kind's name) are values, not paths, whatever words they contain.
const valueExpr = (expr) => /^[A-Z][A-Z0-9_]*$/.test(expr.trim()) || /^[\w.]+ === "[^"]*" \? "[^"]*" : "[^"]*"$/.test(expr.trim()) || /(^|\()[\w.]+\.name\)?$/.test(expr.trim()) || /^JSON\.stringify\([\w.]+\.name\)$/.test(expr.trim());
const substitute = (text) => text.replace(/\{\{([^}]*)\}\}/g, (_, expr) => !valueExpr(expr) && /path|file|dir|target|history|storage|location|root|config/i.test(expr) ? CANARY_PATH + "file" : CANARY_VALUE);
const canaryFor = (key) => /position|index|count|bytes|limit|length|size|height|seq|number|head|pin/i.test(key) ? 7 : /path|file|dir/i.test(key) ? CANARY_PATH + "file" : CANARY_VALUE;

/** The message a spec's error carries: the site's authored text (canaries for interpolations) or the internal canary. */
function textFor(spec) {
  if (spec.codeSource === "message" && spec.text !== null) return spec.text;
  const authored = AUTHORED_CLASSES.has(spec.cls) || !INTERNAL_MESSAGE_PACKAGES.has(spec.pkg);
  if (authored && spec.text !== null) return substitute(spec.text);
  if (authored && spec.detailKind === "none") return undefined;
  if (authored) return CANARY_COMPUTED;
  return CANARY_MESSAGE + " at " + CANARY_PATH + "file";
}

const ctorCache = new Map();
async function ctorFor(spec) {
  if (["Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError", "AggregateError"].includes(spec.cls)) return globalThis[spec.cls];
  const key = spec.classDeclaredIn + "#" + spec.cls;
  if (ctorCache.has(key)) return ctorCache.get(key);
  let ctor;
  // MR-182 (2): a class declared in a src .mjs file is loaded from its dist copy (copy-esm.mjs) too.
  const m = /^packages\/([^/]+)\/(src|dist)\/(.+?)(\.d)?\.(ts|mts|mjs)$/.exec(spec.classDeclaredIn ?? "");
  if (m) {
    const url = distUrl(m[1], m[3] + (m[5] === "mts" || m[5] === "mjs" ? ".mjs" : ".js"));
    try { const mod = await import(url); if (typeof mod[spec.cls] === "function") ctor = mod[spec.cls]; } catch { /* approximate below */ }
  }
  ctorCache.set(key, ctor);
  return ctor;
}

/** Build the error as its site throws it. Returns {error, built: "class"|"approximate"}. */
async function buildError(spec, variant) {
  const text = textFor(spec);
  if (spec.kind === "errno") return { built: "errno", error: Object.assign(new Error(spec.code + ": canary, open '" + CANARY_PATH + "history.jsonl'"), { code: spec.code, errno: -1, syscall: "open", path: CANARY_PATH + "history.jsonl" }) };
  if (spec.kind === "internal") return { built: "internal", error: new globalThis[spec.cls](CANARY_MESSAGE + " at " + CANARY_PATH + "file") };
  // Batch 15 (gate-04 run 05): a site that throws Object.assign(new X(code, true, ...), {...}) states mayHaveCommitted as a
  // constructor argument the scan reads; the approximation keeps it, as the approximate branch below does (error.mayHaveCommitted).
  if (spec.kind === "object-assign-error") return { built: "class", error: Object.assign(new Error(text ?? CANARY_MESSAGE), spec.code === null ? {} : { code: spec.code }, spec.mayHaveCommitted === true ? { mayHaveCommitted: true } : {}) };
  const Ctor = await ctorFor(spec);
  const detailObject = () => {
    if (variant === "degraded") return spec.reason === null ? undefined : { reason: spec.reason };
    const base = !Array.isArray(spec.detailKeys) ? {} : Object.fromEntries(spec.detailKeys.filter((k) => k !== "reason").map((k) => [k, canaryFor(k)]));
    if (spec.reason !== null) base.reason = spec.reason;
    return Object.keys(base).length === 0 ? undefined : base;
  };
  if (Ctor !== undefined) {
    const params = spec.ctorParams ?? [];
    const args = params.map((name) => {
      const type = spec.ctorParamTypes?.[name] ?? "";
      if (name === "code") return spec.code;
      if (/mayHaveCommitted/i.test(name)) return spec.mayHaveCommitted === true;
      if (name === "reason") return spec.reason ?? (/^(CanonicalError|ProfileCodecError)$/.test(spec.cls) ? text : undefined);
      if (name === "message" || name === "msg" || name === "text" || (name === "detail" && /string/.test(type))) return text;
      if (name === "detail" || name === "context") return detailObject();
      if (name === "packedFile") return spec.packedFile === true ? "seg-00000001.removal-1.json" : undefined;
      if (name === "errors") return [new Error(CANARY_MESSAGE + " at " + CANARY_PATH + "file")];
      return undefined;
    });
    if (params.length === 0 && text !== undefined) args.push(text);
    try { return { built: "class", error: new Ctor(...args) }; } catch (e) { /* fall through */ }
  }
  const error = new Error(text ?? spec.code ?? spec.cls);
  error.name = spec.cls ?? "Error";
  if (spec.code !== null) error.code = spec.code;
  if (spec.reason !== null) error.reason = spec.reason;
  if (spec.mayHaveCommitted === true) error.mayHaveCommitted = true;
  const d = detailObject(); if (d !== undefined) error.detail = d;
  return { built: "approximate", error };
}

/** The wrapper a loader finding passes through before the command's output step. */
async function wrapLoader(error, operation) {
  const data = await import(distUrl("mcp-gateway", "data.js"));
  if (operation !== "verify") return { built: "wrapped:packedUnavailable", error: data.packedUnavailable(error) };
  const sub = error.reason ?? data.codeOf(error) ?? "PACK_INVALID";
  const wrapped = new data.GatewayError("SNAPSHOT_INVALID", false, "records/packed does not load against this snapshot's history (" + sub + ")", sub);
  // f22 §6 (MR-170, MR-173): snapshot2's wrapper keeps the cause as its inner pair (withInner); at a tree before step 3 it
  // marked PACK_TAMPERED with packedCode instead.
  if (typeof data.withInner === "function") data.withInner(wrapped, error, "wrapping");
  else if (error.code === "PACK_TAMPERED" && error.reason !== undefined) Object.defineProperty(wrapped, "packedCode", { value: "PACK_TAMPERED" });
  return { built: "wrapped:snapshot2-copy", error: wrapped };
}

/** a-e for one rendered row (LAYER-DESIGN-02 "Rule"), from the surface's public view. */
export function judge(spec, operation, surface, view) {
  const text = view.text ?? "";
  const notes = [];
  // (a) a closed reason
  let a;
  const code = view.code;
  if (code === null || code === undefined) { a = false; notes.push("a: no code in the public output"); }
  else if (!CODE_TOKEN.test(code)) { a = false; notes.push("a: not a code token"); }
  else if (ERRNO_LIKE.has(code)) { a = false; notes.push("a: errno as the reason"); }
  else if (GENERIC.has(code) && spec.code !== null && !GENERIC.has(spec.code) && spec.kind !== "internal" &&
    !((surface === "mcp" || surface === "evidence-tool") && code === "GATEWAY_UNAVAILABLE") && view.errorReason !== spec.code) { a = false; notes.push("a: generic " + code + " for " + spec.code); }
  else a = true;
  // (b) errorReason where a lower-level cause exists
  // f22 step 6: a lower-level cause is a closed subreason: a code token other than the code itself. A reason that is free text
  // (CanonicalError's sentence) or the code repeated (the heap refusal) is not one.
  const cause = spec.kind === "errno" ? spec.code : typeof spec.reason === "string" && CODE_TOKEN.test(spec.reason) && spec.reason !== spec.code ? spec.reason : null;
  let b;
  if (cause === null || cause === undefined) b = "n/a";
  else if ((surface === "mcp" || surface === "evidence-tool") && code === "GATEWAY_UNAVAILABLE") b = "n/a";
  else if (view.errorReason === cause) b = true;
  else { b = false; notes.push("b: cause " + cause + " not shown as errorReason"); }
  // (c) an actionable next step
  const c = typeof view.nextStep === "string" && view.nextStep.trim() !== "";
  if (!c) notes.push("c: no next step");
  // (d) the effect sentence, in the rendered text (MR-175)
  // f22 steps 4-5: an error the surface itself reports as unexpected (INTERNAL_ERROR, INTERNAL) is judged as one.
  const expected = expectedEffect(spec, operation, { ...view, surface });
  const rendered = renderedEffect(text);
  // f22 step 6: a recorded row also passes when its text carries the recorded sentence beside a phase's "possible" one (a
  // snapshot started after the target: "The snapshot directory was started and is not complete. The change was recorded.").
  const d = rendered.effect === expected.effect || (expected.effect === "recorded" && carriesEffect(text, "recorded"));
  if (!d) notes.push(rendered.effect === null ? "d: no effect sentence" : rendered.effect === "none" && expected.effect !== "none" ? "d: FALSE 'nothing' sentence (expected " + expected.effect + ")" : "d: effect " + rendered.effect + ", expected " + expected.effect);
  // (e) never an internal message, a path, stack/system text, or the bare code as the only explanation
  const e = [];
  if (text.includes(CANARY_MESSAGE)) e.push("internal-message");
  if (text.includes(CANARY_PATH) || text.includes("/cases/x")) e.push("path");
  if (/\n\s+at\s/.test(text) || /\bat [^ ]+ \([^)]*:\d+:\d+\)/.test(text)) e.push("stack");
  if (/no such file or directory|permission denied, open|\bE[A-Z]{3,}: /.test(text)) e.push("system-text");
  const explanation = (view.explanation ?? "").trim();
  if (/^[A-Z][A-Z0-9_]{2,}: /.test(explanation)) e.push("code-prefix");
  if ((explanation === "" || explanation === code || (cause && explanation === cause)) && !c) e.push("code-only");
  if (e.length > 0) notes.push("e: " + e.join(","));
  // A computed site detail reached the output: not judged (its real text is unknown); listed for review.
  const eReview = text.includes(CANARY_COMPUTED);
  if (eReview) notes.push("e(review): a computed site detail is printed");
  return { a, b, c, d, e: e.length === 0, eReasons: e, eReview, expectedEffect: expected.effect, expectedSentence: expected.sentence, renderedEffect: rendered.effect, renderedSentence: rendered.sentence, notes };
}

async function loadSurfaces() {
  const [ops, start, gateway, snap, cliErr, cliOut, cliMain, cliOpts, hooks, witness, evidence] = await Promise.all([
    import(distUrl("mcp-gateway", "ops-refusal-output.js")), import(distUrl("mcp-gateway", "start-refusal-output.js")), import(distUrl("mcp-gateway", "gateway.js")),
    import(distUrl("mcp-gateway", "snapshot-public-error.js")), import(distUrl("cli", "error-output.js")), import(distUrl("cli", "output.js")), import(distUrl("cli", "cli.js")),
    import(distUrl("cli", "global-options.js")), import(distUrl("hooks", "cli.js")), import(distUrl("witness", "cli.js")), import(distUrl("mcp-evidence", "server.js")),
  ]);
  for (const [name, fn] of Object.entries({ writeOpsRefusal: ops.writeOpsRefusal, writeGatewayStartRefusal: start.writeGatewayStartRefusal, publicError: gateway.publicError,
    snapshotFailureDiagnostic: snap.snapshotFailureDiagnostic, writeCliError: cliErr.writeCliError, hookFailureLine: hooks.hookFailureLine, writeWitnessError: witness.writeWitnessError,
    evidenceToolRefusal: evidence.evidenceToolRefusal, writeEvidenceStartRefusal: evidence.writeEvidenceStartRefusal })) assert.equal(typeof fn, "function", name + " is exported");
  const ALL = [...cliMain.COMMANDS, cliMain.demo];
  const plain = cliOut.style({ isTTY: false, env: {} }, false);
  return {
    async ops(error, operation) {
      const out = sink(), err = sink();
      let exit;
      const command = operation === "snapshot-after-target" ? "snapshot" : operation;
      const snapshotDiagnostic = operation === "snapshot" ? snap.snapshotFailureDiagnostic(error, "BEFORE_TARGET") : operation === "snapshot-after-target" ? snap.snapshotFailureDiagnostic(error, "INCOMPLETE") : undefined;
      await ops.writeOpsRefusal(error, { command, usage: "", snapshotDiagnostic, snapshotCompleted: false, stdout: out.stream, stderr: err.stream, setExitCode: (c) => { exit = c; } });
      const raw = command.startsWith("relay-") ? out.text() : err.text();
      const obj = lastJson(raw);
      // MR-185: a path is a named field (path, target, storageDirectory, leaseDirectory) rendered as its own value; (e) judges the
      // refusal without those fields, so the authored detail is judged alone.
      return { exit, raw, obj, view: { code: obj?.reason ?? null, errorReason: obj?.errorReason, nextStep: obj?.nextStep, explanation: obj?.detail ?? obj?.message, text: withoutFields(obj, raw) } };
    },
    async start(error) {
      const err = sink();
      start.writeGatewayStartRefusal(error, { usage: "", stderr: err.stream });
      const raw = err.text(), obj = lastJson(raw);
      return { exit: 2, raw, obj, view: { code: obj?.code ?? null, errorReason: obj?.configurationReason ?? obj?.errorReason, nextStep: obj?.nextStep, explanation: obj?.detail ?? obj?.message, text: withoutFields(obj, raw) } };
    },
    // MR-173 (f22 G7): the client's errorReason (opt-in codes, §6) is read before storageReason, which keeps its remedy key.
    async mcp(error) {
      // H2 (FABLE-REVIEW-01): the before-dispatch form; the dispatched and unknown forms are pinned by packages/mcp-gateway/test/f22-dispatch-outcome.test.mjs.
      const obj = gateway.publicError(error, "NOT_DISPATCHED"), raw = JSON.stringify(obj);
      return { exit: null, raw, obj, view: { code: obj?.reason ?? null, errorReason: obj?.errorReason ?? obj?.storageReason, nextStep: obj?.nextStep ?? obj?.remedy ?? obj?.notice, explanation: obj?.detail, text: raw } };
    },
    async cli(error, operation, json) {
      let stdout = "", stderr = "";
      const argv = [...operation.split(" "), "--history", "h.jsonl", ...(json ? ["--json"] : [])];
      const exit = cliErr.writeCliError(error, { argv, style: plain, json, io: { stdout: (t) => { stdout += t; }, stderr: (t) => { stderr += t; } }, commandName: (a) => cliOpts.locateCommand(a, ALL).command?.name });
      if (json) {
        const obj = lastJson(stdout.replace(/\n(?=\s)/g, " ")) ?? (() => { try { return JSON.parse(stdout); } catch { return null; } })();
        // f22 step 4 (MR-185's rule, applied to the command's JSON): error.context is the machine-readable detail (kept, §4), so
        // (e) and (d) judge the error object without it; the path a context names is a named field, not the explanation.
        const judged = obj?.error === undefined ? stdout : JSON.stringify({ ...obj.error, context: undefined, fields: undefined });
        return { exit, raw: stdout, obj, view: { code: obj?.error?.code ?? null, errorReason: obj?.error?.errorReason ?? obj?.error?.context?.reason, nextStep: obj?.error?.nextStep, explanation: obj?.error?.message, text: judged } };
      }
      // f22 step 4: the text line is "error: CODE [SUBREASON] — sentence" (§4).
      const m = /^error: (\S+)(?: \[[A-Z][A-Z0-9_]*\])? — (.*)$/m.exec(stderr);
      const sub = /^error: \S+ \[([A-Z][A-Z0-9_]+)\]/m.exec(stderr);
      const next = /^\s*Next: (.+)$/m.exec(stderr)?.[1] ?? (/run irontrellis --help/.test(stderr) ? "run irontrellis --help for the command list" : undefined);
      // MR-185/MR-190: a field line ("  name: \"…\"") is a named path, not the explanation: (e) judges the text without it.
      return { exit, raw: stderr, obj: null, view: { code: m?.[1] ?? null, errorReason: sub?.[1], nextStep: next, explanation: m?.[2], text: stderr.split("\n").filter((l) => !/^ {2}[a-zA-Z]+: ".*"$/.test(l)).join("\n") } };
    },
    async hook(error) {
      const line = hooks.hookFailureLine(error);
      // f22 step 5: "irontrellis-hook: <message> [<CODE> <SUBREASON>] <effect> Next: <step>" (failure-text.ts).
      const m = /\[([A-Z][A-Z0-9_]*)(?: ([A-Z][A-Z0-9_]*))?\]/.exec(line);
      // MR-185/MR-190: the "(name: \"…\")" fields are named paths: (e) judges the line without them.
      return { exit: 1, raw: line, obj: null, view: { code: m?.[1] ?? null, errorReason: m?.[2], nextStep: /Next: (.+)$/.exec(line)?.[1], explanation: line.replace(/^irontrellis-hook: /, "").replace(/ \[[A-Z][A-Z0-9_ ]*\][\s\S]*$/, ""), text: line.replace(/ \((?:[a-zA-Z]+: "[^"]*"(?:, )?)+\)/, "") } };
    },
    async witness(error, _op, json) {
      let out = "", errText = "";
      const exit = witness.writeWitnessError(error, json, { out: (t) => { out += t; }, err: (t) => { errText += t; } });
      if (json) { let obj = null; try { obj = JSON.parse(out); } catch { /* none */ }
        return { exit, raw: out, obj, view: { code: obj?.error?.code ?? null, errorReason: obj?.error?.errorReason, nextStep: obj?.error?.nextStep, explanation: obj?.error?.message, text: out } }; }
      const next = /Run irontrellis-witness --help/.test(errText) ? "Run irontrellis-witness --help for usage." : /^Next: (.+)$/m.exec(errText)?.[1];
      // f22 step 5: "irontrellis-witness: <message> [<CODE> <ERRNO>] <effect>" then "Next: <step>".
      const m = /\[([A-Z][A-Z0-9_]*)(?: ([A-Z][A-Z0-9_]*))?\]/.exec(errText.split("\n")[0]);
      return { exit, raw: errText, obj: null, view: { code: m?.[1] ?? null, errorReason: m?.[2], nextStep: next, explanation: errText.replace(/^irontrellis-witness: /, "").split("\n")[0].replace(/ \[[A-Z][A-Z0-9_ ]*\].*$/, ""), text: errText } };
    },
    // f22 step 5 (MR-182 (1), Fable Q3): the Python verifier's catch (python/src/irontrellis/__main__.py error_report), run
    // by python3 on a spec; null when python3 is not on this machine (the surface is then reported as not run).
    python(spec) {
      const driver = [
        "import errno, json, sys", "sys.path.insert(0, sys.argv[1])", "from irontrellis.__main__ import error_report",
        "from irontrellis.store import StoreError, HistoryRejected", "from irontrellis.events import Format2Unsupported",
        "s = json.loads(sys.argv[2]); k = s['kind']; c = s.get('code')",
        "if k == 'errno': e = OSError(getattr(errno, c), 'canary system text', s['path'])",
        "elif k == 'internal': e = (TypeError if s['cls'] == 'TypeError' else RuntimeError)(s['message'])",
        "elif c == 'UNIMPLEMENTED': e = Format2Unsupported('canary-feature', 3)",
        "elif c == 'HISTORY_REJECTED': e = HistoryRejected('EVENT_DATA_INVALID', 0, 'canary reason')",
        "elif c is None: e = StoreError('record hash chain mismatch')",
        "else: e = StoreError('line 1: ' + c, c)",
        "print(json.dumps(error_report(e)))",
      ].join("\n");
      const r = spawnSync("python3", ["-I", "-B", "-c", driver, join(ROOT, "python", "src"), JSON.stringify({ ...spec, path: CANARY_PATH + "history.jsonl", message: CANARY_MESSAGE + " at " + CANARY_PATH + "file" })], { encoding: "utf8" });
      if (r.error !== undefined || r.status !== 0) return { exit: null, raw: r.stderr ?? "", obj: null, view: { code: null, text: "" }, threw: "python3: " + (r.error?.message ?? r.stderr).slice(0, 200) };
      const obj = JSON.parse(r.stdout);
      // The file a system error names is a named field ("file", MR-185): (e) judges the report without it.
      return { exit: 1, raw: r.stdout, obj, view: { code: obj.code ?? null, errorReason: obj.errorReason, nextStep: obj.nextStep, explanation: obj.error, text: JSON.stringify({ ...obj, file: undefined }) } };
    },
    async evidenceStart(error) {
      let raw = "";
      evidence.writeEvidenceStartRefusal(error, (t) => { raw += t; });
      const obj = lastJson(raw);
      return { exit: 2, raw, obj, view: { code: obj?.code ?? null, errorReason: obj?.errorReason, nextStep: obj?.nextStep, explanation: obj?.detail, text: raw } };
    },
    async evidenceTool(error) {
      const obj = evidence.evidenceToolRefusal(error, "op-1"), raw = JSON.stringify(obj);
      return { exit: null, raw, obj, view: { code: obj?.reason ?? null, errorReason: obj?.errorReason, nextStep: obj?.nextStep, explanation: obj?.detail, text: raw } };
    },
  };
}

/** Distinct error specs from the scan sites, by package. */
export function specsFromSites(sites) {
  const specs = new Map();
  let skippedComputed = 0;
  for (const s of sites) {
    // M5: a message-read site (an own-data read of an error's message) is no refusal of its own; the registry lists it.
    if (s.kind === "factory-body" || s.kind === "refused-literal" || s.kind === "message-read") continue;
    let codes;
    if (s.code !== null) codes = [s.code];
    else if (s.computed && s.codeValues !== null && s.codeValues.length <= 16) codes = s.codeValues;
    else if (s.computed) { skippedComputed++; continue; }
    else codes = [null];
    const reasons = s.reason !== null ? [s.reason] : s.reasonValues !== null && s.reasonValues.length <= 16 ? s.reasonValues : [null];
    for (const code of codes) for (const reason of reasons) {
      const key = [s.package, s.class, code, reason, s.mayHaveCommitted === true, s.detailKind, s.packedFile === true].join("|");
      const have = specs.get(key);
      if (have !== undefined) { have.sites++; continue; }
      specs.set(key, { pkg: s.package, kind: s.kind === "object-assign-error" ? "object-assign-error" : "site", cls: s.class, classDeclaredIn: s.classDeclaredIn, code, reason,
        mayHaveCommitted: s.mayHaveCommitted, detailKind: s.detailKind, text: s.text, codeSource: s.codeSource ?? null, ctorParams: s.ctorParams ?? [], ctorParamTypes: s.ctorParamTypes ?? {},
        detailKeys: s.detailKeys ?? null, packedFile: s.packedFile === true, firstSite: s.file + ":" + s.line, sites: 1, source: "scan", computed: s.computed });
    }
  }
  return { specs: [...specs.values()], skippedComputed };
}

const SURFACES = [
  { surface: "ops", packages: ["mcp-gateway", "core"], tables: ["core", "gateway"], errno: true, operations: OPS_OPERATIONS, modes: [null] },
  { surface: "gateway-start", packages: ["mcp-gateway", "core"], tables: ["core", "gateway"], errno: true, operations: ["start"], modes: [null] },
  { surface: "mcp", packages: ["mcp-gateway", "core"], tables: ["core", "gateway"], errno: true, operations: ["tools/call"], modes: [null] },
  { surface: "cli", packages: ["cli", "core"], tables: ["core", "cli"], errno: true, operations: CLI_OPERATIONS, modes: ["text", "json"] },
  { surface: "hook", packages: ["hooks", "core"], tables: [], errno: true, operations: ["hook"], modes: [null] },
  { surface: "witness", packages: ["witness", "core"], tables: [], errno: true, operations: ["witness"], modes: ["text", "json"] },
  { surface: "evidence-start", packages: ["mcp-evidence"], tables: [], errno: true, operations: ["evidence-start"], modes: [null] },
  { surface: "evidence-tool", packages: ["mcp-evidence", "core"], tables: ["core"], errno: false, operations: ["evidence-tool"], modes: [null] },
  // f22 step 5 (MR-182 (1)): the Python verifier, by its own table (python/src/irontrellis/refusals.py ROWS).
  { surface: "python", packages: [], tables: ["python"], errno: true, operations: ["python"], modes: [null] },
];

async function tableSpecs() {
  const pythonCodes = (() => {
    const r = spawnSync("python3", ["-I", "-B", "-c", "import json, sys; sys.path.insert(0, sys.argv[1]); from irontrellis.refusals import ROWS; print(json.dumps(sorted(ROWS)))", join(ROOT, "python", "src")], { encoding: "utf8" });
    if (r.status === 0) return JSON.parse(r.stdout).filter((c) => c !== "FILE_UNAVAILABLE" && c !== "INTERNAL_ERROR");
    // MR-212 (L12): without python3 the table's codes are read from its source, so each row it would render is still
    // attempted, and then listed by name as a skip (below), never dropped silently.
    const body = /^ROWS[^=]*= \{\n([\s\S]*?)^\}/m.exec(readFileSync(join(ROOT, "python", "src", "irontrellis", "refusals.py"), "utf8"))?.[1] ?? "";
    return [...body.matchAll(/^ {4}"([A-Z_]+)": \{/gm)].map((m) => m[1]).filter((c) => c !== "FILE_UNAVAILABLE" && c !== "INTERNAL_ERROR");
  })();
  const [messages, gateway, relay] = await Promise.all([import(distUrl("cli", "messages.js")), import(distUrl("mcp-gateway", "gateway.js")), import(distUrl("core", "outbox-relay.js")).catch(() => ({}))]);
  const gatewaySrc = readFileSync(join(ROOT, "packages/mcp-gateway/src/gateway-public-error.ts"), "utf8");
  const safe = /const SAFE_CODES[^=]*= new Set\(\[([\s\S]*?)\]\)/.exec(gatewaySrc)?.[1].match(/"([A-Z_]+)"/g)?.map((x) => x.slice(1, -1)) ?? [];
  const relayCodes = relay.RELAY_CODES === undefined ? [] : [...new Set(Object.values(relay.RELAY_CODES).flatMap((t) => Object.keys(t)))];
  const core = [...new Set([...Object.keys(messages.CORE_MESSAGES ?? {}), ...Object.keys(gateway.CORE_REFUSALS ?? {})])];
  const mk = (pkg, cls, classDeclaredIn, ctorParams, ctorParamTypes) => (code) => ({ pkg, kind: "site", cls, classDeclaredIn, code, reason: null, mayHaveCommitted: false, detailKind: "none", text: null, codeSource: "argument",
    ctorParams, ctorParamTypes, detailKeys: null, firstSite: "(table)", sites: 0, source: "table", computed: false });
  return {
    core: core.map(mk("core", "IronTrellisError", "packages/core/src/input.ts", ["code", "mayHaveCommitted", "message", "detail"], { code: "IronTrellisErrorCode", mayHaveCommitted: "boolean", message: "string", detail: "unknown" })),
    // f22 step 4: every row of CLI_MESSAGE_ROWS (the 27 codes CLI_MESSAGES had, plus the 45 and the output step's own).
    cli: Object.keys(messages.CLI_MESSAGE_ROWS ?? messages.CLI_MESSAGES ?? {}).map(mk("cli", "CliError", "packages/cli/src/history.ts", ["code", "message", "context"], { code: "string", message: "string", context: "unknown" })),
    gateway: [...new Set([...safe, ...relayCodes])].map(mk("mcp-gateway", "GatewayError", "packages/mcp-gateway/src/data.ts", ["code", "mayHaveCommitted", "detail", "reason", "packedFile"], { code: "string", mayHaveCommitted: "boolean", detail: "string", reason: "string", packedFile: "string" })),
    // A StoreError without a code (a record defect) is INVALID_HISTORY in the report: the null-code row.
    python: [...pythonCodes, null].map(mk("python", "StoreError", "python/src/irontrellis/store.py", [], {})),
    counts: { pythonTable: pythonCodes.length, coreTable: core.length, cliTable: Object.keys(messages.CLI_MESSAGE_ROWS ?? messages.CLI_MESSAGES ?? {}).length, safeCodes: safe.length, relayCodes: relayCodes.length },
  };
}

test("f22 render harness (enforcing): every surface x code x reason x operation rendered through the real output step passes a-e or is an accepted row", { timeout: 1_800_000 }, async (t) => {
  const scan = process.env.REFUSAL_PATHS !== undefined && existsSync(process.env.REFUSAL_PATHS) ? JSON.parse(readFileSync(process.env.REFUSAL_PATHS, "utf8")) : scanRefusals({ root: ROOT });
  const { specs, skippedComputed } = specsFromSites(scan.sites);
  const tables = await tableSpecs();
  const surfaces = await loadSurfaces();
  const internal = ["Error", "TypeError"].map((cls) => ({ pkg: "(any)", kind: "internal", cls, classDeclaredIn: null, code: null, reason: null, mayHaveCommitted: null, detailKind: "computed", text: null, firstSite: "(internal)", sites: 0, source: "internal", computed: false }));
  const errno = ERRNO.map((code) => ({ pkg: "(fs)", kind: "errno", cls: "Error", classDeclaredIn: null, code, reason: null, mayHaveCommitted: null, detailKind: "computed", text: null, firstSite: "(errno)", sites: 0, source: "errno", computed: false }));
  const rows = [];
  const started = Date.now();
  for (const def of SURFACES) {
    const own = specs.filter((s) => def.packages.includes(s.pkg));
    const seen = new Set(own.map((s) => s.code));
    const fromTables = def.tables.flatMap((k) => tables[k]).filter((s) => !seen.has(s.code) && (seen.add(s.code), true));
    const list = [...own, ...fromTables, ...internal, ...(def.errno ? errno : [])];
    for (const spec of list) {
      const variants = Array.isArray(spec.detailKeys) && spec.detailKeys.some((k) => k !== "reason") ? ["as-thrown", "degraded"] : ["as-thrown"];
      // A packed-loader finding also as the command meets it: inspect and the in-session call through packedUnavailable
      // (record-lookup.ts:83, :413), verify through snapshot2's wrapper (snapshot2.ts:789-795, copied here: not exported).
      const loader = spec.cls === "GatewayError" && /packed-namespace.ts|pack-format.ts|inspect-index-stream.ts/.test(spec.firstSite ?? "");
      if (loader && (def.surface === "ops" || def.surface === "mcp")) variants.push("wrapped");
      for (const variant of variants) {
        for (const operation of def.operations) for (const mode of def.modes) {
          if (variant === "wrapped" && !["inspect", "verify", "tools/call"].includes(operation)) continue;
          let { error, built } = await buildError(spec, variant === "wrapped" ? "as-thrown" : variant);
          if (variant === "wrapped") ({ error, built } = await wrapLoader(error, operation));
          let r;
          try {
            r = def.surface === "ops" ? await surfaces.ops(error, operation) : def.surface === "gateway-start" ? await surfaces.start(error) : def.surface === "mcp" ? await surfaces.mcp(error)
              : def.surface === "cli" ? await surfaces.cli(error, operation, mode === "json") : def.surface === "hook" ? await surfaces.hook(error) : def.surface === "witness" ? await surfaces.witness(error, operation, mode === "json")
              : def.surface === "evidence-start" ? await surfaces.evidenceStart(error) : def.surface === "python" ? surfaces.python(spec) : await surfaces.evidenceTool(error);
          } catch (thrown) {
            r = { exit: null, raw: "", obj: null, view: { code: null, text: "" }, threw: String(thrown?.message ?? thrown).slice(0, 200) };
          }
          const j = judge(spec, operation, def.surface, r.view);
          rows.push({ surface: def.surface + (mode === null ? "" : ":" + mode), operation, package: spec.pkg, class: spec.cls, code: spec.code, reason: spec.reason, mayHaveCommitted: spec.mayHaveCommitted,
            source: spec.source, variant, built, firstSite: spec.firstSite, sites: spec.sites, exit: r.exit ?? null, threw: r.threw ?? null,
            publicCode: r.view.code ?? null, errorReason: r.view.errorReason ?? null, nextStep: r.view.nextStep ?? null, rendered: (r.raw ?? "").slice(0, 700),
            a: j.a, b: j.b, c: j.c, d: j.d, e: j.e, eReasons: j.eReasons, eReview: j.eReview, expectedEffect: j.expectedEffect, expectedSentence: j.expectedSentence, renderedEffect: j.renderedEffect, renderedSentence: j.renderedSentence, notes: j.notes });
        }
      }
    }
  }
  // Value-returned refusals (status: "REFUSED" literals): judged from the literal's keys; no output function runs them.
  for (const s of scan.sites.filter((x) => x.kind === "refused-literal")) {
    const keys = s.keys ?? [];
    // f22 step 6: a literal that spreads another object (...snapshotView, ...completed) is an output step's own refusal, built
    // from completeRefusal or the snapshot phase view: those are rendered and judged on their surface above, so c and d are n/a
    // here. Any other literal states its effect by a key (outcome, or the relay's written) and its step by nextStep or remedy.
    const built = s.spread === true;
    rows.push({ surface: "value-returned", operation: null, package: s.package, class: null, code: s.code, reason: null, mayHaveCommitted: null, source: "scan", variant: "literal", built: "literal",
      firstSite: s.file + ":" + s.line, sites: 1, exit: null, threw: null, publicCode: s.code, errorReason: keys.includes("errorReason") ? "(key)" : null, nextStep: keys.includes("nextStep") || keys.includes("remedy") ? "(key)" : null,
      rendered: "{" + keys.join(",") + (built ? ",..." : "") + "}", a: s.code !== null && CODE_TOKEN.test(s.code) || s.computed, b: "n/a", c: built ? "n/a" : keys.includes("nextStep") || keys.includes("remedy"),
      d: built ? "n/a" : keys.includes("outcome") || keys.includes("written"), e: built || keys.some((k) => k === "detail" || k === "message" || k === "nextStep"), eReasons: built || keys.some((k) => k === "detail" || k === "message" || k === "nextStep") ? [] : ["code-only"],
      expectedEffect: "none", expectedSentence: null, renderedEffect: null, renderedSentence: null, notes: ["literal keys: " + keys.join(",")] });
  }
  const summary = summarize(rows);
  const out = process.env.REFUSAL_RENDER_OUT ?? join(f25Home, "refusal-render-before.json");
  writeFileSync(out, JSON.stringify({ generatedBy: "scripts/refusal-render.test.mjs", mode: "report", ms: Date.now() - started, scanCounts: scan.counts, tableCounts: tables.counts, specs: specs.length, skippedComputed, summary, rows }) + "\n");
  t.diagnostic("rows " + rows.length + " -> " + out);
  t.diagnostic("summary " + JSON.stringify(summary.total));
  assert.ok(rows.length > 0);
  // The Python surface needs python3 with the package's sources; without it its rows are left out, and said so.
  const pythonMissing = rows.some((x) => x.surface === "python" && typeof x.threw === "string" && x.threw.startsWith("python3"));
  if (pythonMissing) {
    // MR-212 (L12): each Python row left out is listed by name as a skipped subtest, with the reason.
    const dropped = rows.filter((x) => x.surface === "python");
    t.diagnostic("python3 is not available: the " + dropped.length + " Python rows are not judged on this machine; each is listed as a skip");
    for (const row of dropped) {
      await t.test("Python row " + (row.class ?? "?") + " " + (row.code ?? "(no code)") + (row.reason === null ? "" : "/" + row.reason) + " (" + row.source + ", " + row.variant + ")",
        { skip: "python3 is not available on this machine: this Python row is not rendered or judged here" }, () => {});
    }
    for (let i = rows.length - 1; i >= 0; i--) if (rows[i].surface === "python") rows.splice(i, 1);
  }
  assert.equal(rows.filter((r) => r.threw !== null).length, 0, "no surface may throw");
  // The parity test below reads these rows, whatever this test's verdict.
  renderedRows = rows;
  // f22 step 6: ENFORCING. Every row passes a-e or is accepted by exactly one ACCEPTED_ROWS entry, whose count is asserted.
  const { counts, unaccepted } = acceptRows(rows);
  t.diagnostic("accepted " + JSON.stringify(counts));
  assert.deepEqual(unaccepted.map(describeRow).slice(0, 60), [], unaccepted.length + " failing row(s) no entry accepts");
  assert.deepEqual(counts, Object.fromEntries(ACCEPTED_ROWS.map((e) => [e.id, pythonMissing && e.id === "python-unimplemented-text" ? 0 : e.count])), "accepted-row counts");
  for (const e of ACCEPTED_ROWS) assert.ok(e.reason.length > 40, e.id + " has a reason");
});

let renderedRows = null;
/**
 * f22 step 6 (LAYER-DESIGN-02 §3, R1): an error with mayHaveCommitted = true never says that nothing happened, on any surface,
 * whatever its code's own row says. Each case is a code whose row effect is "none", thrown with mayHaveCommitted = true.
 */
test("f22 effect rule (enforcing): an error with mayHaveCommitted never renders a nothing-happened sentence, on any surface", async (t) => {
  const surfaces = await loadSurfaces();
  const [input, data] = await Promise.all([import(distUrl("core", "input.js")), import(distUrl("mcp-gateway", "data.js"))]);
  const errors = [
    ["IronTrellisError INVALID_INPUT", () => new input.IronTrellisError("INVALID_INPUT", true, CANARY_MESSAGE)],
    ["IronTrellisError HISTORY_CONFLICT", () => new input.IronTrellisError("HISTORY_CONFLICT", true, CANARY_MESSAGE)],
    ["GatewayError STORAGE_UNAVAILABLE", () => new data.GatewayError("STORAGE_UNAVAILABLE", true, "the record directory was changed")],
  ];
  const runs = [
    ...OPS_OPERATIONS.filter((op) => !op.startsWith("snapshot")).map((op) => ["ops " + op, (e) => surfaces.ops(e, op)]),
    ["gateway-start", (e) => surfaces.start(e)], ["mcp", (e) => surfaces.mcp(e)],
    ...CLI_OPERATIONS.flatMap((op) => [["cli:text " + op, (e) => surfaces.cli(e, op, false)], ["cli:json " + op, (e) => surfaces.cli(e, op, true)]]),
    ["hook", (e) => surfaces.hook(e)], ["witness:text", (e) => surfaces.witness(e, "witness", false)], ["witness:json", (e) => surfaces.witness(e, "witness", true)],
    ["evidence-tool", (e) => surfaces.evidenceTool(e)],
  ];
  const wrong = [];
  let n = 0;
  for (const [name, make] of errors) for (const [surface, run] of runs) {
    const r = await run(make());
    const text = r.view.text ?? r.raw ?? "";
    const effect = renderedEffect(text).effect;
    n++;
    if (effect === "none" || (carriesEffect(text, "none") && !carriesEffect(text, "possible") && !carriesEffect(text, "recorded"))) wrong.push(surface + " / " + name + ": " + text.slice(0, 240));
  }
  t.diagnostic("cases " + n);
  assert.ok(n >= 60, "cases: " + n);
  assert.deepEqual(wrong, []);
});
/** The finding a row names: its innermost closed subreason, else its public code (LAYER-DESIGN-02 §6). */
const findingOf = (r) => r.errorReason ?? r.publicCode;
/** f22 step 6 (§8.3, MR-170): a packed-loader finding names the same finding through inspect and verify (wrapped as each meets it),
 * snapshot (as thrown) and an in-session MCP call (wrapped; STORAGE_UNAVAILABLE with the finding as its storage reason). */
export function loaderParity(rows) {
  const groups = new Map();
  for (const r of rows) {
    if (r.class !== "GatewayError" || !/packed-namespace\.ts|pack-format\.ts|inspect-index-stream\.ts/.test(r.firstSite ?? "")) continue;
    const slot = r.surface === "ops" && r.variant === "wrapped" && (r.operation === "inspect" || r.operation === "verify") ? r.operation
      : r.surface === "ops" && r.operation === "snapshot" && r.variant === "as-thrown" ? "snapshot" : r.surface === "mcp" && r.variant === "wrapped" ? "mcp" : null;
    if (slot === null) continue;
    const key = r.code + "{" + (r.reason ?? "") + "} " + r.firstSite + (r.mayHaveCommitted === true ? " mayHaveCommitted" : "");
    (groups.get(key) ?? groups.set(key, {}).get(key))[slot] = findingOf(r);
  }
  const unequal = [...groups].filter(([, g]) => !(g.inspect === g.verify && g.verify === g.snapshot && (g.mcp === undefined || g.mcp === g.verify)));
  return { groups: groups.size, unequal: unequal.map(([k, g]) => k + " " + JSON.stringify(g)) };
}
test("f22 parity (enforcing): every packed-loader finding names the same finding on inspect, verify, snapshot and in session", (t) => {
  assert.ok(renderedRows !== null, "the render test ran first");
  const { groups, unequal } = loaderParity(renderedRows);
  t.diagnostic("loader findings " + groups);
  assert.ok(groups >= 20, "loader findings rendered: " + groups);
  assert.deepEqual(unequal, []);
});
/** The judgments a row fails, as letters ("" when it passes a-e). */
export const failing = (row) => ["a", "b", "c", "d", "e"].filter((k) => row[k] === false).join("");
const siteFile = (row) => (row.firstSite ?? "").replace(/:\d+$/, "");
// Core's directory deadline is promoted from INVALID_INPUT to the CLI's COSIGN_TIMEOUT.
// Require the actual deadline explanation, the existing possible-write warning and the retry step.
const directoryDeadline = (r) => r.source === "scan" && r.variant === "as-thrown" && r.package === "core" &&
  r.class === "IronTrellisError" && siteFile(r) === "packages/core/src/owner.ts" && r.sites === 1 &&
  r.code === "INVALID_INPUT" && r.reason === "COSIGN_TIMEOUT" && r.mayHaveCommitted === false &&
  r.exit === 1 && r.publicCode === "COSIGN_TIMEOUT" && r.renderedEffect === "possible" &&
  r.rendered.includes("The co-signing deadline passed before the operation could finish.") &&
  r.nextStep?.includes("--cosign-timeout") && r.e === true && !r.eReview;
const directoryDeadlineSingle = (r) => directoryDeadline(r) && r.expectedEffect === "none" &&
  ["status", "verify", "grant", "doctor"].includes(r.operation);
/**
 * f22 step 6 (LAYER-DESIGN-02 §8.2): the rows that may fail, each with its reason and an asserted count. Every other row
 * passes a-e. A row matches by surface, code, site file and the judgments it fails, never by line.
 */
export const ACCEPTED_ROWS = Object.freeze([
  { id: "account-input-operator-only", count: 6, fails: "b",
    reason: "The host gets one input refusal. Only the local operator diagnostic identifies which read, decoding or event check failed.",
    match: (r) => r.surface === "hook" && r.class === "AccountInputError" &&
      ["INPUT_UNREADABLE", "INPUT_NOT_UTF8", "INPUT_NOT_JSON", "INPUT_NOT_OBJECT", "INVALID_EVENT", "MISSING_SESSION_ID"].includes(r.reason) },
  { id: "directory-deadline-rotation-text", count: 1, fails: "b",
    reason: "The CLI promotes the Core reason to the public code. The bracket names the requester's elapsed budget (MR-194) instead of repeating COSIGN_TIMEOUT.",
    match: (r) => r.surface === "cli:text" && r.operation === "owner rotate-key" && r.errorReason === "DEADLINE_PASSED" && directoryDeadline(r) },
  { id: "directory-deadline-single-text", count: 4, fails: "bd",
    reason: "The Core reason is the public code and the bracket names the requester's deadline. The comparison uses INVALID_INPUT for the effect. A co-signing deadline can follow a completed step, so the CLI keeps the COSIGN_TIMEOUT warning.",
    match: (r) => r.surface === "cli:text" && r.errorReason === "DEADLINE_PASSED" && directoryDeadlineSingle(r) },
  { id: "directory-deadline-single-json", count: 4, fails: "d",
    reason: "The comparison uses the original INVALID_INPUT effect on these operations. The CLI keeps the possible-write warning of COSIGN_TIMEOUT because an earlier step can have completed. JSON preserves the Core reason.",
    match: (r) => r.surface === "cli:json" && r.errorReason === "COSIGN_TIMEOUT" && directoryDeadlineSingle(r) },
  // FABLE-REVIEW-01 H3: + 2 (COMMITTED_WITH_FINDING {ROLLBACK_DETECTED, WITNESS_SPLIT_VIEW}, the recorded revocation's findings).
  // f24: 392 (READ_UNAVAILABLE with ROTATION_PUBLICATION_BLOCKED, the Windows rotation publication refusal, on the mcp and
  // evidence-tool surfaces: closed to the agent like every other Core subreason).
  // MR-341/342: 398 (+4: the new closed INVALID_HISTORY subreasons FILE_TOO_LARGE, EXPORT_NOT_REPLAYABLE (two sites) and
  // EXPORT_NOT_CONVERGED on the mcp and evidence-tool surfaces, closed to the agent as every Core subreason is).
  // MR-346/352: 402 (+4: the new closed subreasons FILE_SHRANK, EVENTS_NOT_DATA and HISTORY_REJECTED (native replay) reach the mcp
  // and evidence-tool surfaces, closed to the agent as every Core subreason is; counted from the render row dump).
  // MR-411 (gate69 test 30): 402 -> 404. The new reason NO_HARD_LINKS on KEY_UNAVAILABLE (signer.ts) stays closed to the MCP
  // client like every subreason outside CLIENT_ERROR_REASON: the two tools/call rows (as thrown, degraded). Its other 106 rows pass a-e.
  // MR-457/MR-458 (gate69): 404 -> 408. The new reason OUTSIDE_PROFILE on KEY_UNAVAILABLE (custody/profile.ts) and on
  // WITNESS_UNREADABLE (witness-session.ts) stays closed to the MCP client like every subreason outside CLIENT_ERROR_REASON: two
  // tools/call rows each (as thrown, degraded). Their other 104 rows pass a-e (failB and anyFail +4 exactly; pre90 render dump).
  // MR-460 (gate69): 408 -> 410. KEY_UNAVAILABLE/OUTSIDE_PROFILE gains a second throw site in custody/profile.ts (the
  // handle-bound reference refusal), closed to the MCP client like the first: two more tools/call rows (as thrown, degraded).
  // MR-491 (batch 12): 410 -> 409. KEY_UNAVAILABLE/UNKNOWN_SIGNER in custody/reference.ts (a reference naming a signer kind this
  // installation does not know) no longer carries the kind in its detail (no value from a private file), so its detail holds only
  // reason and it has no "degraded" variant: its tools/call row was one of these (27 rows fewer on all surfaces; row diff at
  // 9bb195ee vs batch 12: no other row added, removed or changed verdict; the KEY_UNAVAILABLE spec without a reason only changed its
  // first site, vault-transit.ts to reference.ts, with the same 27 rows).
  // MR-493 (batch 13): 409 -> 407. SIGNER_FAILED/BACKEND_ERROR (custody/reference.ts) no longer carries the key id the reference names
  // and COSIGN_NOT_ELIGIBLE (cli cosign.ts) no longer carries the signer's key id, so each lost its "degraded" variant (and cosign's two
  // sites now render alike): 47 rows fewer on all surfaces, two of them MCP rows this entry accepts. Row diff at 5b6fd136 vs batch 13
  // (line numbers dropped): no other row added or removed, 0 verdicts changed.
  // 407 -> 409: the owner's check of a co-signing deadline (COSIGN_DEADLINE_INVALID, core owner.ts) adds one row on each of the
  // two surfaces; both show INVALID_INPUT with its next step. Row diff against 5be14ada: 54 rows added, none removed.
  // 409 -> 408: the gateway's ordinary-named-replay.ts is gone (nothing called it). It was the gateway's last source of
  // HISTORY_CONFLICT with COMPANION_CHANGED_DURING_RUN. Core still raises that refusal, and the gateway still passes Core's on.
  // 408 -> 412: the new reason ROTATION_RECORD_UNKNOWN on READ_UNAVAILABLE (core rotation-pending.ts, thrown at four sites) adds two rows on
  // each of the two surfaces (as thrown, degraded). It stays closed to the MCP client like every other Core subreason; its other 50 rows pass a-e.
  { id: "Q1-mcp-closed-subreason", count: 412, fails: "b",
    reason: "Q1 (REVIEW-LAYER-01 §5): the MCP client is the agent; a code outside SAFE_CODES and every subreason outside CLIENT_ERROR_REASON stay closed to it (publicError, evidenceToolRefusal). The operator reads the subreason with irontrellis-mcp-ops inspect.",
    match: (r) => r.surface === "mcp" || r.surface === "evidence-tool" },
  { id: "loaded-lifetime-invariant", count: 150, fails: "b",
    reason: "LoadedLifetimeError (core mem-internal/loaded-session-owner.ts) is an internal lifetime invariant with no public code: every surface reports it as its internal error (OPERATION_UNAVAILABLE, INTERNAL_ERROR, INTERNAL) with the report-this step; its token (ACTIVE_BORROW, CLOSED, ...) names a programming defect, not an operator cause.",
    match: (r) => r.class === "LoadedLifetimeError" && r.code === null },
  { id: "replay-close-aggregate", count: 22, fails: "a",
    reason: "REPLAY_AND_ENTITY_CLOSE_FAILED / REPLAY_RESULT_AND_ENTITY_CLOSE_FAILED (core replay.ts) are AggregateErrors of a replay failure and a close failure: the ops output step reports the primary error (replayClosePrimary). The harness builds the primary as a plain canary Error, so the row shows OPERATION_UNAVAILABLE; a real primary keeps its own code.",
    match: (r) => r.surface === "ops" && /^REPLAY_(RESULT_)?AND_ENTITY_CLOSE_FAILED$/.test(r.code ?? "") },
  { id: "override-catalog-path", count: 10, fails: "e",
    reason: "cli overrides.ts noticeForPath: \"use.path\" is an override's catalog path (an owner-API path name), not a file path; the harness's path canary stands in for it. The refusal is an internal catalog defect (INTERNAL_ERROR, report-this step).",
    match: (r) => r.surface.startsWith("cli") && siteFile(r) === "packages/cli/src/overrides.ts" && r.code === "FAILED" },
  { id: "heap-refusal-one-text", count: 9, fails: "d",
    reason: "SPEC-HEAP-SELF-RAISE-05 R29: OWNER_WRITE_HEAP_TOO_SMALL is one text across the CLI, ops and the hook, never cut, and it states its own outcome (\"Nothing was written.\"): it is Core's computed heapRefusal() message, which the harness can only render as the computed-detail canary.",
    match: (r) => (r.surface === "ops" || r.surface === "gateway-start") && r.code === "OWNER_WRITE_HEAP_TOO_SMALL" && siteFile(r) === "packages/mcp-gateway/src/operations-heap.ts" && r.sites === 1 },
  { id: "usage-after-target", count: 3, fails: "d",
    reason: "A USAGE refusal is raised while the command line is read, before any target exists (heap-b-ops AR-F1): the harness's \"snapshot after the target\" phase (INCOMPLETE) cannot happen for it.",
    match: (r) => r.surface === "ops" && r.operation === "snapshot-after-target" && r.code === "USAGE" },
  { id: "evidence-frame-error-at-start", count: 1, fails: "a",
    reason: "A strict-JSON frame error (mcp-evidence strict-json.ts INVALID_UTF8) is raised while the server reads its clients' frames, after start has answered; the start refusal never meets it (the configuration is read by config.ts, whose errors are ConfigError).",
    match: (r) => r.surface === "evidence-start" && siteFile(r) === "packages/mcp-evidence/src/strict-json.ts" },
  { id: "python-unimplemented-text", count: 1, fails: "e",
    reason: "Python Format2Unsupported keeps its \"UNIMPLEMENTED: format-2 <feature>\" text: the conformance adapters' contract (an UNIMPLEMENTED: answer lists a vector as unimplemented, conformance/adapters/node.mjs:13); the report's code and nextStep are separate keys.",
    match: (r) => r.surface === "python" && r.code === "UNIMPLEMENTED" },
  { id: "lite-mode-start-literal", count: 1, fails: "d",
    reason: "MR-513: the gateway server's start-up refusal of --lite-mode on Node < 24 is a literal line (mcp-gateway cli.ts), written before any module that renders refusals is used: those load Node's network client, which that mode breaks. Its detail ends with the start's effect sentence (\"Nothing was started: the gateway is not running.\"), which a literal cannot state by key; the line is asserted whole in mcp-gateway/test/mr513-lite-mode.test.mjs.",
    match: (r) => r.surface === "value-returned" && r.code === "NODE_LITE_MODE_UNSUPPORTED" },
  { id: "mcp-protocol-answers", count: 8, fails: "cde",
    reason: "MCP protocol answers to the client before any dispatch (UNKNOWN_TOOL, INVALID_ARGUMENTS, UPSTREAM_RATE_LIMIT, NOT_A_JOB, the evidence tool's NOT_ADMITTED summary): closed codes in the client contract's own keys (gateway server.ts, http-server.mjs, gateway.ts, mcp-evidence server.ts); under Q1 the agent gets no operator next step or effect sentence.",
    match: (r) => r.surface === "value-returned" },
]);
/** Each failing row's accepted entry, the rows no entry accepts, and the count per entry. */
export function acceptRows(rows) {
  const counts = Object.fromEntries(ACCEPTED_ROWS.map((e) => [e.id, 0])), unaccepted = [];
  for (const row of rows) {
    const f = failing(row);
    if (f === "") continue;
    const hits = ACCEPTED_ROWS.filter((e) => e.fails === f && e.match(row));
    if (hits.length !== 1) { unaccepted.push(row); continue; }
    counts[hits[0].id]++;
  }
  return { counts, unaccepted };
}
const describeRow = (r) => r.surface + " " + (r.operation ?? "") + " " + (r.code ?? "(no code)") + (r.reason === null ? "" : "{" + r.reason + "}") + " " + r.variant + " at " + r.firstSite + " fails " + failing(r) + ": " + (r.notes ?? []).join("; ");

export function summarize(rows) {
  const blank = () => ({ rows: 0, failA: 0, failB: 0, failC: 0, failD: 0, failE: 0, eReview: 0, falseNone: 0, anyFail: 0, allPass: 0, threw: 0, approximate: 0 });
  const total = blank(), bySurface = {}, byPackage = {}, eReasons = {};
  for (const r of rows) {
    for (const acc of [total, (bySurface[r.surface] ??= blank()), (byPackage[r.package] ??= blank())]) {
      acc.rows++;
      if (r.a === false) acc.failA++;
      if (r.b === false) acc.failB++;
      if (r.c === false) acc.failC++;
      if (r.d === false) acc.failD++;
      if (r.e === false) acc.failE++;
      if (r.eReview === true) acc.eReview++;
      if (r.renderedEffect === "none" && r.expectedEffect !== "none") acc.falseNone++;
      const fail = r.a === false || r.b === false || r.c === false || r.d === false || r.e === false;
      if (fail) acc.anyFail++; else acc.allPass++;
      if (r.threw !== null) acc.threw++;
      if (r.built === "approximate") acc.approximate++;
    }
    for (const reason of r.eReasons ?? []) eReasons[reason] = (eReasons[reason] ?? 0) + 1;
  }
  return { total, bySurface, byPackage, eReasons };
}

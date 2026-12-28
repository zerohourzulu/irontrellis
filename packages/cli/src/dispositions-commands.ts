/**
 * `irontrellis dispositions show | record | repair` (4ge G3): the local disposition log of a history.
 *
 *   show    where the log is, its head, its intents (open, abandoned, settled) and how many are not yet in the signed history;
 *   record  imports every settled or abandoned intent not yet in the history as an owner-signed OVERRIDE_DISPOSITION_RECORDED
 *           (LOG_IMPORT): the owner's statement about those log bytes, with their hashes, positions and signature status;
 *   repair  checks and, if needed, repairs a log whose last line is damaged or whose write-pending marker is left (the
 *           damaged bytes are kept beside the log, nothing is deleted), with the operator's reason.
 */
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  pendingAnchorAttempt, anchorReceiptPath, readAnchorReceipt, displayComment, inspectWitnessRegistration, lineSignatureStatus, ownerKeysAt, intentAbandoned, loadOwnerKeyFile, logImports, openHistoryStore, openIntents, ownerKeyPathFor, readDispositionLog, repairTornTail, resolveNotice,
  type DispositionLine, type ReplayState, type Signer,
} from "@ramex-labs/irontrellis";
import { UsageError, flag, positionals, str, type OptionSpec } from "./args.ts";
import { withFields } from "./refusal-text.ts";
import { quotedShellWord } from "./output.ts";
import type { Command } from "./commands.ts";
import { CliError, historyPath, offerRecoveryUpgrade, refuseOwnerWriteHeapFor, write, writableFormat, type Global } from "./history.ts";
import { candidateLogs, irontrellisHome, overrideLogPath, presentOrRefuse, statAtName } from "./overrides.ts";

const o = (name: string, kind: OptionSpec["kind"], help: string, extra: Partial<OptionSpec> = {}): OptionSpec => ({ name, kind, help, ...extra });
const command = (name: string, usage: string, summary: string, pos: readonly string[], options: readonly OptionSpec[], run: Command["run"]): Command =>
  Object.freeze({ name, usage, summary, positionals: pos, options, run });
const LOG_OPTION = o("disposition-log", "string", "the disposition log (default <history>.dispositions.jsonl, or the per-user log when the history's folder is not writable)", { value: "<file>" });

/** The history's state (inspect mode), the log path, and the owner key at hand. */
function context(p: Parameters<Command["run"]>[0], g: Global, use: "write" | "read"): Readonly<{ path: string; state: ReplayState; logPath: string; signer: Signer | undefined; keyUnavailable: string | undefined; historyId: string }> {
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  const store = openHistoryStore(path, { inspect: true, witness: false });
  let state: ReplayState;
  try { state = store.state(); } finally { store.close(); }
  const historyId = state.eventHistoryHashes[0];
  if (historyId === undefined) throw withFields(new CliError("INVALID_HISTORY", "the history has no events"), { history: path });
  const logPath = overrideLogPath({ historyPath: path, history: { historyId }, ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! }) }, use);
  // MR-481 item 6: for a write, a key file that cannot be examined refuses, named (READ_UNAVAILABLE), before anything is
  // written; one that is there but cannot be loaded is named as that, never "no owner key file beside the history" (the
  // words overrides.ts gives an override's line). A read (the signer is not used) keeps the lenient look.
  const keyFile = ownerKeyPathFor(path);
  let signer: Signer | undefined, keyUnavailable: string | undefined;
  if (use === "write" ? presentOrRefuse(keyFile) : existsSync(keyFile)) {
    try { signer = loadOwnerKeyFile(keyFile); } catch (error) { keyUnavailable = `the owner key file could not be loaded (${error instanceof Error ? error.message : String(error)})`; }
  } else keyUnavailable = "no owner key file beside the history";
  return { path, state, logPath, signer, keyUnavailable, historyId };
}

/** The owner key a line names, from any owner key epoch of the history (retired keys included). */
export const ownerCredential = (state: ReplayState) => (keyId: string, role: string): string | undefined =>
  role !== "owner" ? undefined : (state.ownerKeyEpochs ?? []).flatMap((e) => e.keys).find((k) => k.keyId === keyId)?.credential;

/**
 * 4ge R7 (Astra-Sec MEDIUM, D1): a notice as an auditor sees it. The catalog text when this release knows the id and the
 * hash matches (FOUND); otherwise a prominent UNKNOWN or HASH_MISMATCH, and the text the intent line carried when its
 * own sha256 matches the recorded one.
 */
export const noticeOf = (noticeId: string, noticeSha256: string, lineText?: unknown, carriedNote: string | null = null) => {
  const r = resolveNotice(noticeId, noticeSha256);
  const carried = typeof lineText === "string" && createHash("sha256").update(lineText, "utf8").digest("hex") === noticeSha256.replace(/^0x/, "") ? lineText : null;
  return { status: r.status, text: r.status === "FOUND" ? r.notice.text : null, carriedText: carried, carriedNote, ...(r.status === "HASH_MISMATCH" ? { catalogSha256: r.catalog } : {}) };
};

/**
 * 4ge R8 (Astra-Sec's R7 delta, finding 3): the notice text for a disposition in the SIGNED history, from the local logs.
 * The signed record carries the notice's id and sha256, not its text; the intent line carried the text. Each record is
 * matched by intent id against every candidate log of the history, and a line's text is used only when the line is the
 * one the record names (a LOG_IMPORT: the same line sha256; a SAME_APPEND: the same path, notice, comment and time) and
 * the text's sha256 is the recorded one. Anything else is said in plain words, never chosen silently.
 */
export function signedNoticeLookup(historyFile: string, historyId: string | undefined): (record: Readonly<Record<string, unknown>>) => Readonly<{ text: string | null; note: string | null }> {
  const lines: { log: string; seq: unknown; lineSha256: string; line: DispositionLine }[] = [];
  const unreadable: string[] = [];
  for (const c of candidateLogs(historyFile, historyId, irontrellisHome())) {
    // MR-477: only ENOENT (and ENOTDIR: a component of the path is not a folder, so no log can be there) means no log; one
    // that cannot be examined is named among the unreadable logs, never passed over as absent.
    try { statAtName(c.log); } catch (error) { // MR-483: a dangling link is named unreadable, not passed over
      const code = (error as { code?: unknown } | null)?.code;
      if (code !== "ENOENT" && code !== "ENOTDIR") unreadable.push(c.log);
      continue;
    }
    try {
      const view = readDispositionLog(c.log);
      view.lines.forEach((l, i) => { if (l.kind === "intent") lines.push({ log: c.log, seq: l.seq, lineSha256: view.lineHashes[i]!, line: l }); });
    } catch { unreadable.push(c.log); }
  }
  const textSha = (t: unknown) => typeof t === "string" ? `0x${createHash("sha256").update(t, "utf8").digest("hex")}` : null;
  return (d) => {
    const named = lines.filter((x) => x.line.intentId === d.intentId);
    const logRef = d.log as { lineSha256?: unknown } | undefined;
    const isTheLine = (x: (typeof lines)[number]) => typeof logRef?.lineSha256 === "string" ? x.lineSha256 === logRef.lineSha256
      : x.line.path === d.path && x.line.noticeId === d.noticeId && x.line.noticeSha256 === d.noticeSha256 && x.line.reason === d.reason && x.line.at === d.intentAt;
    const good = named.filter((x) => isTheLine(x) && textSha(x.line.noticeText) === d.noticeSha256);
    const others = named.filter((x) => !good.includes(x));
    const where = (xs: typeof lines) => xs.map((x) => `${x.log} line ${String(x.seq)}`).join("; ");
    const notes: string[] = [];
    if (good.length > 1) notes.push(`${good.length} log lines match this record (${where(good)}); they carry the same notice text`);
    if (others.length > 0) notes.push(`${others.length === 1 ? "a line" : `${others.length} lines`} with this intent id ${others.length === 1 ? "is" : "are"} in ${where(others)}, but ${others.length === 1 ? "it is not" : "they are not"} the line the signed record names (or ${others.length === 1 ? "its" : "their"} text does not have the recorded sha256): not shown`);
    if (named.length === 0) notes.push(`no local disposition log holds this intent's line${unreadable.length > 0 ? ` (unreadable: ${unreadable.join("; ")})` : ""}, so the text shown cannot be displayed here`);
    return Object.freeze({ text: good.length > 0 ? String(good[0]!.line.noticeText) : null, note: notes.length === 0 ? null : notes.join("; ") });
  };
}
export const noticeLines = (n: ReturnType<typeof noticeOf>, noticeId: string, indent: string): string[] => {
  // 4ge R9 (E2): a note about the local log lines (a conflict, a missing or unreadable log) is shown in text mode too,
  // whatever the catalog finds; JSON and text say the same things.
  if (n.status === "FOUND") return [`${indent}notice ${noticeId} (FOUND in this release's catalog):`, ...n.text!.split("\n").map((l) => `${indent}  ${l}`),
    ...(n.carriedNote === null ? [] : [`${indent}${n.carriedNote}`])];
  const head = n.status === "UNKNOWN"
    ? `${indent}!! NOTICE UNKNOWN: ${noticeId} is not in this release's catalog; the signed hash identifies which text was shown, not what it said`
    : `${indent}!! NOTICE HASH_MISMATCH: the text of ${noticeId} in this release differs from the text shown (catalog ${n.catalogSha256})`;
  return [head, ...(n.carriedText === null ? [] : [`${indent}the text the log line carried (its sha256 matches the recorded one):`, ...n.carriedText.split("\n").map((l) => `${indent}  ${l}`)]),
    ...(n.carriedNote === null ? [] : [`${indent}${n.carriedNote}`])];
};

function pendingAnchor(line: DispositionLine, state: ReplayState, history: string, journal: string) {
  if (line.path !== "anchor --allow-remote" && line.path !== "anchor --allow-public-log") return undefined;
  const attempt = String(line.intentId);
  if (!/^[a-f0-9]{32}$/.test(attempt) || !existsSync(anchorReceiptPath(history, attempt))) return undefined;
  try {
    const { packet } = readAnchorReceipt(history, state, attempt, () => journal);
    return { attempt, status: "VERIFIED" as const, anchoredHead: packet.attestation.head };
  } catch { return { attempt, status: "INVALID" as const }; }
}

const intentSummary = (line: DispositionLine, view: ReturnType<typeof readDispositionLog>, state: ReplayState, historyPath: string, journal: string) => {
  const armed = view.lines.find(l => l.kind === "witness-registration-armed" && (l.intentId === line.intentId || (Array.isArray(l.intentIds) && l.intentIds.includes(line.intentId))));
  const head = armed?.head as { hash?: string; position?: number; canonicalTime?: number } | undefined;
  const position = head?.position;
  const baseMatches = position !== undefined && Number.isSafeInteger(position) && position >= 0 && position <= state.head.position &&
    head?.hash === state.eventHistoryHashes[position] && head?.canonicalTime === state.events[position]?.timestamp;
  const outcome = view.lines.find((l) => l.kind === "outcome" && l.intentId === line.intentId);
  return {
    anchorReceipt: !outcome && !state.overrideDispositions.has(String(line.intentId)) ? pendingAnchor(line, state, historyPath, journal) : undefined,
    intentId: line.intentId, seq: line.seq, at: line.at, path: line.path, noticeId: line.noticeId, reason: line.reason,
    ...(armed && armed.historyId === state.eventHistoryHashes[0] ? { registration: {
      ...inspectWitnessRegistration(historyPath, armed, state.eventHistoryHashes[0]!, state.events[0]!),
      baseMatches, dispatchSignature: lineSignatureStatus(armed, (id, role, scheme) => role === "owner" && baseMatches ?
        ownerKeysAt(state, position! + 1).find(key => key.keyId === id && key.scheme === scheme)?.credential : undefined),
      url: String(armed.url), bound: state.boundWitnesses.some(w => w.url === armed.url && w.verifierKey === armed.verifierKey),
    } } : {}),
    notice: noticeOf(String(line.noticeId), String(line.noticeSha256), line.noticeText),
    outcome: outcome?.result ?? null, abandoned: outcome === undefined && intentAbandoned(line), inHistory: state.overrideDispositions.has(String(line.intentId)),
  };
};

const dispositionsShow = command("dispositions show", "dispositions show [--disposition-log <file>] [--log-only]",
  "the local disposition logs of the history (every one that holds its dispositions), each intent with its notice and outcome, and the dispositions recorded in the signed history", [], [LOG_OPTION, o("log-only", "boolean", "inspect the specified local log without selecting a history")],
  async (p, g) => {
    positionals(p, []);
    if (flag(p, "log-only")) {
      const log = str(p, "disposition-log");
      if (log === undefined) throw new UsageError("--log-only needs --disposition-log <file>");
      const view = readDispositionLog(log);
      const open = openIntents(view).map(line => line.intentId);
      return {
        json: { log, lines: view.count, head: view.lastVerifiedHead, open, torn: view.torn ?? null },
        render: (_s, out) => {
          out.add(`DISPOSITION LOG  ${log}`);
          out.add(`Verified lines: ${view.count}. Open intents: ${open.length}.`);
          for (const id of open) out.add(`  ${id}`);
          if (view.torn !== undefined) out.add(`Incomplete tail: ${view.torn.why}`);
        },
      };
    }
    const { path, logPath, state, historyId } = context(p, g, "read");
    const logs = (str(p, "disposition-log") !== undefined ? [{ log: logPath, kind: "given" }] : candidateLogs(path, historyId, irontrellisHome()))
      .filter((c) => c.log === logPath || existsSync(c.log))
      .map((c) => {
        const view = readDispositionLog(c.log);
        const intents = view.lines.filter((l) => l.kind === "intent").map((l) => intentSummary(l, view, state, path, c.log));
        return { log: c.log, kind: c.kind, exists: existsSync(c.log), head: view.lastVerifiedHead, lines: view.count, torn: view.torn ?? null, intents, open: openIntents(view).map((l) => l.intentId), notImported: intents.filter((i) => !i.inHistory).length };
      });
    // The dispositions in the signed history, each with its notice resolved (FOUND, UNKNOWN, HASH_MISMATCH).
    const carried = signedNoticeLookup(path, historyId);
    const recorded = [...state.overrideDispositions.values()].map((r) => {
      const d = r as Readonly<Record<string, unknown>>;
      const c = carried(d);
      return { intentId: d.intentId, path: d.path, eventId: d.eventId, position: d.position, recordedFrom: d.recordedFrom, outcome: d.outcome, reason: d.reason, notice: noticeOf(String(d.noticeId), String(d.noticeSha256), c.text, c.note), noticeId: d.noticeId };
    });
    const json = { log: logPath, logs, recorded, notImported: logs.reduce((n, l) => n + l.notImported, 0) };
    return {
      json,
      render: (s, out) => {
        for (const l of logs) {
          out.add(`DISPOSITION LOG  ${l.log} (${l.kind})${l.exists ? "" : " (not created yet)"}`);
          out.add(`  ${s.paint("head     ", "secondary")}  ${l.head} after ${l.lines} line${l.lines === 1 ? "" : "s"}`);
          if (l.torn !== null) out.add(`  ${s.paint("damaged  ", "secondary")}  ${l.torn.why}: run irontrellis dispositions repair --reason "<why>"`);
          for (const i of l.intents) {
            const state_ = i.outcome !== null ? String(i.outcome) : i.abandoned ? "abandoned (no outcome)" : "open";
            out.add(`  ${String(i.seq).padStart(4)}  ${String(i.path)}  ${state_}${i.inHistory ? " · in the signed history" : ""}  "${displayComment(String(i.reason))}"`);
            if (i.anchorReceipt) out.add(i.anchorReceipt.status === "VERIFIED" ?
              `        verified receipt for position ${i.anchorReceipt.anchoredHead.position}. Run irontrellis anchor --complete ${i.anchorReceipt.attempt} with this history and log.` :
              `        retained anchor receipt ${i.anchorReceipt.attempt} failed verification.`);
            if (i.registration) out.add(`        registration receipt ${i.registration.status} · dispatch signature ${i.registration.dispatchSignature} · ${displayComment(i.registration.url)} · ${i.registration.bound ? "bound" : "unbound"} in this history · ${i.registration.path}`);
            for (const line of noticeLines(i.notice, String(i.noticeId), "        ")) out.add(line);
          }
          if (l.notImported > 0) out.add(s.paint(`${l.notImported} disposition${l.notImported === 1 ? " is" : "s are"} not yet in the signed history: irontrellis dispositions record --disposition-log ${l.log}`, "secondary"));
        }
        if (recorded.length > 0) out.add(`IN THE SIGNED HISTORY  ${recorded.length} disposition${recorded.length === 1 ? "" : "s"}`);
        for (const r of recorded) {
          out.add(`  ${String(r.position).padStart(6)}  ${String(r.path)}  ${String(r.outcome)} (${String(r.recordedFrom)})  "${displayComment(String(r.reason))}"`);
          for (const line of noticeLines(r.notice, String(r.noticeId), "          ")) out.add(line);
        }
      },
    };
  });

/** The log head the history last imported from this log (its last LOG_IMPORT's headSha256), or null. */
const lastImportedHead = (state: ReplayState): string | null => {
  let head: string | null = null;
  for (const r of state.overrideDispositions.values()) {
    const d = r as Readonly<Record<string, unknown>> & { log?: { headSha256?: string } };
    if (d.recordedFrom === "LOG_IMPORT" && typeof d.log?.headSha256 === "string") head = d.log.headSha256;
  }
  return head;
};

/**
 * 4ge R9 (E1): the review token a dry run prints and a record must present: it binds the history (its id), the log (its
 * verified head) and the exact list to import (its sha256), so a record imports exactly what was reviewed, in that
 * history, or refuses.
 */
const REVIEW_TOKEN_VERSION = "irontrellis-disposition-review/1";
const reviewToken = (historyId: string, logHead: string, imports: readonly Readonly<{ data: unknown }>[]): string =>
  `rt1-${createHash("sha256").update(`${REVIEW_TOKEN_VERSION}\0`).update(JSON.stringify({ historyId, logHead, imports: imports.map((i) => i.data) })).digest("hex")}`;
/** A shell word for the printed command (single quotes; a quote inside is closed, escaped and reopened). */
// MR-458 (c)4: always quoted, for the shell the printed command is pasted into (POSIX unchanged; Windows: PowerShell).
const shellWord = (value: string): string => quotedShellWord(value);

const dispositionsRecord = command("dispositions record", "dispositions record [--disposition-log <file>] [--dry-run] [--reviewed-head <token>] [--accept-unsigned] [--include-unbound]",
  "import the log's settled and abandoned override intents into the signed history (owner-signed, one record each, with the log's line hashes and head): the owner's statement about those log bytes, not proof of who acted", [], [
    LOG_OPTION, o("dry-run", "boolean", "list what would be imported, with each line's signature status and the log head change; nothing is written"),
    o("accept-unsigned", "boolean", "also import lines that are UNSIGNED or signed by a key this history does not know (UNKNOWN_KEY), after reviewing them with --dry-run"),
    o("include-unbound", "boolean", "also import intents that name no history id (written before this history existed: init, migrate), confirming they belong to THIS history"),
    o("reviewed-head", "string", "the review token the --dry-run printed (it binds the history, the log head and the list to import); the record refuses if any of them changed since (required with --accept-unsigned or --include-unbound)", { value: "<token>" }),
  ], async (p, g) => {
    positionals(p, []);
    const previewOnly = flag(p, "dry-run");
    if (!previewOnly) refuseOwnerWriteHeapFor(g); // the context's open comes before the writer's; the dry run reads only
    let ctx = context(p, g, previewOnly ? "read" : "write");
    if (!previewOnly && await offerRecoveryUpgrade(g, ctx.state)) ctx = context(p, g, "write");
    const { path, logPath, state, historyId } = ctx;
    const options = { acceptUnbound: flag(p, "include-unbound") };
    const view = readDispositionLog(logPath);
    // A dry run lists the intents that name no history too (marked), so the owner can decide on --include-unbound.
    const planImports = (journal: typeof view, current: ReplayState, acceptUnbound: boolean) => {
      const plan = logImports(journal, historyId, id => current.overrideDispositions.has(id), ownerCredential(current), { acceptUnbound });
      const candidates = new Set([...plan.imports.map(i => i.intentId), ...plan.waiting]);
      const anchors = journal.lines.filter(l => l.kind === "intent" && candidates.has(String(l.intentId)) &&
        (l.path === "anchor --allow-remote" || l.path === "anchor --allow-public-log"));
      const remaining = new Set(anchors.map(l => String(l.intentId)));
      const attempts = new Map<string, string>();
      if (remaining.size) {
        const logs = [logPath, ...candidateLogs(path, historyId, irontrellisHome()).map(c => c.log)];
        while (remaining.size) {
          const pending = pendingAnchorAttempt(path, current, logs, remaining);
          if (!pending?.intentIds) break;
          for (const id of pending.intentIds) if (remaining.delete(id)) attempts.set(id, pending.attempt);
        }
        // MR-481 item 6: a retained receipt that cannot be examined is not "no receipt" (the intent would be imported as its
        // log outcome instead of being skipped for anchor --complete): it refuses, named, before anything is recorded.
        for (const id of remaining) if (presentOrRefuse(anchorReceiptPath(path, id))) attempts.set(id, id);
      }
      const skipped = anchors.filter(l => attempts.has(String(l.intentId))).map(l => {
        const intentId = String(l.intentId), attempt = attempts.get(intentId)!;
        const advice = `Use anchor --complete ${attempt} to record the receipt. For an unresolved dispatch without a receipt, use anchor --abandon ${attempt} --reason '<why>'.`;
        return { intentId, path: l.path, attempt, advice };
      });
      return { skipped, imports: plan.imports.filter(i => !attempts.has(i.intentId)), waiting: plan.waiting.filter(id => !attempts.has(id)) };
    };
    const preview = planImports(view, state, previewOnly || options.acceptUnbound);
    const lineStatus = (i: (typeof preview.imports)[number]) => ({ intentId: i.intentId, path: i.path, outcome: i.outcome, intentSignature: i.intentSignature, outcomeSignature: i.outcomeSignature, historyBinding: i.historyBinding });
    const weak = preview.imports.filter((i) => i.intentSignature !== "VERIFIED" || (i.outcomeSignature !== null && i.outcomeSignature !== "VERIFIED"));
    const headChange = { from: lastImportedHead(state), to: view.lastVerifiedHead };
    // 4ge R8 (Astra's G3 R7 point 3): the record matches what the dry run showed. The dry run prints the head it reviewed;
    // record takes it (--reviewed-head) and refuses if the log is not at that head, here and again under the writer. It is
    // required whenever a flag confirms reviewed lines (--accept-unsigned, --include-unbound).
    // 4ge R9 (E1): the token binds the history, the log head and the list to import.
    const reviewed = str(p, "reviewed-head");
    if (reviewed !== undefined && !/^rt1-[0-9a-f]{64}$/.test(reviewed)) throw new UsageError("--reviewed-head: give the review token exactly as the dry run printed it (rt1-…)");
    const changedSinceReview = (now: string, head: string, expected = reviewed) => new CliError("DISPOSITION_LOG_CHANGED", `what you reviewed has changed (review token ${expected}, now ${now}): the history, its disposition log (head now ${head}) or the list to import is not the one the dry run showed. Run irontrellis dispositions record --dry-run again, review what it lists, and record with the command it prints. Nothing was written`, { reviewedToken: expected, token: now, logHead: head, logPath });
    const token = reviewToken(historyId, view.lastVerifiedHead, preview.imports);
    if (reviewed !== undefined && reviewed !== token) throw changedSinceReview(token, view.lastVerifiedHead);
    if (previewOnly || preview.imports.length === 0) {
      return {
        json: { dryRun: flag(p, "dry-run"), log: logPath, imports: preview.imports.map(lineStatus), skipped: preview.skipped, waiting: preview.waiting, recorded: [], logHead: headChange, needsConfirmation: weak.map((i) => i.intentId), ...(flag(p, "dry-run") && preview.imports.length > 0 ? { reviewToken: token } : {}) },
        render: (s, out) => {
          out.add(preview.imports.length === 0 ? "NOTHING TO IMPORT  no eligible dispositions" : `DRY RUN  ${preview.imports.length} disposition(s) would be imported; nothing was written`);
          out.add(`  ${s.paint("log head ", "secondary")}  ${headChange.from ?? "(none imported yet)"} → ${headChange.to}`);
          for (const i of preview.skipped) out.add(`SKIPPED  ${i.intentId}  ${i.path}. ${i.advice}`);
          for (const i of preview.imports) out.add(`  ${i.intentId}  ${i.path}  ${i.outcome}  intent ${i.intentSignature}${i.outcomeSignature === null ? "" : `, outcome ${i.outcomeSignature}`}${i.historyBinding === "MATCHES" ? "" : "  (names no history: needs --include-unbound)"}`);
          if (weak.length > 0) out.add(s.paint(`${weak.length} line(s) are UNSIGNED or signed by an unknown key: importing them needs --accept-unsigned`, "secondary"));
          if (preview.waiting.length > 0) out.add(s.paint(`${preview.waiting.length} intent(s) have no confirmed outcome or proof their writer exited; import is pending`, "secondary"));
          if (flag(p, "dry-run") && preview.imports.length > 0) {
            const needs = [...(weak.length > 0 ? ["--accept-unsigned"] : []), ...(preview.imports.some((i) => i.historyBinding !== "MATCHES") ? ["--include-unbound"] : [])];
            out.add(`To record exactly this list: irontrellis dispositions record --history ${shellWord(path)} --disposition-log ${shellWord(logPath)} --reviewed-head ${token}${needs.length === 0 ? "" : ` ${needs.join(" ")}`}`);
          }
        },
      };
    }
    if (reviewed === undefined && (flag(p, "accept-unsigned") || flag(p, "include-unbound"))) {
      throw new UsageError(`--accept-unsigned and --include-unbound confirm lines you reviewed: run irontrellis dispositions record --dry-run, then record with the command it prints (its --reviewed-head token). Nothing was written`);
    }

    if (weak.length > 0 && !flag(p, "accept-unsigned")) {
      throw new CliError("DISPOSITION_IMPORT_UNCONFIRMED", `${weak.length} line(s) to import are UNSIGNED or signed by a key this history does not know (${weak.map((i) => `${i.intentId}: intent ${i.intentSignature}${i.outcomeSignature === null ? "" : `, outcome ${i.outcomeSignature}`}`).join("; ")}); review them with --dry-run, then pass --accept-unsigned to import them. Nothing was written`);
    }
    // Under the writer: the imports are built again from the state the write sees (no intent is imported twice); a log
    // that changed since the preview is refused (its head is part of what was reviewed).
    const done = await write(g, async (w) => {
      writableFormat(w.reader.store, "dispositions record");
      const now = w.reader.state;
      const again = readDispositionLog(logPath);
      if (again.lastVerifiedHead !== view.lastVerifiedHead) throw withFields(new CliError("DISPOSITION_LOG_CHANGED", `the disposition log changed while the import was prepared (head ${view.lastVerifiedHead} → ${again.lastVerifiedHead}); run it again. Nothing was written`), { logPath });
      const fresh = planImports(again, now, options.acceptUnbound);
      const currentToken = reviewToken(historyId, again.lastVerifiedHead, fresh.imports);
      if (currentToken !== token) throw changedSinceReview(currentToken, again.lastVerifiedHead, token);
      const results = await w.owner.importDispositions(fresh.imports.map((i) => i.data));
      return { fresh, results };
    });
    return {
      json: { log: logPath, logHead: headChange, recorded: done.fresh.imports.map((i, n) => ({ ...lineStatus(i), eventId: done.results[n]!.eventId })), waiting: done.fresh.waiting, skipped: done.fresh.skipped },
      render: (s, out) => {
        out.add(`RECORDED  ${done.results.length} disposition${done.results.length === 1 ? "" : "s"} from ${logPath}`);
        out.add(`  ${s.paint("log head ", "secondary")}  ${headChange.from ?? "(none imported before)"} → ${headChange.to}`);
        for (const i of done.fresh.skipped) out.add(`SKIPPED  ${i.intentId}  ${i.path}. ${i.advice}`);
        for (const [n, i] of done.fresh.imports.entries()) out.add(`  ${done.results[n]!.eventId}  ${i.path}  ${i.outcome}  intent ${i.intentSignature}${i.outcomeSignature === null ? "" : `, outcome ${i.outcomeSignature}`}`);
        out.add(s.paint("Each record is the owner's signed statement about these log lines (hashes, positions, signature status), not proof of who acted or that it happened.", "secondary"));
        if (done.fresh.waiting.length > 0) out.add(s.paint(`${done.fresh.waiting.length} intent(s) have no confirmed outcome or proof their writer exited; import is pending`, "secondary"));
      },
    };
  });

const dispositionsRepair = command("dispositions repair", "dispositions repair --reason <text> [--disposition-log <file>]",
  "check a disposition log whose last line is damaged or whose write-pending marker was left by a crash, and repair it: the damaged bytes are kept beside the log, a full backup is kept until the repair is durable, and the repair is recorded in the log with your reason", [], [
    LOG_OPTION, o("reason", "string", "why the log is repaired (one line, up to 200 characters; required)", { value: "<text>" }),
  ], async (p, g) => {
    positionals(p, []);
    const reason = str(p, "reason");
    if (reason === undefined) throw new UsageError("dispositions repair needs --reason <text>");
    refuseOwnerWriteHeapFor(g); // the context's open, then an owner-signed log line (and the upgrade offer's write)
    let ctx = context(p, g, "write");
    if (ctx.signer !== undefined && await offerRecoveryUpgrade(g, ctx.state)) ctx = context(p, g, "write");
    const { logPath, signer } = ctx;
    // As overrides.ts: a key held by a signer (ssh-agent, command, Vault) cannot sign a log line synchronously, so the line says so instead.
    const notSigned = signer === undefined ? ctx.keyUnavailable ?? "no owner key file beside the history"
      : typeof signer.signHashSync === "function" ? undefined : "the owner key is held by a signer that cannot sign a log line here (it signs the history itself)";
    const repaired = repairTornTail(logPath, reason, notSigned === undefined ? { signer: { signer: signer!, role: "owner" } } : { keyUnavailable: notSigned });
    return {
      json: { log: logPath, quarantined: repaired.quarantined, line: repaired.line },
      render: (s, out) => {
        out.add(`REPAIRED  ${logPath}`);
        out.add(`  ${s.paint("kept     ", "secondary")}  ${repaired.quarantined}`);
        out.add(`  ${s.paint("recorded ", "secondary")}  line ${String(repaired.line.seq)} (your reason)`);
        if (typeof repaired.line.keyUnavailable === "string") out.add(`  ${s.paint("signature", "secondary")}  none, this line is not signed: ${repaired.line.keyUnavailable}`);
      },
    };
  });

export const DISPOSITIONS_COMMANDS: readonly Command[] = Object.freeze([dispositionsShow, dispositionsRecord, dispositionsRepair]);

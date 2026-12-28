/** The command verify: the owner's own check of a history, and the check without this computer's own state. */
import { withFields } from "./refusal-text.ts";
import { existsSync } from "node:fs";
import { readRegularFileSync } from "@ramex-labs/irontrellis/platform";
import { resolve } from "node:path";
import { IronTrellisError, TRELLIS2_FORMAT, loadOwnerKeyFile, localAnchorLog, isContinuityDirectoryHistory, openHistoryStore, ownerKeyPathFor, type ReplayState, checkLocalAnchorReceipts, anchorsPathFor, type LocalAnchorReceiptCheck, verifyHistoryAsync, checkpointPolicyListings, sameHead, successionsInProgress, checkpointDue, rotationCheckpointMissing, verifyHistoryWithWitnesses, type HistoryStore, type OwnerVerification, type Signer, reportHistoryLines, type HistoryLineReport } from "@ramex-labs/irontrellis";
import { flag, list, positionals, str, type Parsed } from "./args.ts";
import { CliError, historyPath, readNotes, refuseMissing, withContinuityDirectoryCopy, type Global } from "./history.ts";
import { describe } from "./messages.ts";
import { recoveryWarning } from "./upgrade-notice.ts";
import { offerRecoveryUpgrade, refuseOwnerWriteHeap } from "./history.ts";
import { dispositionsLine, dispositionsSummary } from "./overrides.ts";
import { plural, type Lines, type Style } from "./output.ts";
import { IDENTITY_OPTIONS, afterIdentityForVerify, changedSince, expectedIdentity, identityView, laterOwnerKeys, mismatchesOf, readIdentity, type Identity } from "./identity.ts";
import { noticeLines, noticeOf, signedNoticeLookup } from "./dispositions-commands.ts";
import { renderVerify, witnessWarnings, type VerifyView } from "./render.ts";
import { LOG_KEY_HELP, LOG_ORIGIN_HELP, type Outcome, TSA_HELP, WITNESS_HELP, checkpointDueLine, command, cosignedCheckpointDue, failureCode, o } from "./command-parts.ts";
import { REKOR_MEANING, everydayRekorCheck, extraRekorTrustOf, rekorRowLines } from "./rekor-report.ts";

/** `verify --report-lines` (F1C, founder decision 3): the read-only line report of a legacy or format-1 history. */
const LINE_KIND: Readonly<Record<string, string>> = { DUPLICATE_FIELD: "a field appears twice", NOT_AS_WRITTEN: "not as it was written", CONTENT_CHANGED: "content changed", LINE_ENDING: "line ending differs", UNREADABLE: "unreadable", INCOMPLETE: "incomplete" };
const reportLinesResult = (report: HistoryLineReport, warning?: string) => {
  const formatTwo = report.format === TRELLIS2_FORMAT;
  return {
    // A format-2 history has no line report: ok is null (nothing was checked), never true.
    json: { ok: formatTwo ? null : report.findings.length === 0, path: report.path, reportLines: report, ...(warning === undefined ? {} : { recoveryWarning: warning }) },
    render: (s: Style, out: Lines) => {
      if (warning !== undefined) out.add(warning);
      if (formatTwo) { out.add(`  ${report.path} is a format-2 history: --report-lines lists the lines of ${report.reportedFormats} histories. Run irontrellis verify to check this one.`); return; }
      out.add(`Line report for ${report.path} (${report.format ?? "format not recognized"}, ${plural(report.lines, "line")}; read only, nothing was written):`);
      if (report.findings.length === 0) { out.add("  every line is as it was written"); return; }
      for (const f of report.findings) {
        const hash = f.recordHashMatches === null ? "record hash not checked" : f.recordHashMatches ? "record hash matches" : "record hash does not match";
        out.add(s.strong(`  line ${f.line} (record ${f.recordIndex}): ${LINE_KIND[f.kind] ?? f.kind}; ${hash}. ${f.sentence}`));
      }
      out.add(`  ${plural(report.findings.length, "line")} listed. IronTrellis has not changed the file, and this release will not read it until these lines are as they were written. Where the record hash matches, the recorded events are intact and only how the line is written differs. Where it does not match, the content was changed. Restore the original from a backup or snapshot.`);
    },
    exit: report.findings.length === 0 ? 0 : 1,
  };
};

export const verify = command("verify", "verify [--report-lines] [--expect-history-id <0x…>] [--expect-owner-key <0x…> | --expect-owner-keys <file>] [--allow-unpinned] [--accept-rollback] [--anchors-file <file>] [--no-remote] [--allow-unreachable-witness] [--log-key <file|key> [--log-origin <origin>] …] [--tsa-chain <file> …] [--witness <key> …]", "check the history's identity against the values you give, then the chain, pinned head and its attestation, anchors, local anchor logs, Rekor receipts (offline, against the Sigstore trust this release pins), remote witnesses and control signatures (exit 1 on any failure)", [], [
  o("log-key", "list", `also trust this Rekor log for the history's Rekor receipts (${LOG_KEY_HELP}); repeatable. The Sigstore logs this release pins are always trusted; a receipt from any other log is reported as not checked`, { value: "<file|key>" }),
  o("log-origin", "list", `${LOG_ORIGIN_HELP}; one per --log-key, in order`, { value: "<origin>" }),
  o("tsa-chain", "list", `also trust this timestamp authority for the receipts' RFC 3161 timestamps (${TSA_HELP}); repeatable, beside the pinned Sigstore authorities`, { value: "<file>" }),
  o("witness", "list", `look for this witness's cosignatures on the receipts' checkpoints instead of the default set (${WITNESS_HELP})`, { value: "<key>" }),
  o("require-anchor", "boolean", "fail (ANCHOR_REQUIRED) unless the history records at least one anchor and every anchor is verified, each from its own receipt: none failed and none left not checked. Only the anchors in this file count: an older copy passes with its older ones, so this does not show that the file is the latest copy"),
  o("accept-missing-anchor-entries", "boolean", "on this run only, count a local anchor whose entry is missing from its readable anchor log as not checked instead of failing verify (LOCAL_ANCHOR_ENTRY_MISSING); nothing is stored. Prefer passing the archived log with --anchors-file. --require-anchor still fails it"),
  o("require-timestamp", "boolean", "fail (REKOR_TIMESTAMP_REQUIRED) unless every Rekor anchor has both RFC 3161 timestamps verified: over the attestation (it existed by T1) and over the inclusion checkpoint (the log contained the entry by T2)"),
  o("allow-unpinned", "boolean", "accept a history whose pin is missing or carries no owner attestation (reported as a note, not a failure)"),
  o("accept-rollback", "boolean", "re-pin a history whose pin is behind, missing, malformed or without a valid owner attestation, or whose anchor log holds a later head, as the file is now, attested with the owner key (a write; the pin records the accepted rollback)"),
  o("anchors-file", "string", "also consult this local anchor log (<history>.anchors is always consulted when present)", { value: "<file>" }),
  o("remote", "boolean", "ask the remote witnesses configured for the history or bound in it (default); --no-remote checks the file alone"),
  o("allow-unreachable-witness", "boolean", "a remote witness that cannot be reached is a note instead of a failure (a restored older copy is then not ruled out)"),
  o("report-lines", "boolean", "for a legacy or format-1 history, read every line to the end and list each one that is not as it was written (a field named twice; other spacing, escapes, number spelling or field order; a mixed line ending), with whether its record hash still matches. Read only: nothing is written, nothing else is checked, exit 1 if any line is listed"),
  ...IDENTITY_OPTIONS(o),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  refuseMissing(path);
  if (flag(p, "accept-rollback")) refuseOwnerWriteHeap(path, g.command); // the re-pin is an owner write; a plain verify reads only
  if (isContinuityDirectoryHistory(path)) {
    if (flag(p, "report-lines") || flag(p, "accept-rollback")) throw new CliError("CONTINUITY_DIRECTORY_OPTION",
      "A Continuity 0.3 directory uses a segment manifest. Run verify without --report-lines or --accept-rollback to check the store read-only.");
    return withContinuityDirectoryCopy(path, (copy, notes) => {
      readNotes.push(...notes, "This legacy format has no IronTrellis owner-attested pin, format-2 state root or bound remote witness. The manifest head identifies the snapshot that was verified. The store contains no signatures to authenticate its origin.");
      return verifyPortable(p, g, copy, path);
    });
  }
  return verifyPortable(p, g, path, path);
});

/** When the pin beside the history says a rollback was accepted; undefined when it does not, or cannot be read. */
function rollbackAcceptedAt(path: string): unknown {
  try { return (JSON.parse(readRegularFileSync(`${path}.head`, "utf8")) as { rollbackAcceptedAt?: unknown }).rollbackAcceptedAt; } catch { return undefined; }
}

async function verifyPortable(p: Parsed, g: Global, path: string, displayPath: string): Promise<Outcome> {
  if (flag(p, "report-lines")) {
    const lines = reportHistoryLines(path);
    if (lines.format !== TRELLIS2_FORMAT) return reportLinesResult(lines);
    let inspected: HistoryStore | undefined;
    try {
      inspected = openHistoryStore(path, { inspect: true, witness: false });
      return reportLinesResult(lines, recoveryWarning(inspected.state()));
    }
    catch (error) {
      // Lines that cannot be read are this report's subject: the refusal names the record.
      if ((error as { code?: unknown } | null)?.code === "INVALID_HISTORY") throw error;
      return reportLinesResult(lines);
    }
    finally { inspected?.close(); }
  }
  // Founder decision 4cb: the identity the verifier was given is checked before anything else; a mismatch (or a file whose
  // identity cannot be read) stops here: nothing is re-pinned and no witness is asked.
  // The identity has its own read-only open, apart from the verification's: one more linear read, kept so the identity check
  // does not depend on the verification path (the coordinator's review of post5-08). The re-check after the verification
  // closes the window between the two reads.
  const expected = expectedIdentity(p);
  const rekorTrust = extraRekorTrustOf(p); // a wrong option stops here, before --accept-rollback re-pins
  let found: Identity | undefined, epochs: ReturnType<typeof readIdentity>["epochs"] = [], unreadable: { code: string; message: string; detail: string } | undefined;
  try { ({ identity: found, epochs } = readIdentity(path)); } catch (error) {
    if (!(error instanceof IronTrellisError)) throw error;
    unreadable = { code: error.code, message: describe(error.code, error.message, error.detail), detail: error.message };
  }
  afterIdentityForVerify();
  const mismatches = expected === undefined || found === undefined ? [] : mismatchesOf(expected, found);
  const stopped = mismatches.length > 0 || (expected !== undefined && unreadable !== undefined);
  const acceptRollback = flag(p, "accept-rollback"), allowUnpinned = flag(p, "allow-unpinned");
  // --accept-rollback re-pins (a write) through repin's locked path in the store (under the writer lock: resync, the
  // expected identity again, the witness guard, the pin and anchor log read afresh, the signer, the write), without asking
  // the witnesses for their findings; otherwise the remote witnesses are asked unless --no-remote.
  const remote = p.options.get("remote") !== false && !acceptRollback;
  const anchorsFile = str(p, "anchors-file") === undefined ? undefined : resolve(str(p, "anchors-file")!);
  if (anchorsFile !== undefined && !existsSync(anchorsFile)) throw withFields(new CliError("ANCHORS_NOT_FOUND", "no anchor log at the path given"), { anchorsFile });
  // The re-pin of --accept-rollback is attested with the owner key when the key file is there.
  const keyPath = ownerKeyPathFor(path);
  // 4ge defect 2: the re-pin is a write from a read command. Without the owner key it would leave an unattested pin, so
  // it is refused.
  if (acceptRollback && !stopped && !existsSync(keyPath)) {
    throw new CliError("OWNER_KEY_REQUIRED", "verify --accept-rollback re-pins the history with the owner key, and there is no owner key beside the history; nothing was written", { keyPath });
  }
  const signer: Signer | undefined = acceptRollback && !stopped && existsSync(keyPath) ? loadOwnerKeyFile(keyPath) : undefined;
  let report: OwnerVerification | undefined, thrown: { code: string; message: string; detail: string } | undefined = stopped ? unreadable : undefined;
  // KNOWN-ISSUES 98: the values given are judged again inside the verification, on the exact file it re-pins or asks the
  // witnesses about, before that write or request (a file replaced after the identity read above is refused there).
  const expect = expected === undefined ? {} : { ...(expected.historyId === undefined ? {} : { expectHistoryId: expected.historyId }), ...(expected.ownerKeys === undefined ? {} : { expectOwnerKeys: expected.ownerKeys }) };
  const acceptedBefore = rollbackAcceptedAt(path);
  if (!stopped) try {
    report = remote
      ? await verifyHistoryWithWitnesses(path, {
        allowUnpinned, ...expect, ...(anchorsFile === undefined ? {} : { anchorLogs: [localAnchorLog(anchorsFile)] }), ...(flag(p, "allow-unreachable-witness") ? { allowUnreachableWitness: true } : {}),
      })
      // Async: a signer without signHashSync (ssh-agent, command) attests the re-pin after the open; the report waits for it.
      : await verifyHistoryAsync(path, {
        acceptRollback, allowUnpinned, ...expect, ...(signer === undefined ? {} : { signer }), ...(anchorsFile === undefined ? {} : { anchorLogs: [localAnchorLog(anchorsFile)] }),
      });
  } catch (error) {
    // A damaged file is the verdict, not a command failure: report it with exit 1.
    if (!(error instanceof IronTrellisError)) throw error;
    // The 31 Oct 2026 security review: under --accept-rollback the re-pin goes through repin's locked path, so a witness
    // refusal there is the re-pin's refusal, reported as repin --accept-rollback reports it (REPIN_REFUSED, with the cause).
    if (acceptRollback && error.code === "ROLLBACK_DETECTED") {
      const detail = (error.detail ?? {}) as Record<string, unknown>, message = `repin refused: ${error.message}`;
      thrown = { code: "REPIN_REFUSED", message: describe("REPIN_REFUSED", message, { ...detail, reason: detail.reason ?? error.code, cause: error.code }), detail: message };
    } else thrown = { code: error.code, message: describe(error.code, error.message, error.detail), detail: error.message };
  }
  const acceptedNow = rollbackAcceptedAt(path), repinned = acceptedNow !== undefined && acceptedNow !== acceptedBefore;
  if (report !== undefined && displayPath !== path) report = { ...report, path: displayPath };
  // With values given: the file the verification judged must still be the one whose identity was checked (HISTORY_CHANGED).
  const changed = expected !== undefined && !stopped && found !== undefined && (report !== undefined || thrown !== undefined) ? changedSince(path, found, report?.head) : undefined;
  const identity = identityView(expected, found, mismatches, changed, laterOwnerKeys(expected, found, epochs));
  // Every anchor the history records is judged receipt by receipt: Rekor receipts offline with anchor verify's code
  // against the pinned Sigstore trust; local receipts against their entry in the anchor log they name. Only a history
  // that records an anchor is read again (bound to the verified head); any other is verified exactly as before.
  let rekor: ReturnType<typeof everydayRekorCheck>;
  let localChecks: readonly LocalAnchorReceiptCheck[] | undefined;
  const acceptedMissing = (): number => (localChecks ?? []).filter((c) => c.reason?.startsWith("LOCAL_ANCHOR_ENTRY_NOT_CHECKED:") === true).length;
  const rekorNotes: string[] = [], anchorFailures: string[] = [];
  if (report?.head !== undefined && report.anchors.length > 0) {
    let inspected: HistoryStore | undefined;
    try {
      inspected = openHistoryStore(path, { inspect: true, allowUnpinned: true, witness: false });
      const state = inspected.state();
      if (!sameHead(state.head, report.head)) rekorNotes.push("ANCHORS_NOT_CHECKED: the history changed while it was verified, so its anchor receipts were not checked");
      else {
        if (report.anchors.some((a) => a.anchor === "rekor-v2")) rekor = everydayRekorCheck(state, rekorTrust);
        if (report.anchors.some((a) => a.anchor === "local-head-file")) localChecks = checkLocalAnchorReceipts(state, { history: resolve(anchorsPathFor(path)), given: anchorsFile === undefined ? [] : [anchorsFile] });
      }
    } catch (error) {
      rekorNotes.push(`ANCHORS_NOT_CHECKED: the history could not be read again to check its anchor receipts (${error instanceof Error ? error.message : String(error)})`);
    } finally { try { inspected?.close(); } catch { /* the check's own read; cleanup cannot change the verdict */ } }
    for (const a of rekor?.anchors ?? []) if (!a.checked) rekorNotes.push(`REKOR_NOT_CHECKED: the Rekor anchor at position ${a.position}: ${a.reason!.slice("not checked: ".length)}`);
    // A local receipt whose readable log lacks its entry fails verify (LOCAL_ANCHOR_ENTRY_MISSING), unless the operator
    // chose --accept-missing-anchor-entries on this run (then not checked, and said); a different entry or a malformed
    // receipt always fails; an absent or unreadable log is not checked (said).
    if (localChecks !== undefined && flag(p, "accept-missing-anchor-entries")) {
      localChecks = localChecks.map((c) => (c.status === "FAILED" && c.reason!.startsWith("LOCAL_ANCHOR_ENTRY_MISSING:")
        ? Object.freeze({ ...c, status: "NOT_CHECKED" as const, reason: `LOCAL_ANCHOR_ENTRY_NOT_CHECKED: --accept-missing-anchor-entries was given on this run, so the missing entry is not checked (the operator's choice; nothing is stored): ${c.reason!.slice("LOCAL_ANCHOR_ENTRY_MISSING: ".length)}` })
        : c));
    }
    for (const c of localChecks ?? []) {
      if (c.status === "VERIFIED") continue;
      const code = c.reason!.split(":")[0]!, text = `${code}: the local anchor at position ${c.position}: ${c.reason!.slice(code.length + 2)}`;
      if (c.status === "NOT_CHECKED") rekorNotes.push(text);
      else anchorFailures.push(code === "LOCAL_ANCHOR_ENTRY_MISSING" ? `${text}; if that log was archived (after an accepted rollback), pass the archived copy with --anchors-file` : text);
    }
    // --require-timestamp: every Rekor anchor has both timestamps verified (T1 over the attestation, T2 over the checkpoint).
    if (flag(p, "require-timestamp")) {
      for (const a of report.anchors.filter((x) => x.anchor === "rekor-v2")) {
        const row = rekor?.anchors.find((x) => x.eventId === a.eventId);
        const missing = row === undefined || !row.checked ? ["the receipt was not checked"]
          : [["attestation", row.attestationTimestamp] as const, ["checkpoint", row.checkpointTimestamp] as const].filter(([, t]) => t.status !== "VERIFIED").map(([k, t]) => `no verified timestamp over the ${k} (${t.status})`);
        if (missing.length > 0) anchorFailures.push(`REKOR_TIMESTAMP_REQUIRED: --require-timestamp: the Rekor anchor at position ${a.head.position}: ${missing.join("; ")}`);
      }
    }
  }
  // Every anchor counted from its own receipt: verified, not checked, failed. A head that is not a prefix fails any kind;
  // a local anchor counts as its receipt's entry check says, a Rekor anchor as its receipt check says, and a custom
  // anchor's receipt is not read by verify (not checked).
  const anchorTally = report === undefined ? undefined : (() => {
    const counts = { verified: 0, notChecked: 0, failed: 0 };
    for (const a of report.anchors) {
      if (a.status !== "PREFIX_OK") { counts.failed += 1; continue; }
      const row = a.anchor === "rekor-v2" ? rekor?.anchors.find((x) => x.eventId === a.eventId) : undefined;
      const local = a.anchor === "local-head-file" ? localChecks?.find((x) => x.eventId === a.eventId) : undefined;
      const verdict = a.anchor === "rekor-v2" ? (row === undefined || !row.checked ? "NOT_CHECKED" : row.status === "VERIFIED" ? "VERIFIED" : "FAILED")
        : a.anchor === "local-head-file" ? (local?.status ?? "NOT_CHECKED") : "NOT_CHECKED";
      if (verdict === "VERIFIED") counts.verified += 1; else if (verdict === "FAILED") counts.failed += 1; else counts.notChecked += 1;
    }
    return Object.freeze({ ...counts, total: report.anchors.length });
  })();
  const anchorRequired = !flag(p, "require-anchor") || anchorTally === undefined ? undefined
    : anchorTally.total === 0 ? "ANCHOR_REQUIRED: --require-anchor: the history records no anchor"
      : anchorTally.verified < anchorTally.total ? `ANCHOR_REQUIRED: --require-anchor: ${anchorTally.total - anchorTally.verified} of ${anchorTally.total} anchors are not verified (${anchorTally.notChecked} not checked, ${anchorTally.failed} failed)` : undefined;
  const rekorFailures = [...(rekor?.failures ?? []), ...anchorFailures, ...(anchorRequired === undefined ? [] : [anchorRequired])];
  const ok = !stopped && changed === undefined && thrown === undefined && report !== undefined && report.ok && rekorFailures.length === 0;
  const failures = mismatches.length > 0 ? mismatches.map((m) => m.line) : [...(changed === undefined ? [] : [changed]), ...(report?.failures ?? []), ...rekorFailures], notes = [...(report?.notes ?? []), ...rekorNotes];
  const error = ok ? undefined : (changed === undefined ? undefined : { code: "HISTORY_CHANGED", message: changed.slice("HISTORY_CHANGED: ".length) }) ?? thrown ?? (mismatches.length > 0 ? { code: mismatches[0]!.code, message: mismatches.map((m) => m.line.slice(m.code.length + 2)).join("; ") } : undefined) ?? {
    code: report?.rollback === true ? "ROLLBACK_DETECTED" : "VERIFICATION_FAILED",
    message: `${failures.length === 1 ? "1 check failed" : `${failures.length} checks failed`}: ${failures.map(failureCode).join(", ")}`,
  };
  const view: VerifyView = {
    ok, path: report?.path ?? displayPath, failures, notes, ...(report === undefined ? {} : { report }), ...(error === undefined ? {} : { error }),
    ...(acceptRollback && !stopped ? { acceptRollback: { signed: signer !== undefined } } : {}), identity,
  };
  const warnings = witnessWarnings(report?.remoteWitnesses);
  // A-151.2 is an advisory listing, independent of the verification verdict. Bind the second read
  // to the exact verified head; a concurrent append must not silently mix two report snapshots.
  let warning: string | undefined;
  let repinnedState: ReplayState | undefined;
  let checkpointPolicies: Readonly<Record<string, unknown>> | undefined;
  let checkpointFindings: ReturnType<typeof checkpointPolicyListings> = [];
  // Known issue 22: a succession whose retire step is written and whose transfer is not (other authority-granting
  // control events are refused until it completes or is abandoned). Read with the same snapshot, at the verified head.
  let successions: ReturnType<typeof successionsInProgress> | undefined;
  let due: ReturnType<typeof checkpointDue> | undefined;
  let rotationMissing: ReturnType<typeof rotationCheckpointMissing> | undefined;
  let dispositions: ReturnType<typeof dispositionsSummary> | undefined;
  // 4ge R7 (Astra-Sec MEDIUM, D1): every disposition in the signed history, with its notice resolved.
  let recordedDispositions: { position: unknown; path: unknown; outcome: unknown; recordedFrom: unknown; noticeId: string; notice: ReturnType<typeof noticeOf> }[] = [];
  if (report?.format === TRELLIS2_FORMAT) {
    let inspected: HistoryStore | undefined;
    try {
      inspected = openHistoryStore(path, { inspect: true, allowUnpinned });
      const state = inspected.state();
      if (report.head === undefined || !sameHead(state.head, report.head)) {
        checkpointPolicies = { status: "UNAVAILABLE", reason: "HISTORY_CHANGED" };
      } else {
        warning = recoveryWarning(state);
        if (acceptRollback && ok) repinnedState = state;
        checkpointFindings = checkpointPolicyListings(state.ownerKeyEpochs);
        checkpointPolicies = { status: "LISTED", head: state.head, policies: checkpointFindings };
        successions = successionsInProgress(state);
        due = cosignedCheckpointDue(state);
        rotationMissing = rotationCheckpointMissing(state, inspected.pinnedHead() ?? undefined);
      }
      dispositions = dispositionsSummary(path, state);
      // 4ge R8 (Astra-Sec's R7 delta, finding 3): the notice text from the local logs, matched to each signed record.
      const carried = signedNoticeLookup(path, state.eventHistoryHashes[0]);
      recordedDispositions = [...state.overrideDispositions.values()].map((r) => {
        const d = r as Readonly<Record<string, unknown>>;
        const c = carried(d);
        return { position: d.position, path: d.path, outcome: d.outcome, recordedFrom: d.recordedFrom, noticeId: String(d.noticeId), notice: noticeOf(String(d.noticeId), String(d.noticeSha256), c.text, c.note) };
      });
    } catch {
      checkpointPolicies = { status: "UNAVAILABLE", reason: "READ_UNAVAILABLE" };
    } finally { try { inspected?.close(); } catch { /* Advisory cleanup cannot change verification. */ } }
  }
  // The relaxed re-pin must pass its own identity and witness checks before a separate upgrade.
  const upgradedAfterPin = repinnedState !== undefined && await offerRecoveryUpgrade(g, repinnedState);
  return {
    json: { ...(upgradedAfterPin ? { upgradedAfterVerification: true } : {}), ok, path: view.path, failures, notes, warnings, identity, ...(warning === undefined ? {} : { recoveryWarning: warning }), ...(report === undefined ? {} : { report }), ...(error === undefined ? {} : { error }), ...(checkpointPolicies === undefined ? {} : { checkpointPolicies }),
      ...(successions === undefined || successions.length === 0 ? {} : { successionsInProgress: successions }),
      ...(due === undefined ? {} : { checkpointDue: due }),
      ...(rotationMissing === undefined ? {} : { rotationCheckpointMissing: rotationMissing }),
      ...(dispositions === undefined ? {} : { dispositions }),
      ...(recordedDispositions.length === 0 ? {} : { recordedDispositions }),
      ...(rekor === undefined ? {} : { rekor: { trust: "the Sigstore production and staging logs, timestamp authorities and default witnesses this release pins", anchors: rekor.anchors } }),
      ...(anchorTally === undefined || anchorTally.total === 0 ? {} : { anchorSummary: { verified: anchorTally.verified, notChecked: anchorTally.notChecked, failed: anchorTally.failed } }),
      ...(flag(p, "accept-missing-anchor-entries") ? { acceptMissingAnchorEntries: { given: true, accepted: acceptedMissing() } } : {}) },
    render: (s, out) => {
      renderVerify(s, out, view);
      if (upgradedAfterPin) out.add("The signed upgrade to 2.4 follows this verified head.");
      else if (warning !== undefined) out.add(warning);
      if (acceptRollback) out.add(s.strong(`  --accept-rollback: ${!repinned ? "nothing was re-pinned" : `the file was re-pinned as it is${report?.pinnedAttestation === "VERIFIED" ? ", with the owner key" : ""}`}; the remote witnesses were NOT asked (irontrellis repin --accept-rollback asks them)`));
      { const line = dispositions === undefined ? undefined : dispositionsLine(dispositions); if (line !== undefined) out.add(line); }
      for (const r of recordedDispositions) {
        out.add(`  disposition at ${String(r.position)}: ${String(r.path)} (${String(r.outcome)}, ${String(r.recordedFrom)})`);
        for (const line of noticeLines(r.notice, r.noticeId, "    ")) out.add(r.notice.status === "FOUND" ? line : s.strong(line));
      }
      if (anchorTally !== undefined && anchorTally.total > 0) out.add(`  anchors: ${anchorTally.verified} verified, ${anchorTally.notChecked} not checked, ${anchorTally.failed} failed`);
      if (flag(p, "accept-missing-anchor-entries")) out.add(s.strong(`  --accept-missing-anchor-entries: you chose, on this run, to count ${acceptedMissing()} local anchor${acceptedMissing() === 1 ? "" : "s"} whose log entry is missing as not checked (nothing is stored)`));
      if (rekor !== undefined) {
        out.add(`  Rekor anchors, checked offline against the Sigstore trust this release pins${list(p, "log-key") === undefined && list(p, "tsa-chain") === undefined ? "" : " and the logs and authorities given"}:`);
        for (const a of rekor.anchors) {
          out.add(`    ${(a.checked ? a.status : "NOT CHECKED").padEnd(12)}  position ${a.position} · ${a.format}${a.logIndex === null ? "" : ` · entry ${a.logIndex}`}${a.log === null ? "" : ` in ${a.log.origin}`}${a.checkpoint === null ? "" : ` · checkpoint size ${a.checkpoint.size}`}`);
          if (!a.checked) out.add(`      ${a.reason}`);
          else for (const line of rekorRowLines(a, list(p, "witness") === undefined, "      ")) out.add(line);
        }
        out.add(s.paint(`  ${REKOR_MEANING}`, "secondary"));
      }
      for (const finding of checkpointFindings) out.add(`  Checkpoint policy at position ${finding.fromPosition}: requires ${finding.checkpointThreshold} signatures; ${finding.nonAgentCredentials} non-AGENT credentials. Committee loss may block checkpoints (A-151; advisory only).`);
      if (checkpointPolicies?.status === "UNAVAILABLE") out.add(`  Checkpoint policy listing unavailable: ${String(checkpointPolicies.reason)} (advisory only).`);
      for (const succession of successions ?? []) out.add(s.strong(`  succession in progress: step ${succession.step} of ${succession.steps} (handover ${succession.handoverId}); other authority-granting owner events wait until it completes or is abandoned`));
      if (due !== undefined) out.add(s.strong(checkpointDueLine(due)));
      if (rotationMissing !== undefined) out.add(s.strong(`  ROTATION_CHECKPOINT_MISSING: ${rotationMissing.message}`));
    },
    exit: ok ? 0 : 1,
  };
}

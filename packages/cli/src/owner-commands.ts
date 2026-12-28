/** The commands of the owner: keys, recovery, policy options and the owner's status. */
import { withFields } from "./refusal-text.ts";
import { inputError } from "./input-rows.ts";
import { existsSync } from "node:fs";
import { readInputFileSync, resolveInputPath } from "@ramex-labs/irontrellis/platform";
import { resolve } from "node:path";
import { loadNextOwnerKeyFile, nextOwnerKeyPathFor, openHistoryStore, openLocalOwner, ownerKeyPathFor, ownerKeyStatusOf, parsePublicKey, referenceSigner, rotationThreshold, type OwnerRecoveryPlan, type HistoryHead, type OwnerKeyStatus, logImports, readDispositionLog, checkpointPolicyListings, canonicalEncode, acceptsOverrideDispositions, IronTrellisError, ownerKeysAt, pendingRotationPathFor, readPendingRotation, type OwnerKey, type OwnerPolicy, type PendingRotationRecord, type SignatureScheme } from "@ramex-labs/irontrellis";
import { EarlierKeyChangeRecorded, onlyUnlessRecorded, resultRecordedAlone, settleKeyChange } from "@ramex-labs/irontrellis/internal-operator";
import { UsageError, flag, list, num, positionals, str, type Parsed } from "./args.ts";
import { CliError, codeOf, writeStderr, writableFormat, historyPath, openReader, write, writerProfile, writtenUnattested, type Global, type Writer } from "./history.ts";
import { refuseOwnerWriteHeapFor } from "./history.ts";
import { ownerCredential } from "./dispositions-commands.ts";
import { historyOverrideContext, recoveryVersionRefusal, usesOf, withOverrides, type OverrideRun } from "./overrides.ts";
import { plural, shellWord, type Lines, type Style } from "./output.ts";
import { OWNER_KEY_HELD, custodyLine, ownerKeyStep, publicKeyFlag, readReferenceFile } from "./custody.ts";
import { PUBLISH_FIRST_KEYS, headLine, renderOwnerKeyWarnings, renderOwnerStatus, ownerKeyBackup } from "./render.ts";
import { command, id, o, readAnswer } from "./command-parts.ts";

// ---------------------------------------------------------------- owner keys

/** Format 2 (A-91, A-96.4): the owner approval policy a rotation sets. Without either flag a key rotation keeps only the default. */
const policyOptions = [
  o("owner-policy", "string", "format 2: the owner approval policy the new owner keys get, as a JSON file ({\"threshold\": 2, …}, docs/HISTORY-FORMAT.md §15); restate the policy in force to keep it", { value: "<file>" }),
  o("reset-policy", "boolean", "format 2: return the owner approval policy to the default (any one owner key signs); a rotation under a policy is refused without --owner-policy or this flag"),
];
function policyFlags(p: Parsed): { ownerPolicy?: OwnerPolicy; resetPolicy?: true } {
  const file = str(p, "owner-policy");
  if (file !== undefined && flag(p, "reset-policy")) throw new UsageError("give the owner approval policy once: --owner-policy <file> or --reset-policy");
  if (flag(p, "reset-policy")) return { resetPolicy: true };
  if (file === undefined) return {};
  let value: unknown;
  try { value = JSON.parse(readInputFileSync(resolveInputPath(file)).toString("utf8")); /* named by the operator: may be a pipe */ } catch (error) { if ((error as { code?: unknown } | null)?.code === "INPUT_TOO_LARGE") throw error; throw withFields(new UsageError(`--owner-policy: cannot read a JSON policy from the file (${String((error as { code?: unknown } | null)?.code ?? "not JSON")})`), { file }); }
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw withFields(new UsageError('--owner-policy: the file must hold a JSON object such as {"threshold": 2}'), { file });
  return { ownerPolicy: value as OwnerPolicy };
}

/** A-151: the current policy's checkpoint dependency, listed after owner writes without changing their validity. */
const currentCheckpointPolicies = (st: ReturnType<typeof ownerKeyStatusOf>) => checkpointPolicyListings([
  { fromPosition: st.fromPosition, keys: st.ownerKeys, ...(st.ownerPolicy === null ? {} : { policy: st.ownerPolicy }) },
]);
const checkpointPolicyMessages = (st: ReturnType<typeof ownerKeyStatusOf>): readonly string[] => currentCheckpointPolicies(st).map(
  (p) => `Checkpoint policy at position ${p.fromPosition}: requires ${p.checkpointThreshold} signatures; ${p.nonAgentCredentials} non-AGENT credentials. Committee loss may block checkpoints (A-151; advisory only).`,
);
/**
 * ROTATED-RESUME-01: what a key change (owner rotate-key, owner recover) reports about its checkpoint signed by the new
 * keys: its event id, or why it was held back (a policy that needs co-signers, a witness check due) and the command that writes it.
 */
/** What follows a key change in the history: its disposition records (same append), then its checkpoint (ROTATED-RESUME-01). */
const followers = (records: number, checkpointEventId: string | undefined): string => {
  const parts = [records === 0 ? undefined : records === 1 ? "its disposition record" : `its ${records} disposition records`, checkpointEventId === undefined ? undefined : "its checkpoint"].filter((w) => w !== undefined);
  // Neither (the head moved past the key change for another reason, e.g. another writer): never an empty "follow".
  if (parts.length === 0) return "later events follow";
  return `${parts.join(", then ")} follow${parts.length === 1 && records <= 1 ? "s" : ""}`;
};
const keyChangeCheckpointJson = (result: { checkpointEventId?: string; checkpoint?: unknown }, status: { rotationCheckpointMissing?: unknown }) => ({
  checkpointEventId: result.checkpointEventId ?? null, checkpoint: result.checkpoint ?? null, rotationCheckpointMissing: status.rotationCheckpointMissing ?? null,
});
const renderKeyChangeCheckpoint = (s: Style, out: Lines, result: { checkpointEventId?: string; checkpoint?: { reason?: string } }, status: { rotationCheckpointMissing?: { message: string } }): void => {
  // A checkpoint is a resume root only for the keys that signed it (A-19.3): each key still without one is named below.
  if (result.checkpointEventId !== undefined) out.add(`  ${s.paint("checkpoint ", "secondary")}  ${result.checkpointEventId} (an open holding a key that signed it resumes from it)`);
  if (status.rotationCheckpointMissing !== undefined) out.add(s.strong(`ROTATION_CHECKPOINT_MISSING${result.checkpoint?.reason === undefined ? "" : ` (${result.checkpoint.reason})`}: ${status.rotationCheckpointMissing.message}`));
};
/** What `init`, `owner rotate-key` and `owner commit-next-key` report about the next key (pre-rotation). */
export const nextKeyView = (st: ReturnType<typeof ownerKeyStatusOf>) => ({
  nextKeyCommitted: st.commitment !== null, nextKeyDigests: st.commitment?.nextKeyDigests ?? null,
  nextKeyFile: st.nextKeyFile?.state === "COMMITTED" ? st.nextKeyFile.path : null, warnings: st.warnings, checkpointPolicies: currentCheckpointPolicies(st),
});

/** After a key change that leaves no owner key file beside the history: per new owner key, the commands that make it one. `null`: a key file is there. */
type OwnerKeySteps = readonly ReturnType<typeof ownerKeyStep>[] | null;
function renderOwnerKeySteps(s: Style, out: Lines, steps: OwnerKeySteps, keyPath: string): void {
  if (steps === null) return;
  out.add(`  ${s.paint("next       ", "secondary")}  no owner key file beside the history now: further owner writes here need a key of the new set as ${keyPath}`);
  if (steps.length > 1) out.add("Put one of these keys there. Where the policy needs more signatures, the others sign with irontrellis cosign.");
  for (const step of steps) {
    out.add(`${step.keyId}, ${OWNER_KEY_HELD[step.held]}:`);
    if (step.commands.some((line) => /[\p{Cc}\p{Zl}\p{Zp}]/u.test(line))) out.add(`A path cannot be printed on one line. Write the reference yourself: irontrellis signer ref --key-id ${step.keyId}`);
    else out.add(...step.commands);
  }
  out.add("If the coding-agent hook uses this history: for a key in an ssh-agent add --agent-socket with a path that stays the same at every login, and afterwards run irontrellis-hook install again.");
}

/** The change of the owner keys prepared for this history and not settled, if any (`<history>.rotation.pending.json`). */
function preparedKeyChange(g: Global): PendingRotationRecord | undefined {
  try { return readPendingRotation(pendingRotationPathFor(historyPath(g))) ?? undefined; } catch { return undefined; } // unreadable: the command itself answers for it
}
/**
 * An earlier change of the owner key that was prepared here and is not settled (`<history>.rotation.pending.json`): `owner rotate-key` finishes that one
 * and stops there. The owner who runs it again after a lost answer wants one new key; going on would replace the key twice.
 * Recorded: what was finished. `undefined`: there is none, every witness refused it, or it only committed a next key, so the
 * change asked for now is made. Not decided yet: refused as Core refuses it, except with `--emergency`, which records that prepared change;
 * `undecided` then names it, and the write goes by it (Core's onlyUnlessRecorded): completed at any moment before, nothing more is changed.
 * `owner recover` does the same with `recovery`: it settles the change also without an owner key in force, and it stops after
 * whatever was recorded, a commitment alone included: it goes on to its own recovery only when nothing was. Without an owner key
 * file beside the history the answer has the steps that make one.
 */
async function finishEarlierKeyChange(g: Global, emergency: boolean, { event: prepared, head }: PendingRotationRecord, recovery?: Readonly<{ steps: (status: OwnerKeyStatus, keys: readonly OwnerKey[], keyPath: string) => OwnerKeySteps }>) {
  const eventId = prepared.id;
  const recorded = (w: Writer) => {
    const events = w.owner.exportHistory(), position = events.findIndex((event) => event.id === eventId);
    if (position === -1) return undefined;
    const event = events[position]!, status = w.owner.ownerKeyStatus(), before = ownerKeysAt(w.reader.state, position), after = event.data.ownerKeys as readonly OwnerKey[];
    const added = after.filter((key) => before.every((old) => old.keyId !== key.keyId)).map((key) => key.keyId), retired = before.filter((old) => after.every((key) => key.keyId !== old.keyId)).map((key) => key.keyId);
    return { eventId, event, position, added, retired, status, historyHead: w.owner.observe().head };
  };
  const done = await write(g, async (w) => {
    if (recovery !== undefined) settleKeyChange(w.owner);
    if (recorded(w) === undefined) {
      try { await w.owner.flush(); } catch (error) {
        const written = recorded(w);
        if (written !== undefined) throw writtenUnattested(error, written) ?? error;
        if (!emergency || codeOf(error).code !== "WITNESS_UNAVAILABLE") throw error;
      }
    }
    const waiting = w.owner.witnessStatus()?.rotationPending;
    if (waiting !== undefined && waiting.eventId === eventId && !emergency) {
      const { position, keyFile, keyFileGone, undecided } = waiting, needed = rotationThreshold(w.reader.state.ownerKeyEpochs.at(-1)?.policy);
      throw new IronTrellisError("WITNESS_UNAVAILABLE", false, undefined, { reason: "ROTATION_PENDING", ...(recovery === undefined ? { earlierKeyChange: true } : {}), position, pendingPath: pendingRotationPathFor(w.reader.path), ...(keyFile === undefined ? {} : { keyFile, keyFileGone }), ...(undecided === undefined ? {} : { undecided }), ...(needed > 1 ? { signaturesNeeded: needed } : {}), ...(w.owner.witnessStatus()?.policy.requireOnOpen === true ? { requireOnOpen: true } : {}), ...(w.owner.witnessStatus()?.ownerKeyed === false ? { noOwnerKey: true } : {}) });
    }
    const written = recorded(w);
    return written === undefined ? undefined : { ...written, keyPath: ownerKeyPathFor(w.reader.path) };
  });
  if (done === undefined) return { undecided: eventId };
  if (done.added.length === 0 && recovery === undefined) return undefined; // (a new key never has an earlier key's id: core's ownerKeyRotationFailure)
  const { event, position, added, retired, status, historyHead } = done, keyId = added[0], recovered = status.lastRecovery?.eventId === eventId;
  const signedBy = (event.data.controlAuthorization as { keyId?: string } | undefined)?.keyId ?? null;
  const held = status.custody.find((c) => c.role === "current" && c.keyId === keyId), old = status.custody.find((c) => c.role === "retired" && c.keyId !== undefined && retired.includes(c.keyId));
  const ownerKeySteps = (added.length === 0 ? undefined : recovery)?.steps(status, event.data.ownerKeys as readonly OwnerKey[], done.keyPath) ?? null;
  return {
    json: {
      ...(recovery === undefined ? { rotated: true } : recovered ? { recovered: true } : { rotated: added.length + retired.length > 0 }), finishedEarlierChange: true, ...(recovery === undefined ? {} : { ownerKeySteps }),
      eventId: done.eventId, head, historyHead, signedBy, keyId: keyId ?? null, ownerKeys: status.ownerKeys.map((k) => k.keyId), retired,
      fromPosition: position + 1, keyFile: held?.path ?? null, retiredKeyFile: old?.path ?? null, reason: event.data.reason ?? null, custody: status.custody,
      retiredKeyNeeded: retired.length === 0 ? null : RETIRED_KEY_NEEDED,
      ...keyChangeCheckpointJson({}, status), ...nextKeyView(status),
    },
    render: (s: Style, out: Lines): void => {
      out.add(`FINISHED  an earlier owner key change: ${added.length > 0 ? `${retired.length === 0 ? "added" : retired.join(", ")} → ${added.join(", ")}` : retired.length > 0 ? `${retired.join(", ")} retired` : "the owner keys stay as they were"}`);
      out.add(`  ${s.paint("event      ", "secondary")}  ${done.eventId} · signed by ${signedBy ?? "—"}`);
      out.add(`  ${s.paint("head       ", "secondary")}  ${headLine(historyHead)}${historyHead.position === position ? "" : ` (the key change is at position ${position})`}`);
      out.add(`  ${s.paint("owner keys ", "secondary")}  ${status.ownerKeys.map((k) => k.keyId).join(", ")} from position ${position + 1}`);
      if (held?.path !== undefined) out.add(`  ${s.paint("key file   ", "secondary")}  ${held.path}${held.holder === "reference" ? " (a reference: no secret on this host)" : " (mode 0600 — keep it private)"}`);
      out.add(s.strong("It was prepared by an earlier run and is recorded now. This run made no further key change and used none of its options. " + (recovery === undefined ? "For one more new key, run irontrellis owner rotate-key again." : recovered ? "Run irontrellis owner recover again only for one more recovery." : "If the owner keys above are lost, run irontrellis owner recover again.")));
      renderOwnerKeySteps(s, out, ownerKeySteps, done.keyPath);
      if (retired.length > 0) out.add(s.paint(`Keep the retired key (${retired.join(", ")}) ${RETIRED_KEY_NEEDED}.`, "secondary"));
      renderKeyChangeCheckpoint(s, out, {}, status);
      renderOwnerKeyWarnings(s, out, status.warnings);
      for (const message of checkpointPolicyMessages(status)) out.add(message);
    },
  };
}
/**
 * `withDisposition` for `owner rotate-key` and `owner commit-next-key`. With --emergency the command may only record a change sealed by an
 * earlier run. That one is written first, in an append of its own, so no SAME_APPEND record can name it: the override's line in the
 * disposition log is closed and recorded from there (LOG_IMPORT), as `irontrellis dispositions record` does. `owed`: why that is still to do; the
 * key change is recorded all the same.
 */
async function withKeyChangeOverride<T extends Readonly<{ result: Readonly<{ eventId: string }>; status: OwnerKeyStatus; historyHead: HistoryHead }>>(w: Writer, run: OverrideRun, body: () => Promise<T>): Promise<Readonly<{ result: T; recordedIds: readonly string[]; owed?: string }>> {
  try { return await w.owner.withDisposition(run.sameAppendAll(), body); } catch (error) {
    const alone = resultRecordedAlone(error) as T | undefined;
    if (alone === undefined) throw error;
    const recordedIds: string[] = [];
    let owed: string | undefined;
    try {
      const unclosed = run.finish("done", { eventIds: [alone.result.eventId], head: alone.historyHead });
      if (unclosed !== undefined) owed = "its line in the disposition log could not be closed";
      else {
        const state = w.reader.store.state(), mine = new Set(run.intents.map((i) => i.intentId));
        const { imports } = logImports(readDispositionLog(run.logPath), state.eventHistoryHashes[0]!, (id) => !mine.has(id) || state.overrideDispositions.has(id), ownerCredential(state));
        if (imports.some((i) => i.intentSignature !== "VERIFIED" || i.outcomeSignature !== "VERIFIED")) owed = "its line in the disposition log is not signed by an owner key of this history";
        else for (const one of await w.owner.importDispositions(imports.map((i) => i.data))) recordedIds.push(one.eventId);
      }
    } catch (failure) {
      const { code } = codeOf(failure);
      if (code === "COMMITTED_WITH_FINDING") throw failure; // recorded, and a finding that must not be passed over
      owed = code;
    }
    return { result: { ...alone, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head }, recordedIds,
      ...(owed === undefined ? {} : { owed: `The owner key change is recorded (event ${alone.result.eventId}). The record of this override is not confirmed in the signed history (${owed}). Do not run this command again. Look first, then record it: irontrellis dispositions record --dry-run --history ${shellWord(w.reader.path)} --disposition-log ${shellWord(run.logPath)}` }) };
  }
}
/** Until when a retired key file is needed: it signs the rotation-head statement for any witness that has not recorded the rotation yet. */
const RETIRED_KEY_NEEDED = "until every witness bound to the history has recorded the rotation (witness status: pendingRotations 0)";

export const ownerRotateKey = command("owner rotate-key", "owner rotate-key [--next-key <file> | --next-key-ref <file>] [--new-next-public-key <key> | --new-next-key-ref <file>] [--reason <text>] [--key-id <id>] [--emergency] [--owner-policy <file> | --reset-policy]", "replace the owner key: record OWNER_KEYS_ROTATED signed by the current key; with a committed next key, that key becomes the owner key and a fresh next key is committed. With bound witnesses, every bound witness first records the prepared rotation (two phases)", [], [
  o("next-key", "string", "the next-key file holding the key the owner keys in force committed to (default <history>.owner-next-key.json when it is there): bring it back from offline storage for the rotation", { value: "<file>" }),
  o("next-key-ref", "string", "the committed next key is held by a signer: this next-key reference names it (irontrellis signer ref --next); the signer signs the revealed key's proof and the key becomes the owner key, still held by that signer", { value: "<file>" }),
  o("new-next-public-key", "string", "commit the new owner key set to this next key (ssh-ed25519 AAAA… or 0x + 64 hex), held off this host; nothing is written for it (default: a fresh next-key file)", { value: "<key>" }),
  o("new-next-key-ref", "string", "commit the new owner key set to the key this reference names; the reference becomes <history>.owner-next-key.json", { value: "<file>" }),
  o("emergency", "boolean", "rotate locally first and deliver to the witnesses afterwards (queue, key-event bundle): for a leaked key while a bound witness is down; a pre-rotated rotation later supersedes whatever the old key signed at that witness meanwhile"),
  o("reason", "string", "why the key is replaced, recorded in the event (version set 2.3: one line, up to 200 characters; before 2.3: 1..256 bytes). With --emergency or --reset-policy it is also your override comment, and required when not on a terminal", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  id("key-id", "string", "id of the new owner key (default the id the next-key file proposes, or the next free owner:N)", { value: "<id>" }),
  ...policyOptions,
], async (p, g) => {
  positionals(p, []);
  const reason = str(p, "reason"), keyId = str(p, "key-id"), policy = policyFlags(p);
  if (p.options.has("next-key") && p.options.has("next-key-ref")) throw new UsageError("give the committed next key once: --next-key <file> or --next-key-ref <file>");
  const nextKeyFlag = p.options.has("next-key-ref") ? "next-key-ref" : "next-key";
  const nextKeyFile = str(p, nextKeyFlag) === undefined ? undefined : resolve(str(p, nextKeyFlag)!);
  if (nextKeyFile !== undefined && !existsSync(nextKeyFile)) throw withFields(new CliError("NEXT_KEY_NOT_FOUND", `no next-key ${nextKeyFlag === "next-key-ref" ? "reference" : "file"} at the path given`), { nextKeyFile });
  // A next-key reference is a next-key file too (the owner API reads both): --next-key-ref only checks that it is one.
  if (nextKeyFile !== undefined && nextKeyFlag === "next-key-ref") readReferenceFile(nextKeyFile, "next-key-ref");
  if (p.options.has("new-next-public-key") && p.options.has("new-next-key-ref")) throw new UsageError("give the new next key once: --new-next-public-key or --new-next-key-ref");
  const newNextPublicKey = publicKeyFlag(p, "new-next-public-key");
  const newNextKeyReference = str(p, "new-next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "new-next-key-ref")!, "new-next-key-ref");
  const prepared = preparedKeyChange(g), earlier = prepared === undefined ? undefined : await finishEarlierKeyChange(g, flag(p, "emergency"), prepared);
  if (earlier !== undefined && !("undecided" in earlier)) return earlier;
  const rotate = async (w: Parameters<Parameters<typeof write>[1]>[0], why: string | undefined) => {
    writableFormat(w.reader.store, "owner rotate-key");
    if (earlier?.undecided !== undefined && prepared !== undefined) {
      const before = ownerKeysAt(w.reader.state, prepared.head.position), after = prepared.event.data.ownerKeys as readonly OwnerKey[];
      if (after.some((key) => before.every((old) => old.keyId !== key.keyId))) onlyUnlessRecorded(w.owner, earlier.undecided); // not a commit-next-key
    }
    const result = await w.owner.rotateOwnerKey({
      ...(why === undefined ? {} : { reason: why }), ...(keyId === undefined ? {} : { keyId }), ...(nextKeyFile === undefined ? {} : { nextKeyFile }), ...(flag(p, "emergency") ? { emergency: true } : {}),
      ...(newNextPublicKey === undefined ? {} : { newNextPublicKey }), ...(newNextKeyReference === undefined ? {} : { newNextKeyReference }), ...policy,
    });
    const event = w.owner.exportHistory().find((e) => e.id === result.eventId);
    const signedBy = (event?.data.controlAuthorization as { keyId?: string } | undefined)?.keyId ?? null;
    // `result.head` is the rotation's own head; a disposition record in the same append puts the history's head after it.
    // 69c0edd: the canonical history the writer opened (not the path as typed) names the key files.
    return { result, signedBy, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head, history: w.reader.path, reason: event?.data.reason as string | undefined };
  };
  // 4ge: --emergency and --reset-policy are overrides. Their notices are shown, one comment is taken (it is also the
  // event's reason, ruling 1), and one disposition per flag goes in the rotation's own append.
  const uses = usesOf(p, [["owner rotate-key --emergency", "emergency"], ["owner rotate-key --reset-policy", "reset-policy"]]);
  let dispositionIds: readonly string[] = [], usedReason = reason, owed: string | undefined;
  let done: Awaited<ReturnType<typeof rotate>>;
  try {
    if (uses.length === 0) done = await write(g, (w) => rotate(w, reason));
    else {
      const over = await withOverrides(await historyOverrideContext(p, g, uses), (run) =>
        write(g, (w) => withKeyChangeOverride(w, run, () => rotate(w, run.reason))),
      (r) => ({ eventIds: [r.result.result.eventId, ...r.recordedIds], head: r.result.historyHead }));
      for (const warning of over.warnings) writeStderr(`${warning}\n`);
      done = over.result.result; dispositionIds = over.result.recordedIds; usedReason = over.run.reason; owed = over.result.owed;
      if (owed !== undefined) writeStderr(`${owed}\n`);
    }
  } catch (error) {
    if (!(error instanceof EarlierKeyChangeRecorded) || prepared === undefined) throw error;
    const finished = await finishEarlierKeyChange(g, false, prepared);
    if (finished === undefined || "undecided" in finished) throw error;
    return finished;
  }
  const { result, signedBy, status, historyHead, history } = done;
  /** With --emergency: the change that an earlier run prepared, and no other. */
  const finished = result.earlierChangeEventId === result.eventId;
  if (finished) usedReason = done.reason;
  // The file the committed key came from: the default next-key path was replaced by the fresh next key; any other copy now holds the owner key in force.
  const source = finished ? undefined : nextKeyFile ?? (result.preRotated ? nextOwnerKeyPathFor(history) : undefined);
  const sourceNowOwnerKey = source !== undefined && source !== nextOwnerKeyPathFor(history);
  return {
    ...(owed === undefined ? {} : { exit: 4 }), // recorded, and a step after it is owed (error-output.ts)
    json: {
      rotated: true, ...(finished ? { finishedEarlierChange: true } : {}), eventId: result.eventId, head: result.head, historyHead, signedBy, keyId: result.keyId, ownerKeys: result.ownerKeys.map((k) => k.keyId), retired: result.retired,
      fromPosition: result.fromPosition, keyFile: result.keyFile ?? null, retiredKeyFile: result.retiredKeyFile ?? null, reason: usedReason ?? null,
      custody: status.custody,
      retiredKeyNeeded: result.retiredKeyFile === undefined ? null : RETIRED_KEY_NEEDED,
      preRotated: result.preRotated, nextKeySource: result.preRotated ? source ?? null : null,
      emergency: result.emergency === true, witnesses: result.witnesses ?? null, rotationIncomplete: result.rotationIncomplete ?? null, bundle: result.bundle ?? null, keyEventBundle: result.keyEventBundle ?? null,
      dispositionEventIds: dispositionIds, ...(owed === undefined ? {} : { dispositionOwed: owed }),
      ...keyChangeCheckpointJson(result, status),
      ...nextKeyView(status),
    },
    render: (s, out) => {
      out.add(`${finished ? "FINISHED  an earlier owner key change:" : "ROTATED  owner key"} ${result.retired.length === 0 ? "added" : result.retired.join(", ")} → ${result.keyId}${result.preRotated ? " (pre-rotated: the committed next key)" : ""}`);
      out.add(`  ${s.paint("event      ", "secondary")}  ${result.eventId} · signed by ${signedBy ?? "—"}`);
      out.add(`  ${s.paint("head       ", "secondary")}  ${headLine(historyHead)}${historyHead.position === result.head.position ? "" : ` (the rotation is at position ${result.head.position}; ${followers(dispositionIds.length, result.checkpointEventId)})`}`);
      out.add(`  ${s.paint("owner keys ", "secondary")}  ${result.ownerKeys.map((k) => k.keyId).join(", ")} from position ${result.fromPosition}`);
      if (finished) out.add(s.strong("It was prepared by an earlier run and is recorded now. This run made no other key change. For one more new key, run irontrellis owner rotate-key again."));
      const newKey = status.custody.find((c) => c.role === "current" && c.keyId === result.keyId);
      if (result.keyFile !== undefined && newKey?.holder === "reference") out.add(`  ${s.paint("key file   ", "secondary")}  ${result.keyFile} → a reference: the new owner key is held by ${newKey.description} (no secret on this host)`);
      else if (result.keyFile !== undefined) out.add(`  ${s.paint("key file   ", "secondary")}  ${result.keyFile} (mode 0600 — keep it private)`);
      if (result.retiredKeyFile !== undefined) out.add(`  ${s.paint("retired    ", "secondary")}  ${result.retiredKeyFile} (mode 0600)`);
      const nextCustody = status.custody.find((c) => c.role === "next");
      if (result.nextKeyFile !== undefined && nextCustody?.holder === "reference") out.add(`  ${s.paint("next key   ", "secondary")}  committed · held by ${nextCustody.description} · ${result.nextKeyFile} is a reference`);
      else if (result.nextKeyFile !== undefined) out.add(`  ${s.paint("next key   ", "secondary")}  ${result.nextKeyFile} (mode 0600 — the only key that can rotate the new owner key)`);
      else if (result.nextKeyDigests !== undefined) out.add(`  ${s.paint("next key   ", "secondary")}  committed${newNextPublicKey === undefined ? "" : " · public key only (IronTrellis did not receive its private half)"}`);
      if (result.witnesses !== undefined) {
        const w = result.witnesses;
        out.add(`  ${s.paint("witnesses  ", "secondary")}  two-phase: recorded by ${w.accepted.length === 0 ? "none" : w.accepted.join(", ")} before the local append${w.refused.length === 0 ? "" : ` · refused by ${w.refused.map((r) => `${r.url} (${r.code})`).join(", ")}`}${w.unknown.length === 0 ? "" : ` · no answer from ${w.unknown.map((u) => u.url).join(", ")}`}`);
      } else if (result.emergency === true) {
        out.add(`  ${s.paint("witnesses  ", "secondary")}  ${result.rotationIncomplete === true ? s.strong("delivered afterwards (emergency): queued for the witnesses that do not have it yet") : "delivered afterwards"}`);
      }
      if (result.bundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${result.bundle} (hand it to a witness operator: irontrellis-witness import-key-events)`);
      else if (result.keyEventBundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${bundleNotWritten(result.keyEventBundle)}`);
      if (result.rotationIncomplete === true) {
        out.add(s.strong("ROTATION INCOMPLETE: a bound witness has not recorded this rotation yet, and until it does it still accepts heads signed by the retired key. irontrellis witness sync delivers it when the witness answers; the bundle above hands it over offline."));
      }
      out.add(s.paint(`Control events and pinned heads from position ${result.fromPosition} on must be signed by ${result.ownerKeys.map((k) => k.keyId).join(" or ")}; heads up to position ${result.head.position} stay attested by the keys they were signed with.`, "secondary"));
      if (sourceNowOwnerKey && newKey?.holder === "reference") out.add(s.paint(`${source} names the owner key in force now (${result.keyId}), not a next key: remove it or keep it with your other references.`, "secondary"));
      else if (sourceNowOwnerKey) out.add(s.paint(`${source} now holds the owner key in force (${result.keyId}), not a next key, and as it stands it cannot be put back as the owner key file. Move it aside, offline, and not where you keep the new next key.`, "secondary"));
      out.add(ownerKeyBackup(history, status.custody));
      const retiredHeld = status.custody.find((c) => c.role === "retired" && c.path === result.retiredKeyFile);
      if (result.retiredKeyFile !== undefined && retiredHeld?.holder === "reference") {
        out.add(s.paint(`The retired key stays in ${retiredHeld.description} (${result.retiredKeyFile} is a reference to it). It can no longer sign this history's new heads, but it can still sign a copy cut back before the rotation: take it out of that signer once every witness bound to the history has recorded the rotation (irontrellis witness status); until then a witness that has not recorded it needs the statement for the rotation head signed with it.`, "secondary"));
      } else if (result.retiredKeyFile !== undefined) {
        out.add(s.paint("The retired key can no longer sign this history's new heads, but it can still sign a copy cut back before the rotation, so keep it away from the agent host. Do not destroy it yet: a remote witness that has not recorded this rotation (one that was unreachable now, or one added later) needs the statement for the rotation head signed with the retired key. Keep the archived file offline and backed up until every witness bound to the history has recorded the rotation (irontrellis witness status shows it per witness), and bring it back beside the history for a witness add or witness sync that needs it.", "secondary"));
      }
      out.add(s.paint(PUBLISH_FIRST_KEYS, "secondary"));
      renderKeyChangeCheckpoint(s, out, result, status);
      renderOwnerKeyWarnings(s, out, status.warnings);
      for (const message of checkpointPolicyMessages(status)) out.add(message);
    },
  };
});

export const ownerCommitNextKey = command("owner commit-next-key", "owner commit-next-key [--public-key <key> | --next-key-ref <file>] [--reason <text>] [--emergency] [--owner-policy <file> | --reset-policy]", "commit the owner keys in force to a next key (pre-rotation), for a history without a commitment: record an OWNER_KEYS_ROTATED that keeps every owner key and adds the commitment, and write the next key to <history>.owner-next-key.json, to be moved off this host; or commit to a key held elsewhere (--public-key, --next-key-ref). With bound witnesses, every bound witness first records it (two phases, as owner rotate-key)", [], [
  o("public-key", "string", "commit to this next key (ssh-ed25519 AAAA… or 0x + 64 hex): you keep its private half elsewhere; IronTrellis never receives it and writes nothing for it", { value: "<key>" }),
  o("next-key-ref", "string", "commit to the key this next-key reference names (a key an ssh-agent or a command signer holds); the reference is written to <history>.owner-next-key.json (no secret)", { value: "<file>" }),
  o("reason", "string", "recorded in the event (default \"next-key commitment\"); with --emergency or --reset-policy it is also your override comment, required when not on a terminal", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  o("emergency", "boolean", "record it locally first and deliver it to the bound witnesses afterwards (as owner rotate-key --emergency)"),
  ...policyOptions,
], async (p, g) => {
  positionals(p, []);
  const policy = policyFlags(p);
  if (p.options.has("public-key") && p.options.has("next-key-ref")) throw new UsageError("give the next key once: --public-key or --next-key-ref");
  const nextPublicKey = publicKeyFlag(p, "public-key");
  const nextKeyReference = str(p, "next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "next-key-ref")!, "next-key-ref");
  const commit = async (w: Parameters<Parameters<typeof write>[1]>[0], why: string | undefined) => {
    writableFormat(w.reader.store, "owner commit-next-key");
    const result = await w.owner.commitNextKey({
      ...(nextPublicKey === undefined ? {} : { nextPublicKey }), ...(nextKeyReference === undefined ? {} : { nextKeyReference }),
      ...(why === undefined ? {} : { reason: why }), ...(flag(p, "emergency") ? { emergency: true } : {}), ...policy,
    });
    // `result.head` is the rotation's own head; a disposition record in the same append puts the history's head after it.
    return { result, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head };
  };
  // 4ge: --emergency and --reset-policy are overrides (notice, one comment that is also the event's reason, one
  // disposition per flag in the rotation's own append).
  const uses = usesOf(p, [["owner commit-next-key --emergency", "emergency"], ["owner commit-next-key --reset-policy", "reset-policy"]]);
  let dispositionIds: readonly string[] = [], owed: string | undefined;
  let done: Awaited<ReturnType<typeof commit>>;
  if (uses.length === 0) done = await write(g, (w) => commit(w, str(p, "reason")));
  else {
    const over = await withOverrides(await historyOverrideContext(p, g, uses), (run) =>
      write(g, (w) => withKeyChangeOverride(w, run, () => commit(w, run.reason))),
    (r) => ({ eventIds: [r.result.result.eventId, ...r.recordedIds], head: r.result.historyHead }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    done = over.result.result; dispositionIds = over.result.recordedIds; owed = over.result.owed;
    if (owed !== undefined) writeStderr(`${owed}\n`);
  }
  const { result, status, historyHead } = done;
  return {
    ...(owed === undefined ? {} : { exit: 4 }),
    json: {
      committed: true, eventId: result.eventId, head: result.head, historyHead, keyId: result.keyId, ...nextKeyView(status), nextKeyDigests: result.nextKeyDigests, nextKeyFile: result.nextKeyFile ?? null,
      nextPublicKey: nextPublicKey ?? null, nextKeyHolder: nextPublicKey !== undefined ? "public-key-only" : nextKeyReference !== undefined ? "reference" : "file", custody: status.custody,
      ownerKeysUnchanged: true, emergency: result.emergency ?? false, bundle: result.bundle ?? null, keyEventBundle: result.keyEventBundle ?? null, rotationIncomplete: result.rotationIncomplete ?? false, dispositionEventIds: dispositionIds, ...(owed === undefined ? {} : { dispositionOwed: owed }),
      ...(result.witnesses === undefined ? {} : { witnesses: result.witnesses }),
    },
    render: (s, out) => {
      out.add(`COMMITTED  next owner key ${result.keyId}`);
      out.add(`  ${s.paint("event   ", "secondary")}  ${result.eventId} (OWNER_KEYS_ROTATED keeping every owner key: only the commitment is new)`);
      out.add(`  ${s.paint("head    ", "secondary")}  ${headLine(historyHead)}${historyHead.position === result.head.position ? "" : ` (the rotation is at position ${result.head.position}; its disposition record follows)`}`);
      out.add(`  ${s.paint("digest  ", "secondary")}  ${result.nextKeyDigests.join(", ")}`);
      if (result.witnesses !== undefined) out.add(`  ${s.paint("witness ", "secondary")}  ${witnessCounts(result.witnesses)}`);
      if (result.bundle !== undefined) out.add(`  ${s.paint("bundle  ", "secondary")}  ${bundleHandOver(result.bundle)}`);
      else if (result.keyEventBundle !== undefined) out.add(`  ${s.paint("bundle  ", "secondary")}  ${bundleNotWritten(result.keyEventBundle)}`);
      if (result.rotationIncomplete === true) out.add(s.strong(notDelivered("COMMITMENT", "commitment", result.bundle)));
      if (result.nextKeyFile !== undefined && nextKeyReference !== undefined) out.add(`  ${s.paint("next key", "secondary")}  ${result.nextKeyFile} → a reference: the key is held by ${custodyLine(loadNextOwnerKeyFile(result.nextKeyFile))}`);
      else if (result.nextKeyFile !== undefined) out.add(`  ${s.paint("next key", "secondary")}  ${result.nextKeyFile} (mode 0600)`);
      else if (nextPublicKey !== undefined) out.add(`  ${s.paint("next key", "secondary")}  public key only: ${nextPublicKey} (nothing written; IronTrellis did not receive its private half)`);
      out.add(s.paint(nextPublicKey !== undefined
        ? "Only this key can rotate the owner keys in force now; the current owner key alone cannot. When the time comes, write a reference to it (irontrellis signer ref --next) or bring its next-key file, and rotate with irontrellis owner rotate-key --next-key-ref <file> (or --next-key <file>)."
        : nextKeyReference !== undefined ? "Only this key can rotate the owner keys in force now; the current owner key alone cannot. Rotate with irontrellis owner rotate-key (the reference beside the history names it)."
        : "Only this key can rotate the owner keys in force now; the current owner key alone cannot. Rotate with irontrellis owner rotate-key --next-key <file>.", "secondary"));
      renderOwnerKeyWarnings(s, out, status.warnings);
      for (const message of checkpointPolicyMessages(status)) out.add(message);
    },
  };
});

/** The plan of `owner recover`, shown before anything is signed (`--dry-run`, and the confirmation). */
const recoveryLines = (plan: OwnerRecoveryPlan, dispositionPaths: readonly string[]): string[] => [
  `  after head        position ${plan.previousHead.position}  ${plan.previousHead.hash}`,
  `  new owner keys    ${plan.ownerKeys.map((k) => `${k.keyId}${plan.revealed.includes(k.keyId) ? " (revealed committed next key)" : " (kept)"}`).join(", ")}`,
  // Said first and in plain words: an owner who is left out loses the vote with this event.
  ...(plan.retired.length === 0 ? [] : [`  REMOVES           ${plan.retired.join(", ")}: in force now and not kept (--keep-owner-key keeps one)`]),
  `  retired           ${plan.retired.length === 0 ? "none" : plan.retired.join(", ")} (nothing else carries over)`,
  `  new commitment    ${plan.nextKeyDigests.length} next key${plan.nextKeyDigests.length === 1 ? "" : "s"}: ${plan.nextKeyDigests.join(", ")}`,
  `  dropped           ${plan.droppedCommitments.length === 0 ? "none" : `${plan.droppedCommitments.join(", ")} (committed, not revealed, not committed again)`}`,
  `  owner policy      ${plan.ownerPolicy === undefined ? "the default {threshold: 1} (no recovery)" : canonicalEncode(plan.ownerPolicy as never)}`,
  `  signatures        ${plan.required} counting, under the policy in force; signing here: ${plan.signHere.length === 0 ? "none" : plan.signHere.join(", ")}${plan.pendingProofs.length === 0 ? "" : `; must sign elsewhere (--cosign-dir): ${plan.pendingProofs.join(", ")}`}`,
  ...(plan.additionalRotationApprovals ? [`  round 1 of ${dispositionPaths.length + 1}     Recovery rotation requires ${plan.additionalRotationApprovals} additional counting approval(s) from the outgoing policy.`] : []),
  ...dispositionPaths.map((path, i) => plan.dispositionApprovals
    ? `  round ${i + 2} of ${dispositionPaths.length + 1}     ${path} requires ${plan.dispositionApprovals.required} under the recovered policy. Signing here: ${plan.dispositionApprovals.local.join(", ") || "none"}. Additional approvals: ${plan.dispositionApprovals.additional}.${plan.dispositionApprovals.needsHuman ? " A HUMAN approval is required." : ""}`
    : `  disposition       ${path} will be signed by ${plan.dispositionSigner} under the recovered policy`),
];
export const ownerRecover = command("owner recover",
  "owner recover --next-key <file>[,…] | --reveal-elsewhere <keyId=key>[,…] (--new-next-public-key <key>[,…] | --new-next-key-ref <file>[,…]) [--keep-owner-key <keyId>[,…]] [--owner-policy <file> | --reset-policy] [--reason <text>] [--emergency] [--dry-run] [--yes]",
  "recover from lost or stolen owner keys with committed next keys (owner policy recovery: COMMITTED_NEXT_KEYS): the revealed next keys sign, and so may a surviving current key (the owner key file beside the history, when it is in force). The new owner keys are exactly the revealed keys and the current keys you keep; the new commitment is exactly the next keys you give. Shown before anything is signed. With remote witnesses and no surviving current key here, every witness must accept a recovery signer and be verified at this history's head, and a revealed key must sign here (refused otherwise, before anything is signed or sent)",
  [], [
    o("next-key", "list", "a committed next key that signs here: its next-key file or reference (repeat or comma-separate)", { value: "<file>" }),
    o("reveal-elsewhere", "list", "a committed next key revealed by this recovery that signs on another machine (irontrellis cosign … --key <its next-key file>, with --cosign-dir): its key id and public key, keyId=0x… or keyId=ssh-ed25519 AAAA…", { value: "<keyId=key>" }),
    o("new-next-public-key", "list", "a next key of the new commitment (ssh-ed25519 AAAA… or 0x + 64 hex), held off this host (repeat for several; a committed next key not revealed now is kept only if listed again)", { value: "<key>" }),
    o("new-next-key-ref", "list", "a next key of the new commitment, named by a key reference file (irontrellis signer ref --next)", { value: "<file>" }),
    id("keep-owner-key", "list", "a current owner key that stays in the new set (default none: nothing carries over)", { value: "<keyId>" }),
    o("emergency", "boolean", "record it locally first and deliver to the witnesses afterwards (a bound witness is down): a recovery is pre-rotated, so it later supersedes heads a leaked key signed there, provided a key in force at the recovery's position is still held when the witness is reached"),
    o("reason", "string", "why, recorded in the event; a recovery is an override, so this is also your comment (required when not on a terminal; otherwise asked for)", { value: "<text>" }),
    o("disposition-log", "string", "the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
    o("dry-run", "boolean", "check everything and show the plan; nothing is signed or written"),
    o("yes", "boolean", "recover without asking; required when not on a terminal. Read the dry run first"),
    ...policyOptions,
  ], async (p, g) => {
    positionals(p, []);
    const revealed = (list(p, "next-key") ?? []).map((file) => {
      const path = resolve(file);
      if (!existsSync(path)) throw withFields(new CliError("NEXT_KEY_NOT_FOUND", "no next-key file or reference at the path given"), { nextKeyFile: path });
      try { return loadNextOwnerKeyFile(path); } catch (error) { throw withFields(new UsageError(`--next-key: the file is not a next-key file (${String((error as { code?: unknown } | null)?.code ?? "unreadable")}). An OpenSSH key needs a reference first: ssh-add it, then irontrellis signer ref --next --signer ssh-agent --public-key <its public key> --key-id <a new id> --out <file>, and give that file here`), { file }); }
    });
    const revealedElsewhere = (list(p, "reveal-elsewhere") ?? []).map((item) => {
      const at = item.indexOf("=");
      if (at <= 0) throw new UsageError(`--reveal-elsewhere ${item}: give keyId=<public key>`);
      let credential: string;
      try { credential = parsePublicKey(item.slice(at + 1)); } catch (error) { throw inputError(`--reveal-elsewhere ${item}`, "PUBLIC_KEY_INVALID", error); }
      return { keyId: item.slice(0, at), scheme: "ed25519" as SignatureScheme, credential };
    });
    if (revealed.length + revealedElsewhere.length === 0) throw new UsageError("owner recover needs the committed next keys it reveals: --next-key <file> (signs here) or --reveal-elsewhere <keyId=key>");
    const nextPublicKeys = (list(p, "new-next-public-key") ?? []).map((key) => { try { return parsePublicKey(key); } catch (error) { throw inputError("--new-next-public-key", "PUBLIC_KEY_INVALID", error); } });
    const nextSigners = (list(p, "new-next-key-ref") ?? []).map((file) => referenceSigner(readReferenceFile(file, "new-next-key-ref"), resolve(file)));
    if (nextPublicKeys.length + nextSigners.length === 0) throw new UsageError("owner recover commits the new owner keys to new next keys: --new-next-public-key <key> or --new-next-key-ref <file> (repeatable)");
    const reason = str(p, "reason");
    const input = {
      ...(revealed.length === 0 ? {} : { revealed }), ...(revealedElsewhere.length === 0 ? {} : { revealedElsewhere }), keepOwnerKeys: list(p, "keep-owner-key") ?? [],
      ...(nextPublicKeys.length === 0 ? {} : { nextPublicKeys }), ...(nextSigners.length === 0 ? {} : { nextSigners }), ...policyFlags(p),
      ...(reason === undefined ? {} : { reason }), ...(flag(p, "emergency") ? { emergency: true } : {}),
    };
    const uses = [{ path: "owner recover", readOnly: false }, ...usesOf(p, [["owner recover --emergency", "emergency"], ["owner recover --reset-policy", "reset-policy"]])];
    const dispositionPaths = uses.map(use => use.path);
    if (!flag(p, "dry-run")) refuseOwnerWriteHeapFor(g); // before the first whole-history open; the dry run reads only
    if (flag(p, "dry-run")) {
      // Read only (Astra's review of the open path): no writer open, so no key file is settled and no witness contacted. Every
      // open is validated exactly as the real command's (the Coordinator's ruling, third parity round): the probe and the
      // handle use the store's validateLikeWriter, so the pin, the witness policy from every source and the witness evidence
      // refuse here what they refuse there. The one difference: under requireOnOpen the real command asks the witnesses
      // first; the dry run never does, so it refuses NOT_CHECKED unless a fresh owner-sealed cache covers the head.
      const path = historyPath(g);
      if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
      const probe = openHistoryStore(path, { inspect: true, validateLikeWriter: true });
      let state: ReturnType<typeof probe.state>;
      try {
        writableFormat(probe, "owner recover");
        if (probe.head() === undefined) throw withFields(new CliError("HISTORY_EMPTY", "the history has no events"), { history: path });
        state = probe.state();
      } finally { probe.close(); }
      if (!acceptsOverrideDispositions(state)) throw recoveryVersionRefusal();
      const { ownerId, controllerId } = writerProfile(g, state);
      const inspector = openLocalOwner({ historyFile: path, domain: state.genesis.domain, owner: ownerId, controller: controllerId, now: () => Date.now(), inspect: true });
      let plan: OwnerRecoveryPlan;
      try { plan = await inspector.previewOwnerRecovery(input, { withDisposition: true, directoryApprovals: g.cosignDir !== undefined }); } finally { inspector.close(); }
      return { json: { dryRun: true, plan, dispositionPaths }, render: (s, out) => { out.add("DRY RUN  nothing was signed or written"); for (const line of recoveryLines(plan, dispositionPaths)) out.add(line); } };
    }
    if (!flag(p, "yes") && process.stdin.isTTY !== true) throw new CliError("RECOVERY_CONFIRMATION_REQUIRED", "not on a terminal: read irontrellis owner recover … --dry-run, then pass --yes; nothing was signed or written");
    const stepsFor = (status: OwnerKeyStatus, keys: readonly OwnerKey[], keyPath: string): OwnerKeySteps => status.ownerKeyFile !== null ? null : keys.filter((k) => k.scheme === "ed25519").map((k) => {
      const i = revealed.findIndex((r) => r.credential.toLowerCase() === k.credential.toLowerCase());
      return ownerKeyStep(k, keyPath, i < 0 ? undefined : { signer: revealed[i]!, file: resolve(list(p, "next-key")![i]!) });
    });
    // As owner rotate-key: a change of the owner keys that an earlier run prepared is finished, and this run ends there. One command, one change.
    const prepared = preparedKeyChange(g), earlier = prepared === undefined ? undefined : await finishEarlierKeyChange(g, false, prepared, { steps: stepsFor });
    if (earlier !== undefined && !("undecided" in earlier)) return earlier;
    let shown: string[] = [];
    const recover = async (w: Parameters<Parameters<typeof write>[1]>[0], why: string | undefined) => {
      writableFormat(w.reader.store, "owner recover");
      const result = await w.owner.recoverOwnerKeys({
        ...input, ...(why === undefined ? {} : { reason: why }),
        confirm: async (plan) => {
          shown = recoveryLines(plan, dispositionPaths);
          // Always shown before the first signature (the Coordinator's ruling on Astra's review): --yes skips only the prompt.
          writeStderr(`RECOVERY PLAN  nothing is signed before this\n${shown.join("\n")}\n`);
          if (flag(p, "yes")) return;
          if (!/^y(es)?$/i.test((await readAnswer("Record this recovery? The retired keys stop counting at once. [y/N] ")).trim())) throw new CliError("RECOVERY_DECLINED", "not recovered; nothing was signed or written");
        },
      });
      // `result.head` is the recovery's own head; its disposition records follow it in the same append, then its checkpoint.
      return { result, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head, keyPath: ownerKeyPathFor(w.reader.path) };
    };
    // 4ge: a recovery is itself an override path ("owner recover"), and --emergency and --reset-policy are two more. The
    // notices are shown, one comment taken (also the event's reason), one disposition per path in the recovery's append.
    const over = await withOverrides(await historyOverrideContext(p, g, uses), (run) =>
      write(g, (w) => w.owner.withDisposition(run.sameAppendAll(), () => recover(w, run.reason),
        { recovery: input, ...(input.ownerPolicy ? { recoveredOwnerPolicy: input.ownerPolicy } : {}) })),
    (r) => ({ eventIds: [r.result.result.eventId, ...r.recordedIds], head: r.result.historyHead }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    const { result, status, historyHead, keyPath } = over.result.result;
    const dispositionIds = over.result.recordedIds;
    // RUN-1: no owner key file lies beside the history now: per new owner key, the commands that make it one (null: a key file is there).
    const ownerKeySteps = stepsFor(status, result.ownerKeys, keyPath);
    return {
      json: {
        recovered: true, eventId: result.eventId, head: result.head, historyHead, ownerKeys: result.ownerKeys.map((k) => k.keyId), revealed: result.recovery.revealed, kept: result.recovery.kept, retired: result.retired,
        fromPosition: result.fromPosition, nextKeyDigests: result.nextKeyDigests ?? null, droppedCommitments: result.recovery.droppedCommitments, retiredKeyFile: result.retiredKeyFile ?? null,
        emergency: result.emergency === true, witnesses: result.witnesses ?? null, rotationIncomplete: result.rotationIncomplete ?? null, bundle: result.bundle ?? null, keyEventBundle: result.keyEventBundle ?? null, lastRecovery: status.lastRecovery, ownerKeySteps,
        dispositionEventIds: dispositionIds,
        ...keyChangeCheckpointJson(result, status),
      },
      render: (s, out) => {
        out.add(`RECOVERED  owner keys ${result.retired.length === 0 ? "kept" : result.retired.join(", ")} → ${result.ownerKeys.map((k) => k.keyId).join(", ")}`);
        out.add(`  ${s.paint("event      ", "secondary")}  ${result.eventId}`);
        out.add(`  ${s.paint("head       ", "secondary")}  ${headLine(historyHead)}${historyHead.position === result.head.position ? "" : ` (the recovery is at position ${result.head.position}; ${followers(dispositionIds.length, result.checkpointEventId)})`}`);
        for (const line of shown.slice(1)) out.add(line);
        if (result.retiredKeyFile !== undefined) out.add(`  ${s.paint("retired    ", "secondary")}  ${result.retiredKeyFile} (mode 0600)`);
        if (result.witnesses !== undefined) out.add(`  ${s.paint("witnesses  ", "secondary")}  ${witnessCounts(result.witnesses)}${result.rotationIncomplete === true ? " · rotation incomplete: the queue delivers it (irontrellis witness sync)" : ""}`);
        if (result.bundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${bundleHandOver(result.bundle)}`);
        else if (result.keyEventBundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${bundleNotWritten(result.keyEventBundle)}`);
        if (result.rotationIncomplete === true && result.witnesses === undefined) out.add(s.strong(notDelivered("RECOVERY", "recovery", result.bundle)));
        renderKeyChangeCheckpoint(s, out, result, status);
        renderOwnerKeySteps(s, out, ownerKeySteps, keyPath);
      },
    };
  });

const witnessCounts = (w: Readonly<{ accepted: readonly unknown[]; refused: readonly unknown[]; unknown: readonly unknown[] }>): string => `accepted ${w.accepted.length}, refused ${w.refused.length}, unknown ${w.unknown.length}`;
const bundleHandOver = (path: string): string => `${path} (hand it to a witness operator: irontrellis-witness import-key-events)`;
/** A bound witness does not have the key change yet (rotationIncomplete). */
const notDelivered = (label: string, what: string, bundle: string | undefined): string =>
  `${label} INCOMPLETE: a bound witness has not recorded this ${what} yet. ${bundle === undefined ? "" : "The bundle above hands it over offline. "}When the witness answers, deliver it with irontrellis witness sync`;
/** CHECKPOINT-OUTCOME-01: a key-event bundle the rotation could not write (the rotation itself is recorded). */
const bundleNotWritten = (b: Readonly<{ code: string; message: string; remedy: string }>): string =>
  `not written (${b.code}: ${b.message}); the rotation is recorded. Write it again: ${b.remedy}`;
export const ownerExportKeyEvents = command("owner export-key-events", "owner export-key-events [--since <position>]",
  "write a self-authenticating key-event bundle (<history>.key-event-<position>.bundle.json) for every owner key rotation (commitment-only ones included), for a witness that cannot be reached over the network (irontrellis-witness import-key-events)", [], [
    o("since", "number", "only key events at or after this position (default all)", { value: "<position>" }),
  ], async (p, g) => {
    positionals(p, []);
    const since = num(p, "since");
    const exported = await write(g, (w) => {
      writableFormat(w.reader.store, "owner export-key-events");
      return w.owner.exportKeyEvents(since === undefined ? {} : { since });
    });
    const failed = exported.filter((e) => e.error !== undefined);
    return {
      json: { exported: exported.filter((e) => e.path !== undefined).length, bundles: exported },
      render: (s, out) => {
        out.add(`EXPORTED  ${plural(exported.length - failed.length, "key-event bundle")}`);
        for (const e of exported) {
          out.add(`  ${s.paint(`${e.kind === "ROTATED" ? "rotation  " : "commitment"} ${String(e.position).padStart(5)}`, "secondary")}  ${e.path ?? s.strong(`not written: ${e.error}`)}${e.chain === undefined ? "" : ` · chain from position ${e.chain.position} (supersede)`}`);
        }
        out.add(s.paint("A bundle carries only owner-signed data; the witness checks it exactly like a network delivery. Give it to the witness operator: irontrellis-witness import-key-events --data <dir> <bundle>… (server stopped) or POST /v1/admin/key-events with an admin token.", "secondary"));
      },
      exit: failed.length === 0 ? 0 : 1,
    };
  });

export const ownerStatus = command("owner status", "owner status", "the owner keys in force, their next-key commitment, and each key's custody: a key file on this host, a key held by a signer (ssh-agent, command), or only a public key here (warns while a private key is on this host)", [], [], async (p, g) => {
  positionals(p, []);
  const r = await openReader(g);
  const st = ownerKeyStatusOf(r.path, r.state);
  return {
    json: {
      path: r.path, format: st.format, head: r.state.head, ownerKeys: st.ownerKeys, fromPosition: st.fromPosition, keyRotations: st.keyRotations, commitmentRotations: st.commitmentRotations,
      policyRotations: st.policyRotations, ownerPolicy: st.ownerPolicy, commitment: st.commitment, ownerKeyFile: st.ownerKeyFile, nextKeyFile: st.nextKeyFile, nextKeyOnHost: st.nextKeyOnHost, pending: st.pending, warnings: st.warnings, custody: st.custody, lastRecovery: st.lastRecovery,
    },
    render: (s, out) => renderOwnerStatus(s, out, r.path, st),
  };
});

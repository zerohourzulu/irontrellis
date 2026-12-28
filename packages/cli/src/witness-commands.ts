/** The commands witness add, remove, status, sync and recover-lock. */
import { randomUUID } from "node:crypto";
import { OVERRIDE_PLAN } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { withFields } from "./refusal-text.ts";
import { recoverWitnessLock, settleKeyChange } from "@ramex-labs/irontrellis/internal-operator";
import { existsSync, statSync } from "node:fs";
import { pendingRotationPathFor, readPendingRotation, type AddWitnessOptions, witnessRegistrationJournalId, readDispositionLog, checkDisclosureIntents, prepareWitnessDisclosure, IronTrellisError, loadOwnerKeyFile, openHistoryStore, openLocalOwner, ownerKeyPathFor, witnessStatePathFor, normalizeWitnessConfig, type WitnessChange, type WitnessPolicyUpdate, type SameAppendDisposition, rotationThreshold } from "@ramex-labs/irontrellis";
import { UsageError, flag, need, num, positionals, str, type Parsed } from "./args.ts";
import { CliError, writeStderr, codeOf, historyPath, openWriter, submitQueued, write, cosignOf, writerAuthorizer, writerProfile, writtenUnattested } from "./history.ts";
import { collectWitnessDisclosure, deadlineFirst } from "./cosign.ts";
import { assertPlannedHead, refuseOwnerWriteHeapFor } from "./history.ts";
import { historyOverrideContext, overrideContextState, refuseUnpaired, usesOf, withOverrides } from "./overrides.ts";
import { type Lines, type Style } from "./output.ts";
import { renderWitnessStatus, witnessWarnings } from "./render.ts";
import { RECOVERY_RECORDED_STEP, KEY_FILE_FAULTS, OTHER_FILE_SENTENCE, OTHER_FILE_STEP, undecidedKeyChangeStep } from "./messages.ts";
import { command, o } from "./command-parts.ts";

// ---------------------------------------------------------------- remote witnesses

const policyUpdate = (p: Parsed): WitnessPolicyUpdate => {
  const mode = str(p, "mode");
  if (mode !== undefined && mode !== "sync" && mode !== "async") throw new UsageError(`--mode: "${mode}" is not sync or async`);
  const requireOnOpen = p.options.get("require-on-open") as boolean | undefined;
  return {
    ...(num(p, "quorum") === undefined ? {} : { quorum: num(p, "quorum")! }), ...(mode === undefined ? {} : { mode }),
    ...(requireOnOpen === undefined ? {} : { requireOnOpen }), ...(num(p, "max-unwitnessed") === undefined ? {} : { maxUnwitnessedEvents: num(p, "max-unwitnessed")! }),
    ...(num(p, "cache-ms") === undefined ? {} : { cacheMs: num(p, "cache-ms")! }),
  };
};
/**
 * W2-2, words only: `witness add` of a key the history already binds at another address (a move), refused because a witness
 * did not answer. The same code, reason and detail; `movedFrom` is added so that the sentence can say that a move needs
 * the old address to answer first (messages.ts). Nothing is asked of any witness here.
 */
function movedWhileUnreachable(path: string, config: Readonly<{ url: string; verifierKey: string }>, error: unknown): CliError | undefined {
  const e = error as { code?: unknown; detail?: unknown } | null;
  const detail = e?.code === "WITNESS_UNAVAILABLE" && e.detail !== null && typeof e.detail === "object" ? e.detail as { reason?: unknown; errors?: unknown } : undefined;
  if (detail?.reason !== "UNREACHABLE" || !Array.isArray(detail.errors) || detail.errors.length === 0) return undefined;
  let movedFrom: string | undefined;
  try {
    const store = openHistoryStore(path, { inspect: true });
    try { movedFrom = store.witnessStatus()?.bound.find((b) => b.verifierKey === config.verifierKey && b.url !== config.url)?.url; } finally { store.close(); }
  } catch { return undefined; }
  return movedFrom === undefined ? undefined : new CliError("WITNESS_UNAVAILABLE", undefined, { ...detail, reason: "UNREACHABLE", movedFrom });
}
const publicWitness = ({ token: _token, ...fields }: WitnessChange["witness"]) => fields;
const publicWitnessStatus = (status: NonNullable<WitnessChange["status"]>) => ({
  ...status, bound: status.bound.map(publicWitness), policy: { ...status.policy, witnesses: status.policy.witnesses.map(publicWitness) },
});
const publicWitnessChange = (change: WitnessChange) => ({
  ...change, witness: publicWitness(change.witness), ...(change.removed ? { removed: change.removed.map(publicWitness) } : {}),
  status: change.status && publicWitnessStatus(change.status),
});

const changeLines = (s: Style, out: Lines, change: WitnessChange): void => {
  out.add(`  ${s.paint("witness  ", "secondary")}  ${change.witness.url}`);
  out.add(`  ${s.paint("key      ", "secondary")}  ${change.witness.verifierKey}`);
  if (change.eventId !== undefined) out.add(`  ${s.paint("event    ", "secondary")}  ${change.eventId} (owner-signed ${change.bound ? "binding" : "unbinding"})`);
  const st = change.status;
  if (st !== undefined) {
    out.add(`  ${s.paint("policy   ", "secondary")}  quorum ${st.policy.quorum} of ${st.witnesses.length} · ${st.policy.mode}${st.policy.requireOnOpen ? " · checked before reads" : ""} · at most ${st.policy.maxUnwitnessedEvents} unwitnessed events`);
  }
};

export const witnessAdd = command("witness add", "witness add <url> --verifier-key <key> [--name <name>] [--quorum <n>] [--mode sync|async] [--require-on-open] [--max-unwitnessed <n>] [--token <token>] [--allow-offline] [--allow-insecure-http]",
  "add a remote witness: check it, register the history with it, bind it in the history and submit the head", ["url"], [
    o("verifier-key", "string", "the witness's note verifier key (irontrellis-witness verifier-key prints it); the only thing the client trusts", { value: "<key>", required: true }),
    o("name", "string", "a display name for the witness", { value: "<name>" }),
    o("token", "string", "registration token, when the witness requires one (kept in <history>.witness.json, mode 0600)", { value: "<token>" }),
    o("timeout-ms", "number", "per-request timeout (default 10000)", { value: "<ms>" }),
    o("quorum", "number", "how many witnesses must hold a head before it counts as witnessed (default 1)", { value: "<n>" }),
    o("mode", "string", "sync: submit before each write returns; async (default): submit in the background", { value: "<mode>" }),
    o("require-on-open", "boolean", "readers ask the witnesses before reading (writers always ask before their first write)"),
    o("max-unwitnessed", "number", "refuse owner writes while this many events are not yet witnessed (default 1000)", { value: "<n>" }),
    o("cache-ms", "number", "how long a reader may rely on an earlier, owner-sealed witness answer (default 60000)", { value: "<ms>" }),
    o("allow-offline", "boolean", "when the witness cannot be reached, bind it anyway and register it later (default: fail and write nothing)"),
    o("allow-insecure-http", "boolean", "accept a plain http:// URL to a host that is not loopback (replayed witness answers cannot be ruled out)"),
    o("reason", "string", "with --allow-offline or --allow-insecure-http: your override comment, one line, up to 200 characters (required when not on a terminal)", { value: "<text>" }),
    o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  ], async (p, g) => {
    const [url] = positionals(p, ["url"], false);
    const update = policyUpdate(p);
    const config = {
      url: url!, verifierKey: need(p, "verifier-key"), ...(str(p, "name") === undefined ? {} : { name: str(p, "name")! }),
      ...(str(p, "token") === undefined ? {} : { token: str(p, "token")! }), ...(num(p, "timeout-ms") === undefined ? {} : { timeoutMs: num(p, "timeout-ms")! }),
      ...(flag(p, "allow-insecure-http") ? { allowInsecureHttp: true } : {}),
    };
    const add = (w: Parameters<Parameters<typeof write>[1]>[0], registrationLog?: string, disclosure?: AddWitnessOptions["disclosure"]) => w.owner.addWitness(config, update, {
      ...(disclosure === undefined ? {} : { disclosure }),
      ...(flag(p, "allow-offline") ? { allowOffline: true } : {}), ...(registrationLog === undefined ? {} : { registrationLog }),
    });
    // 4ge: --allow-offline and --allow-insecure-http are overrides: their dispositions go with the WITNESSES_BOUND event.
    const uses = usesOf(p, [["witness add --allow-insecure-http", "allow-insecure-http"], ["witness add --allow-offline", "allow-offline"]]);
    refuseUnpaired(p, uses, "--allow-offline or --allow-insecure-http");
    let change: Awaited<ReturnType<typeof add>>, dispositionIds: readonly string[] = [];
    if (uses.length === 0) change = await write(g, add, undefined, undefined, config).catch((error: unknown) => { throw movedWhileUnreachable(historyPath(g), config, error) ?? error; });
    else {
      const durableRegistration = g.cosignDir !== undefined && !config.allowInsecureHttp;
      const publicOptions = new Set(["name", "timeout-ms", "quorum", "mode", "max-unwitnessed", "cache-ms"]);
      if (durableRegistration || config.allowInsecureHttp) {
        normalizeWitnessConfig(config);
        publicOptions.add("verifier-key");
      }
      const over = await withOverrides(await historyOverrideContext(p, g, uses, publicOptions), async (run) => {
        if (config.allowInsecureHttp && g.cosignDir !== undefined) {
          const ceremony = cosignOf(g)!;
          const { token, ...publicWitness } = normalizeWitnessConfig(config);
          // The deadline comes first (cosign.ts deadlineFirst): a core refusal once the ceremony's deadline has passed is COSIGN_TIMEOUT.
          return write(g, async w => deadlineFirst(ceremony, async () => {
            const path = w.reader.path;
            const state = w.reader.state, signer = loadOwnerKeyFile(ownerKeyPathFor(path));
            const intended = { attemptId: randomUUID(), journalId: witnessRegistrationJournalId(path, run.logPath), requesterKeyId: signer.keyId,
              requestedAt: Date.now(), deadline: ceremony.deadline, witness: publicWitness, registrationCredentialPresent: token !== undefined, changes: update,
              allowOffline: flag(p, "allow-offline"), dispositions: run.sameAppendAll() };
            const request = prepareWitnessDisclosure(state, intended);
            checkDisclosureIntents(readDispositionLog(run.logPath), request);
            const approvals = await collectWitnessDisclosure(ceremony, state, intended, request, signer, line => writeStderr(line + "\n"));
            return w.owner.withDisposition(run.sameAppendAll(), () => add(w, run.logPath, { request, approvals }));
          }), ceremony, { url: publicWitness.url, verifierKey: publicWitness.verifierKey });
        }
        return write(g, (w) => w.owner.withDisposition(run.sameAppendAll(), () => add(w, durableRegistration ? run.logPath : undefined)), undefined, undefined, config);
      }, (r) => ({ eventIds: [...r.coveredEventIds, ...r.recordedIds] })).catch((error: unknown) => { throw movedWhileUnreachable(historyPath(g), config, error) ?? error; });
      for (const warning of over.warnings) writeStderr(`${warning}\n`);
      change = over.result.result; dispositionIds = over.result.recordedIds;
    }
    return {
      json: { ...publicWitnessChange(change), ...(dispositionIds.length === 0 ? {} : { dispositionEventIds: dispositionIds }) },
      render: (s, out) => {
        out.add(`ADDED  remote witness ${change.witness.url}`);
        changeLines(s, out, change);
        out.add(`  ${s.paint("registered", "secondary")}  ${change.registered === false ? "not yet (the witness could not be reached; the queue registers the history, run irontrellis witness sync)" : "yes (the binding carries its signed registration receipt)"}`);
        out.add(`  ${s.paint("head     ", "secondary")}  ${change.submitted ? "held by the witnesses" : `queued (${change.error?.code ?? "not submitted"}: ${change.error?.message ?? ""})`}`);
        out.add(s.paint("The binding is part of the history: every copy from here on names this witness, whatever happens to <history>.witness.json. verify asks it whether the file is the latest copy the owner vouched for.", "secondary"));
        if (change.status?.policy.requireOnOpen === false) out.add(s.paint("Reads (authorize, status and the other questions) do not ask it: an older copy of the file answers them as before. Run witness add again with --require-on-open to have every read ask the witness first.", "secondary"));
      },
    };
  });

export const witnessRemove = command("witness remove", "witness remove <url|verifier-key>... [--accept-loss --reason <text>]",
  "remove remote witnesses (an owner-signed unbinding when the history binds them); --accept-loss continues without witnesses that hold a head no surviving copy contains", ["witness"], [
    o("accept-loss", "boolean", "the witness(es) hold a head that no surviving copy of the history contains (they show a rollback of this copy): record, with the owner key, that the history continues on this copy without them"),
    o("reason", "string", "why the loss is accepted, recorded in the unbinding event; --accept-loss is an override, so this is also your comment (one line, up to 200 characters; asked for on a terminal, required otherwise)", { value: "<text>" }),
    o("disposition-log", "string", "with --accept-loss: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  ], async (p, g) => {
    const which = p.positionals;
    if (which.length === 0) throw new UsageError("missing <witness>");
    const acceptLoss = flag(p, "accept-loss");
    if (!acceptLoss && str(p, "reason") !== undefined) throw new UsageError("--reason goes with --accept-loss");
    if (!acceptLoss && str(p, "disposition-log") !== undefined) throw new UsageError("--disposition-log goes with --accept-loss.");
    refuseOwnerWriteHeapFor(g); // both removals write: before the loss removal's own open and the writer's
    let dispositionIds: readonly string[] = [];
    // 4ge: --accept-loss is an override: its notice, one comment (also the unbinding's reason), the intent in the
    // disposition log, then the WITNESSES_UNBOUND event and its disposition in one append.
    const cosign = acceptLoss ? cosignOf(g) : undefined;
    const lossRemoval = async (reason: string, d?: readonly SameAppendDisposition[]) => {
      // The copy is refused by the witness(es) whose loss is accepted, so it is opened for recovery: every read and write still
      // refuses until the owner-signed unbinding is written, and any other witness still applies to that write.
      const path = historyPath(g);
      if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
      const inspect = openHistoryStore(path, { inspect: true, witness: false });
      let state;
      try { state = inspect.state(); } finally { inspect.close(); }
      assertPlannedHead(path, state.head, state.eventHistoryHashes[0]); // the writer's own open is the authority (overrides.ts overrideContextState)
      const { ownerId, controllerId } = writerProfile(g, state);
      const historyId = state.eventHistoryHashes[0]!;
      const authorize = writerAuthorizer(g, path, historyId, cosign);
      await ownSeam(OVERRIDE_PLAN, "beforeRecoveryOpen")?.();
      const owner = openLocalOwner({ historyFile: path, historyId, domain: state.genesis.domain, owner: ownerId, controller: controllerId,
        now: () => Date.now(), witnessRecovery: true, ...(authorize ? { authorize } : {}) });
      // Q2 (the Coordinator's ruling 20261123T072701Z): the recovery handle is bound to the plan before the removal. The
      // handle is opened despite the witness finding, so its own reads stay gated until the removal's witness check; the file
      // it is bound to (by the inspection's history id, compared above) is read without that gate, after the handle opened,
      // and its identity and head compared with the plan.
      try { const bound = overrideContextState(path); assertPlannedHead(path, bound.head, bound.eventHistoryHashes[0]); }
      catch (error) { owner.close(); throw error; }
      try {
        if (d === undefined) return await owner.removeWitness(which, { acceptRemoteLoss: true, reason });
        const scoped = await owner.withDisposition(d, () => owner.removeWitness(which, { acceptRemoteLoss: true, reason }));
        const removed = scoped.result;
        try { await submitQueued(owner); } catch (error) { throw writtenUnattested(error, removed) ?? error; }
        dispositionIds = scoped.recordedIds;
        return removed;
      } catch (error) {
        // Another witness is ahead of this copy too: the refusal carries the witnesses named here, so its step can name them all.
        const ahead = error instanceof IronTrellisError && error.code === "ROLLBACK_DETECTED" ? (error.detail as { witness?: unknown } | undefined)?.witness : undefined;
        throw typeof ahead === "string" && !which.includes(ahead) ? withFields(error as IronTrellisError, { named: which.join(" ") }) : error;
      } finally {
        owner.close();
      }
    };
    let change: Awaited<ReturnType<typeof lossRemoval>>;
    if (acceptLoss) {
      let context: Awaited<ReturnType<typeof historyOverrideContext>> | undefined, unbound: unknown;
      try { context = await historyOverrideContext(p, g, [{ path: "witness remove --accept-loss", readOnly: false }]); }
      catch (error) {
        if ((codeOf(error).context as { reason?: unknown } | undefined)?.reason !== "NO_BOUND_WITNESS_SELECTED") throw error;
        unbound = error;
      }
      if (context === undefined) {
        // No witness named here is bound. Core finishes the removal when the history holds an earlier run's unbinding for it; when it
        // has nothing to finish, this refusal stands. Nothing is recorded: no notice, no comment (the reason given is not used).
        try { change = await lossRemoval(str(p, "reason") ?? "finish the recorded removal"); }
        catch (error) { throw codeOf(error).code === "INVALID_INPUT" ? unbound : error; }
      } else {
        const over = await withOverrides(context, (run) => lossRemoval(run.reason, run.sameAppendAll()), () => ({ dispositionEventIds: dispositionIds }));
        for (const warning of over.warnings) writeStderr(`${warning}\n`);
        change = over.result;
      }
    } else change = await write(g, (w) => w.owner.removeWitness(which));
    const removed = change.removed ?? [change.witness];
    const finished = change.acceptedLoss !== undefined && change.eventId === undefined;
    return {
      json: { ...publicWitnessChange(change), ...(finished ? { finishedEarlierRemoval: true } : {}), ...(dispositionIds.length === 0 ? {} : { dispositionEventIds: dispositionIds }) },
      render: (s, out) => {
        for (const w of removed) out.add(`${change.acceptedLoss === undefined ? "REMOVED" : s.strong("REMOVED, LOSS ACCEPTED")}  remote witness ${w.url}`);
        changeLines(s, out, change);
        if (finished) out.add("  The removal of an earlier run has been finished: its signed unbinding was already in the history, and nothing new was recorded.");
        if (change.acceptedLoss !== undefined) {
          for (const lost of change.acceptedLoss.heads) out.add(`  ${s.paint("lost head", "secondary")}  position ${lost.head.position} (${lost.head.hash}) held by ${removed.find((w) => w.verifierKey === lost.verifierKey)?.url ?? lost.verifierKey}`);
          out.add(`  ${s.paint("reason   ", "secondary")}  ${change.acceptedLoss.reason}`);
          out.add(s.paint("The owner key recorded that this history continues on this copy, a branch the removed witness(es) never saw: the events they hold past it are gone from the history, and the removed witnesses will never accept a head of this branch. Copies from before the unbinding still name them and fail against them. Every other witness bound to the history still applies. Add a new witness (irontrellis witness add) to protect the history from here on.", "secondary"));
        } else {
          out.add(s.paint("Copies of the history from before the unbinding still name this witness; the witness keeps what it received.", "secondary"));
        }
      },
    };
  });

export const witnessStatus = command("witness status", "witness status [--no-remote]", "the witness policy, the queue and, per witness, the latest witnessed head, receipt and consistency checks and whether it recorded every owner key rotation", [], [
  o("remote", "boolean", "ask the witnesses now (default). Exit 1 for an alarm, refusal, too few answers or an incomplete rotation batch. --no-remote skips remote checks."),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  const store = openHistoryStore(path, { inspect: true });
  try {
    if (store.witnessStatus() === undefined) throw new CliError("NO_WITNESS");
    const asked = p.options.get("remote") === false ? undefined : await store.verifyWithWitnesses({ allowUnreachableWitness: true, allowUnpinned: true });
    const st = store.witnessStatus()!;
    // Too few answers fail too, as in verify: an older copy can't be ruled out. --no-remote asked nobody, so it doesn't fail for that.
    // An interrupted key rotation: verifyWithWitnesses asks nobody then, and verify fails with this finding. So does this command.
    const rotation = asked?.failures.find((failure) => failure.startsWith("ROTATION_BATCH_INCOMPLETE:"));
    const bad = rotation !== undefined || st.alarm !== undefined || st.rejected !== undefined || ["ROLLBACK", "SPLIT_VIEW", "INVALID", "UNREACHABLE"].includes(asked?.remoteWitnessStatus ?? "OK");
    return {
      json: { ...publicWitnessStatus(st), remoteStatus: asked?.remoteWitnessStatus ?? null, remote: asked?.remoteWitnesses ?? null, warnings: witnessWarnings(asked?.remoteWitnesses), ...(rotation === undefined ? {} : { failures: [rotation] }), ok: !bad },
      render: (s, out) => renderWitnessStatus(s, out, st, asked?.remoteWitnesses, asked?.remoteWitnessStatus, asked?.notes ?? [], rotation),
      exit: bad ? 1 : 0,
    };
  } finally {
    store.close();
  }
});

/**
 * The checked recovery of the witness side file's lock (WITNESS-STATE-FIX-DESIGN-02 section 4.3; Astra 20261213T001608Z): report-
 * only by default; with --confirm-all-stopped it removes, by a checked method, only what is provably no one's. Never a live,
 * unproven or foreign holder's file, a link, or a name this release does not write; never for its age. Windows: report only.
 */
export const witnessRecoverLock = command("witness recover-lock", "witness recover-lock [--confirm-all-stopped]", "show the witness side file's lock and its leftovers with what each one is; with --confirm-all-stopped, remove by a checked method those that are provably no one's (never a live or unproven holder's, never for its age)", [], [
  o("confirm-all-stopped", "boolean", "every IronTrellis process and background worker that writes this history (hooks, the gateway, owner commands, a scheduled witness sync), on every host, has stopped; without it nothing is changed"),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  const report = recoverWitnessLock(witnessStatePathFor(path), { confirmAllStopped: p.options.get("confirm-all-stopped") === true });
  const kept = report.items.filter((item) => item.decision === "KEPT").length;
  const would = report.items.filter((item) => item.decision === "WOULD_REMOVE").length;
  return {
    json: report,
    render: (s, out) => {
      out.add(`${report.confirmed ? "WITNESS LOCK RECOVERY" : "WITNESS LOCK REPORT"}  ${report.lockPath}`);
      if (report.items.length === 0) out.add(`  ${s.paint("nothing found: no lock and no leftovers", "secondary")}`);
      for (const item of report.items) {
        const when = item.holder === undefined ? "" : Number.isNaN(new Date(item.holder.since).getTime()) ? `${item.holder.since} (not a valid time)` : new Date(item.holder.since).toISOString();
        const holder = item.holder === undefined ? "" : ` · pid ${item.holder.pid} on ${item.holder.host} since ${when}`;
        out.add(`  ${item.decision === "KEPT" ? s.strong(item.decision) : item.decision}  ${item.name} · ${item.kind}${holder}`);
        out.add(`    ${s.paint(item.reason, "secondary")}`);
        if (item.syncFailed) out.add(`    ${s.strong("the folder could not be synced after the removal: it may not survive a crash")}`);
        if (item.cleanupFailed !== undefined) out.add(`    ${s.strong(`this recovery's own claim ${item.cleanupFailed} could not be removed: remove it by hand once no recovery runs`)}`);
      }
      if (report.truncated) out.add(s.strong("The recovery is incomplete: more than 1000 related names are in this folder, so nothing was removed. Remove unrelated names, then run it again."));
      if (!report.confirmed && would > 0) out.add(s.paint("Nothing was changed. Stop every IronTrellis process and background worker that writes this history (hooks, the gateway, owner commands, a scheduled witness sync) on every host, verify that none runs, then run this again with --confirm-all-stopped.", "secondary"));
      if (!report.removalSupported) out.add(s.paint("Windows: this release has no checked removal, so nothing is removed here. Keep every writer of this history stopped.", "secondary"));
    },
    // Not a success: an incomplete set (nothing was removed), or a confirmed run that kept something or could not finish cleanly.
    exit: report.truncated || (report.confirmed && (kept > 0 || report.items.some((item) => item.syncFailed === true || item.cleanupFailed !== undefined))) ? 1 : 0,
  };
});

/** The history here is another file (device, file number, creation time) than the pending record of a key change names: Core does not finish it, whatever the witnesses answer. */
const otherFileThanPending = (path: string): boolean => {
  try {
    const record = readPendingRotation(pendingRotationPathFor(path)), now = statSync(path, { bigint: true });
    const files = [record?.source, record?.publication].filter((file) => file !== undefined);
    return files.length > 0 && !files.some((file) => file.device === String(now.dev) && file.inode === String(now.ino) && file.birthtimeNs === String(now.birthtimeNs));
  } catch { return false; } // the failure itself is reported
};
const NO_OWNER_KEY_HERE = "No owner key is held here, so no head statement can be signed; run this where the owner key is.";
export const witnessSync = command("witness sync", "witness sync", "submit queued head statements and owner key rotations to the remote witnesses now", [], [], async (p, g) => {
  positionals(p, []);
  let prepared: string | undefined; // the key change that waits here before this run: also the open may finish it
  try { prepared = readPendingRotation(pendingRotationPathFor(historyPath(g)))?.event.id; } catch { /* the open answers for it */ }
  const w = await openWriter(g);
  if (w.owner.witnessStatus() === undefined) throw new CliError("NO_WITNESS");
  settleKeyChange(w.owner); // an owner key lost meanwhile does not keep a prepared change waiting for good
  let failed: { code: string; message: string; nextStep?: string } | undefined;
  try {
    await w.owner.flush();
  } catch (error) {
    if (error instanceof IronTrellisError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW" || (error.detail as { reason?: unknown } | undefined)?.reason === "ROTATION_RECORD_UNKNOWN")) throw error;
    const { code, detail } = codeOf(error);
    failed = { code, message: detail };
  }
  let st = w.owner.witnessStatus()!;
  // Without an owner key here flush() signs nothing. What this copy remembers of the witnesses may be old: ask them before saying that events are open.
  let unasked = "";
  if (failed === undefined && st.rotationPending === undefined && !st.ownerKeyed && st.unwitnessedEvents > 0) {
    try { await w.owner.checkWitnesses({ force: true }); } catch (error) {
      if (error instanceof IronTrellisError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW")) throw error;
      unasked = ` The witnesses gave no usable answer either (${codeOf(error).code}).`;
    }
    st = w.owner.witnessStatus()!;
  }
  const notSent = failed === undefined && st.rotationPending === undefined && !st.ownerKeyed && st.unwitnessedEvents > 0;
  if (notSent) failed = { code: "KEY_UNAVAILABLE", message: `${st.unwitnessedEvents === 1 ? "1 event is" : `${st.unwitnessedEvents} events are`} not yet witnessed. ${NO_OWNER_KEY_HERE}${unasked}` };
  // Nothing is in step while a key change of this history waits for its witnesses: the next write would be refused for it.
  if (failed === undefined && st.rotationPending !== undefined) {
    const { position, keyFile, keyFileGone, undecided } = st.rotationPending;
    failed = { code: "WITNESS_UNAVAILABLE", message: `the owner key change prepared here for position ${position} is still pending. ${keyFile !== undefined
      ? keyFileGone === true
        ? `Its new key file ${JSON.stringify(keyFile)} is gone. Put it back if you have a trusted copy. Without a copy, run irontrellis witness sync again when every witness answers: it drops this key change.`
        : `IronTrellis cannot confirm or use its new key file ${JSON.stringify(keyFile)} (${KEY_FILE_FAULTS}). Put it right, then run irontrellis witness sync again.`
      : undecided !== undefined
        ? `${undecided.map((w) => `${w.url} answered questions and gave no decision on it (${w.message}).`).join(" ")} ${undecidedKeyChangeStep(st.policy.requireOnOpen === true, rotationThreshold(w.reader.state.ownerKeyEpochs.at(-1)?.policy) > 1, !st.ownerKeyed)}`
        : "Check irontrellis witness status and run irontrellis witness sync again when the witnesses answer."}` };
  }
  if (failed !== undefined && otherFileThanPending(w.reader.path)) failed = { code: failed.code, message: OTHER_FILE_SENTENCE, nextStep: OTHER_FILE_STEP };
  // This run finished a recovery, and the new owner key isn't in place yet: that comes next, whatever else is still open.
  const keys = prepared === undefined ? undefined : w.owner.ownerKeyStatus(), recovered = keys !== undefined && keys.lastRecovery?.eventId === prepared && keys.ownerKeyFile === null;
  if (recovered && failed !== undefined && failed.nextStep === undefined) failed = { ...failed, nextStep: RECOVERY_RECORDED_STEP };
  const nextStep = failed === undefined ? recovered ? RECOVERY_RECORDED_STEP : undefined : failed.nextStep;
  return {
    json: { synced: failed === undefined, ...(failed === undefined ? (nextStep === undefined ? {} : { nextStep }) : { error: failed }), status: publicWitnessStatus(st) },
    render: (s, out) => {
      out.add(failed === undefined ? `SYNCED  ${w.reader.path}` : `${s.strong(notSent ? "NOT SENT" : "QUEUED")}  ${w.reader.path}`);
      out.add(`  ${s.paint("witnessed", "secondary")}  ${st.witnessedPosition === null ? "unknown" : `up to position ${st.witnessedPosition} by a quorum`} · ${st.unwitnessedEvents} not yet witnessed`);
      if (!st.ownerKeyed && !notSent) out.add(s.paint(NO_OWNER_KEY_HERE, "secondary"));
      if (failed !== undefined) out.add(`  ${s.strong(failed.code)}  ${failed.message}`);
      if (nextStep !== undefined) out.add(`  Next: ${nextStep}`);
    },
    exit: failed === undefined ? 0 : 1,
  };
});

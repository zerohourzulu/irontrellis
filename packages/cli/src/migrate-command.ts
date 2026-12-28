/** The command migrate, and the status of a migration. */
import { withFields } from "./refusal-text.ts";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { LEGACY_FORMAT, TRELLIS_FORMAT, TRELLIS2_FORMAT, loadNextOwnerKeyFile, loadOwnerKeyFile, migrateHistory, migrationStatus, migrationPlanPathFor, canonicalPath, readMigratedMarker, markerTargetPath, openHistoryStore, ownerKeyPathFor, type HistoryHead, type MigrationStatus, type SameAppendDisposition } from "@ramex-labs/irontrellis";
import { UsageError, flag, num, positionals, str, type Parsed } from "./args.ts";
import { CliError, writeStderr, codeOf, historyPath, type Global } from "./history.ts";
import { refuseOwnerWriteHeap } from "./history.ts";
import { completePendingBinding, examine, presentOrRefuse, newHistoryOverrideContext, overrideLogPath, refuseUnpaired, withOverrides } from "./overrides.ts";
import { SIGNER_OPTIONS, custodyLine, successCustodyLine, inlineReference, publicKeyFlag, readReferenceFile } from "./custody.ts";
import { headLine } from "./render.ts";
import { type Outcome, command, id, o } from "./command-parts.ts";

export const migrate = command("migrate", "migrate <source> <target> [--plan <file>] [--accept-unpinned-source] [--reuse-existing-key] [--owner-key-ref <file> | --signer ssh-agent|command --public-key <key> [signer options] | --signer vault-transit --vault-addr <url> --vault-key <name> [vault options]] [--no-next-key | --next-public-key <key> | --next-key-ref <file>] | migrate --status [<plan>]", "transcribe a Continuity 0.2 or format-1 history into a signed format-2 history (SPEC §16.2: plan, target, pin, snapshot, then the .migrated fence beside the source), under a new owner key file or a key a signer holds; a re-run resumes the same plan; --status reports the phase from the files", ["source", "target"], [
  o("status", "boolean", "report where a migration stands: with <plan>, its phase (PLANNED, WRITTEN, PINNED, FENCED), whether its outputs verify and the next step; without one, whether the --history file is native format 2, a migration target, a fenced source or an older file that still needs migrating"),
  o("plan", "string", "the plan file (default <target>.migration-plan.json)", { value: "<file>" }),
  o("accept-unpinned-source", "boolean", "migrate a source without a matching pinned head; required for Continuity-written histories, which have no pin (check the source first: migration signs it under the new owner key)"),
  o("reuse-existing-key", "boolean", "adopt an owner key file already at <target>.owner-key.json (refused with KEY_EXISTS by default; with a key reference, only a file naming the same key), and a next-key file already at <target>.owner-next-key.json as the committed next key"),
  o("next-key", "boolean", "commit the target's genesis to a next owner key (default): the key is written to <target>.owner-next-key.json, to be moved off this host; --no-next-key migrates without a commitment (add one later with owner commit-next-key)"),
  o("next-public-key", "string", "commit to this next key (ssh-ed25519 AAAA… or 0x + 64 hex) whose private half you keep elsewhere: IronTrellis never receives it and writes nothing for it", { value: "<key>" }),
  o("next-key-ref", "string", "commit to the next key this key reference names (its signer must prove possession first); the reference is copied to <target>.owner-next-key.json (no secret)", { value: "<file>" }),
  o("session-time-horizon", "number", "set the target genesis's session time horizon in ms (A-179); sessions that survive the prefix cannot write until the first time-advancing owner event after it", { value: "<ms>" }),
  o("owner-key-ref", "string", "the target's owner key is held by the signer this key reference names (irontrellis signer ref writes one); it is copied to <target>.owner-key.json (no secret) and no key material is generated", { value: "<file>" }),
  ...SIGNER_OPTIONS,
  id("key-id", "string", "with --signer: the owner key's id (default owner:1)", { value: "<id>" }),
  o("reason", "string", "with --accept-unpinned-source, --reuse-existing-key or --no-next-key: your override comment, one line, up to 200 characters (required when not on a terminal; a re-run of a planned migration uses the plan's)", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <target>.dispositions.jsonl)", { value: "<file>" }),
], async (p, g) => {
  if (flag(p, "status")) return migrateStatus(p, g);
  const [source, target] = positionals(p, ["source", "target"], false);
  refuseOwnerWriteHeap(resolve(source!), g.command); // the source is read whole before the target is written
  if (p.options.has("owner-key-ref") && (p.options.has("signer") || p.options.has("public-key"))) throw new UsageError("give the owner key once: --owner-key-ref <file> or --signer <kind> --public-key <key>");
  if (p.options.has("key-id") && !p.options.has("signer")) throw new UsageError("--key-id goes with --signer (a reference file carries its own key id)");
  const ownerKeyReference = str(p, "owner-key-ref") !== undefined ? readReferenceFile(str(p, "owner-key-ref")!, "owner-key-ref") : await inlineReference(p, str(p, "key-id") ?? "owner:1");
  const nextPublicKey = publicKeyFlag(p, "next-public-key");
  const nextKeyReference = str(p, "next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "next-key-ref")!, "next-key-ref");
  if (nextPublicKey !== undefined && nextKeyReference !== undefined) throw new UsageError("give the next key once: --next-public-key or --next-key-ref");
  if ((nextPublicKey !== undefined || nextKeyReference !== undefined) && p.options.get("next-key") === false) throw new UsageError("--no-next-key excludes --next-public-key and --next-key-ref");
  // 4ge: the migration's overrides. A first run shows their notices, takes one comment and writes the intents beside the
  // target; their dispositions go into the migration plan (drawn once) and the target, after the transcribed events. A
  // re-run of a planned migration takes them from the plan: no new notice, comment or intent; and an override the plan
  // was not made with is refused (PLAN_MISMATCH), never applied unannounced.
  const uses = [
    ...(flag(p, "accept-unpinned-source") ? [{ path: "migrate --accept-unpinned-source", readOnly: false }] : []),
    ...(flag(p, "reuse-existing-key") ? [{ path: "migrate --reuse-existing-key", readOnly: false }] : []),
    ...(p.options.get("next-key") === false ? [{ path: "migrate --no-next-key", readOnly: false }] : []),
  ];
  const planFile = str(p, "plan") === undefined ? migrationPlanPathFor(canonicalPath(resolve(target!))) : resolve(str(p, "plan")!);
  // MR-481 item 6: a plan that cannot be examined is not "no plan" (a first run, whose notices, comment and intents would be
  // written beside the target before core refuses the same plan): it refuses, named, before anything is written.
  const rerun = presentOrRefuse(planFile);
  if (!rerun) refuseUnpaired(p, uses, "an override (--accept-unpinned-source, --reuse-existing-key, --no-next-key)");
  const run = (dispositions: readonly SameAppendDisposition[] | undefined, dispositionLog?: string) => migrateHistory({
    ...(dispositions === undefined ? {} : { dispositions }), ...(dispositionLog === undefined ? {} : { dispositionLog }),
    source: resolve(source!), target: resolve(target!), now: () => Date.now(), ...(str(p, "plan") === undefined ? {} : { plan: resolve(str(p, "plan")!) }),
    ...(flag(p, "accept-unpinned-source") ? { acceptUnpinnedSource: true } : {}), ...(flag(p, "reuse-existing-key") ? { reuseExistingKey: true } : {}),
    ...(ownerKeyReference === undefined ? {} : { ownerKeyReference }),
    ...(p.options.get("next-key") === false ? { nextKey: false } : {}), ...(nextPublicKey === undefined ? {} : { nextPublicKey }),
    ...(nextKeyReference === undefined ? {} : { nextKeyReference }),
    ...(num(p, "session-time-horizon") === undefined ? {} : { sessionTimeHorizonMs: num(p, "session-time-horizon")! }),
  });
  let result: Awaited<ReturnType<typeof run>>;
  if (uses.length === 0 || rerun) {
    // 4ge (Astra's G3 R2): the plan binds its overrides; core refuses a re-run whose overrides differ (PLAN_MISMATCH).
    if (rerun && uses.length > 0) writeStderr(`Re-run of the planned migration ${planFile}: its overrides must be the plan's, and their dispositions are the plan's (no new comment is taken).\n`);
    // 4ge R8 (Astra's G3 R7 point 1): the log this run would use, so core checks the plan's dispositions against it (the
    // newest intent per override naming this target), never trusting the plan's own list.
    const resumeLog = rerun && uses.length > 0 ? overrideLogPath({ historyPath: resolve(target!), history: { path: resolve(target!) }, ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! }) }, "read") : undefined;
    result = await run(undefined, resumeLog);
    // 4ge R11: the re-run completes the target's PENDING record (if its first attempt left one).
    if (resumeLog !== undefined) {
      const problem = completePendingBinding(resolve(target!), resumeLog);
      if (problem !== undefined) throw new CliError(problem.code, problem.message, { log: resumeLog });
    }
  } else {
    // MR-481 item 6: a target that cannot be examined refuses, named, before any intent is written (never read as absent).
    const targetExisted = presentOrRefuse(resolve(target!));
    const over = await withOverrides(newHistoryOverrideContext(p, resolve(target!), uses, new Set(["plan", "session-time-horizon", "key-id"])),
      (o) => run(o.sameAppendAll(), o.logPath).catch((error: unknown) => {
        // 4ge (Astra's G3 R2): the target can be written before a later step fails (its pin's attestation): not "not-applied".
        // MR-481 item 6: after the failure, a target that cannot be examined may have been written: its effect is marked
        // (the intent stays open for reconcile), never read as absent (which would record the override as not applied).
        const after = targetExisted ? "absent" : examine(resolve(target!));
        if (after === "present") o.markEffect(`the target history ${resolve(target!)} was written`);
        else if (after !== "absent") o.markEffect(`the target history ${resolve(target!)} may have been written (it cannot be examined: ${after.unexaminable})`);
        throw error;
      }), (r) => ({ head: r.targetHead, historyId: r.historyId }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    result = over.result;
  }
  const keyFile = ownerKeyPathFor(resolve(target!));
  // What holds the key is read from the file on disk, never inferred from the flags.
  const onDisk = loadOwnerKeyFile(keyFile);
  const holder = onDisk.custody?.holder === "reference" ? "reference" : "file";
  const signerLine = holder === "reference" ? successCustodyLine(ownerKeyReference, onDisk) : null;
  return {
    json: {
      migrated: resolve(source!), ...result, ownerKeyFile: keyFile, ownerKeyHolder: holder, ownerKeySigner: signerLine,
      nextKeyCommitted: result.nextKeyDigests !== undefined, nextKeyDigests: result.nextKeyDigests ?? null, nextKeyFile: result.nextKeyFile ?? null,
    },
    render: (s, out) => {
      out.add(`MIGRATED  ${resolve(source!)} → ${resolve(target!)}`);
      out.add(`  ${s.paint("events    ", "secondary")}  ${result.eventCount} (source head position ${result.sourceHead.position})`);
      out.add(`  ${s.paint("target    ", "secondary")}  ${headLine(result.targetHead)} · state root ${result.stateRoot} · ${result.phase} (source fenced: ${resolve(source!)}.migrated; plan ${result.plan})`);
      out.add(`  ${s.paint("historyId ", "secondary")}  ${result.historyId} (set it as "historyId" in hook and gateway configs; point them at the target: the fenced source is refused, A-41)`);
      out.add(holder === "reference"
        ? `  ${s.paint("owner key ", "secondary")}  ${result.ownerKeyId} held by ${signerLine!} · ${keyFile} is a reference (no secret; mode 0600)`
        : `  ${s.paint("owner key ", "secondary")}  ${keyFile} (${result.ownerKeyId})`);
      if (result.nextKeyFile !== undefined && nextKeyReference !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  committed · held by ${custodyLine(loadNextOwnerKeyFile(result.nextKeyFile))} · ${result.nextKeyFile} is a reference`);
      else if (result.nextKeyFile !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  ${result.nextKeyFile} (mode 0600 — the only key that can rotate the owner key; move it off this host)`);
      else if (result.nextKeyDigests !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  committed${nextPublicKey === undefined ? "" : " · public key only (IronTrellis did not receive its private half)"}`);
      else out.add(`  ${s.paint("next key  ", "secondary")}  none (irontrellis owner commit-next-key adds one)`);
      // A-179.4: with a horizon, sessions surviving the prefix wait for the first post-migration time-advancing owner event.
      if (num(p, "session-time-horizon") !== undefined) out.add(`  ${s.paint("horizon   ", "secondary")}  ${num(p, "session-time-horizon")} ms: sessions that survive the prefix cannot write until the first time-advancing owner event after the migration`);
      out.add(s.paint("The source file is untouched and remains the archive; the target genesis names its final head.", "secondary"));
    },
  };
});

/** What to do next in each phase (SPEC §16.2): a re-run of the same plan resumes it. */
const NEXT_STEP: Readonly<Record<string, string>> = {
  PLANNED: "run the same irontrellis migrate command again: it writes the target from the plan",
  WRITTEN: "run the same irontrellis migrate command again: it pins and fences",
  PINNED: "run the same irontrellis migrate command again: it writes the fence beside the source",
  FENCED: "done: point hooks, gateways and the CLI at the target; the source stays a read-only archive",
};
/**
 * What to do when an output does not verify. The pin is written once the target is complete, the fence last: with either of them
 * there, the target was complete and can hold records made since, which a re-run cannot bring back.
 */
function problemStep(status: MigrationStatus): string {
  if (status.outputs.fence || status.outputs.pin) return `stop and change nothing: the ${status.outputs.fence ? "fence" : "pin"} shows that the target was complete once, so it can hold records made since. Do not run migrate again and do not remove a file. Check the target with irontrellis --history ${status.target} verify; if it is missing or damaged, see "When a local copy may have been rolled back" in docs/OPERATOR.md`;
  const made = [status.target, `${status.target}.state`].filter((path) => existsSync(path));
  return "run the same irontrellis migrate command again: it completes its own unfinished target, and it refuses any other file (TARGET_DIVERGED) without changing it"
    + (made.length === 0 ? "" : `. If it refuses, look at that file with irontrellis --history ${status.target} verify; only if you do not need it, stop what writes to it, move aside ${made.join(", ")} (do not delete them) and run migrate again`);
}
/** `migrate --status [<plan>]`: the plan's phase from the actual files, or, without a plan, what the --history file is. */
async function migrateStatus(p: Parsed, g: Global): Promise<Outcome> {
  if (p.positionals.length > 1) throw new UsageError(`unexpected argument "${p.positionals[1]}"`);
  const plan = p.positionals[0];
  if (plan === undefined) {
    const path = historyPath(g);
    if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
    const store = openHistoryStore(path, { inspect: true, witness: false });
    let view: Record<string, unknown>;
    try {
      const state = store.state(), marker = readMigratedMarker(path), from = state.genesis.migratedFrom;
      const kind = marker !== undefined ? "FENCED_SOURCE" : from !== undefined ? "MIGRATION_TARGET" : state.format === TRELLIS2_FORMAT ? "NATIVE_FORMAT_2" : "NEEDS_MIGRATION";
      view = {
        history: path, format: state.format, kind, head: state.head,
        ...(marker === undefined ? {} : { target: markerTargetPath(path, marker.target), targetHead: marker.targetHead, migratedAt: marker.migratedAt }),
        ...(from === undefined ? {} : { migratedFrom: { format: from.format, position: from.position, historyHash: from.historyHash } }),
        next: kind === "NEEDS_MIGRATION" ? `irontrellis migrate ${path} <target.jsonl>${state.format === LEGACY_FORMAT ? " --accept-unpinned-source" : ""}` : kind === "FENCED_SOURCE" ? `use the target ${markerTargetPath(path, marker!.target)}` : "nothing to migrate",
      };
    } finally { store.close(); }
    return {
      json: view,
      render: (s, out) => {
        const targetFormat = view.format === TRELLIS_FORMAT ? "format-1" : view.format === TRELLIS2_FORMAT ? "format-2" : String(view.format);
        const words: Readonly<Record<string, string>> = {
          NATIVE_FORMAT_2: "a format-2 history created in format 2: there is nothing to migrate",
          MIGRATION_TARGET: `a ${targetFormat} history migrated from ${String((view.migratedFrom as Record<string, unknown> | undefined)?.format)} (the source's head was position ${String((view.migratedFrom as Record<string, unknown> | undefined)?.position)})`,
          FENCED_SOURCE: `a migrated source, kept read only; its target is ${String(view.target)}`,
          NEEDS_MIGRATION: `a ${String(view.format)} history this release reads but does not write`,
        };
        out.add(`${String(view.kind)}  ${path}`);
        out.add(`  ${s.paint("is        ", "secondary")}  ${words[view.kind as string]}`);
        out.add(`  ${s.paint("next      ", "secondary")}  ${String(view.next)}`);
      },
    };
  }
  const status = migrationStatus(resolve(plan));
  let target: Record<string, unknown> | undefined;
  if (status.outputs.target) {
    try {
      const store = openHistoryStore(status.target, { inspect: true, witness: false });
      try { const st = store.state(), root = st.stateRoots.at(-1); target = { head: st.head, historyId: st.eventHistoryHashes[0], ...(root === undefined ? {} : { stateRoot: root, recordCount: st.stateRecords.size }) }; } finally { store.close(); }
    } catch (error) { target = { error: codeOf(error).code }; }
  }
  const next = status.verified ? NEXT_STEP[status.phase] : problemStep(status);
  return {
    json: { ...status, ...(target === undefined ? {} : { targetState: target }), next },
    render: (s, out) => {
      out.add(`${status.phase.padEnd(9)} ${status.source} → ${status.target}`);
      out.add(`  ${s.paint("verified  ", "secondary")}  ${status.verified ? "yes" : "no"}`);
      out.add(`  ${s.paint("source    ", "secondary")}  ${headLine(status.sourceHead)}`);
      out.add(`  ${s.paint("outputs   ", "secondary")}  target ${status.outputs.target ? "yes" : "no"} · pin ${status.outputs.pin ? "yes" : "no"} · snapshot ${status.outputs.snapshot ? "yes" : "no"} · fence ${status.outputs.fence ? "yes" : "no"}`);
      if (target?.head !== undefined) out.add(`  ${s.paint("target    ", "secondary")}  ${headLine(target.head as HistoryHead)}${target.stateRoot === undefined ? "" : ` · state root ${String(target.stateRoot)}`}`);
      if (target?.historyId !== undefined) out.add(`  ${s.paint("historyId ", "secondary")}  ${String(target.historyId)}`);
      for (const problem of status.problems) out.add(`  ${s.paint("problem   ", "secondary")}  ${problem}`);
      out.add(`  ${s.paint("next      ", "secondary")}  ${next}`);
    },
  };
}

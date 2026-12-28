/** The commands anchor and anchor verify. */
import { randomUUID } from "node:crypto";
import { OVERRIDE_PLAN } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { causeToken, withFields } from "./refusal-text.ts";
import { readTrustedFile } from "./trusted-file.ts";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { type AnchorRecord, abandonLostAnchorJournal, abandonAnchorAttempt, pendingAnchorAttempt, anchorReceiptPath, intentSameAppend, publicAnchorEndpoint, anchorApprovalQuorum, signAnchorRecord, prepareAnchorDisclosure, anchorJournalId, anchorTransport, freshRekorPublisherKey, sha256Hex, controlEffect, guardRekorUrl, prepareAnchorReceipt, readAnchorReceipt, appendAgainstAnchorIntents, appendOutcome, readDispositionLog, EngineError, IronTrellisError, effectiveThreshold, ownerPolicyAt, controlRuleAt, eligibleSigners, anchorRecordedEvent, attestHead, loadOwnerKeyFile, localAnchorLog, openHistoryStore, ownerKeyPathFor, rekorAnchor, rekorLogKey, loadRekorPublisherKey, rekorPublisherKeyFromPem, createRekorPublisherKey, publisherSpkiOf, verifyRekorAnchors, type RekorLogKey, sigstoreRekorLogs, sigstoreRekorWriteLog, sigstoreTrustSource, type SigstoreEnvironment, type ReplayState, sigstoreTimestampAuthorities, sigstoreTimestampAuthority, signControlEvent, canonicalEncode, anchorContextOf, type AnchorTarget, type SameAppendDisposition, signedWithSameAppendDisposition } from "@ramex-labs/irontrellis";
import { UsageError, flag, list, positionals, str, type Parsed } from "./args.ts";
import { CliError, LOCK_WAIT_MS, writeStderr, writableFormat, historyPath, NOT_COMPARED, notComparedLine, openReader, cosignOf, writerAuthorizer, writtenUnattested } from "./history.ts";
import { describe } from "./messages.ts";
import { collectAnchorDisclosure, markAnchorDisclosureSuperseded, deadlineFirst } from "./cosign.ts";
import { assertPlannedHead, openOwnerReader, overridePlanned, refuseOwnerWriteHeapFor } from "./history.ts";
import { candidateLogs, irontrellisHome, historyOverrideContext, overrideLogPath, usesOf, withOverrides } from "./overrides.ts";
import { formatTime, shellWord } from "./output.ts";
import { headLine } from "./render.ts";
import { computedCliCode } from "./cli-codes.ts";
import { LOG_KEY_HELP, LOG_ORIGIN_HELP, TSA_HELP, WITNESS_HELP, command, o } from "./command-parts.ts";
import { REKOR_MEANING, readLogKey, rekorRowLines, rekorRowOf, timestampRender, tsaChainOf, witnessesOf } from "./rekor-report.ts";

// ---------------------------------------------------------------- anchoring

/** The index and checkpoint size of a Rekor v2 receipt (the anchor's output; verified before it was recorded). */
const rekorSummary = (receipt: Readonly<Record<string, unknown>>): { logIndex: number | undefined; checkpointSize: number | undefined } => {
  const entry = receipt.entry as { logIndex?: unknown; inclusionProof?: { treeSize?: unknown } } | undefined;
  const n = (v: unknown): number | undefined => (typeof v === "string" && /^[0-9]+$/.test(v) ? Number(v) : typeof v === "number" ? v : undefined);
  return { logIndex: n(entry?.logIndex), checkpointSize: n(entry?.inclusionProof?.treeSize) };
};
/** MR-467: verify's --publisher-key, read under the trusted-input rule; a file that cannot be opened is Core's own refusal. */
const trustedPublisherKey = (path: string) => rekorPublisherKeyFromPem(readTrustedFile("--publisher-key", path, () => { loadRekorPublisherKey(path); return new UsageError("--publisher-key: the file cannot be read"); }).toString("utf8"), path);
/** What anchor sends a timestamp authority (pinned by a test): two requests, each a SHA-256 digest and a nonce. */
export const TSA_DISCLOSURE = "anchor sends the timestamp authority two requests, each only a SHA-256 digest and a random nonce: one over the head attestation (it existed by that time) and one, once the log has included the entry, over the log's signed checkpoint (the log contained the entry by that time)";
const SIGSTORE_TSA_HOSTS = "timestamp.sigstore.dev, or timestamp.sigstage.dev for sigstore-staging";
/** Part (d): what a fresh receipt says about consistency with the previous anchor in its log. */
const consistencyLine = (receipt: unknown): Readonly<{ status: "VERIFIED" | "UNAVAILABLE" | "NONE"; fromLogIndex?: number; fromSize?: number; reason?: string }> => {
  const c = (receipt as { consistency?: { fromLogIndex?: number; fromSize?: number; proof?: unknown; unavailable?: string } } | null)?.consistency;
  if (c === undefined) return { status: "NONE" };
  return c.proof !== undefined ? { status: "VERIFIED", fromLogIndex: c.fromLogIndex!, fromSize: c.fromSize! } : { status: "UNAVAILABLE", fromLogIndex: c.fromLogIndex!, fromSize: c.fromSize!, reason: c.unavailable ?? "" };
};
type TimestampLine = Readonly<{ status: "VERIFIED" | "UNAVAILABLE" | "NONE"; url?: string; genTime?: string; reason?: string }>;
/** Part (f): what a fresh receipt says about its two timestamps (the anchor verified each token before keeping it). */
const timestampLines = (receipt: unknown): Readonly<{ attestation: TimestampLine; checkpoint: TimestampLine }> => {
  const line = (t: { url?: string; token?: string; genTime?: string; unavailable?: string } | undefined): TimestampLine => (t === undefined ? { status: "NONE" }
    : t.token !== undefined ? { status: "VERIFIED", url: t.url!, genTime: t.genTime! } : { status: "UNAVAILABLE", url: t.url!, reason: t.unavailable ?? "" });
  const r = receipt as { attestationTimestamp?: never; checkpointTimestamp?: never } | null;
  return { attestation: line(r?.attestationTimestamp), checkpoint: line(r?.checkpointTimestamp) };
};
/** Part (e): what a fresh receipt says about witnesses. */
const witnessedLine = (receipt: unknown): Readonly<{ status: "CHECKED" | "UNAVAILABLE" | "NONE"; cosigners: readonly string[]; checkpointSize?: number; reason?: string }> => {
  const w = (receipt as { witnessed?: { checkpoint?: string; cosigners?: { name: string }[]; unavailable?: string } } | null)?.witnessed;
  if (w === undefined) return { status: "NONE", cosigners: [] };
  if (w.checkpoint === undefined) return { status: "UNAVAILABLE", cosigners: [], reason: w.unavailable ?? "" };
  return { status: "CHECKED", cosigners: (w.cosigners ?? []).map((c) => c.name), checkpointSize: Number(w.checkpoint.split("\n")[1]) };
};
/** The anchor's JSON about its timestamps: both lines, and what was sent to which TSA. */
const timestampJson = (receipt: unknown, tsa: Readonly<{ url: string }> | undefined): Readonly<Record<string, unknown>> => (tsa === undefined ? {} : {
  attestationTimestamp: timestampLines(receipt).attestation, checkpointTimestamp: timestampLines(receipt).checkpoint,
  tsa: { url: tsa.url, requests: 2, sent: "a SHA-256 digest and a nonce per request" },
});
/** `--log sigstore|sigstore-staging`: the public Sigstore logs, from the pinned TUF documents (never a typed URL or key). */
const SIGSTORE_LOGS: Readonly<Record<string, SigstoreEnvironment>> = Object.freeze({ sigstore: "production", "sigstore-staging": "staging" });
const sigstoreEnvironmentOf = (value: string): SigstoreEnvironment => {
  const environment = SIGSTORE_LOGS[value];
  if (environment === undefined) throw new UsageError(`--log: unknown log "${value}" (sigstore or sigstore-staging)`);
  return environment;
};
const LOG_HELP = "a public Sigstore Rekor v2 log by name, sigstore or sigstore-staging: its URL and key come from the Sigstore TUF documents this release pins (targets metadata and hashes in the output), not from a value you type";
/** `anchor`: exactly one log. */
const rekorLogKeyOf = (p: Parsed): RekorLogKey => {
  const given = str(p, "log-key");
  if (given === undefined) throw new UsageError("--kind rekor needs --log-key <file|key>: the Rekor log's public key, pinned (PEM, base64 or a note verifier key)");
  return readLogKey(given, str(p, "log-origin"));
};
/** `anchor verify`: one or more logs; `--log-origin` values pair with the `--log-key` values in order; `--log` adds a Sigstore environment's logs. */
const rekorLogKeysOf = (p: Parsed): RekorLogKey[] => {
  const keys = list(p, "log-key") ?? [], origins = list(p, "log-origin"), named = (list(p, "log") ?? []).map(sigstoreEnvironmentOf);
  if (keys.length === 0 && named.length === 0) throw new UsageError("anchor verify needs --log-key <file|key> (the public key of each Rekor log to trust, pinned) or --log sigstore|sigstore-staging");
  if (origins !== undefined && origins.length !== keys.length) throw new UsageError(`--log-origin: give one origin per --log-key (${keys.length}), in the same order`);
  return [...keys.map((key, i) => readLogKey(key, origins?.[i])), ...[...new Set(named)].flatMap((env) => sigstoreRekorLogs(env).map((l) => l.log))];
};

const singleLineAnchorArgs = (...values: string[]) => values.every(value => !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(value));
const manualAnchorAdvice = "A recovery argument cannot be printed on one line. Review the original attempt, history and disposition log manually. The entry may already be public.";
function receiptAdvice(history: string, attempt: string, journal?: string): string {
  if (!singleLineAnchorArgs(history, attempt, journal ?? "")) return manualAnchorAdvice;
  const location = `--history ${shellWord(history)}` + (journal ? ` --disposition-log ${shellWord(journal)}` : "");
  return `Record the retained receipt.\nirontrellis anchor --complete ${shellWord(attempt)} ${location}\nCheck the resulting history.`;
}

function anchorRecoveryAdvice(history: string, attempt: string, journal: string, status?: number) {
  if (!singleLineAnchorArgs(history, attempt, journal)) return manualAnchorAdvice;
  if (existsSync(anchorReceiptPath(history, attempt))) return receiptAdvice(history, attempt, journal);
  const location = `--history ${shellWord(history)} --disposition-log ${shellWord(journal)}`;
  const recover = `irontrellis anchor --complete ${shellWord(attempt)} --archived-entry '<file>' ${location}`;
  const review = "Replace <file> with the archived entry and check the history and journal paths before running this command.";
  if (status === 409) return `Rekor answered HTTP 409 (conflict). The entry may already exist. Verify the original. ${review}\n${recover}\nCheck the resulting history.`;
  return `Recover the original log entry. ${review}\n${recover}\n` +
    `Alternatively, to abandon local recording and permit a new submission, replace <why> with the reason.\n` +
    `irontrellis anchor --abandon ${shellWord(attempt)} --reason '<why>' ${location}\nThe original entry may already be public.`;
}

export const anchor = command("anchor", "anchor [--complete <attempt> [--archived-entry <file>] | --abandon <attempt> [--lost-journal [--writer-gone]] --reason <text>] [--kind local|rekor] [(--url <url> --log-key <file|key> [--log-origin <origin>] | --log sigstore|sigstore-staging) [--publisher-key <file>] [--witness <key> …] [--tsa-url <url> --tsa-chain <file>] [--allow-remote] [--allow-public-log]]", "attest the head, submit it to an anchor log and record the receipt (evidence about the head; remote witnesses are bound with witness add)", [], [
  o("complete", "string", "record a retained Rekor receipt without submitting again", { value: "<attempt>" }),
  o("abandon", "string", "close an unresolved public submission locally with --reason; the original entry may remain public", { value: "<attempt>" }),
  o("writer-gone", "boolean", "with --lost-journal, sign the operator statement that the original submitting process has stopped"),
  o("lost-journal", "boolean", "with --abandon: confirm the original submitting command has finished and its journal was lost; the original entry may already be public"),
  o("archived-entry", "string", "with --complete, verify an independently archived Rekor entry against the original signed submission", { value: "<file>" }),
  o("kind", "string", "the anchor kind: local (default; appends to <history>.anchors) or rekor (a Sigstore Rekor v2 / rekor-tiles log; tested against Sigstore's staging and production logs and local rekor-tiles servers)", { value: "<kind>" }),
  o("log", "string", `with --kind rekor: ${LOG_HELP}; instead of --url, --log-key and --log-origin, and still needs --allow-public-log`, { value: "<name>" }),
  o("url", "string", "with --kind rekor: the Rekor v2 log's base URL (required unless --log names one; there is no default, and the Rekor v1 hosts are refused)", { value: "<url>" }),
  o("log-key", "string", `with --kind rekor: ${LOG_KEY_HELP}`, { value: "<file|key>" }),
  o("log-origin", "string", `with --kind rekor: ${LOG_ORIGIN_HELP}`, { value: "<origin>" }),
  o("publisher-key", "string", "with --kind rekor: a fixed ECDSA P-256 key (PKCS#8 PEM) to sign the log entry, created if the file does not exist (default: a fresh key for every write, so the key doesn't link your entries; the anchored digest and when you anchor are still visible in the public log; never the owner key)", { value: "<file>" }),
  o("witness", "list", `with --kind rekor: ${WITNESS_HELP}`, { value: "<key>" }),
  o("tsa-url", "string", `with --kind rekor: an RFC 3161 timestamp authority (TSA) to ask for two times; needs --tsa-chain. With --log sigstore or sigstore-staging the default is that environment's TSA (${SIGSTORE_TSA_HOSTS}), from the pinned signing config. ${TSA_DISCLOSURE.charAt(0).toUpperCase()}${TSA_DISCLOSURE.slice(1)}`, { value: "<url>" }),
  o("tsa-chain", "string", `with --tsa-url: ${TSA_HELP}`, { value: "<file>" }),
  o("allow-remote", "boolean", "with --kind rekor: allow a log that is not on this machine (https only)"),
  o("allow-public-log", "boolean", `with --kind rekor: allow a public Sigstore log. Entries in the public log are permanent and visible to anyone. By default a fresh key is used for each write (--publisher-key reuses one), but the anchored digest, when entries arrive, and the network address you send from can still be observed. Rekor v2 itself signs no time. With --log sigstore or sigstore-staging, anchor also contacts that environment's timestamp authority (${SIGSTORE_TSA_HOSTS}): ${TSA_DISCLOSURE}`),
  o("anchors-file", "string", "path of the local anchor log (default <history>.anchors)", { value: "<file>" }),
  o("reason", "string", "with --allow-remote or --allow-public-log: your override comment, one line, up to 200 characters (required when not on a terminal)", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
], async (p, g) => {
  positionals(p, []);
  refuseOwnerWriteHeapFor(g); // every anchor route writes (plain, --complete, --abandon) and opens the history first
  // The owner key signs the attestation, the ANCHOR_RECORDED control event and the pinned head the append leaves behind.
  const keyPath = ownerKeyPathFor(historyPath(g));
  if (!existsSync(keyPath)) writableFormat((await openReader(g)).store, "anchor");
  const ownerKey = loadOwnerKeyFile(keyPath);
  const signer = ownSeam(OVERRIDE_PLAN, "anchorSigner")?.(ownerKey) ?? ownerKey; // a test seam only: counts the signatures asked for
  const complete = str(p, "complete");
  const abandon = str(p, "abandon");
  if (flag(p, "writer-gone") && !flag(p, "lost-journal")) throw new UsageError("--writer-gone requires --lost-journal and --abandon <attempt>.");
  if (flag(p, "lost-journal") && abandon === undefined) throw new UsageError("--lost-journal requires --abandon <attempt>.");
  if (abandon !== undefined) {
    for (const { name } of anchor.options) if (p.options.has(name) && !["abandon", "reason", "disposition-log", "lost-journal", "writer-gone"].includes(name))
      throw new UsageError(`--abandon uses the original attempt and journal; remove --${name}`);
    const reason = str(p, "reason");
    if (!reason) throw new UsageError("--abandon requires --reason <text>.");
    const r = await openOwnerReader(g, { signer, lockTimeoutMs: LOCK_WAIT_MS });
    const explicitLog = str(p, "disposition-log");
    const journal = overrideLogPath({ historyPath: r.path, history: { historyId: r.state.eventHistoryHashes[0]! }, ...(explicitLog ? { explicitLog } : {}) });
    if (flag(p, "lost-journal")) {
      try { await abandonLostAnchorJournal(r.store, journal, abandon, reason, signer, flag(p, "writer-gone")); }
      catch (error) {
        if (!(error instanceof EngineError && error.code === "ANCHOR_WRITER_CONFIRMATION_REQUIRED")) throw error;
        if (!singleLineAnchorArgs(abandon, reason, r.path, journal)) throw new CliError(error.code,
          "Confirm that the original writer has stopped before signing that statement. " + manualAnchorAdvice, { attempt: abandon, journal });
        const command = `irontrellis anchor --abandon ${shellWord(abandon)} --lost-journal --writer-gone --reason ${shellWord(reason)} --history ${shellWord(r.path)} --disposition-log ${shellWord(journal)}`;
        throw new CliError(error.code, `The original writer ran on another host. Confirm that it has stopped before signing that statement.\n${command}\nThe entry may already be public.`, { attempt: abandon, journal });
      }
      const warning = "The original dispatch journal is lost. The entry may already be public.";
      return { json: { attempt: abandon, abandoned: true, journal, externalOutcome: "unknown", warning },
        render: (_s, out) => out.add(`Abandoned local recovery for ${abandon}. ${warning}`) };
    }
    await abandonAnchorAttempt(r.store, journal, abandon, reason, signer);
    return { json: { attempt: abandon, abandoned: true, externalOutcome: "unknown", journal },
      render: (_s, out) => out.add(`Abandoned anchor attempt ${abandon}. The original entry may already be public.`) };
  }
  const archivePath = str(p, "archived-entry");
  if (archivePath && !complete) throw new UsageError("--archived-entry needs --complete <attempt>");
  if (complete !== undefined) for (const { name } of anchor.options) {
    if (p.options.has(name) && name !== "complete" && name !== "archived-entry" && name !== "disposition-log") throw new UsageError(`--complete takes the original target and options from the retained receipt; remove --${name}`);
  }
  const kind = complete === undefined ? str(p, "kind") ?? "local" : "rekor";
  if (kind !== "local" && kind !== "rekor") throw new UsageError(`--kind: unknown anchor kind "${kind}" (local or rekor)`);
  if (kind === "local") for (const name of ["log", "url", "log-key", "log-origin", "publisher-key", "witness", "tsa-url", "tsa-chain", "allow-remote", "allow-public-log"]) if (p.options.has(name)) throw new UsageError(`--${name} goes with --kind rekor`);
  // Rekor: everything is checked before the history is opened for writing.
  // The publisher key: a fresh one for every entry by default (made by the anchor target, then dropped); a fixed one only
  // with --publisher-key <file> (read now, or created once the history is known to be writable).
  let rekor: { url: string; log: RekorLogKey; sigstore: SigstoreEnvironment | undefined; publisherFile: string | undefined; createdPublisher: boolean; publisherKey: ReturnType<typeof loadRekorPublisherKey> | undefined } | undefined;
  if (kind === "rekor" && complete === undefined) {
    const named = str(p, "log") === undefined ? undefined : sigstoreEnvironmentOf(str(p, "log")!);
    if (named !== undefined) for (const name of ["url", "log-key", "log-origin"]) if (p.options.has(name)) throw new UsageError(`--log names the log; --${name} cannot be given with it`);
    if (named === undefined && str(p, "url") === undefined) throw new UsageError("--kind rekor needs --url <url> (the Rekor v2 log's base URL) or --log sigstore|sigstore-staging");
    // A named Sigstore log: the signing config's Rekor v2 log valid now, with the trusted root's key for it.
    const resolved = named === undefined ? undefined : sigstoreRekorWriteLog(named);
    const log = resolved?.log ?? rekorLogKeyOf(p);
    const url = resolved?.url ?? str(p, "url")!;
    publicAnchorEndpoint(url);
    if (str(p, "tsa-url") !== undefined) publicAnchorEndpoint(str(p, "tsa-url")!);
    const publisherFile = str(p, "publisher-key") === undefined ? undefined : resolve(str(p, "publisher-key")!);
    const createdPublisher = publisherFile !== undefined && !existsSync(publisherFile);
    rekor = { url, log, sigstore: named, publisherFile, createdPublisher, publisherKey: publisherFile === undefined || createdPublisher ? undefined : loadRekorPublisherKey(publisherFile) };
  }
  // The append waits for another writer's lock instead of failing at once; the anchor target is not asked twice.
  const r = await openOwnerReader(g, { signer, lockTimeoutMs: LOCK_WAIT_MS });
  writableFormat(r.store, "anchor");
  const refusePending = (pending: { attempt: string; journal: string; status?: number }) => new CliError("ANCHOR_ATTEMPT_PENDING",
    `An earlier anchor submission is unresolved. ${anchorRecoveryAdvice(r.path, pending.attempt, pending.journal, pending.status)}`, pending);
  const checkPending = (atHandoff = false) => {
    const state = r.store.state();
    const logs = candidateLogs(r.path, state.eventHistoryHashes[0], irontrellisHome()).map(c => c.log);
    const explicit = str(p, "disposition-log");
    if (explicit) logs.push(resolve(explicit));
    const pending = pendingAnchorAttempt(r.path, state, logs);
    if (pending && atHandoff) throw new EngineError("ANCHOR_ATTEMPT_PENDING", "An earlier anchor submission is unresolved.", pending);
    if (pending) throw refusePending(pending);
  };
  if (rekor && complete === undefined) checkPending();
  const recovery = complete === undefined ? undefined : readAnchorReceipt(r.path, r.state, complete, () => overrideLogPath({
    historyPath: r.path, history: { historyId: r.state.eventHistoryHashes[0]! },
    ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! })
  }), archivePath);
  if (recovery) rekor = { url: String(recovery.packet.receipt.url), log: rekorLogKey(recovery.packet.origin, recovery.packet.logKey),
    sigstore: undefined, publisherFile: undefined, publisherKey: undefined, createdPublisher: false };
  const uses = usesOf(p, [["anchor --allow-remote", "allow-remote"], ["anchor --allow-public-log", "allow-public-log"]]);
  // Both checks precede publisher creation and every target handoff, including a plain local anchor.
  const ceremony = cosignOf(g);
  const directory = ceremony && (recovery || (rekor && uses.length)) ? ceremony : undefined;
  const policy = ownerPolicyAt(r.state, r.state.head.position + 1);
  const cosignAdvice = () => {
    if (!singleLineAnchorArgs(complete ?? "", recovery?.journal ?? "")) return manualAnchorAdvice;
    const action = complete === undefined ? "--kind rekor" : `--complete ${shellWord(complete)}`;
    const options = anchor.options.filter(option => option.name !== "kind" && option.name !== "complete" &&
      (option.kind === "boolean" ? flag(p, option.name) : p.options.has(option.name)))
      .map(option => option.kind === "boolean" ? `--${option.name}` : `--${option.name} ${option.value ?? "<value>"}`);
    if (recovery?.journal) {
      const log = "--disposition-log " + shellWord(recovery.journal);
      const index = options.findIndex(value => value.startsWith("--disposition-log "));
      if (index < 0) options.push(log);
      else options[index] = log;
    }
    const command = ["irontrellis anchor", action, ...options, "--history <history>", "--cosign-dir <private-directory>"].join(" ");
    return `Keep your original option values and add the private signing directory.\n${command}\nReplace all placeholders before running the command.`;
  };
  if (!directory && (uses.length > 0 || recovery?.dispositions.length) && effectiveThreshold(policy, "OVERRIDE_DISPOSITION_RECORDED") > 1) {
    throw new CliError("CONTROL_AUTHORIZATION_INVALID", `Recording the override disposition requires additional owner signatures. ${cosignAdvice()}`, { reason: "DISPOSITION_SIGNATURE_REQUIRED" });
  }
  const required = effectiveThreshold(policy, "ANCHOR_RECORDED");
  if (required > 1 && !directory) {
    const plainAdvice = kind === "local"
      ? "Local anchoring in this release supports only one owner signature, even with --cosign-dir."
      : "Plain loopback Rekor anchoring in this release supports only one owner signature, even with --cosign-dir.";
    const advice = recovery || (rekor && uses.length) ? cosignAdvice() : plainAdvice;
    throw new CliError("CONTROL_AUTHORIZATION_INVALID",
      `Recording this anchor requires ${required} owner signatures. ${advice}`,
      { reason: "ANCHOR_SIGNATURES_REQUIRED", required });
  }
  const event = { type: "ANCHOR_RECORDED" as const, id: "anchor:eligibility", timestamp: Math.max(Date.now(), r.state.head.canonicalTime), data: {} };
  const rule = controlRuleAt(r.state, event, r.state.head.position + 1);
  const canSignAlone = eligibleSigners(event, rule).some(key => key.keyId === signer.keyId && key.credential === signer.credential &&
    key.scheme === signer.scheme && key.counts && key.class === "HUMAN");
  if (!canSignAlone && !directory) throw new CliError("CONTROL_AUTHORIZATION_INVALID",
    "Anchoring requires an eligible human owner key in force. Select the current owner key before submitting to the target.",
    { reason: "ANCHOR_SIGNER_INELIGIBLE", keyId: signer.keyId });
  if (rekor?.createdPublisher === true) rekor.publisherKey = createRekorPublisherKey(rekor.publisherFile!);
  // Part (f): the TSA to ask: --tsa-url with --tsa-chain, else the named Sigstore environment's (pinned signing config).
  if ((str(p, "tsa-url") === undefined) !== (str(p, "tsa-chain") === undefined)) throw new UsageError("--tsa-url and --tsa-chain go together");
  const timestamp = rekor === undefined ? undefined : str(p, "tsa-url") !== undefined ? { url: str(p, "tsa-url")!, authorities: [tsaChainOf(str(p, "tsa-chain")!)] }
    : rekor.sigstore !== undefined ? sigstoreTimestampAuthority(rekor.sigstore) : undefined;
  // Part (d): the newest earlier anchor of this history in the same log, whose checkpoint the new one must extend.
  const prior = rekor === undefined ? undefined : verifyRekorAnchors(r.state, { logs: [rekor.log] })
    .filter((c) => c.prefix === "PREFIX_OK" && c.report.ok && c.report.format === "rekor-v2" && c.report.log?.origin === rekor!.log.origin && c.report.checkpoint !== null && c.report.logIndex !== null).at(-1);
  const previous = prior === undefined ? undefined : { logIndex: prior.report.logIndex!, checkpoint: { size: prior.report.checkpoint!.size, rootHash: Buffer.from(prior.report.checkpoint!.rootHash.slice(2), "hex") } };
  let dispatched = false;
  const dispatch = (url: string, init: RequestInit) => {
    dispatched = true;
    return globalThis.fetch(url, init);
  };
  let transport = (url: string, init: RequestInit) => {
    if (init.method !== "POST" || !url.endsWith("/api/v2/log/entries")) return dispatch(url, init);
    // Plain loopback Rekor can share a target with an override. Exclude another writer through the start of its POST.
    return r.store.withExclusiveWriter(() => {
      checkPending(true);
      return { reply: dispatch(url, init) };
    }).reply;
  };
  const witnesses = rekor ? witnessesOf(p, rekor.sigstore !== undefined) : [];
  if (rekor && !recovery && !rekor.publisherKey) rekor.publisherKey = freshRekorPublisherKey();
  const target: AnchorTarget = rekor === undefined
    ? localAnchorLog(str(p, "anchors-file") === undefined ? `${r.path}.anchors` : resolve(str(p, "anchors-file")!))
    // A named Sigstore log is remote by definition; it still needs --allow-public-log (guardRekorUrl).
    : rekorAnchor({ baseUrl: rekor.url, log: rekor.log, fetch: (url, init) => transport(url, init), ...(rekor.publisherKey === undefined ? {} : { publisherKey: rekor.publisherKey }), ...(previous === undefined ? {} : { previous }), witnesses, ...(timestamp === undefined ? {} : { timestamp }), allowRemote: flag(p, "allow-remote") || rekor.sigstore !== undefined, allowPublicLog: flag(p, "allow-public-log") });
  const experimental = kind === "rekor";
  const state = r.state, context = anchorContextOf(state);
  // 4ge: --allow-remote and --allow-public-log are overrides. The intent is written before the attestation leaves this
  // machine (sending it is the override's effect); the ANCHOR_RECORDED event and one disposition per flag are then
  // signed against their heads and appended together.
  // O2 (the Coordinator's ruling 20261123T044914Z): this reader was opened before the override context planned the head. An
  // override's anchor is bound to the plan: the state it attests and the file as it is now, before the attestation is signed,
  // and the file again before the submission (a send to the log).
  const bindToPlan = (attested?: ReplayState) => {
    if (!overridePlanned()) return;
    if (attested !== undefined) assertPlannedHead(r.path, attested.head, attested.eventHistoryHashes[0]);
    const now = r.store.state();
    assertPlannedHead(r.path, now.head, now.eventHistoryHashes[0]);
  };
  /**
   * The history moved while a co-signing ceremony waited: mark its prepared request superseded, then refuse as moved. R2
   * (the Coordinator's ruling 20261123T083826Z): a mark that cannot be written is never swallowed; the refusal says so with
   * its own code and names the prepared file to remove.
   */
  const supersedeOrRefuse = (preparedFile: string, moved: unknown): never => {
    let marker: string;
    try {
      ownSeam(OVERRIDE_PLAN, "beforeSupersede")?.(preparedFile); // a test seam only: injects a failed write
      marker = markAnchorDisclosureSuperseded(preparedFile, "OVERRIDE_HISTORY_MOVED");
    } catch (failure) {
      // f22 step 6 (MR-193): the failed write's closed cause (its code or errno), never its message.
      const cause = causeToken(failure);
      throw withFields(new CliError("ANCHOR_DISCLOSURE_SUPERSEDE_FAILED", `The history moved while this anchor's co-signing ceremony waited, and its prepared request could not be marked superseded (${cause}). Remove the prepared request file (preparedFile) so that none of its approvals can be used. The requested operation was not applied. Run the command again.`,
        { prepared: preparedFile, cause, ...(moved instanceof CliError ? { moved: moved.context ?? null } : {}) }), { preparedFile });
    }
    writeStderr(`The anchor disclosure request was marked superseded: ${marker}\n`);
    throw moved;
  };
  const anchorOnce = async (dispositions: readonly SameAppendDisposition[], submitted: (where: string) => void = () => {}, journal?: string) => {
    bindToPlan(state);
    const attestation = recovery?.packet.attestation ?? await attestHead(signer, context.domain, state.head, context.algorithm);
    const attempt = recovery?.packet.attempt ?? dispositions[0]?.intentId ?? randomUUID().replaceAll("-", "");
    const save = !recovery && rekor ? await prepareAnchorReceipt(r.path, state, signer, attempt, attestation, rekor.log,
      guardRekorUrl(rekor.url, { allowRemote: flag(p, "allow-remote") || rekor.sigstore !== undefined, allowPublicLog: flag(p, "allow-public-log") }), dispositions, journal) : undefined;
    let disclosure: AnchorRecord["disclosure"];
    let recheckProposal: (() => void) | undefined;
    let prepared: string | undefined;
    let clock = directory && { deadline: directory.deadline, monotonicDeadline: directory.monotonicDeadline };
    if (!recovery && rekor && journal && dispositions.length) {
      const requestedAt = Date.now();
      const deadline = ceremony?.deadline ?? requestedAt + 3600000;
      const view = readDispositionLog(journal);
      const intentLineHashes = dispositions.map(d => {
        const original = intentSameAppend(view, d.intentId);
        if (!original) throw new CliError("DISPOSITION_INPUT_INVALID", "An anchor intent is missing.");
        return original.lineSha256;
      });
      // The deadline comes first (cosign.ts deadlineFirst): a core refusal once the deadline has passed is COSIGN_TIMEOUT.
      const request = await deadlineFirst(ceremony, () => prepareAnchorDisclosure(state, { attemptId: attempt, operationId: randomUUID(), journalId: anchorJournalId(r.path, journal),
        requesterKeyId: signer.keyId, requestedAt, deadline, dispositions, intentLineHashes, attestation,
        target: { url: guardRekorUrl(rekor.url, { allowRemote: flag(p, "allow-remote") || rekor.sigstore !== undefined, allowPublicLog: flag(p, "allow-public-log") }),
          origin: rekor.log.origin, logKey: rekor.log.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
          publisherKey: publisherSpkiOf(rekor.publisherKey!), witnesses: witnesses.map(w => w.verifierKey),
          tsa: timestamp ? { url: timestamp.url, authorities: timestamp.authorities.map(a => ({ chain: a.chain.map(sha256Hex), validFrom: a.validFrom, validUntil: a.validUntil })) } : null } }));
      clock = { deadline, monotonicDeadline: ceremony?.monotonicDeadline ?? performance.now() + deadline - Date.now() };
      // Q3 (a) (the Coordinator's ruling 20261123T072701Z): the plan is checked again immediately before the requester's
      // approval is signed and, in a ceremony, written to the private directory: a move before this point stores nothing.
      await ownSeam(OVERRIDE_PLAN, "beforeDisclosure")?.();
      bindToPlan();
      // R1: when the wait ends without quorum (a timeout or any collection error), the plan is rechecked in collection's
      // finally path and, if the history moved, the prepared request is marked superseded (or the refusal says it could not be).
      const consent = await deadlineFirst(clock, () => collectAnchorDisclosure(state, request, signer, directory, line => writeStderr(line + "\n"),
        (prepared) => { try { bindToPlan(); } catch (moved) { supersedeOrRefuse(prepared, moved); } }));
      // Q3 (b): a move while the ceremony waited is found by the check before the submission, which then marks the
      // ceremony's prepared request superseded, so none of its approvals can be used.
      prepared = consent.prepared;
      disclosure = { request, approvals: consent.approvals };
      recheckProposal = consent.recheck;
      transport = anchorTransport(r.store, journal, request, consent.approvals, signer, clock.monotonicDeadline, dispatch, consent.recheck,
        { save: save!, previous: previous ? { fromLogIndex: previous.logIndex, fromSize: previous.checkpoint.size,
          fromRootHash: previous.checkpoint.rootHash.toString("base64") } : null });
    }
    let receipt: Awaited<ReturnType<AnchorTarget["submit"]>>;
    if (recovery) receipt = recovery.packet.receipt;
    else {
      try { bindToPlan(); } catch (error) {
        if (prepared !== undefined) supersedeOrRefuse(prepared, error);
        throw error;
      }
      try {
        receipt = await target.submit(attestation, context);
      } catch (error) {
        if (!dispatched && error instanceof EngineError && error.code === "ANCHOR_ATTEMPT_PENDING")
          throw refusePending(error.detail as { attempt: string; journal: string });
        if (dispatched && journal) {
          if (error instanceof EngineError && (error.detail as { reason?: string } | undefined)?.reason === "NOT_CONNECTED")
            // f22 step 6 (MR-193): Core's message stays inside; the code's row explains it (describe), the context names the attempt.
            throw new CliError(computedCliCode(error.code), undefined, { ...(typeof error.detail === "object" && error.detail !== null ? error.detail : {}), attempt, journal, externalOutcome: "not-delivered" });
          let pending: ReturnType<typeof pendingAnchorAttempt>;
          try { pending = pendingAnchorAttempt(r.path, r.store.state(), [journal]); }
          catch (inspectionError) { submitted("anchor delivery is uncertain"); throw inspectionError; }
          const status = pending?.attempt === attempt ? pending.status : undefined;
          const advice = anchorRecoveryAdvice(r.path, attempt, journal, status);
          const outcome = status === undefined ? "Anchor delivery is uncertain." : `Rekor answered HTTP ${status}.`;
          submitted(outcome);
          throw new CliError(computedCliCode(error instanceof EngineError ? error.code : "ANCHOR_LOG_UNAVAILABLE"),
            `${describe(error instanceof EngineError ? error.code : "ANCHOR_LOG_UNAVAILABLE", undefined, error instanceof EngineError ? error.detail : undefined)} ${outcome} ${advice}`,
            { ...(error instanceof EngineError && typeof error.detail === "object" ? error.detail : {}), attempt, journal, recoveryAdvice: advice });
        }
        if (error instanceof EngineError || error instanceof IronTrellisError) throw error;
        throw new CliError("ANCHOR_LOG_UNAVAILABLE", `${target.name} could not be reached or written (${String((error as { code?: unknown } | null)?.code ?? (error instanceof Error ? error.name : "error"))})`);
      }
      submitted(`the head attestation was submitted to ${target.name}${target.location === undefined ? "" : ` (${target.location})`}`);
    }
    const anchoredAt = recovery?.packet.anchoredAt ?? Date.now();
    const packet = recovery?.packet ?? save?.(receipt, anchoredAt);
    const eventId = packet ? `event:anchor:${attempt}` : `event:anchor:${anchoredAt}:${state.head.position}`;
    const unsigned = { ...anchorRecordedEvent(attestation, target, receipt, anchoredAt, eventId),
      timestamp: Math.max(Date.now(), anchoredAt, state.head.canonicalTime) };
    // A fresh submission commits at its original head. Completion can record that prefix at the current head.
    let signedId: string | undefined;
    let records: readonly string[] = [];
    const collect = async () => {
      if (!directory || !packet || (recovery && state.events.some(e => e.id === eventId))) return undefined;
      const saved = recovery ?? readAnchorReceipt(r.path, state, attempt, () => journal!);
      return signAnchorRecord(state, { evidence: saved.evidence, ...(disclosure ? { disclosure } : {}) },
        unsigned.timestamp, signer, writerAuthorizer(g, r.path, state.eventHistoryHashes[0]!, directory)!, disclosure?.request.input.operationId);
    };
    const result = await collect().then(batch => r.store.withExclusiveWriter(async (writer: import("@ramex-labs/irontrellis").EventStoreWriter) => {
      const previous = r.store.head();
      if (recovery) {
        const current = r.store.state();
        const existing = current.events.find(e => e.id === eventId);
        if (existing) {
          if (existing.type !== unsigned.type || canonicalEncode(controlEffect(existing.data)) !== canonicalEncode(unsigned.data) ||
              !dispositions.every(d => current.overrideDispositions.get(d.intentId)?.eventId === `event:disposition:${d.intentId}`))
            throw new CliError("HISTORY_CONFLICT", "The anchor identifier already belongs to different evidence.");
          records = dispositions.map(d => `event:disposition:${d.intentId}`);
          return { event: existing, head: current.head };
        }
      }
      if (previous === undefined || previous.hash !== state.head.hash)
        throw new CliError("HISTORY_CONFLICT", "The history moved before the receipt could be recorded.");
      recheckProposal?.();
      if (disclosure && !(await deadlineFirst(clock, () => anchorApprovalQuorum(r.store.state(), disclosure!.request, disclosure!.approvals))))
        throw new CliError("CONTROL_AUTHORIZATION_INVALID", "Anchor disclosure authority changed before commit.");
      if (batch) {
        if (Date.now() >= directory!.deadline || performance.now() >= directory!.monotonicDeadline) throw new CliError("COSIGN_TIMEOUT", "Anchor recording expired before commit.");
        signedId = batch[0]!.id;
        const head = journal && packet ? appendAgainstAnchorIntents(journal, packet.intents, writer, batch, previous, clock) :
          writer.appendAtExpectedHead(batch[0]!, previous);
        records = batch.slice(1).map(e => e.id);
        return { event: batch[0]!, head };
      }
      if (dispositions.length === 0) {
        const event = await signControlEvent(signer, unsigned, context.domain, previous, context.algorithm);
        signedId = event.id;
        return { event, head: writer.appendAtExpectedHead(event, previous) };
      }
      const signed = await signedWithSameAppendDisposition(signer, unsigned, r.store.state(), previous, dispositions, dispositions.map((d) => `event:disposition:${d.intentId}`));
      signedId = signed.event.id;
      if (writer.appendAllAtExpectedHead === undefined) throw new CliError("FAILED", "internal: this store cannot append an anchor and its disposition together");
      const singleBatch = [signed.event, ...signed.records];
      const head = journal && packet ? appendAgainstAnchorIntents(journal, packet.intents, writer, singleBatch, previous, clock) : writer.appendAllAtExpectedHead(singleBatch, previous);
      records = signed.records.map((e) => e.id);
      return { event: signed.event, head };
    })).catch((error: unknown) => {
      // The pin's attestation after the append can fail (an asynchronous signer): the anchor IS recorded, so the
      // answer is WRITTEN_UNATTESTED (exit 4), decided by whether the signed event is in the file.
      const state = signedId === undefined ? undefined : openHistoryStore(r.store.path, { inspect: true, witness: false }).state();
      const recorded = state?.events.some((e) => e.id === signedId) === true;
      if (!recorded && packet) {
        const recoveryAdvice = receiptAdvice(r.path, attempt, journal);
        throw new CliError("ANCHOR_RECORD_PENDING", "The verified Rekor receipt is retained. " + recoveryAdvice,
          { attempt, recoveryAdvice, anchoredHead: attestation.head, cause: causeToken(error) });
      }
      throw (recorded ? writtenUnattested(error, { eventId: signedId, head: state!.head }) : undefined) ?? error;
    });
    return { attestation, receipt, result, records, anchoredAt, attempt: packet?.attempt };
  };
  let anchored: Awaited<ReturnType<typeof anchorOnce>>;
  if (recovery) {
    anchored = await anchorOnce(recovery.dispositions, undefined, recovery.journal);
    if (recovery.journal) for (const intent of recovery.packet.intents) {
      try { appendOutcome(recovery.journal, intent.intentId, "done", { eventIds: [anchored.result.event.id, ...anchored.records], head: anchored.result.head }); }
      catch (error) {
        if (!(error instanceof EngineError && error.code === "DISPOSITION_OUTCOME_EXISTS"))
          writeStderr(`The anchor is recorded. Reconcile disposition ${intent.intentId}: ${error instanceof Error ? error.message : String(error)}\n`);
      }
    }
  } else if (uses.length === 0) anchored = await anchorOnce([]);
  else {
    const over = await withOverrides(await historyOverrideContext(p, g, uses, new Set(["kind", "log", "url", "log-origin", "anchors-file"])),
      (o) => anchorOnce(o.sameAppendAll(), (where) => o.markEffect(where), o.logPath), (a) => ({ eventIds: [a.result.event.id, ...a.records], head: a.result.head }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    anchored = over.result;
  }
  const { attestation, receipt, result, anchoredAt } = anchored;
  // The pin after the append: an asynchronous signer (ssh-agent, command) attests it now; an unreachable remote witness only queues.
  try { await r.store.flush(); } catch (error) {
    const unattested = writtenUnattested(error, { eventId: result.event.id, head: result.head });
    if (unattested !== undefined) throw unattested;
    if (!(error instanceof EngineError && ["WITNESS_UNAVAILABLE", "WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE"].includes(error.code))) throw error;
  }
  return {
    json: {
      recorded: "anchor", anchor: target.name, ...(anchored.attempt ? { attempt: anchored.attempt, completedFromReceipt: !!recovery } : {}), ...(experimental ? { experimental: true } : {}), anchoredHead: attestation.head, receipt, eventId: result.event.id, head: result.head,
      ...(anchored.records.length === 0 ? {} : { dispositionEventIds: anchored.records }),
      ...(rekor === undefined ? {} : { rekor: {
        ...rekorSummary(receipt), publisherKey: (receipt as { publisher?: { publicKey?: unknown } }).publisher?.publicKey,
        ...(recovery ? {} : rekor.publisherFile === undefined ? { publisherKeyFresh: true } : { publisherKeyFile: rekor.publisherFile, ...(rekor.createdPublisher ? { publisherKeyCreated: true } : {}) }),
        consistency: consistencyLine(receipt), witnessed: witnessedLine(receipt), ...timestampJson(receipt, timestamp),
        // Where a named Sigstore log's URL and key came from.
        ...(rekor.sigstore === undefined ? {} : { sigstore: { ...sigstoreTrustSource(rekor.sigstore), url: rekor.url } }),
      } }),
    },
    render: (s, out) => {
      out.add(`ANCHORED  position ${attestation.head.position} via ${target.name}`);
      if (rekor !== undefined) {
        const summary = rekorSummary(receipt);
        out.add(`  ${s.paint("rekor   ", "secondary")}  entry ${String(summary.logIndex)} in ${rekor.log.origin} (key ${rekor.log.checkpointKeyId}), inclusion verified under a checkpoint of size ${String(summary.checkpointSize)}`);
        const cs = consistencyLine(receipt);
        if (cs.status === "VERIFIED") out.add(`  ${s.paint("consistent", "secondary")} with the previous anchor in this log (entry ${cs.fromLogIndex}, tree size ${cs.fromSize}): an RFC 9162 proof from its tiles verifies, kept in the receipt`);
        else if (cs.status === "UNAVAILABLE") out.add(s.strong(`  consistency with the previous anchor (entry ${cs.fromLogIndex}) was NOT checked: the log's tiles could not be read (${cs.reason}); the receipt says so`));
        if (timestamp !== undefined) {
          out.add(`  ${s.paint("tsa      ", "secondary")} ${new URL(timestamp.url).host}: ${TSA_DISCLOSURE.replace(/^anchor sends the timestamp authority/, "sent")}`);
          for (const line of timestampRender(timestampLines(receipt), "  ")) out.add(line.includes("no timestamp") ? s.strong(line) : line);
        }
        const wl = witnessedLine(receipt);
        if (wl.status === "CHECKED") out.add(`  ${s.paint("witnesses", "secondary")} the log's latest checkpoint (tree size ${wl.checkpointSize}) extends this entry's tree; cosigned by ${wl.cosigners.length} of the ${witnessesOf(p, rekor.sigstore !== undefined).length} configured witnesses${rekor.sigstore !== undefined && list(p, "witness") === undefined ? " (staging: Sigstore publishes no witness set yet, so none is required)" : ""}${wl.cosigners.length > 0 ? `: ${wl.cosigners.join(", ")}` : ""}`);
        else if (wl.status === "UNAVAILABLE") out.add(`  ${s.paint("witnesses", "secondary")} not checked: ${wl.reason}`);
        if (rekor.sigstore !== undefined) {
          const source = sigstoreTrustSource(rekor.sigstore);
          out.add(`  ${s.paint("sigstore", "secondary")}  ${rekor.url}, from the pinned Sigstore ${rekor.sigstore} TUF documents (targets v${source.targetsVersion}, trusted_root sha256 ${source.trustedRootSha256.slice(0, 16)}…)`);
        }
        if (recovery) out.add("  Recorded the retained receipt without contacting the anchor target.");
        else if (rekor.publisherFile === undefined) out.add(`  ${s.paint("publisher", "secondary")} a fresh key for this write (not kept), so the key doesn't link your entries; the anchored digest and when you anchor are still visible in the public log`);
        else if (rekor.createdPublisher) out.add(`  ${s.paint("publisher", "secondary")} created ${rekor.publisherFile} (a fixed key: every entry it signs is linkable to the others)`);
        out.add(s.strong("  The log accepted this head's attestation; that is all it shows (no time, nothing about the history's content). Tested against Sigstore's staging and production logs and local rekor-tiles logs."));
      }
      out.add(`  ${s.paint("attested", "secondary")}  ${headLine(attestation.head)} by ${attestation.keyId}`);
      out.add(`  ${s.paint("receipt ", "secondary")}  ${JSON.stringify(receipt)}`);
      out.add(`  ${s.paint("event   ", "secondary")}  ${result.event.id} · head now ${headLine(result.head)}`);
      out.add(s.paint(`Anchored at ${formatTime(anchoredAt)}. verify checks that every anchored head stays a prefix of the history.`, "secondary"));
    },
  };
});

export const anchorVerify = command("anchor verify", "anchor verify (--log-key <file|key> [--log-origin <origin>] … | --log sigstore|sigstore-staging …) [--publisher-key <file>] [--witness <key> …] [--witness-threshold <n>] [--tsa-chain <file> …] [--require-timestamp]",
  "check the receipt of every Rekor anchor the history records against a pinned log key: the log's signed checkpoint and the entry's inclusion proof (offline; exit 1 unless every one verifies)", [], [
  o("log", "list", `${LOG_HELP}; every Rekor v2 log of that environment's trusted root is trusted (an older shard's receipts still verify); repeatable, and combinable with --log-key`, { value: "<name>" }),
  o("log-key", "list", `${LOG_KEY_HELP}; repeat for each log to trust`, { value: "<file|key>" }),
  o("log-origin", "list", `${LOG_ORIGIN_HELP}; one per --log-key, in order`, { value: "<origin>" }),
  o("publisher-key", "string", "also require Rekor v2 entries to be signed by this publisher key (a PEM private key file, as anchor uses)", { value: "<file>" }),
  o("witness", "list", WITNESS_HELP, { value: "<key>" }),
  o("tsa-chain", "list", `${TSA_HELP}; repeatable. With --log sigstore or sigstore-staging, that trusted root's authorities are pinned too`, { value: "<file>" }),
  o("require-timestamp", "boolean", "fail an anchor unless both of its receipt's RFC 3161 timestamps verify: over the attestation (it existed by that time) and over the inclusion checkpoint (the log contained the entry by that time)"),
  o("witness-threshold", "string", "how many of the configured witnesses must have cosigned a checkpoint that extends each entry's tree (default 0: none required, because production witnesses do not exist yet)", { value: "<n>" }),
], async (p, g) => {
  positionals(p, []);
  const logs = rekorLogKeysOf(p);
  const witnesses = witnessesOf(p, (list(p, "log") ?? []).length > 0);
  const thresholdText = str(p, "witness-threshold");
  if (thresholdText !== undefined && !/^(0|[1-9][0-9]{0,2})$/.test(thresholdText)) throw new UsageError("--witness-threshold: a whole number of witnesses");
  const witnessThreshold = thresholdText === undefined ? 0 : Number(thresholdText);
  if (witnessThreshold > witnesses.length) throw new UsageError(`--witness-threshold ${witnessThreshold}: only ${witnesses.length} witnesses are configured`);
  // MR-467: on verify the publisher key is a trust anchor: read under the trusted-input rule; a file that cannot be opened keeps
  // Core's own refusal (loadRekorPublisherKey).
  const publisherKeys = str(p, "publisher-key") === undefined ? undefined : [publisherSpkiOf(trustedPublisherKey(resolve(str(p, "publisher-key")!)))];
  const r = await openReader(g);
  const timestampAuthorities = [...(list(p, "tsa-chain") ?? []).map(tsaChainOf), ...[...new Set((list(p, "log") ?? []).map(sigstoreEnvironmentOf))].flatMap((env) => sigstoreTimestampAuthorities(env))];
  const checks = verifyRekorAnchors(r.state, { logs, witnesses, witnessThreshold, timestampAuthorities, requireTimestamp: flag(p, "require-timestamp"), ...(publisherKeys === undefined ? {} : { publisherKeys }) });
  const rows = checks.map(rekorRowOf);
  const ok = rows.length > 0 && rows.every((row) => row.status === "VERIFIED");
  const error = ok ? undefined : rows.length === 0
    ? { code: "NO_REKOR_ANCHORS", message: "the history records no Rekor anchor" }
    : { code: "REKOR_ANCHOR_UNVERIFIED", message: `${rows.filter((row) => row.status !== "VERIFIED").length} of ${rows.length} Rekor anchors did not verify` };
  return {
    json: { ok, logs: logs.map((l) => ({ origin: l.origin, checkpointKeyId: l.checkpointKeyId })), anchors: rows, ...(error === undefined ? {} : { error }), notCompared: NOT_COMPARED },
    render: (s, out) => {
      out.add(`${ok ? "VERIFIED" : s.strong("NOT VERIFIED")}  ${rows.length} Rekor ${rows.length === 1 ? "anchor" : "anchors"} against ${logs.map((l) => `${l.origin} (key ${l.checkpointKeyId})`).join(", ")}`);
      const staging = (list(p, "log") ?? []).length > 0 && list(p, "witness") === undefined;
      for (const row of rows) {
        out.add(`  ${row.status.padEnd(12)}  position ${row.position} · ${row.format}${row.logIndex === null ? "" : ` · entry ${row.logIndex}`}${row.checkpoint === null ? "" : ` · checkpoint size ${row.checkpoint.size}`}`);
        for (const line of rekorRowLines(row, staging, "    ")) out.add(line);
      }
      if (error !== undefined) out.add(`  ${s.strong(error.code)}  ${error.message}`);
      out.add(s.paint(REKOR_MEANING, "secondary"));
      out.add(s.paint(notComparedLine(r), "secondary"));
    },
    exit: ok ? 0 : 1,
  };
});

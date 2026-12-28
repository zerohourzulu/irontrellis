/** What anchor and verify both need of a Rekor entry: the trusted keys that the options name, the check of a receipt, and its lines for the reader. */
import { X509Certificate } from "node:crypto";
import { withFields } from "./refusal-text.ts";
import { INPUT_ROWS, inputError } from "./input-rows.ts";
import { readTrustedFile } from "./trusted-file.ts";
import { inputPathExists } from "@ramex-labs/irontrellis/platform";
import { rekorLogKey, verifyRekorAnchors, type RekorLogKey, sigstoreRekorLogs, SIGSTORE_ENVIRONMENTS, type RekorAnchorCheck, type ReplayState, rekorWitnessKey, sigstoreStagingWitnessKeys, type RekorWitnessKey, sigstoreTimestampAuthorities, checkPinnedChain, type PinnedTsa } from "@ramex-labs/irontrellis";
import { UsageError, list, type Parsed } from "./args.ts";

/** A `--log-key` value: a file (PEM SPKI, or a note verifier key or base64 key as text) or the key itself. */
export const readLogKey = (given: string, origin: string | undefined): RekorLogKey => {
  let text = given;
  if (inputPathExists(given)) {
    // MR-467: a trust anchor: read under the trusted-input rule (trusted-file.ts); /dev/stdin, the operator's own pipe, as before.
    text = readTrustedFile("--log-key", given, (errno) => withFields(new UsageError(`--log-key: ${INPUT_ROWS.LOG_KEY_UNREADABLE} (${errno ?? "error"})`, Object.freeze({ reason: "LOG_KEY_UNREADABLE", cause: errno ?? "error" })), { file: given }), { stdin: true }).toString("utf8");
  }
  try {
    return rekorLogKey(origin, text);
  } catch (error) {
    throw inputError("--log-key", "LOG_KEY_INVALID", error);
  }
};
/** Part (e): the witnesses to look for: --witness keys, else the staging set for a named Sigstore log, else none. */
export const witnessesOf = (p: Parsed, sigstore: boolean): readonly RekorWitnessKey[] => {
  const given = list(p, "witness") ?? [];
  try {
    return given.length > 0 ? given.map((k) => rekorWitnessKey(k)) : sigstore ? sigstoreStagingWitnessKeys() : [];
  } catch (error) {
    throw inputError("--witness", "WITNESS_KEY_INVALID", error);
  }
};
/** Part (f): a TSA chain from a PEM file, leaf first, checked as a chain (issued by the root, time-stamping only). */
export const tsaChainOf = (file: string): PinnedTsa => {
  let pem: string;
  // MR-467: a trust anchor: read under the trusted-input rule (trusted-file.ts); /dev/stdin, the operator's own pipe, as before.
  pem = readTrustedFile("--tsa-chain", file, (errno) => withFields(new UsageError(`--tsa-chain: the file cannot be read (${errno ?? "error"})`), { file }), { stdin: true }).toString("utf8");
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length < 2) throw withFields(new UsageError("--tsa-chain: the file needs the TSA's leaf certificate and its root, leaf first (PEM)"), { file });
  const chain = blocks.map((b) => new X509Certificate(b).raw);
  const pinned = { chain, validFrom: null, validUntil: null };
  try { checkPinnedChain(pinned); } catch (error) { throw withFields(inputError("--tsa-chain", "TSA_CHAIN_INVALID", error), { file }); }
  return pinned;
};
/** Part (f), the output wording (Coordinator, 4 Nov 2026): T1 dates the attestation; only T2 dates the log's inclusion. */
const ATTESTATION_TIME = (t: string): string => `attestation existed by: ${t} (TSA's time)`;
const INCLUSION_TIME = (t: string): string => `log contained the entry by: ${t} (TSA's time over the checkpoint)`;
type AnyTimestampLine = Readonly<{ status: string; url?: string; genTime?: string; reason?: string }>;
export const timestampRender = (lines: Readonly<{ attestation: AnyTimestampLine; checkpoint: AnyTimestampLine }>, indent: string): string[] => {
  const out: string[] = [];
  for (const [kind, t] of [["attestation", lines.attestation], ["checkpoint", lines.checkpoint]] as const) {
    const what = kind === "attestation" ? "the attestation" : "the checkpoint";
    if (t.status === "VERIFIED") out.push(`${indent}${kind === "attestation" ? ATTESTATION_TIME(t.genTime!) : INCLUSION_TIME(t.genTime!)}, from ${t.url ?? "the TSA"} (RFC 3161, verified to the pinned chain; the TSA's time, not the log's)`);
    else if (t.status === "UNAVAILABLE") out.push(`${indent}no timestamp over ${what}: ${t.reason}`);
  }
  return out;
};

/** One Rekor anchor as `anchor verify` and `verify` report it (the same code and the same wording in both). */
export const rekorRowOf = (c: RekorAnchorCheck) => ({
  eventId: c.eventId, position: c.anchoredHead.position, prefix: c.prefix, format: c.report.format,
  // Part (d): a proof that does not check fails the anchor; a missing one (first anchor in a log, tiles unreadable) is said, not failed.
  status: (c.prefix === "PREFIX_OK" && c.report.ok && c.consistency.status !== "FAILED" && c.witness.status !== "FAILED" && c.timestamps.attestation.status !== "FAILED" && c.timestamps.checkpoint.status !== "FAILED" ? "VERIFIED"
    : c.report.format === "unrecognized" ? "UNRECOGNIZED" : "FAILED") as "VERIFIED" | "UNRECOGNIZED" | "FAILED",
  log: c.report.log, logIndex: c.report.logIndex, checkpoint: c.report.checkpoint, integratedTime: c.report.integratedTime, consistency: c.consistency, witness: c.witness,
  attestationTimestamp: c.timestamps.attestation, checkpointTimestamp: c.timestamps.checkpoint,
  failures: [...(c.prefix === "PREFIX_OK" ? [] : [`REKOR_HEAD_NOT_A_PREFIX: the anchored head at position ${c.anchoredHead.position} is not in this history`]), ...c.report.failures,
    ...(c.consistency.status === "FAILED" && c.consistency.reason !== undefined ? [c.consistency.reason] : []),
    ...(c.witness.status === "FAILED" && c.witness.reason !== undefined ? [c.witness.reason] : []),
    ...[c.timestamps.attestation, c.timestamps.checkpoint].flatMap((t) => (t.status === "FAILED" && t.reason !== undefined ? [t.reason] : []))],
});
type RekorRow = ReturnType<typeof rekorRowOf>;
/** The lines under one anchor: consistency, the two timestamps, witnesses (and their times), failures. */
export const rekorRowLines = (row: RekorRow, stagingWitnesses: boolean, indent: string): string[] => {
  const out: string[] = [];
  const cs = row.consistency;
  if (cs.status === "VERIFIED") out.push(`${indent}consistent with the previous anchor in this log (entry ${cs.fromLogIndex}, tree size ${cs.fromSize}): its proof verifies`);
  else if (cs.status === "UNAVAILABLE") out.push(`${indent}consistency with the previous anchor (entry ${cs.fromLogIndex}) was not checked: the log's tiles could not be read when it was anchored (${cs.reason})`);
  out.push(...timestampRender({ attestation: row.attestationTimestamp, checkpoint: row.checkpointTimestamp }, indent));
  const ws = row.witness;
  if (ws.status === "CHECKED") {
    out.push(`${indent}cosigned by ${ws.cosignedBy.length} of the ${ws.configured} configured witnesses${stagingWitnesses ? " (staging)" : ""}${ws.cosignedBy.length > 0 ? `: ${ws.cosignedBy.join(", ")}` : ""} (a checkpoint of tree size ${ws.checkpointSize} extending this entry's tree)`);
    for (const c of ws.cosignedAt ?? []) out.push(`${indent}witness ${c.name}'s time over that checkpoint: ${c.time} (signed in its cosignature/v1)`);
  } else if (ws.status === "UNAVAILABLE") out.push(`${indent}witnesses not checked: ${ws.reason}`);
  for (const failure of row.failures) out.push(`${indent}${failure}`);
  return out;
};
export const REKOR_MEANING = "A verified Rekor anchor shows that the pinned log signed a tree containing an entry over the owner's attestation of that head. The log signs no time; verified RFC 3161 timestamps show the TSA's: the attestation existed by T1, and the log contained the entry by T2. None of this shows anything about the history's content.";

/**
 * `verify`: the history's Rekor receipts, checked offline with anchor verify's code against the trust this release
 * pins: the Sigstore production and staging logs, their timestamp authorities, and the default witness set (no
 * threshold). A receipt from a log outside that trust, or in a shape this release cannot read, is NOT_CHECKED, said
 * plainly (anchor verify --log-key checks it); a receipt from a pinned log that does not verify is a verify failure,
 * REKOR_ANCHOR_UNVERIFIED. `undefined` when the history records no Rekor anchor (verify is then exactly as before).
 */
/** verify's optional Rekor trust, added to the pinned Sigstore trust (read before the history is opened). */
export const extraRekorTrustOf = (p: Parsed): Readonly<{ logs: readonly RekorLogKey[]; authorities: readonly PinnedTsa[]; witnesses: readonly RekorWitnessKey[] | undefined }> => {
  const keys = list(p, "log-key") ?? [], origins = list(p, "log-origin");
  if (origins !== undefined && origins.length !== keys.length) throw new UsageError(`--log-origin: give one origin per --log-key (${keys.length}), in the same order`);
  return { logs: keys.map((key, i) => readLogKey(key, origins?.[i])), authorities: (list(p, "tsa-chain") ?? []).map(tsaChainOf), witnesses: list(p, "witness") === undefined ? undefined : witnessesOf(p, false) };
};

export function everydayRekorCheck(state: ReplayState, extra: Readonly<{ logs: readonly RekorLogKey[]; authorities: readonly PinnedTsa[]; witnesses: readonly RekorWitnessKey[] | undefined }> = { logs: [], authorities: [], witnesses: undefined }): Readonly<{ anchors: readonly (RekorRow & Readonly<{ checked: boolean; reason?: string }>)[]; failures: readonly string[] }> | undefined {
  if (!state.events.some((e) => e.type === "ANCHOR_RECORDED" && (e.data as { anchor?: unknown }).anchor === "rekor-v2")) return undefined;
  const logs = [...SIGSTORE_ENVIRONMENTS.flatMap((env) => sigstoreRekorLogs(env).map((l) => l.log)), ...extra.logs];
  const origins = new Set(logs.map((l) => l.origin));
  const checks = verifyRekorAnchors(state, { logs, witnesses: extra.witnesses ?? sigstoreStagingWitnessKeys(), witnessThreshold: 0, unknownTimestampAuthority: "note",
    timestampAuthorities: [...SIGSTORE_ENVIRONMENTS.flatMap((env) => sigstoreTimestampAuthorities(env)), ...extra.authorities] });
  const failures: string[] = [];
  const anchors = checks.map((c) => {
    const row = rekorRowOf(c);
    const event = state.events[c.eventPosition]?.data as { receipt?: { log?: { origin?: unknown } } } | undefined;
    const claimed = event?.receipt?.log?.origin;
    // Outside the trust: a Rekor v2 receipt whose log origin is not trusted (one that claims a trusted origin is judged,
    // so a pinned origin under another key fails), an older shape whose log key is not trusted, or a shape this release
    // cannot read. Receipts sit in owner-signed events, so the claim cannot be changed without breaking the history.
    const outside = c.report.format === "unrecognized" ? "the receipt is in a shape this release cannot read"
      : (c.report.format === "rekor-v2" ? !(typeof claimed === "string" && origins.has(claimed)) : c.report.log === null && c.report.failures.some((f) => f.startsWith("REKOR_LOG_NOT_PINNED:")))
        ? `the receipt's log${typeof claimed === "string" ? ` ${claimed}` : ""} is not one of the Sigstore logs this release pins, nor one given with --log-key`
        : undefined;
    if (outside !== undefined) return Object.freeze({ ...row, checked: false, reason: `not checked: ${outside}` });
    if (row.status !== "VERIFIED") failures.push(`REKOR_ANCHOR_UNVERIFIED: the Rekor anchor at position ${row.position}${row.logIndex === null ? "" : ` (entry ${row.logIndex}${row.log === null ? "" : ` in ${row.log.origin}`})`} does not verify: ${row.failures.join("; ")}`);
    return Object.freeze({ ...row, checked: true });
  });
  return Object.freeze({ anchors: Object.freeze(anchors), failures: Object.freeze(failures) });
}

/**
 * MR-408 follow-up (Astra's targeted review, medium): a snapshot is verified only if the bytes Core judged are the listed bytes.
 * The gateway hashes the history and each companion before Core reads them through the lent descriptors; an in-place rewrite in
 * between that keeps the size and the timestamp would pass the gateway's confirmation. So Core's own replay digests (the history and
 * every companion it read) must equal the manifest's rows before a verify reports success. Companions Core did not read (the witness
 * offline) were hashed, held and confirmed by the gateway.
 */
type Row = Readonly<{ bytes: number; sha256: string }>;
type Judged = Readonly<{ bytes: number; sha256: string; companions: Readonly<{ pin?: Row; anchors?: Row; witness?: Row; migrated?: Row }> }>;
/** reason: the closed reason a history mismatch already has (edition 2); a companion mismatch has none, as in edition 2. */
export type JudgedMismatch = Readonly<{ name: string; reason: "HISTORY_MANIFEST_MISMATCH" | undefined }>;
const COMPANION_NAMES = [["pin", ".head"], ["anchors", ".anchors"], ["witness", ".witness.json"], ["migrated", ".migrated"]] as const;
const same = (a: Row | undefined, b: Row | undefined): boolean => a !== undefined && b !== undefined && a.bytes === b.bytes && a.sha256.replace(/^0x/, "").toLowerCase() === b.sha256.replace(/^0x/, "").toLowerCase();
/** The first difference between what Core judged and what the manifest lists, or undefined when Core judged exactly the listed bytes. */
export function judgedMismatch(judged: Judged, listed: (name: string) => Row | undefined): JudgedMismatch | undefined {
  if (!same({ bytes: judged.bytes, sha256: judged.sha256 }, listed("history.jsonl"))) return { name: "history.jsonl", reason: "HISTORY_MANIFEST_MISMATCH" };
  for (const [key, suffix] of COMPANION_NAMES) {
    const got = judged.companions[key];
    if (got !== undefined && !same(got, listed("history.jsonl" + suffix))) return { name: "history.jsonl" + suffix, reason: undefined };
  }
  return undefined;
}

/**
 * Witness receipts (docs/reference/witness-protocol.md §9.5): an entry, its leaf index, a signed
 * checkpoint of a tree that contains it and the inclusion proof. A receipt is
 * self-contained; verifying it needs only the witness's trusted verifier key.
 */
import { decodeBase64, encodeBase64 } from "./base64.js";
import { entryLeafHash, validateEntry } from "./entry.js";
import { verifyInclusion } from "./merkle.js";
import { NoteError, openNote, parseCheckpoint } from "./note.js";
export const WITNESS_RECEIPT_VERSION = "irontrellis-witness-receipt/1";
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const fail = (reason, message) => Object.freeze({ ok: false, reason, message });
/** Assembles a receipt (the witness server's side). */
export function buildReceipt(input) {
    return Object.freeze({
        version: WITNESS_RECEIPT_VERSION,
        witness: Object.freeze({ origin: input.origin, verifierKey: input.verifierKey }),
        entry: input.entry,
        index: input.index,
        checkpoint: input.checkpoint,
        inclusionProof: Object.freeze(input.inclusionProof.map(encodeBase64)),
    });
}
/**
 * Verifies a receipt: opens the checkpoint note with `trustedVerifierKeys`
 * (never the key the receipt names), parses the checkpoint, checks the origin
 * against `receipt.witness.origin`, validates the entry, recomputes its leaf
 * hash and verifies the inclusion proof. Never throws.
 */
export function verifyWitnessReceipt(receipt, trustedVerifierKeys) {
    if (!isRecord(receipt) || receipt.version !== WITNESS_RECEIPT_VERSION || !isRecord(receipt.witness) || typeof receipt.witness.origin !== "string" ||
        typeof receipt.witness.verifierKey !== "string" || typeof receipt.checkpoint !== "string" || !Array.isArray(receipt.inclusionProof) || !Number.isSafeInteger(receipt.index) || receipt.index < 0) {
        return fail("RECEIPT_MALFORMED", "receipt must be {version, witness: {origin, verifierKey}, entry, index, checkpoint, inclusionProof}");
    }
    let body;
    let verifiedBy;
    try {
        ({ body, verifiedBy } = openNote(receipt.checkpoint, trustedVerifierKeys));
    }
    catch (error) {
        return fail("NOTE_UNVERIFIED", error instanceof NoteError ? `${error.code}: ${error.message}` : String(error));
    }
    let checkpoint;
    try {
        checkpoint = parseCheckpoint(body);
    }
    catch (error) {
        return fail("CHECKPOINT_MALFORMED", error instanceof Error ? error.message : String(error));
    }
    if (checkpoint.origin !== receipt.witness.origin)
        return fail("ORIGIN_MISMATCH", `checkpoint origin ${JSON.stringify(checkpoint.origin)} is not the receipt's witness origin`);
    const entryProblem = validateEntry(receipt.entry);
    if (entryProblem !== null)
        return fail("ENTRY_MALFORMED", entryProblem);
    const index = receipt.index;
    if (index >= checkpoint.size)
        return fail("INDEX_OUT_OF_RANGE", `leaf index ${index} is not below the checkpoint size ${checkpoint.size}`);
    const proof = [];
    for (const element of receipt.inclusionProof) {
        const bytes = decodeBase64(element);
        if (bytes === undefined || bytes.length !== 32)
            return fail("INCLUSION_INVALID", "inclusion proof elements are base64 32-byte hashes");
        proof.push(bytes);
    }
    let leaf;
    try {
        leaf = entryLeafHash(receipt.entry);
    }
    catch (error) {
        return fail("ENTRY_MALFORMED", error instanceof Error ? error.message : String(error));
    }
    if (!verifyInclusion(leaf, index, checkpoint.size, proof, checkpoint.root))
        return fail("INCLUSION_INVALID", "the inclusion proof does not lead to the checkpoint root");
    return Object.freeze({ ok: true, checkpoint: Object.freeze({ origin: checkpoint.origin, size: checkpoint.size, root: checkpoint.root }), index, verifiedBy });
}
//# sourceMappingURL=receipt.js.map
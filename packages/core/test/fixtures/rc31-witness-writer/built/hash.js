/**
 * Hashing (spec 01 §B). Every hash in the engine is over the UTF-8 bytes of the
 * canonical text: keccak-256 for `continuity-event/0.2`, sha256 for
 * `irontrellis-event/1`. History heads are prefix hashes of the wrapper
 * `[<wrapper string>,[<e0>,<e1>,…]]`, absorbed incrementally so a store never
 * re-hashes the whole history on append.
 */
import { createHash } from "node:crypto";
import { CanonicalError, LIMITS, canonicalEncode, visitCanonical, checkDenseArray } from "./canonical.js";
import { cloneKeccakState, createKeccakState, finalizeKeccakState, keccak256, updateKeccakState } from "./crypto/keccak.js";
import { formatLabelMessage } from "./format-releases.js";
import { emitInteger, emitRecordString } from "./canonical-utf8.js";
import { currentNativeOwner } from "./native-buffer-owner.js";
import { dedicatedBuffer, dedicatedDigest } from "./staging-buffer.js";
const UTF8 = new TextEncoder();
const HEX = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));
export function bytesToHex(bytes) {
    let out = "";
    for (let index = 0; index < bytes.length; index += 1)
        out += HEX[bytes[index]];
    return out;
}
function toContentHash(bytes) {
    return `0x${bytesToHex(bytes)}`;
}
export function sha256Hex(bytes) {
    return `0x${createHash("sha256").update(bytes).digest("hex")}`;
}
export function hashBytes(bytes, algorithm) {
    return algorithm === "keccak256" ? toContentHash(keccak256(bytes)) : sha256Hex(bytes);
}
/** canonicalEncode → UTF-8 → hash. Throws CanonicalError for values the canonical form rejects. */
export function hashCanonical(value, algorithm) {
    const text = canonicalEncode(value);
    return algorithm === 'sha256' ? `0x${createHash('sha256').update(text).digest('hex')}` : hashBytes(UTF8.encode(text), algorithm);
}
// ---------------------------------------------------------------- history prefix hashing
const FORMATS = Object.freeze({
    "continuity-event/0.2": Object.freeze({ algorithm: "keccak256", wrapper: "continuity-event-history/0.2" }),
    "irontrellis-event/1": Object.freeze({ algorithm: "sha256", wrapper: "irontrellis-event-history/1" }),
});
const FORMAT2 = "irontrellis-event/2";
export function historyHashAlgorithm(format) {
    return format === FORMAT2 ? "sha256" : formatOf(format).algorithm;
}
function formatOf(format) {
    const entry = FORMATS[format];
    if (entry === undefined) {
        const sentence = formatLabelMessage(format, Object.keys(FORMATS));
        throw new CanonicalError(`Unsupported history format ${String(format)}.${sentence === undefined ? "" : ` ${sentence[0].toUpperCase()}${sentence.slice(1)}.`}`);
    }
    return entry;
}
// ---------------------------------------------------------------- format 2: the record chain (SPEC §4.2–4.4)
export const RECORD_CHAIN_VERSION = "irontrellis-record/2";
const RECORD_CHAIN_PREFIX = UTF8.encode(RECORD_CHAIN_VERSION);
const ZERO32 = new Uint8Array(32);
function sha256Bytes(...parts) {
    const hash = createHash("sha256");
    for (const part of parts)
        hash.update(part);
    return new Uint8Array(hash.digest());
}
const be64 = (n) => {
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, BigInt(n));
    return out;
};
export function hexToBytes(hash) {
    return new Uint8Array(Buffer.from(hash.slice(2), "hex"));
}
/** SPEC §4.2: `eventHash(e) = sha256(utf8(canonical(e)))` over the whole four-key event, 32 raw bytes. */
export function eventHashBytes(event) {
    return sha256Bytes(UTF8.encode(canonicalEncode(event)));
}
/** Re-authenticate the source event without a second line-sized text or byte array.
 * Source reads use the input buffers line. Event publication uses staging. */
function withEventDigest(event, ledger, line, use) {
    const hash = createHash("sha256");
    const slot = dedicatedBuffer(64);
    const bytes = ledger.withScratch("", [slot], () => {
        let used = 0;
        const emit = (byte) => {
            slot[used++] = byte;
            if (used === slot.length) {
                hash.update(slot);
                used = 0;
            }
        };
        const writeAscii = (part) => {
            let start = 0;
            while (start < part.length) {
                const length = Math.min(part.length - start, slot.length - used);
                for (let i = 0; i < length; i++)
                    slot[used + i] = part.charCodeAt(start + i);
                start += length;
                used += length;
                if (used === slot.length) {
                    hash.update(slot);
                    used = 0;
                }
            }
        };
        const count = visitCanonical(event, {
            literal(part) {
                if (part.length === 1)
                    emit(part.charCodeAt(0));
                else
                    writeAscii(part);
            },
            quoted(part, escaped, bytes) {
                if (escaped || bytes !== part.length) {
                    emitRecordString(part, true, emit);
                    return;
                }
                emit(34);
                writeAscii(part);
                emit(34);
            },
            integer(n) { emitInteger(n, emit); },
        });
        if (used)
            hash.update(slot.subarray(0, used));
        return count;
    }, line);
    const digest = dedicatedDigest(hash);
    return ledger.withScratch("", [digest], () => use(digest, bytes), line);
}
export function eventHash(event) {
    return toContentHash(eventHashBytes(event));
}
/** Internal held-record port. Keep optional ownership off the public hash API. */
export function heldEventHash(event, ledger) {
    return ledger === undefined ? eventHash(event)
        : withEventDigest(event, ledger, "staging", toContentHash);
}
/** SPEC §4.3: `recordHash(p) = sha256("irontrellis-record/2" ‖ 0x00 ‖ prev ‖ eventHash ‖ be64(p))`, `prev = 0^32` at p = 0 (93-byte preimage). */
export function recordHashBytes(previous, eventHash, position) {
    return sha256Bytes(RECORD_CHAIN_PREFIX, new Uint8Array([0]), previous ?? ZERO32, eventHash, be64(position));
}
export function recordHash(previous, event, position) {
    return toContentHash(recordHashBytes(previous === null ? null : hexToBytes(previous), eventHashBytes(event), position));
}
export function heldRecordHash(previous, event, position, ledger, line = "staging") {
    if (ledger === undefined)
        return recordHash(previous, event, position);
    return withEventDigest(event, ledger, line, digest => heldDigestHead(previous, digest, position, ledger, line));
}
function heldDigestHead(previous, digest, position, ledger, line) {
    const parts = dedicatedBuffer(40);
    return ledger.withScratch("", [parts], () => {
        if (previous !== null)
            parts.write(previous.slice(2), 0, 32, "hex");
        parts.writeBigUInt64BE(BigInt(position), 32);
        const hash = createHash("sha256").update(RECORD_CHAIN_VERSION).update("\0")
            .update(parts.subarray(0, 32)).update(digest).update(parts.subarray(32));
        const result = dedicatedDigest(hash);
        return ledger.withScratch("", [result], () => toContentHash(result), line);
    }, line);
}
const heldChains = new WeakMap();
export function createHeldRecordChain(ledger) {
    const chain = new RecordChain();
    heldChains.set(chain, ledger);
    return chain;
}
/**
 * The format-2 chain (SPEC §4.3) with the `HistoryHasher` interface: `push(event)` returns `recordHash(p)` for the next
 * position `p`, which *is* the head hash. There is no empty-history hash (SPEC §4.4). `lastEventHash` is the
 * `eventHash` of the event last pushed (the `event` state record and the projection row need it).
 */
export class RecordChain {
    format = FORMAT2;
    algorithm = "sha256";
    #previous = null;
    #count = 0;
    #lastEventHash = undefined;
    #lastEventBytes = 0;
    // Held chains keep the public hash values between pushes. No scratch digest
    // or decoded previous-hash buffer escapes its ledger scope into a clone.
    #heldHead = null;
    #heldEvent;
    get count() {
        return this.#count;
    }
    get lastEventHash() {
        return this.#heldEvent ?? (this.#lastEventHash === undefined ? undefined : toContentHash(this.#lastEventHash));
    }
    /** The UTF-8 length of the last pushed event's canonical text (the bytes its store line carries, SPEC §4.1). */
    get lastEventBytes() {
        return this.#lastEventBytes;
    }
    push(event) {
        const ledger = heldChains.get(this);
        if (ledger)
            return withEventDigest(event, ledger, "staging", (digest, bytes) => {
                const head = heldDigestHead(this.#heldHead, digest, this.#count, ledger, "staging");
                this.#heldHead = head;
                this.#heldEvent = toContentHash(digest);
                this.#lastEventBytes = bytes;
                this.#count++;
                return head;
            });
        const text = UTF8.encode(canonicalEncode(event));
        return this.#pushDigest(sha256Bytes(text), text.length);
    }
    #pushDigest(eh, bytes) {
        const rh = recordHashBytes(this.#previous, eh, this.#count);
        this.#previous = rh;
        this.#lastEventHash = eh;
        this.#lastEventBytes = bytes;
        this.#count += 1;
        return toContentHash(rh);
    }
    clone() {
        const ledger = heldChains.get(this);
        const copy = ledger ? createHeldRecordChain(ledger) : new RecordChain();
        copy.#previous = this.#previous;
        copy.#heldHead = this.#heldHead;
        copy.#heldEvent = this.#heldEvent;
        copy.#count = this.#count;
        copy.#lastEventHash = this.#lastEventHash;
        copy.#lastEventBytes = this.#lastEventBytes;
        return copy;
    }
    /**
     * A chain positioned after `count` events whose last record hash is `head` and last event hash `lastEventHash` (the
     * rebuild from records, SPEC §7.5 step 4: the `event` records carry both). `lastEventBytes` is unknown (0) until the next push.
     */
    static resume(head, count, lastEventHash) {
        const chain = new RecordChain();
        chain.#previous = hexToBytes(head);
        chain.#count = count;
        chain.#lastEventHash = hexToBytes(lastEventHash);
        return chain;
    }
}
/** The prefix hasher of a format: the wrapper hasher for legacy and format 1, the record chain for format 2. */
export function createHistoryHasher(format) {
    return format === FORMAT2 ? new RecordChain() : new HistoryHasher(format);
}
/**
 * The id a remote witness registers a history under (WITNESS §9.1, SPEC §7.4): the position-0 head hash of `genesis` —
 * `recordHash(0)` for a format-2 genesis (`versions.eventSchemaVersion` `irontrellis-event/2`), the format-1 prefix hash
 * otherwise. Throws like `push` for a value that is not canonically encodable.
 */
export function historyIdOfGenesis(genesis) {
    const versions = genesis?.data?.versions;
    const format = versions?.eventSchemaVersion === FORMAT2 ? FORMAT2 : "irontrellis-event/1";
    const owner = currentNativeOwner();
    if (owner && format === FORMAT2)
        return heldRecordHash(null, genesis, 0, owner, "buffers");
    return createHistoryHasher(format).push(genesis);
}
const SEPARATOR = UTF8.encode(",");
const SUFFIX = UTF8.encode("]]");
/** Every event sits inside `[wrapper,[…]]`, two containers deep (spec 01 A.8: 28 levels under `data`). */
const EVENT_ANCESTOR_DEPTH = 2;
function createAbsorber(algorithm) {
    return algorithm === "keccak256"
        ? { kind: "keccak", state: createKeccakState() }
        : { kind: "sha256", state: createHash("sha256") };
}
function absorb(absorber, bytes) {
    if (absorber.kind === "keccak")
        updateKeccakState(absorber.state, bytes);
    else
        absorber.state.update(bytes);
}
function cloneAbsorber(absorber) {
    return absorber.kind === "keccak"
        ? { kind: "keccak", state: cloneKeccakState(absorber.state) }
        : { kind: "sha256", state: absorber.state.copy() };
}
function finalizeAbsorber(absorber) {
    return absorber.kind === "keccak"
        ? toContentHash(finalizeKeccakState(absorber.state))
        : `0x${absorber.state.digest("hex")}`;
}
/**
 * Incremental prefix hashes (spec 01 B.3). `push(event)` absorbs the event's
 * canonical text and returns the hash of the history up to and including it,
 * so `hasher.push(e[p]) === hashEventHistory(events.slice(0, p + 1), format)`.
 *
 * The legacy format keeps the reference's whole-history bounds (4096 events,
 * 16 MiB of canonical text) so that a history the reference rejects is
 * rejected here too; format 1 has no whole-history bound (the store's file
 * cap is the only physical limit).
 */
export class HistoryHasher {
    format;
    algorithm;
    #absorber;
    #count;
    /** Canonical bytes of the wrapper absorbed so far (legacy budget accounting). */
    #bytes;
    constructor(format) {
        const entry = formatOf(format);
        this.format = format;
        this.algorithm = entry.algorithm;
        this.#absorber = createAbsorber(entry.algorithm);
        const prefix = UTF8.encode(`["${entry.wrapper}",[`);
        absorb(this.#absorber, prefix);
        this.#count = 0;
        this.#bytes = prefix.length + SUFFIX.length;
    }
    get count() {
        return this.#count;
    }
    push(event) {
        const legacy = this.format === "continuity-event/0.2";
        if (legacy && this.#count >= LIMITS.maxListMembers) {
            throw new CanonicalError(`Canonical array at $[1] exceeds the ${LIMITS.maxListMembers}-member bound.`, "$[1]", true);
        }
        const text = canonicalEncode(event, {
            ancestorDepth: EVENT_ANCESTOR_DEPTH,
            maxTotalBytes: legacy ? LIMITS.maxTotalBytes - this.#bytes - (this.#count > 0 ? 1 : 0) : LIMITS.maxTotalBytes,
        });
        const bytes = UTF8.encode(text);
        if (this.#count > 0) {
            absorb(this.#absorber, SEPARATOR);
            this.#bytes += 1;
        }
        absorb(this.#absorber, bytes);
        this.#bytes += bytes.length;
        this.#count += 1;
        const finalizable = cloneAbsorber(this.#absorber);
        absorb(finalizable, SUFFIX);
        return finalizeAbsorber(finalizable);
    }
    clone() {
        const copy = new HistoryHasher(this.format);
        copy.#absorber = cloneAbsorber(this.#absorber);
        copy.#count = this.#count;
        copy.#bytes = this.#bytes;
        return copy;
    }
}
/**
 * Hash of the whole history: `hashCanonical([wrapper, events])`. `events` must
 * be a dense runtime array. For the empty history the result is the hash of
 * `["<wrapper>",[]]`.
 */
export function hashEventHistory(events, format) {
    if (!Array.isArray(events))
        throw new CanonicalError("Event history must be a runtime array.");
    if (format === FORMAT2) {
        // SPEC §4.4: the head is the chain tip; an empty format-2 history has no head.
        if (events.length === 0)
            throw new CanonicalError("A format-2 history has no empty-history hash.");
        return hashEventHistoryPrefixes(events, format).at(-1);
    }
    const entry = formatOf(format);
    const legacy = format === "continuity-event/0.2";
    checkDenseArray(events, "$[1]", legacy ? LIMITS.maxListMembers : undefined);
    if (events.length === 0)
        return hashCanonical([entry.wrapper, []], entry.algorithm);
    const hasher = new HistoryHasher(format);
    let head = "0x";
    for (let index = 0; index < events.length; index += 1) {
        if (events[index] === undefined) {
            throw new CanonicalError(`Canonical array entry at $[1][${index}] is undefined.`, `$[1][${index}]`);
        }
        head = hasher.push(events[index]);
    }
    return head;
}
/** Every prefix hash of a history (reference `hashEventHistoryPrefixes`). */
export function hashEventHistoryPrefixes(events, format) {
    if (!Array.isArray(events))
        throw new CanonicalError("Event history must be a runtime array.");
    const legacy = format === "continuity-event/0.2";
    checkDenseArray(events, "$[1]", legacy ? LIMITS.maxListMembers : undefined);
    const hasher = createHistoryHasher(format);
    const hashes = [];
    for (let index = 0; index < events.length; index += 1) {
        if (events[index] === undefined) {
            throw new CanonicalError(`Canonical array entry at $[1][${index}] is undefined.`, `$[1][${index}]`);
        }
        hashes.push(hasher.push(events[index]));
    }
    return Object.freeze(hashes);
}
//# sourceMappingURL=hash.js.map
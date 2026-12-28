/**
 * The witness engine: the log, the Merkle tree, the per-history state, the
 * checkpoint signer and the receipts, behind one async mutex that serializes
 * every append. Transport-agnostic: every operation returns `{ status, body }`
 * with the docs/reference/witness-protocol.md §9.6 wire bodies; `server.ts` puts them on HTTP.
 */
import { LATEST_NOTE_VERSION, MerkleTree, buildReceipt, emptyRoot, encodeBase64, entryLeafHash, formatCheckpoint, formatLatestNote, leafHash, openNote, parseCheckpoint, signNote, } from "@ramex-labs/irontrellis/transparency";
import { join } from "node:path";
import { acquireServerLock, CHECKPOINTS_FILE, CheckpointFile, DataError, entryBytesOfLine, LOG_FILE, LogFile, readCheckpoints, } from "./log.js";
import { applyEntry, decideHead, decideKeyEvent, decideRegister, emptyState, headOf, } from "./state.js";
import { nextStepFor } from "./refusal-steps.js";
import { causeToken } from "./cause-token.js";
export const WITNESS_PROTOCOL_VERSION = "irontrellis-witness/1";
const silent = Object.freeze({ info: () => { }, warn: () => { }, error: () => { } });
const MAX_ENTRIES_PAGE = 1000;
const CACHE_ENTRIES = 2048;
const errorReply = (status, code, message, extra = {}, hint) => 
// f22 step 5 (G10): every refusal body names its next step (error.nextStep; keys added only).
Object.freeze({ status, body: Object.freeze({ error: Object.freeze({ code, message, ...(hint === undefined ? {} : { hint }), nextStep: nextStepFor(code) }), ...extra }) });
/** Serializes async sections (all appends go through one). */
class Mutex {
    #tail = Promise.resolve();
    #pending = 0;
    get pending() {
        return this.#pending;
    }
    run(section) {
        this.#pending += 1;
        const result = this.#tail.then(section);
        this.#tail = result.then(() => undefined, () => undefined).finally(() => {
            this.#pending -= 1;
        });
        return result;
    }
    idle() {
        return this.#tail.then(() => undefined);
    }
}
/**
 * The owner key epochs as the wire carries them: each with its next-key commitment when the witness knows one and
 * (format 2, A-100.1) the owner approval policy as written when the epoch has one. `policyKnown: false` (A-111.3) is
 * stated only for an epoch whose policy the witness does not know; absent, it is known. A history without a policy gets
 * exactly the older shape, and the protocol stays `irontrellis-witness/1`.
 */
export const epochsWire = (epochs, facts = []) => epochs.map((epoch, index) => ({
    fromPosition: epoch.fromPosition, keys: epoch.keys.map((key) => ({ keyId: key.keyId, scheme: key.scheme, credential: key.credential })),
    ...(epoch.nextKeyDigests === undefined ? {} : { nextKeyDigests: [...epoch.nextKeyDigests] }),
    ...(epoch.policy === undefined ? {} : { policy: epoch.policy }),
    ...(facts[index]?.policyKnown === false ? { policyKnown: false } : {}),
}));
export class Witness {
    origin;
    verifierKey;
    dataDir;
    #signer;
    #tree = new MerkleTree();
    #state = emptyState();
    #mutex = new Mutex();
    #cache = new Map();
    #now;
    #logger;
    #interval;
    #maxHistories;
    #log;
    #checkpoints;
    #lock;
    #published;
    #issuing;
    #failure;
    #closing = false;
    #closed = false;
    #active = new Set();
    #appendCount = 0;
    #appendMs = 0;
    #cappedEquivocations = 0;
    constructor(options) {
        // A checkpoint's first line is the origin; the latest notes' first line is their version, so the two must never be equal (docs/reference/witness-protocol.md §9.8).
        if (options.origin === LATEST_NOTE_VERSION)
            throw new Error(`the witness origin cannot be ${options.origin} (it would make a checkpoint look like a latest note)`);
        this.dataDir = options.dataDir;
        this.origin = options.origin;
        this.verifierKey = options.verifierKey;
        this.#signer = options.signer;
        this.#now = options.now ?? Date.now;
        this.#logger = options.logger ?? silent;
        this.#interval = Math.max(0, options.checkpointIntervalMs ?? 0);
        this.#maxHistories = options.maxHistories;
    }
    /** Takes the lock, replays the log (refusing a corrupt one), checks the last checkpoint and signs a current one. */
    static async open(options) {
        const witness = new Witness(options);
        if (options.lock !== false)
            witness.#lock = acquireServerLock(options.dataDir, { force: options.forceUnlock === true, warn: witness.#logger.warn });
        try {
            await witness.#load();
        }
        catch (error) {
            // Either may not have been opened yet.
            await witness.#log?.close().catch(() => undefined);
            await witness.#checkpoints?.close().catch(() => undefined);
            witness.#lock?.release();
            throw error;
        }
        return witness;
    }
    async #load() {
        // K1 #16. The boundary: the last COMPLETE checkpoint record (a torn tail is cut), its note verified with this
        // witness's key and origin and its recorded size against the note, BEFORE it is used. Absent or invalid: no boundary
        // (an invalid one is refused below, as before). Entries before the boundary are replayed with the structural rules;
        // the root at the boundary is compared the moment the tree reaches it, before any later entry; every entry from the
        // boundary on is replayed with every acceptance rule (owner signatures, signer standing, rotations), so start-up never
        // signs a checkpoint over entries those rules have not checked. A checkpointed prefix is committed to, not proven
        // valid: check-log stays the full verifier.
        const checkpointsPath = join(this.dataDir, CHECKPOINTS_FILE);
        const records = readCheckpoints(checkpointsPath, this.#logger.warn, true);
        const last = records.at(-1);
        const boundary = (() => {
            if (last === undefined)
                return undefined;
            try {
                const checkpoint = parseCheckpoint(openNote(last.note, [this.verifierKey]).body);
                return checkpoint.origin === this.origin && checkpoint.size === last.size ? { size: checkpoint.size, root: checkpoint.root } : undefined;
            }
            catch {
                return undefined;
            }
        })();
        const covered = boundary?.size ?? 0;
        const rootAtBoundary = () => {
            if (boundary !== undefined && this.#tree.size === boundary.size && encodeBase64(this.#tree.root(boundary.size)) !== encodeBase64(boundary.root)) {
                throw new DataError(`the checkpoint of size ${boundary.size} does not match the root recomputed from log.jsonl: the log was altered`, CHECKPOINTS_FILE, records.length);
            }
        };
        rootAtBoundary();
        this.#log = await LogFile.open(join(this.dataDir, LOG_FILE), (record, line, log) => {
            const problem = applyEntry(this.#state, record.entry, record.index, { ...(record.index >= covered ? { verify: true } : {}), lookup: (index) => log.read(index).entry });
            if (problem !== null)
                throw new DataError(problem, LOG_FILE, line.lineNumber);
            this.#tree.append(leafHash(entryBytesOfLine(line, record)));
            rootAtBoundary();
        }, this.#logger.warn);
        if (last !== undefined) {
            let size;
            let root;
            try {
                const opened = openNote(last.note, [this.verifierKey]);
                const checkpoint = parseCheckpoint(opened.body);
                if (checkpoint.origin !== this.origin)
                    throw new Error(`origin ${JSON.stringify(checkpoint.origin)} is not ${JSON.stringify(this.origin)}`);
                size = checkpoint.size;
                root = checkpoint.root;
            }
            catch (error) {
                throw new DataError(`the last checkpoint does not verify with this witness's key and origin (${causeToken(error)}); a new key or origin needs a new data directory`, CHECKPOINTS_FILE, records.length);
            }
            if (size !== last.size)
                throw new DataError("the recorded size differs from the note", CHECKPOINTS_FILE, records.length);
            if (size > this.#tree.size) {
                throw new DataError(`the witness signed a checkpoint of size ${size} but log.jsonl has only ${this.#tree.size} entries: the log lost acknowledged entries; restore it from a backup`, CHECKPOINTS_FILE, records.length);
            }
            if (encodeBase64(this.#tree.root(size)) !== encodeBase64(root)) {
                throw new DataError(`the checkpoint of size ${size} does not match the root recomputed from log.jsonl: the log was altered`, CHECKPOINTS_FILE, records.length);
            }
            // 1.0.0-rc.3 (Astra-Sec task 4, finding 3): the outer `time` is not signed, so it is never used as the age of the
            // checkpoint: after a restart the age is unknown until this process issues a checkpoint with its own clock.
            this.#published = Object.freeze({ size, note: last.note, root, time: undefined });
        }
        this.#checkpoints = await CheckpointFile.open(checkpointsPath);
        if (last === undefined || last.size < this.#tree.size)
            await this.#issue();
        this.#logger.info("witness log replayed", { entries: this.#tree.size, histories: this.#state.histories.size, checkpointSize: this.#published.size });
        // K1 A-1: a valid log may end with a supersede recorded but not completed; it is reported, never shown as complete.
        for (const history of this.#state.histories.values()) {
            const pending = history.pendingSupersede;
            if (pending !== undefined)
                this.#logger.warn("incomplete rotation: a supersede is recorded but not completed; the history accepts only its completion until the owner's client re-sends the rotation", { historyId: history.historyId, supersededAt: pending.index, stage: pending.stage });
        }
    }
    // ---------------------------------------------------------------- introspection
    get size() {
        return this.#tree.size;
    }
    get checkpoint() {
        return this.#published;
    }
    get failure() {
        return this.#failure;
    }
    stats() {
        return {
            entries: this.#tree.size, histories: this.#state.histories.size, equivocatingHistories: this.#state.equivocatingHistories, kinds: { ...this.#state.kinds },
            checkpointSize: this.#published.size, checkpointTime: this.#published.time, appendCount: this.#appendCount, appendSeconds: this.#appendMs / 1000,
            logBytes: this.#log.bytes, cappedEquivocations: this.#cappedEquivocations,
            supersedesPending: [...this.#state.histories.values()].filter((history) => history.pendingSupersede !== undefined).length,
        };
    }
    /** The history a request is about, for per-history rate limits (undefined when not registered). */
    isRegistered(historyId) {
        return this.#state.histories.has(historyId);
    }
    get historyCount() {
        return this.#state.histories.size;
    }
    info(software) {
        // `recoverySigner`: this witness accepts a recovery rotation whose head statement a key it reveals signs (a version-2
        // HEAD leaf, SCOPING-02/-03). A client sends such a statement only to witnesses that say so.
        return { status: 200, body: { version: WITNESS_PROTOCOL_VERSION, origin: this.origin, verifierKey: this.verifierKey, software, recoverySigner: true } };
    }
    // ---------------------------------------------------------------- entries, receipts, checkpoints
    /** The entry at `index`, from the cache or re-read from disk and checked against the tree. */
    #entry(index) {
        const cached = this.#cache.get(index);
        if (cached !== undefined)
            return cached;
        const record = this.#log.read(index);
        if (encodeBase64(entryLeafHash(record.entry)) !== encodeBase64(this.#tree.leaf(index))) {
            throw new DataError("log line changed on disk since it was appended", LOG_FILE, index + 1);
        }
        this.#remember(index, record.entry);
        return record.entry;
    }
    #remember(index, entry) {
        this.#cache.set(index, entry);
        if (this.#cache.size > CACHE_ENTRIES) {
            const oldest = this.#cache.keys().next().value;
            if (oldest !== undefined)
                this.#cache.delete(oldest);
        }
    }
    #receipt(index, checkpoint) {
        return buildReceipt({
            origin: this.origin, verifierKey: this.verifierKey, entry: this.#entry(index), index, checkpoint: checkpoint.note,
            inclusionProof: this.#tree.inclusionProof(index, checkpoint.size),
        });
    }
    /** Signs and records a checkpoint of the current tree (waiting out the batching interval first). */
    async #issue() {
        if (this.#interval > 0 && this.#published !== undefined) {
            // an unknown time (a checkpoint loaded at start-up) is not waited on beyond the interval
            const wait = this.#published.time === undefined ? this.#interval : Math.min(this.#interval, this.#published.time + this.#interval - this.#now());
            if (wait > 0)
                await new Promise((resolve) => setTimeout(resolve, wait));
        }
        const size = this.#tree.size;
        const root = size === 0 ? emptyRoot() : this.#tree.root(size);
        const note = signNote(formatCheckpoint(this.origin, size, root), this.#signer);
        const time = this.#now();
        try {
            await this.#checkpoints.append({ note, size, time });
        }
        catch (error) {
            this.#fail(error);
            throw error;
        }
        this.#published = Object.freeze({ size, note, root, time });
        return this.#published;
    }
    /** A published (signed and recorded) checkpoint whose size is at least `size`. */
    async #covering(size) {
        for (;;) {
            const current = this.#published;
            if (current !== undefined && current.size >= size)
                return current;
            if (this.#issuing === undefined) {
                const issuing = this.#issue();
                this.#issuing = issuing;
                void issuing.then(() => undefined, () => undefined).finally(() => {
                    if (this.#issuing === issuing)
                        this.#issuing = undefined;
                });
            }
            await this.#issuing;
        }
    }
    /**
     * Builds a reply body against one checkpoint that covers every index the
     * body references. `refs` lists those indexes for the current state; the
     * state may grow while we wait for a checkpoint, so it is asked again.
     */
    async #withCheckpoint(refs, build) {
        for (let attempt = 0;; attempt += 1) {
            const checkpoint = await this.#covering(Math.max(-1, ...refs()) + 1);
            if (Math.max(-1, ...refs()) < checkpoint.size)
                return { ...build(checkpoint), checkpoint: checkpoint.note };
            if (attempt > 1000)
                throw new Error("no checkpoint covers the reply");
        }
    }
    #latestWire(history, checkpoint) {
        const latest = history.latest;
        return latest === undefined ? null : { head: headOf(latest), receipt: this.#receipt(latest.index, checkpoint) };
    }
    /**
     * The signed latest note (docs/reference/witness-protocol.md §9.8): the history's latest head (or none) at the size of the reply's
     * checkpoint, the equivocation count, bound to the client's nonce. The caller's refs include the latest index, so the
     * checkpoint covers it.
     */
    #latestNote(history, checkpoint, nonce) {
        const latest = history.latest;
        return signNote(formatLatestNote({
            origin: this.origin, historyId: history.historyId, nonce, treeSize: checkpoint.size, equivocations: history.equivocations, supersedes: history.supersedes,
            latest: latest === undefined ? null : { position: latest.position, hash: latest.hash, index: latest.index },
        }), this.#signer);
    }
    // ---------------------------------------------------------------- appends
    #fail(error) {
        if (this.#failure !== undefined)
            return;
        this.#failure = error instanceof Error ? error : new Error(String(error));
        this.#logger.error("the witness stopped accepting writes after a storage failure or a stored entry that does not validate; restart it once the cause is fixed (check-log names the entry)", { error: this.#failure.message });
    }
    #unavailable() {
        if (this.#failure !== undefined)
            return errorReply(503, "INTERNAL", "the witness is not accepting writes (a storage failure or a stored entry that does not validate; see the server log)");
        return undefined;
    }
    async #mutate(kind, historyIdOf, decide, nonce) {
        const unavailable = this.#unavailable();
        if (unavailable !== undefined)
            return unavailable;
        const outcome = await this.#mutex.run(async () => {
            if (this.#closed)
                return errorReply(503, "INTERNAL", "the witness is shutting down");
            if (this.#failure !== undefined)
                return errorReply(503, "INTERNAL", "the witness is not accepting writes (a storage failure or a stored entry that does not validate; see the server log)");
            const decision = decide(this.#now());
            if (decision.capped === true)
                this.#cappedEquivocations += 1;
            // K1 A-1: the stored state itself does not validate: latch the failed state (no further write to any history).
            if (decision.failState !== undefined)
                this.#fail(new Error(decision.failState));
            if (decision.append === undefined)
                return { decision };
            if (this.#lock !== undefined && !this.#lock.stillHeld()) {
                this.#fail(new Error(`${this.#lock.path} was taken over by another process`));
                return errorReply(503, "INTERNAL", "the witness lost its data directory lock; nothing was written");
            }
            const { entries } = decision.append;
            const first = this.#state.size;
            const records = entries.map((entry, n) => ({ index: first + n, entry }));
            const started = performance.now();
            try {
                // One write and one fsync for the whole decision (a key event with the head it binds, a supersede with both).
                await this.#log.appendAll(records);
            }
            catch (error) {
                if (error instanceof DataError)
                    return errorReply(400, "INVALID_REQUEST", "the request contains values that cannot be stored exactly");
                this.#fail(error);
                return errorReply(503, "INTERNAL", "the witness could not store the entry; nothing was acknowledged");
            }
            for (const { index, entry } of records) {
                this.#remember(index, entry);
                const problem = applyEntry(this.#state, entry, index, { lookup: (i) => this.#entry(i) });
                if (problem !== null) {
                    // The decision and the replay rules disagree: never keep serving from a state the log cannot reproduce.
                    this.#fail(new Error(`internal rule mismatch at leaf ${index}: ${problem}`));
                    return errorReply(500, "INTERNAL", "internal error");
                }
                this.#tree.append(entryLeafHash(entry));
                this.#appendCount += 1;
            }
            this.#appendMs += performance.now() - started;
            return { decision, index: first + entries.length - 1, first };
        });
        if ("status" in outcome && "body" in outcome)
            return outcome;
        const { decision, index, first } = outcome;
        return this.#respond(kind, decision, historyIdOf(decision), index, nonce, first);
    }
    async #respond(kind, decision, historyId, appended, nonce, first) {
        const receiptIndex = decision.receipt === "appended" ? appended : decision.receipt;
        const supersededIndex = decision.superseded === "first" ? first : decision.superseded;
        const history = historyId === undefined ? undefined : this.#state.histories.get(historyId);
        const refs = () => {
            const out = [];
            if (receiptIndex !== undefined)
                out.push(receiptIndex);
            if (supersededIndex !== undefined)
                out.push(supersededIndex);
            if ((decision.latest === true || nonce !== undefined) && history?.latest !== undefined)
                out.push(history.latest.index);
            return out;
        };
        const needsLog = receiptIndex !== undefined || decision.latest === true || decision.epochs === true;
        if (decision.error !== undefined && !needsLog)
            return errorReply(decision.status, decision.error.code, decision.error.message, {}, decision.error.hint);
        const body = await this.#withCheckpoint(refs, (checkpoint) => {
            const out = {};
            if (decision.error !== undefined)
                out.error = { code: decision.error.code, message: decision.error.message, ...(decision.error.hint === undefined ? {} : { hint: decision.error.hint }), nextStep: nextStepFor(decision.error.code) };
            if (kind === "register" && decision.historyId !== undefined)
                out.historyId = decision.historyId;
            if (kind === "head" && decision.result !== undefined)
                out.status = decision.result;
            if (receiptIndex !== undefined)
                out.receipt = this.#receipt(receiptIndex, checkpoint);
            if (supersededIndex !== undefined)
                out.superseded = this.#receipt(supersededIndex, checkpoint);
            if (decision.latest === true && history !== undefined)
                out.latest = this.#latestWire(history, checkpoint);
            if (decision.epochs === true && history !== undefined)
                out.epochs = epochsWire(history.epochs, history.epochFacts);
            if (nonce !== undefined && history !== undefined)
                out.latestNote = this.#latestNote(history, checkpoint, nonce);
            return out;
        });
        return { status: decision.status, body };
    }
    /** Runs an operation unless the witness is closing, and lets `close()` wait for it. */
    #track(operation) {
        if (this.#closing || this.#closed)
            return Promise.resolve(errorReply(503, "INTERNAL", "the witness is shutting down"));
        const promise = operation();
        this.#active.add(promise);
        void promise.then(() => undefined, () => undefined).finally(() => this.#active.delete(promise));
        return promise;
    }
    #sync(operation) {
        if (this.#closing || this.#closed)
            return errorReply(503, "INTERNAL", "the witness is shutting down");
        return operation();
    }
    /**
     * `POST /v1/histories`. With `nonce` (checked by the caller: `isValidNonce`), every reply that carries log state also
     * carries the signed `latestNote` (docs/reference/witness-protocol.md §9.8); the same for the other history routes below.
     */
    register(body, nonce) {
        return this.#track(() => this.#mutate("register", (decision) => decision.historyId, (now) => decideRegister(this.#state, body, { now, lookup: (i) => this.#entry(i), ...(this.#maxHistories === undefined ? {} : { maxHistories: this.#maxHistories }) }), nonce));
    }
    /** `POST /v1/histories/:id/heads`. */
    submitHead(historyId, body, nonce) {
        return this.#track(() => this.#mutate("head", () => historyId, (now) => decideHead(this.#state, historyId, body, { now, lookup: (i) => this.#entry(i) }), nonce));
    }
    /**
     * `POST /v1/histories/:id/key-events` (docs/reference/witness-protocol.md §9.2); with `route: "admin"` the body is a key-event
     * bundle (`POST /v1/admin/key-events`, `import-key-events`): the same checks, the bundle's `historyId` naming the history.
     */
    keyEvent(historyId, body, nonce, route = "key-events") {
        return this.#track(() => this.#mutate("key-event", () => historyId, (now) => decideKeyEvent(this.#state, historyId, body, { now, lookup: (i) => this.#entry(i) }, route), nonce));
    }
    /** A key-event bundle delivered out of band (admin route or offline import): its history id is read from the bundle. */
    importBundle(bundle, nonce) {
        const historyId = bundle !== null && typeof bundle === "object" && !Array.isArray(bundle) ? bundle.historyId : undefined;
        if (typeof historyId !== "string" || !/^0x[0-9a-f]{64}$/.test(historyId)) {
            return Promise.resolve(errorReply(400, "INVALID_REQUEST", "not a key-event bundle: historyId must be a lowercase 0x-prefixed sha256 hash"));
        }
        return this.keyEvent(historyId, bundle, nonce, "admin");
    }
    // ---------------------------------------------------------------- reads
    /** `GET /v1/histories/:id`. */
    history(historyId, nonce) {
        return this.#track(() => this.#history(historyId, nonce));
    }
    async #history(historyId, nonce) {
        const history = this.#state.histories.get(historyId);
        if (history === undefined)
            return errorReply(404, "NOT_REGISTERED", `history ${historyId} is not registered with this witness`);
        const body = await this.#withCheckpoint(() => [...(history.latest === undefined ? [] : [history.latest.index]), ...(history.lastEquivocationIndex === undefined ? [] : [history.lastEquivocationIndex]),
            ...(history.lastSupersedeIndex === undefined ? [] : [history.lastSupersedeIndex])], (checkpoint) => ({
            historyId, domain: history.domain, equivocations: history.equivocations, supersedes: history.supersedes, epochs: epochsWire(history.epochs, history.epochFacts), latest: this.#latestWire(history, checkpoint),
            ...(history.lastEquivocationIndex === undefined ? {} : { lastEquivocation: this.#receipt(history.lastEquivocationIndex, checkpoint) }),
            ...(history.lastSupersedeIndex === undefined ? {} : { lastSupersede: this.#receipt(history.lastSupersedeIndex, checkpoint) }),
            ...(history.pendingSupersede === undefined ? {} : { supersedePending: { index: history.pendingSupersede.index, stage: history.pendingSupersede.stage } }),
            ...(nonce === undefined ? {} : { latestNote: this.#latestNote(history, checkpoint, nonce) }),
        }));
        return { status: 200, body };
    }
    /** `GET /v1/histories/:id/heads/:position`. */
    headAt(historyId, position) {
        return this.#track(() => this.#headAt(historyId, position));
    }
    async #headAt(historyId, position) {
        const history = this.#state.histories.get(historyId);
        if (history === undefined)
            return errorReply(404, "NOT_REGISTERED", `history ${historyId} is not registered with this witness`);
        const held = history.heads.get(position);
        if (held === undefined)
            return errorReply(404, "NOT_FOUND", `the witness holds no head at position ${position} for this history`);
        const body = await this.#withCheckpoint(() => [held.index], (checkpoint) => ({ head: headOf(held), receipt: this.#receipt(held.index, checkpoint) }));
        return { status: 200, body };
    }
    /** `GET /v1/proofs/inclusion?index=&size=` (size defaults to the latest checkpoint's). */
    inclusion(index, size) {
        return this.#sync(() => this.#inclusion(index, size));
    }
    #inclusion(index, size) {
        const treeSize = size ?? this.#published.size;
        if (treeSize > this.#tree.size)
            return errorReply(400, "INVALID_REQUEST", `size ${treeSize} exceeds the log size ${this.#tree.size}`);
        if (index >= treeSize)
            return errorReply(400, "INVALID_REQUEST", `index ${index} is not below size ${treeSize}`);
        return { status: 200, body: { index, size: treeSize, proof: this.#tree.inclusionProof(index, treeSize).map(encodeBase64) } };
    }
    /** `GET /v1/proofs/consistency?from=&to=` (to defaults to the latest checkpoint's size). */
    consistency(from, to) {
        return this.#sync(() => this.#consistency(from, to));
    }
    #consistency(from, to) {
        const toSize = to ?? this.#published.size;
        if (toSize > this.#tree.size)
            return errorReply(400, "INVALID_REQUEST", `to ${toSize} exceeds the log size ${this.#tree.size}`);
        if (from > toSize)
            return errorReply(400, "INVALID_REQUEST", `from ${from} exceeds to ${toSize}`);
        return { status: 200, body: { from, to: toSize, proof: this.#tree.consistencyProof(from, toSize).map(encodeBase64) } };
    }
    /** `GET /v1/entries?start=&end=` (end exclusive; at most 1000 per page; clamped to the log size). */
    entries(start, end) {
        return this.#sync(() => this.#entries(start, end));
    }
    #entries(start, end) {
        if (start > this.#tree.size)
            return errorReply(400, "INVALID_REQUEST", `start ${start} exceeds the log size ${this.#tree.size}`);
        const requested = end ?? start + MAX_ENTRIES_PAGE;
        if (requested < start)
            return errorReply(400, "INVALID_REQUEST", "end must not be below start");
        const stop = Math.min(requested, start + MAX_ENTRIES_PAGE, this.#tree.size);
        const entries = [];
        for (let index = start; index < stop; index += 1)
            entries.push(this.#entry(index));
        return { status: 200, body: { start, entries } };
    }
    // ---------------------------------------------------------------- shutdown
    /** Stops accepting writes, lets queued appends and checkpoints finish, closes the files and releases the lock. */
    async close() {
        if (this.#closing)
            return;
        // Appends already queued finish (and are answered); new ones get 503.
        this.#closing = true;
        while (this.#active.size > 0)
            await Promise.allSettled([...this.#active]);
        await this.#mutex.idle();
        this.#closed = true;
        if (this.#issuing !== undefined)
            await this.#issuing.catch(() => undefined);
        await this.#log.close();
        await this.#checkpoints.close();
        this.#lock?.release();
    }
    /** Appends waiting for or holding the mutex. */
    get inFlight() {
        return this.#mutex.pending;
    }
}
//# sourceMappingURL=witness.js.map
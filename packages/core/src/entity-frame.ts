/** Private prototype: object lifetime only; logical membership/order stay in backing ports. */
export const ENTITY_CACHE_BODY_BUDGET = 8 * 1024 * 1024;

export interface CountedEntity<V extends object> {
  readonly value: V;
  /** Authenticated input record-body bytes, never a JS heap estimate. */
  readonly bodyBytes: number;
}

export interface EntityHydrator<K, V extends object> {
  /** Read authenticated event-private staged bytes where present, otherwise committed bytes. */
  hydrate(key: K): CountedEntity<V> | undefined;
}

export interface EntityBacking<K, V extends object> {
  beginEvent(): void;
  /** Serialize into event-private staging, without retaining value. Return counted body bytes. */
  stage(key: K, value: V): number;
  /** Publish staged rows/marks/indexes together. A throw means uncertain state and stops this owner. */
  commitEvent(): void;
  /** Discard event-private writes; a throw leaves the owner poisoned. */
  discardEvent?(): void;
}

export class EntityFrameError extends Error {
  readonly code: string;
  constructor(code: string, cause?: unknown) {
    super(code, cause === undefined ? undefined : { cause });
    this.name = "EntityFrameError";
    this.code = code;
  }
}

type Entry<V extends object> = { value: V; bodyBytes: number };
type Phase = "idle" | "event" | "committing" | "poisoned" | "closed";

function count(value: number, positive = false): number {
  if (!Number.isSafeInteger(value) || value < (positive ? 1 : 0))
    throw new EntityFrameError("INVALID_BODY_COUNT");
  return value;
}

function sum(left: number, right: number): number {
  return count(left + right);
}

function object(value: object): void {
  if (value === null || typeof value !== "object")
    throw new EntityFrameError("ENTITY_OBJECT_REQUIRED");
}

/** One shared instance per owner, not one 8MiB allowance per logical map. */
export class EntityFrame<K, V extends object> {
  readonly #hydrator: EntityHydrator<K, V>;
  readonly #backing: EntityBacking<K, V>;
  readonly #budget: number;
  readonly #cache = new Map<K, Entry<V>>();
  readonly #pinned = new Map<K, Entry<V>>();
  #phase: Phase = "idle";
  #cachedBytes = 0;
  #hydratedPeak = 0;
  #pinnedBytes = 0;
  #overlapBytes = 0;
  #retainedPeak = 0;
  #pinnedPeak = 0;
  #eventPinnedPeak = 0;
  #transientPeak = 0;
  #hydrations = 0;
  #stages = 0;
  #commits = 0;
  #evictions = 0;
  #iteratorOpen = false;
  #inPort = false;
  #current: { key: K; entry: Entry<V> } | undefined;

  constructor(hydrator: EntityHydrator<K, V>, backing: EntityBacking<K, V>, budgetBytes = ENTITY_CACHE_BODY_BUDGET) {
    count(budgetBytes);
    if (budgetBytes > ENTITY_CACHE_BODY_BUDGET) throw new EntityFrameError("CACHE_BUDGET_EXCEEDED");
    this.#hydrator = hydrator;
    this.#backing = backing;
    this.#budget = budgetBytes;
  }

  #require(phase: "idle" | "event"): void {
    if (this.#phase === "closed") throw new EntityFrameError("ENTITY_FRAME_CLOSED");
    if (this.#phase === "poisoned") throw new EntityFrameError("ENTITY_FRAME_POISONED");
    if (this.#inPort) throw new EntityFrameError("ENTITY_PORT_REENTRANCY");
    if (this.#phase !== phase) throw new EntityFrameError("ENTITY_FRAME_PHASE");
  }

  /** A backing failure poisons the frame and is rethrown as it is, so it stays the primary error: a memory-ledger sample
   * that fails inside a hydration or a staging write is reported as itself, not as a frame error around it. */
  #port<T>(operation: () => T): T {
    this.#inPort = true;
    try { return operation(); }
    catch (failure) {
      this.#phase = "poisoned";
      throw failure;
    }
    finally { this.#inPort = false; }
  }

  #hydrate(key: K): Entry<V> | undefined {
    return this.#port(() => {
      const row = this.#hydrator.hydrate(key);
      this.#hydrations = sum(this.#hydrations, 1);
      if (row === undefined) return undefined;
      object(row.value);
      return { value: row.value, bodyBytes: count(row.bodyBytes, true) };
    });
  }

  #sameKey(left: K, right: K): boolean {
    return left === right || Object.is(left, right); // SameValueZero, as Map uses.
  }

  #updateBytes(key: K, entry: Entry<V>, bytes: number): void {
    count(bytes, true);
    const difference = bytes - entry.bodyBytes;
    const cached = this.#cache.get(key) === entry ? sum(this.#cachedBytes, difference) : this.#cachedBytes;
    const pinned = this.#pinned.get(key) === entry ? sum(this.#pinnedBytes, difference) : this.#pinnedBytes;
    if(this.#cache.get(key)===entry&&this.#pinned.get(key)===entry)this.#overlapBytes=sum(this.#overlapBytes,difference);
    entry.bodyBytes = bytes;
    this.#cachedBytes = cached;
    this.#pinnedBytes = pinned;
    this.#pinnedPeak = Math.max(this.#pinnedPeak, pinned);
    this.#eventPinnedPeak = Math.max(this.#eventPinnedPeak, pinned);
    if (this.#current?.entry === entry && this.#pinned.get(key) !== entry)
      this.#transientPeak = Math.max(this.#transientPeak, bytes);
    this.#sampleRetained();
  }

  #pin(key: K, entry: Entry<V>): V {
    const bytes = sum(this.#pinnedBytes, entry.bodyBytes);
    this.#pinned.set(key, entry);
    this.#pinnedBytes = bytes;
    if(this.#cache.get(key)===entry)this.#overlapBytes=sum(this.#overlapBytes,entry.bodyBytes);
    this.#sampleRetained();
    this.#pinnedPeak = Math.max(this.#pinnedPeak, bytes);
    this.#eventPinnedPeak = Math.max(this.#eventPinnedPeak, bytes);
    return entry.value;
  }

  #flush(key: K, entry: Entry<V>): void {
    this.#port(() => {
      this.#updateBytes(key, entry, this.#backing.stage(key, entry.value));
      this.#stages = sum(this.#stages, 1);
    });
  }

  beginEvent(): void {
    this.#require("idle");
    this.#phase = "committing"; // Port callbacks cannot use the event before begin completes.
    this.#port(() => this.#backing.beginEvent());
    this.#eventPinnedPeak = 0;
    this.#phase = "event";
  }

  get(key: K): V | undefined {
    this.#require("event");
    const pinned = this.#pinned.get(key);
    if (pinned !== undefined) return pinned.value;
    const current = this.#current;
    const entry = current !== undefined && this.#sameKey(current.key, key)
      ? current.entry : this.#cache.get(key) ?? this.#hydrate(key);
    return entry === undefined ? undefined : this.#pin(key, entry);
  }

  /** Pin a new entity or the exact object already in hand; not a drop-in logical Map.set. */
  set(key: K, value: V, bodyBytes: number): V {
    this.#require("event");
    object(value); count(bodyBytes, true);
    const pinned = this.#pinned.get(key);
    if (pinned !== undefined) {
      if (pinned.value !== value) throw new EntityFrameError("PINNED_IDENTITY_REPLACEMENT");
      this.#updateBytes(key, pinned, bodyBytes);
      return value;
    }
    const current = this.#current;
    if (current !== undefined && this.#sameKey(current.key, key)) {
      if (current.entry.value !== value) throw new EntityFrameError("PINNED_IDENTITY_REPLACEMENT");
      this.#updateBytes(key, current.entry, bodyBytes);
      return this.#pin(key, current.entry);
    }
    const cached = this.#cache.get(key);
    const entry = cached?.value === value ? cached : { value, bodyBytes };
    this.#updateBytes(key, entry, bodyBytes);
    return this.#pin(key, entry);
  }

  /** Keys come lazily from the supplied logical membership/order backing. No ID list is copied. */
  *entries(keys: Iterable<K>): Generator<readonly [K, V]> {
    this.#require("event");
    if (this.#iteratorOpen) throw new EntityFrameError("ENTITY_ITERATOR_ALREADY_OPEN");
    this.#iteratorOpen = true;
    try {
      for (const key of keys) {
        this.#require("event");
        const entry = this.#pinned.get(key) ?? this.#cache.get(key) ?? this.#hydrate(key);
        if (entry === undefined) {
          this.#phase = "poisoned";
          throw new EntityFrameError("BACKING_MEMBER_MISSING");
        }
        this.#current = { key, entry };
        this.#sampleRetained();
        if (!this.#pinned.has(key)) this.#transientPeak = Math.max(this.#transientPeak, entry.bodyBytes);
        try { yield [key, entry.value] as const; }
        finally {
          // Unpinned in-place mutations must reach event-private staging before this object is released.
          // A promoted object stays pinned and is flushed at commit instead.
          if (this.#phase === "event" && this.#pinned.get(key) !== entry) this.#flush(key, entry);
          if (this.#phase !== "poisoned") this.#current = undefined;
        }
      }
    } finally { this.#iteratorOpen = false; }
  }

  commitEvent(): void {
    this.#require("event");
    if (this.#iteratorOpen) throw new EntityFrameError("ENTITY_ITERATOR_STILL_OPEN");
    this.#phase = "committing";
    for (const [key, entry] of this.#pinned) this.#flush(key, entry);
    // Check counts before publication. Existing cached values remain until the commit succeeds.
    let futureBytes = this.#cachedBytes;
    this.#port(() => {
      for (const [key, entry] of this.#pinned) {
        futureBytes = sum(futureBytes, entry.bodyBytes - (this.#cache.get(key)?.bodyBytes ?? 0));
      }
      this.#backing.commitEvent();
    });
    for (const [key, entry] of this.#pinned) {
      this.#cache.delete(key);
      this.#cache.set(key, entry);
    }
    this.#cachedBytes = futureBytes;
    this.#pinned.clear();
    this.#pinnedBytes = 0;this.#overlapBytes=0;this.#sampleRetained();
    this.#commits = sum(this.#commits, 1);
    this.#phase = "idle";
    this.#trim(this.#budget);
  }

  /** Discard the event and every possibly mutated cached projection after backing rollback. */
  discardEvent(): void {
    this.#require("event");
    if (this.#iteratorOpen) throw new EntityFrameError("ENTITY_ITERATOR_STILL_OPEN");
    this.#phase = "committing";
    this.#port(() => {
      if (this.#backing.discardEvent === undefined) throw new EntityFrameError("ENTITY_DISCARD_UNSUPPORTED");
      this.#backing.discardEvent();
    });
    this.#cache.clear();this.#pinned.clear();this.#current=undefined;
    this.#cachedBytes=0;this.#pinnedBytes=0;this.#overlapBytes=0;
    this.#phase="idle";
  }

  #trim(retainBodyBytes: number): void {
    for (const [key, entry] of this.#cache) {
      if (this.#cachedBytes <= retainBodyBytes) break;
      this.#cache.delete(key);
      this.#cachedBytes -= entry.bodyBytes;
      this.#evictions = sum(this.#evictions, 1);
    }
  }

  /** Postpass/between-request trim only; 0 drops the whole unpinned cache. */
  trimBetweenRequests(retainBodyBytes = this.#budget): void {
    this.#require("idle"); count(retainBodyBytes);
    if (retainBodyBytes > this.#budget) throw new EntityFrameError("CACHE_BUDGET_EXCEEDED");
    this.#trim(retainBodyBytes);
  }

  #sampleRetained(){this.#hydratedPeak=Math.max(this.#hydratedPeak,this.#cachedBytes);const t=this.#current;const extra=t!==undefined&&this.#pinned.get(t.key)!==t.entry&&this.#cache.get(t.key)!==t.entry?t.entry.bodyBytes:0;this.#retainedPeak=Math.max(this.#retainedPeak,sum(this.#cachedBytes+this.#pinnedBytes-this.#overlapBytes,extra));}
  close(){this.#cache.clear();this.#pinned.clear();this.#current=undefined;this.#cachedBytes=0;this.#pinnedBytes=0;this.#overlapBytes=0;this.#phase="closed";}
  counts() {
    const transient = this.#current !== undefined && this.#pinned.get(this.#current.key) !== this.#current.entry;
    return Object.freeze({
      phase: this.#phase, cachedEntities: this.#cache.size, hydratedBodyBytes: this.#cachedBytes, hydratedBodyBytesPeak:this.#hydratedPeak,
      pinnedCachedOverlapBodyBytes:this.#overlapBytes,retainedUniqueBodyBytes:this.#cachedBytes+this.#pinnedBytes-this.#overlapBytes+(transient&&this.#cache.get(this.#current!.key)!==this.#current!.entry?this.#current!.entry.bodyBytes:0),retainedUniqueBodyBytesPeak:this.#retainedPeak,
      pinnedEntities: this.#pinned.size, pinnedBodyBytes: this.#pinnedBytes,
      pinnedBodyBytesPeak: this.#pinnedPeak, eventPinnedBodyBytesPeak: this.#eventPinnedPeak,
      transientEntities: transient ? 1 : 0, transientBodyBytes: transient ? this.#current!.entry.bodyBytes : 0,
      transientBodyBytesPeak: this.#transientPeak, hydrationCalls: this.#hydrations,
      stagedEntities: this.#stages, completedEvents: this.#commits, evictions: this.#evictions,
      cacheBodyBudgetBytes: this.#budget,
    });
  }
}

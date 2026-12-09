/** Private historical facts plumbing; neither canonical record fields nor State authentication. */
export type Fact = readonly [string, number | null];
export interface FactsAccess { get(id: string): ReadonlyMap<string, number | null> | undefined; set(id: string, facts: ReadonlyMap<string, number | null>): void; }
const owners = new WeakMap<object, FactsAccess>();
export const entityFacts = (state: object) => owners.get(state);
export const bindEntityFacts = (state: object, facts: FactsAccess) => { owners.set(state, facts); };
export function boundedFacts(facts: Iterable<Fact>): readonly Fact[] {
  const rows: Fact[] = [], seen = new Set<string>();
  for (const [id, period] of facts) {
    if (rows.length === 16 || typeof id !== "string" || seen.has(id) ||
        (period !== null && (!Number.isSafeInteger(period) || period < 0))) throw new Error("ADMISSION_FACT_DOMAIN");
    seen.add(id); rows.push(Object.freeze([id, period] as const));
  }
  return Object.freeze(rows);
}
export function inheritEntityFacts(base: object, fork: object): void {
  const source = owners.get(base); if (source === undefined) return;
  const own = new Map<string, readonly Fact[]>(); // Trial-only bounded per-admission facts, never published.
  bindEntityFacts(fork, {
    get: id => own.has(id) ? new Map(own.get(id)) : source.get(id),
    set: (id, facts) => { own.set(id, boundedFacts(facts)); },
  });
}

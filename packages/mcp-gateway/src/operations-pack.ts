import { canonicalPath, type ContentHash, type ReplayState } from "@ramex-labs/irontrellis";
import { withFields } from "./data.ts";
import { GatewayError, check, id, privateDirectory } from "./data.ts";
import { openBarrierIndex } from "./dispatch-files.ts";
import { packStorage, provePackedPairs, type PackReport } from "./pack.ts";
import { readGatewayConfig, requireAttemptConfig, requireConfiguredHistory, storageBindingOf } from "./config.ts";
import { requireStorageGeneration, requireVersionSet } from "./storage-generation.ts";
import { CloseBudgetExpired, withCloseBudget } from "./close-budget.ts";
import { openCaseHistory } from "./operations-case.ts";
import { type HostLease, acquireHostLease } from "./operations-lease.ts";

/**
 * B2 packing, step 3 (B2-PACKING-06 §4; Astra-Sec 20261110T180224Z boundary, ruling 20261110T205237Z (b)): pack the
 * finished operations of this gateway's attempt directory into segments. Non-destructive: no original file is unlinked
 * and no committed pair is removed (deletion is B3's). Under the host lease first (serial with gateway runs and
 * recover-storage), then the case history's exclusive writer lock, with no await inside it. The storage check comes first
 * (STORAGE_UNAVAILABLE before any operation is looked at), and the history id is the one from that same verified replay.
 */
export async function packCase(configFile: string): Promise<PackReport & Readonly<{ historyChanged: false }>> {
  const config = readGatewayConfig(configFile);
  requireAttemptConfig(config, true);
  const lease = acquireHostLease(privateDirectory(config.storage!));
  try { return await packCaseWithLease(configFile, lease); } finally { lease.release(); }
}
/**
 * `pack` under a host lease the caller already holds: the gateway's pack at close (B2-PACKING-06 §5, "it also runs at gateway
 * close, under the gateway's lease"; B3 §15.5). The caller releases the lease; the same checks and units as `pack`.
 */
export async function packCaseWithLease(configFile: string, lease: HostLease): Promise<PackReport & Readonly<{ historyChanged: false }>> {
  const { config, storage } = packTarget(configFile, lease);
  {
    const reader = openCaseHistory(config.historyFile);
    try {
      if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
      lease.assertOwned();
      // Standalone pack opens the history its one captured config names; the store's own canonical path is the binding.
      return reader.withExclusiveWriter(() => packChecked(config, storage, lease, reader.state(), undefined, reader.path));
    } finally { reader.close(); }
  }
}
/** The gateway.json and the record directory a pack under `lease` may touch (the same checks for both entry points). */
function packTarget(configFile: string, lease: HostLease): { config: ReturnType<typeof readGatewayConfig>; storage: string } {
  const config = readGatewayConfig(configFile);
  requireAttemptConfig(config, true);
  const storage = privateDirectory(config.storage!);
  // H2-STAGE1-02: the borrowed lease covers exactly one record directory. A gateway.json that now names another one (it was
  // edited while the gateway ran) is refused here: that directory's own lease is not held, so nothing there is touched.
  if (storage !== lease.directory) throw withFields(new GatewayError("HOST_NOT_OWNED", false, "gateway.json now names another storage directory than the one the lease held covers. Nothing was packed."), { storageDirectory: storage, leaseDirectory: lease.directory });
  lease.assertOwned();
  return { config, storage };
}
/**
 * PCQ-88E-04 (Astra-Review 222050Z, Astra-Sec 221826Z): the state lent to a pack belongs to the open store whose canonical
 * path is `historyPath` (captured by that store when it opened). The freshly read gateway.json must still name that same
 * history: canonicalised once by Core's rule, an alias of the same file passes; another file refuses, whatever its bytes,
 * history id, domain, binding or anchors. Checked before any proof, recovery, namespace work or publication. The message names
 * no path. Everything after this uses `historyPath`, never the raw configured path.
 */
function bindOwnedHistory(config: ReturnType<typeof readGatewayConfig>, historyPath: string): void {
  check(canonicalPath(config.historyFile) === historyPath, "PROFILE_MISMATCH", "gateway.json now names a different history from the one this gateway has open. Nothing was packed.");
}
/** The pack units on a state read under the history's exclusive writer (the caller holds it): identity, version set, storage
 * generation, the barrier index, then packStorage. `deadline` (performance.now() ms) only for the gateway's pack at close. */
function packChecked(config: ReturnType<typeof readGatewayConfig>, storage: string, lease: HostLease, state: ReplayState, budget: Readonly<{ deadline: number; budgetMs: number }> | undefined, historyPath: string): PackReport & Readonly<{ historyChanged: false }> {
  if (budget === undefined) return packUnitsChecked(config, storage, lease, state, undefined, historyPath);
  // PCQ-200-01 structural (Coordinator 111359Z / 121321Z): the close budget is active for every unit from here on; each
  // scale-dependent unit checks it at its own entry (close-budget.ts). A stop before packStorage's own units (the storage
  // generation proof, the barrier index) defers before recovery: nothing is selected, published or converted.
  return withCloseBudget(budget.deadline, () => {
    try { return packUnitsChecked(config, storage, lease, state, budget, historyPath); } catch (error) {
      if (!(error instanceof CloseBudgetExpired)) throw error;
      return Object.freeze({ recovered: [], committed: [], ineligible: [], missingEvidence: [], originalsDeleted: 0 as const, historyChanged: false as const,
        deferred: Object.freeze({ reason: "CLOSE_BUDGET" as const, stage: "BEFORE_RECOVERY" as const, budgetMs: budget.budgetMs, itemsKnown: false }) });
    }
  });
}
function packUnitsChecked(config: ReturnType<typeof readGatewayConfig>, storage: string, lease: HostLease, state: ReplayState, budget: Readonly<{ deadline: number; budgetMs: number }> | undefined, historyPath: string): PackReport & Readonly<{ historyChanged: false }> {
  lease.assertOwned();
  bindOwnedHistory(config, historyPath);
  const historyId = state.eventHistoryHashes[0] as ContentHash;
  requireConfiguredHistory(config, historyId, state.genesis.domain);
  requireVersionSet(state);
  const binding = storageBindingOf(config);
  requireStorageGeneration(historyPath, storage, binding, state, historyId);
  // One root listing for this run; legacy barrier chains move into their folders (2.4 is required above). Under the close
  // budget the helper checks the deadline at its own entry and between its passes (PCQ-200-01 structural).
  const release = openBarrierIndex(storage, { convert: true });
  try {
    const report = packStorage({ storage, state, historyId, slot: binding.slot, storageId: binding.id as ContentHash, assertLease: () => lease.assertOwned(), registry: lease, ...(budget === undefined ? {} : { deadline: budget.deadline, budgetMs: budget.budgetMs }) });
    return Object.freeze({ ...report, historyChanged: false as const });
  } finally { release(); }
}
/**
 * B3-E-03 ruling 3: at the gateway's open, prove its committed pairs once for its lease (writing nothing), on its own store's
 * writer-locked state, so its pack at close reuses them by exact file identity instead of decoding every segment again.
 */
export async function provePackedAtOpen(configFile: string, lease: HostLease, withPackState: (work: (state: ReplayState, historyPath: string) => Readonly<{ proven: number }>) => Promise<Readonly<{ proven: number }>>): Promise<Readonly<{ proven: number }>> {
  const { config, storage } = packTarget(configFile, lease);
  return withPackState((state, historyPath) => {
    lease.assertOwned();
    bindOwnedHistory(config, historyPath);
    const historyId = state.eventHistoryHashes[0] as ContentHash;
    requireConfiguredHistory(config, historyId, state.genesis.domain);
    requireVersionSet(state);
    const binding = storageBindingOf(config);
    requireStorageGeneration(historyPath, storage, binding, state, historyId);
    return provePackedPairs({ storage, state, historyId, slot: binding.slot, storageId: binding.id as ContentHash, assertLease: () => lease.assertOwned(), registry: lease });
  });
}
/** Pack at close's admission budget (B3-E-03 ruling 2): well below the pinned MCP client's 2 s SIGTERM, leaving room for the
 * gateway's own close, one publication unit that is already under way, and the lease release. */
export const PACK_AT_CLOSE_BUDGET_MS = 1200;
/**
 * The gateway's pack at close (B3-S1-PACKCLOSE-01, Astra-Review 131430Z rulings 1 and 2): the same pack units as `pack`, on
 * the gateway's OWN open store (`withPackState`: witness renewal first, then its exclusive writer with the state read under
 * it; no second replay of the history), under the gateway's lease, with a work-admission budget checked only at safe
 * boundaries. What the budget leaves is reported as deferred and waits for the next close or for `pack`, which has none.
 */
export async function packAtCloseWithLease(configFile: string, lease: HostLease, withPackState: (work: (state: ReplayState, historyPath: string) => PackReport & Readonly<{ historyChanged: false }>) => Promise<PackReport & Readonly<{ historyChanged: false }>>, budgetMs = PACK_AT_CLOSE_BUDGET_MS): Promise<PackReport & Readonly<{ historyChanged: false }>> {
  check(Number.isSafeInteger(budgetMs) && budgetMs >= 0, "INVALID_INPUT");
  const { config, storage } = packTarget(configFile, lease);
  // RULING B3-E-06 (Coordinator 131349Z): the budget clock starts at the entry of the host callback. Core's witness renewal,
  // lock wait, sync and validation before it are not budget units (Core is unchanged); the close start to lease release on
  // the 557 MiB fixture, with the full budget used, is measured under the client's 2 s SIGTERM.
  return withPackState((state, historyPath) => packChecked(config, storage, lease, state, { deadline: performance.now() + budgetMs, budgetMs }, historyPath));
}

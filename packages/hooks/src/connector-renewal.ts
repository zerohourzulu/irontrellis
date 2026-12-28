/** Explicit owner maintenance. Never called by a host, doctor, or ordinary init. */
import { realpathSync } from "node:fs";
import { isAbsolute } from "node:path";
import { randomUUID } from "node:crypto";
import { keyPairFromPrivateKey, loadOwnerKeyFile, openHistoryStore, openLocalOwner, ownerKeyInForce } from "@ramex-labs/irontrellis";
import { heapRefusal } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { leaveKeyChange } from "@ramex-labs/irontrellis/internal-operator";
import { CONNECTOR_KEY_VERSION, connectorKeyFile, ownerKeyPath, readPrivateJsonStrict } from "./paths.ts";
import { HookError } from "./hook-error.ts";
import { admitConnector, unsignedHead } from "./setup.ts";

type Target = Readonly<{ history: string; historyId: string; agent: string }>;
const invalid = () => new HookError("Verify the connector agent, history ID and current connector session before renewal.");
const heldKey = () => new HookError("Preserve the existing connector key file. The owner must review it before renewal.");

function inspect({ history, historyId, agent }: Target, at: number) {
  if (!/^hooks:[a-z0-9.-]{1,64}(:connector)?$/.test(agent) || !/^0x[0-9a-f]{64}$/.test(historyId) ||
      !isAbsolute(history) || realpathSync.native(history) !== history) throw invalid();
  const refusal = heapRefusal(history, "irontrellis-hook init");
  if (refusal) throw new HookError(refusal.message, refusal.code);
  let signer;
  try { signer = loadOwnerKeyFile(ownerKeyPath(history)); }
  catch { throw new HookError("The owner key is missing or unavailable. Restore owner access before renewing the connector."); }
  const store = openHistoryStore(history, { inspect: true, witness: false, historyId: historyId as `0x${string}` });
  try {
    const state = store.state(), record = state.agents.get(agent);
    if (state.format !== "irontrellis-event/2" || state.eventHistoryHashes[0] !== historyId ||
        !record || record.terminated || store.readOnlyReason() !== undefined) throw invalid();
    if (!ownerKeyInForce(state, state.head.position + 1, signer))
      throw new HookError("The owner key is not current for this history. Check owner custody before renewing the connector.");
    const epoch = record.currentControlEpoch;
    const sessions = state.runtimeSessionIdsByAgent.get(agent);
    if (!sessions?.length) throw invalid();
    let current: string | undefined, connectorSeen = false;
    for (const id of sessions) {
      const row = state.runtimeSessions.get(id);
      if (!row || row.agentId !== agent) throw invalid();
      const connector = row.credentialScheme === "ed25519" && id.startsWith(agent + ":") && row.credentialKeyId === id &&
        /^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/.test(id.slice(agent.length + 1));
      connectorSeen ||= connector;
      if (row.controlEpoch !== epoch || row.expiresAt === undefined || row.expiresAt <= at) continue;
      if (current || !connector) throw invalid();
      current = id;
    }
    if (!connectorSeen) throw invalid();
    const read = readPrivateJsonStrict(connectorKeyFile(history));
    if (read.kind === "refused") throw heldKey();
    if (read.kind === "loaded") {
      const k = read.value as Record<string, unknown> | null;
      if (!current || !k || k.version !== CONNECTOR_KEY_VERSION || k.agentId !== agent || k.sessionId !== current ||
          k.keyId !== current || k.scheme !== "ed25519" || typeof k.privateKey !== "string") throw heldKey();
      let credential: string;
      try { credential = keyPairFromPrivateKey("ed25519", current, k.privateKey).credential; }
      catch { throw heldKey(); }
      if (credential !== state.runtimeSessions.get(current)?.credentialAddressKey) throw heldKey();
    }
    return { epoch, current, usable: read.kind === "loaded", unsigned: unsignedHead(history, state.events), events: state.events.length, domain: state.genesis.domain,
      owner: record.principalId, controller: record.controllerId, head: state.head };
  } finally { store.close(); }
}

export async function renewConnector(target: Target, now: () => number, announce: (text: string) => void | Promise<void>) {
  const { history, historyId, agent } = target;
  const at = now(), before = inspect(target, at);
  if (before.usable) return { renewed: false, epoch: before.epoch, session: before.current, ...(before.unsigned ? { signaturePending: true } : {}) };
  const epoch = before.epoch + Number(before.current !== undefined);
  if (!Number.isSafeInteger(epoch)) throw invalid();
  const action = before.current ? `fence session ${JSON.stringify(before.current)} by advancing epoch ${before.epoch} to ${epoch}, then admit` :
    `use current epoch ${epoch} to admit`;
  await announce(`Owner renewal for ${agent} on ${historyId} will ${action} a new connector session. Keep hosts closed until verified.`);
  const owner = openLocalOwner({ historyFile: history, historyId: historyId as `0x${string}`, domain: before.domain,
    owner: before.owner, controller: before.controller, now });
  leaveKeyChange(owner); // see hook.ts: an interrupted owner key change is settled by irontrellis witness sync
  try {
    const report = owner.handover(agent, { at });
    if (report.terminated || report.tenures.length || report.liveGrants.length || report.delegationsIssued.length ||
        report.openDuties.length || JSON.stringify(report.head) !== JSON.stringify(before.head) ||
        report.sessions.find(s => s.current)?.sessionId !== before.current ||
        readPrivateJsonStrict(connectorKeyFile(history)).kind !== "missing") throw invalid();
    if (before.current) {
      await owner.advanceEpoch({ agent, from: before.epoch, to: epoch });
      // Finish the first committed write before asking for another signature.
      await owner.flush();
    }
    const session = agent + ":" + randomUUID();
    await admitConnector(owner, agent, epoch, session, connectorKeyFile(history), now(), true);
    return { renewed: true, epoch, session };
  } catch (error) {
    // The session and its key can be complete, with only the owner's signature of the head missing.
    if (!["SIGNER_FAILED", "KEY_UNAVAILABLE"].includes(String((error as { code?: unknown } | null)?.code))) throw error;
    let after;
    try { after = inspect(target, now()); } catch { throw error; }
    if (!after.unsigned || after.events === before.events) throw error;
    if (after.usable) return { renewed: true, epoch, session: after.current, signaturePending: true };
    throw Object.assign(error as object, { signaturePending: true });
  } finally { owner.close(); }
}

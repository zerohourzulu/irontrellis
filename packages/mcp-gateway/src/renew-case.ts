/**
 * `irontrellis-mcp-gateway renew`: two new sessions, for the agent and for the gateway itself, signed with the owner key, and the
 * names of their key files in gateway.json. It gives no right and extends none. The history admits one live session for an
 * agent at a time, so sessions that have not ended yet are ended first, and only when the owner says so (`fence`): a gateway that
 * is running refuses every call from then on. New key files, the history, then gateway.json in one step; what stops in between is
 * finished by another renewal. The old key files are not deleted by the command.
 */
import { randomUUID } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
import { unlinkSync } from "node:fs";
import { generateKeyPair, loadOwnerKeyFile, openHistoryStore, openLocalOwner, ownerKeyPathFor, sessionExpiredAt, visibleAdmissionLapses, type LocalOwner, type ReplayState } from "@ramex-labs/irontrellis";
import { printableName } from "@ramex-labs/irontrellis/internal-operator";
import { replaceFileSync } from "@ramex-labs/irontrellis/platform";
import { loadWitnessedGatewayConfig, parseGatewayConfig, requireConfiguredHistory, sessionKeyPair } from "./config.ts";
import { visibleJson } from "./foreign-text.ts";
import { MAX_SESSION_DAYS, CONFIG_BYTES, SESSION_DAYS, createPrivateFile, present, requireOneSignature } from "./create-case.ts";
import { GatewayError, check, codeOf, explained, readPrivate, same, syncDirectory, withOperatorStep, type Json } from "./data.ts";
import { hasHistoryDispatchEvidence } from "./dispatch-evidence.ts";
import { shellWord } from "./shell-word.ts";
import { AGENT_ENDED } from "./session-notice.ts";

const DAY = 86_400_000;
export type RenewRequest = Readonly<{ configFile: string; lastsMs?: number; fence?: boolean;
  /** The number of waiting jobs the owner was told of and accepts to close by hand. */
  waitingJobs?: number }>;
/** `relay`: the history's relay policy, which renew does not change, names another session than the gateway's new one. */
export type RenewedCase = Readonly<{ relay?: Readonly<{ names: string; operator: string | null }>; configFile: string; fenced: boolean; expiresAt: number; grants: Readonly<{ count: number; firstEnds: number | undefined; ended?: readonly EndedGrant[] }>; historyFile: string;
  /** The jobs that waited under the ended sessions, by operation id; absent when there were none. */
  waitingJobs?: readonly string[];
  /** Mode "per-call": the recorded calls made under the ended sessions whose outcome is not in the history; absent when there were none. */
  callsWithoutOutcome?: readonly string[];
  sessions: readonly Readonly<{ whose: "agent" | "gateway"; from: string; to: string; keyFile: string; oldKeyFile: string }>[] }>;
/** A grant of the agent's own that ended with its session, or later. `again`: what gives it anew for as long as it lasted; absent when it holds more than the plain command can say. */
export type EndedGrant = Readonly<{ id: string; again?: Readonly<{ id: string; to: string; actions: readonly string[]; resources: readonly string[]; minutes: number }> }>;
/** Said before the first signature: whose sessions these are, and whether they are ended first. */
export type RenewPlan = Readonly<{ agents: readonly Readonly<{ whose: "agent" | "gateway"; agent: string; session: string }>[]; fence: boolean; waitingJobs: readonly string[]; callsWithoutOutcome: readonly string[] }>;
/** How far a renewal got, for its refusal: nothing signed; the old sessions ended, or new ones admitted, with gateway.json as it was. */
export type RenewStage = "NOTHING" | "FENCED" | "ADMITTED" | "REPLACED";
const WRONG_KEY_STEP = "If the names in gateway.json are not the ones you know, find out who changed them. If a key file is lost, renew is not the way. Where the owner key is, do this for each of the two agents (the agent, the gateway's own) whose key file is lost: irontrellis epoch advance <agent> --from <n> --to <n+1> ends its sessions; irontrellis session admit with that new epoch, a session id and a key id that this history has not had, and --new-key <file> makes a new one; then name the session and its key file in gateway.json. irontrellis handover <agent> shows the epoch of a session marked current. If none is, irontrellis export shows it: toEpoch in this agent's last CONTROL_EPOCH_ADVANCED, or 1 if there is none. The steps are in docs/OPERATIONS.md, Renew the sessions. Or make a new case.";
export const CLOSE_JOB = "look at the provider, then run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>. It closes a job that was not sent; one that may have been sent stays open, with its outcome unknown.";
const NO_OWNER_KEY = "only the owner can renew, and the owner key is not beside the history. Run this where the owner key is";

/**
 * The jobs that go on only while the present sessions do: admitted for one of these agents, nothing in the history that says what became
 * of them, and nothing that closed their admission already. The history alone is read: whether a call was sent is not known from it.
 * In mode "per-call" these are recorded calls without an outcome. No command closes them. From one whose reply was lost the renewal takes
 * nothing; one that is still running gets its answer, but its outcome is no longer recorded, because its session has ended. The history
 * does not tell the two apart: they are named, and nothing is asked. The guide says before the command to wait for running calls.
 */
function waitingJobs(state: ReplayState, agents: ReadonlySet<string>, at: number): readonly string[] {
  return [...state.intentAdmissions.values()].filter((a) => {
    if (!agents.has(a.actorId) || state.admissionLapses.has(a.intentId) || hasHistoryDispatchEvidence(state, a.intentId)) return false;
    const lapses = visibleAdmissionLapses(state, a.intentId, at);
    return lapses === undefined || lapses.length === 0; // what can't be established counts as waiting
  }).map((a) => a.intentId);
}

/** The refusal for `n` waiting jobs. `told` is the number the plan was made with, when the last look before the first signature found another. */
function waitingRefusal(n: number, told?: number): GatewayError {
  const one = n === 1, changed = told === undefined ? "" : `the number of waiting jobs has changed meanwhile, from ${told} to ${n}`;
  if (n === 0) return withOperatorStep(new GatewayError("INVALID_INPUT", false, changed), "Run the command again with --fence, without --confirm-waiting-jobs.");
  return withOperatorStep(new GatewayError("INVALID_INPUT", false, `${changed === "" ? "" : `${changed}. `}${n} job${one ? "" : "s"} admitted under the present sessions ${one ? "has" : "have"} no result in the history yet. --fence ends these sessions, and the gateway then does not go on with ${one ? "it: you have" : "them: you have"} to close ${one ? "it" : "them one by one"}`),
    `Let the gateway finish ${one ? "the job" : "the jobs"} first if you can. To renew all the same, run the command again with --fence --confirm-waiting-jobs ${n}. It lists ${one ? "the job" : "the jobs"}. Then, for each: ${CLOSE_JOB}`);
}

type PlannedSession = Readonly<{ to: string; agent: string; epoch: number; keyFile: string }>;
/** What renew does, as the owner's own commands: the other owners can co-sign those. renew-case.test.mjs runs them as they are printed. */
function cosignedWay(history: string, both: readonly [PlannedSession, PlannedSession], live: ReadonlySet<string>, lastsMs: number): string {
  const run = `irontrellis --history ${shellWord(history)}`, dir = "--cosign-dir <private-directory>", lasts = lastsMs % DAY === 0 ? `+${lastsMs / DAY}d` : `+${Math.floor(lastsMs / 60_000)}m`;
  const steps = both.flatMap((s) => [...(live.has(s.agent) ? [`${run} epoch advance ${shellWord(s.agent)} --from ${s.epoch} --to ${s.epoch + 1} ${dir}`] : []),
    `${run} session admit ${shellWord(s.to)} --agent ${shellWord(s.agent)} --epoch ${live.has(s.agent) ? s.epoch + 1 : s.epoch} --key ${shellWord(`key:${s.to}`)} --expires ${lasts} --new-key ${shellWord(s.keyFile)} ${dir}`]);
  const [mine, gate] = both;
  const all = [...steps, `write into gateway.json ${JSON.stringify({ session: mine.to, keyFile: mine.keyFile, connector: { session: gate.to, keyFile: gate.keyFile } })}, and restart the MCP client`];
  return `Take the steps at the end instead. ${live.size > 0 ? "Advancing an epoch ends that agent's current sessions, and from then on the gateway refuses every call. " : ""}Permissions stay as they are; review expired or withdrawn permissions with the owners. Grant only what they approve now, using --cosign-dir. ` +
    `The other owners sign each command (irontrellis cosign): ${all.map((s, i) => `(${i + 1}) ${s}`).join(" ")}`;
}

export async function renewCase(request: RenewRequest, now: () => number = Date.now, at: (stage: RenewStage) => void = () => {}, before: (what: RenewPlan) => void = () => {}): Promise<RenewedCase> {
  const path = resolve(request.configFile), folder = dirname(path), lastsMs = request.lastsMs ?? SESSION_DAYS * DAY;
  check(Number.isSafeInteger(lastsMs) && lastsMs >= 60_000 && lastsMs <= MAX_SESSION_DAYS * DAY, "INVALID_INPUT", `--expires must be between +1m and +${MAX_SESSION_DAYS}d`);
  const raw = explained("gateway.json", () => readPrivate<Record<string, unknown>>(path)), config = explained("gateway.json", () => parseGatewayConfig(raw)); // one reading: what is planned is what is written
  check(config.connector !== undefined, "INVALID_INPUT", 'gateway.json has no "connector", the gateway\'s own session: renew handles a case that has both. Admit a session by hand with irontrellis session admit');
  check(config.historyId !== undefined, "INVALID_INPUT", 'gateway.json has no "historyId", so it is not certain which history these sessions belong to');
  const perCall = config.mode === "per-call";
  if (perCall && request.waitingJobs !== undefined) throw withOperatorStep(new GatewayError("INVALID_INPUT", false, 'gateway.json has mode "per-call", so there is nothing to confirm with --confirm-waiting-jobs: it is for exactly-once jobs'), "Run the command again without --confirm-waiting-jobs.");
  const openHistory = () => explained("the history (historyFile):", () => openHistoryStore(config.historyFile, { inspect: true, witness: false }));
  const store = openHistory();
  const planned = (() => { try {
    const state = store.state();
    requireConfiguredHistory(config, state.eventHistoryHashes[0], state.genesis.domain);
    const agentGone = (session: string): boolean => state.agents.get(state.runtimeSessions.get(session)?.agentId ?? "")?.terminated === true;
    const gone = agentGone(config.connector!.session) ? "gateway" : agentGone(config.session) ? "agent" : undefined;
    if (gone !== undefined) throw withOperatorStep(new GatewayError("RUNTIME_NOT_CURRENT", false, `the ${gone === "agent" ? "agent" : "gateway's own agent"} of this case was ended in the history${gone === "agent" ? ", for example by a handover" : ""}; no session can be admitted for it`), AGENT_ENDED[gone]);
    const plan = (whose: "agent" | "gateway", session: string, oldKeyFile: string) => {
      const row = state.runtimeSessions.get(session), agent = row === undefined ? undefined : state.agents.get(row.agentId);
      check(row !== undefined && agent !== undefined, "RUNTIME_NOT_CURRENT", `the history has no session for ${whose === "agent" ? '"session"' : '"connector.session"'} of gateway.json`);
      // gateway.json alone does not say whose sessions these are: whoever can write it could name another agent's. The two keys that
      // are in use now show it, so nothing is signed for a session whose key is not there.
      let held: string | undefined;
      try { held = sessionKeyPair(oldKeyFile, row!).credential.toLowerCase(); } catch { /* missing, or not readable as a key: said below */ }
      if (held === undefined) throw withOperatorStep(new GatewayError("KEY_UNAVAILABLE", false, `the key file of the ${whose === "agent" ? "agent's" : "gateway's own"} session is missing or cannot be read as one. renew signs only for the two sessions whose keys are in use here`), WRONG_KEY_STEP);
      if (held !== row!.credentialAddressKey.toLowerCase()) throw withOperatorStep(new GatewayError("KEY_MISMATCH", false, `the key file of the ${whose === "agent" ? "agent's" : "gateway's own"} session does not hold the key the history admitted for that session. renew signs only for the two sessions whose keys are in use here`), WRONG_KEY_STEP);
      const stem = /^(.+):\d{1,9}$/.exec(session)?.[1] ?? session, file = /^[A-Za-z0-9_-]{1,64}$/.test(stem) ? stem : `${whose}-session`;
      let n = 1;
      while (state.runtimeSessions.has(`${stem}:${n}`) || present(join(folder, `${file}-${n}.key`))) n += 1;
      return { whose, from: session, to: `${stem}:${n}`, agent: agent!.id, epoch: agent!.currentControlEpoch, oldKeyFile, keyFile: join(folder, `${file}-${n}.key`), scheme: row!.credentialScheme };
    };
    const both = [plan("agent", config.session, config.keyFile), plan("gateway", config.connector!.session, config.connector!.keyFile)] as const;
    check(both[0].agent !== both[1].agent, "INVALID_INPUT", "both sessions of gateway.json belong to one agent, which can have only one at a time");
    check(both[0].to !== both[1].to && both[0].keyFile !== both[1].keyFile, "INVALID_INPUT", 'the two sessions of gateway.json have the same name ("session" and "connector.session")');
    const live = [...state.authorities.values()].filter((a) => a.grant.kind === "PERMISSION" && a.grant.granteeId === both[0].agent && a.revocationEventId === undefined && (a.grant.constraints.expiresAt === undefined || a.grant.constraints.expiresAt > now()));
    const ends = live.flatMap((a) => a.grant.constraints.expiresAt === undefined ? [] : [a.grant.constraints.expiresAt]);
    const agents = new Set(both.map((s) => s.agent)), named = [state.runtimeSessions.get(config.session)!, state.runtimeSessions.get(config.connector!.session)!] as const;
    // The hour before the agent's session ended counts too: create prints the session's length and the grants' separately.
    const since = Math.min(named[0].expiresAt ?? now(), now()) - 3_600_000, names = new Set(state.authorities.keys()), plain = (word: string): boolean => /^[A-Za-z0-9:._/@-]{1,200}$/.test(word) && !word.startsWith("-");
    const ended = [...state.authorities.values()].flatMap((a): EndedGrant[] => {
      const g = a.grant, c = g.constraints;
      if (g.kind !== "PERMISSION" || g.granteeId !== both[0].agent || a.revocationEventId !== undefined || c.expiresAt === undefined || c.expiresAt > now() || c.expiresAt < since) return [];
      if (live.some((l) => same(l.grant.constraints.actions, c.actions) && same(l.grant.constraints.resources, c.resources))) return []; // given again already
      const more = g.parentAuthorityId !== undefined || c.quantitative || c.notBefore !== undefined || c.maxAmount !== undefined || c.maxCumulativeAmount !== undefined || c.maxTransactions !== undefined || c.maxDelegationDepth !== 0 || c.requiredIntersectionIds.length !== 0;
      if (more || ![g.authorityId, g.granteeId, ...c.actions, ...c.resources].every(plain)) return [{ id: g.authorityId }];
      let n = 2; while (names.has(`${g.authorityId}-${n}`)) n += 1;
      names.add(`${g.authorityId}-${n}`);
      return [{ id: g.authorityId, again: { id: `${g.authorityId}-${n}`, to: g.granteeId, actions: c.actions, resources: c.resources, minutes: Math.max(1, Math.round((c.expiresAt - state.events[a.grantEventPosition]!.timestamp) / 60_000)) } }];
    });
    const current = [...state.runtimeSessions.values()].filter((s) => agents.has(s.agentId) && s.controlEpoch === state.agents.get(s.agentId)!.currentControlEpoch && !sessionExpiredAt(state, s, now()));
    // Every signature below is made with the owner key here alone: said before the first one, not after the old sessions were ended.
    requireOneSignature(state, config.historyFile, ["RUNTIME_SESSION_ADMITTED", ...(current.length > 0 ? ["CONTROL_EPOCH_ADVANCED"] as const : [])], cosignedWay(config.historyFile, both, new Set(current.map((s) => s.agentId)), lastsMs));
    const policy = state.relayPolicy, relay = policy === undefined || (config.relay === undefined && policy.connectorSessionId !== both[1].from) ? undefined : { names: policy.connectorSessionId, operator: policy.operatorSessionId };
    return { both, relay, waiting: waitingJobs(state, new Set(current.map((s) => s.agentId)), now()), live: current.map((s) => ({ agent: s.agentId, ends: s.expiresAt })), grants: { count: live.length, firstEnds: ends.length === 0 ? undefined : Math.min(...ends), ...(ended.length === 0 ? {} : { ended }) }, named: named.map((s, i) => {
      const what = `the ${i === 0 ? "agent's" : "gateway's own"} session ${printableName(s.id)}`, inForce = current.includes(s);
      return { inForce, text: inForce ? `${what} is in force${s.expiresAt === undefined ? "" : ` until ${new Date(s.expiresAt).toISOString()}`}` : `${what} ${s.controlEpoch !== state.agents.get(s.agentId)!.currentControlEpoch || s.expiresAt === undefined ? "was ended by the owner" : `ended at ${new Date(s.expiresAt).toISOString()}`}` };
    }), others: current.filter((s) => !named.includes(s)).map((s) => `${printableName(s.agentId)} has another session in force, ${printableName(s.id)}`) };
  } finally { store.close(); } })();
  try { loadOwnerKeyFile(ownerKeyPathFor(config.historyFile)); } catch { throw new GatewayError("KEY_UNAVAILABLE", false, NO_OWNER_KEY); }
  // Read from the history, not from the two rows: another session of the same agent counts too.
  if (planned.live.length > 0 && request.fence !== true) {
    const last = planned.live.every((l) => l.ends !== undefined) ? Math.max(...planned.live.map((l) => l.ends!)) : undefined;
    throw withOperatorStep(new GatewayError("INVALID_INPUT", false, `${planned.named.every((s) => s.inForce) ? "the present sessions are" : "a session is"} still in force${last === undefined ? "" : `, until ${new Date(last).toISOString()}`}, and an agent has one session at a time: ${[...planned.named.map((s) => s.text), ...planned.others].join(", ")}`),
      "Run the command again with --fence: it first ends every session of these two agents, also one that another gateway.json or a hook uses, and a running gateway refuses every call until you restart the MCP client. Or wait until they have ended.");
  }
  if (!perCall && planned.waiting.length > 0 && request.waitingJobs !== planned.waiting.length) throw waitingRefusal(planned.waiting.length);
  const expiresAt = now() + lastsMs, [mine, gate] = planned.both;
  const next = { ...raw, session: mine.to, keyFile: mine.keyFile, connector: { session: gate.to, keyFile: gate.keyFile } };
  explained("gateway.json as it would become:", () => parseGatewayConfig(next)); // before anything is signed
  const text = visibleJson(next) + "\n";
  check(Buffer.byteLength(text) <= CONFIG_BYTES, "INVALID_INPUT", "gateway.json would become larger than the gateway reads");
  const made: string[] = [];
  let owner: LocalOwner | undefined, used = false, waiting = planned.waiting;
  try {
    owner = openLocalOwner({ historyFile: config.historyFile, historyId: config.historyId as `0x${string}`, domain: config.domain, owner: config.owner, controller: config.controller, now });
    const keys = planned.both.map((s) => {
      const pair = generateKeyPair("ed25519", `key:${s.to}`);
      // The number was free when the names were chosen; the create decides, and leaves alone what has come there since.
      try { createPrivateFile(s.keyFile, pair.privateKey + "\n"); } catch (error) { check(codeOf(error) !== "EEXIST", "FILE_CHANGED", "a file with the name of a new key file has appeared meanwhile; it was left alone"); throw error; }
      made.push(s.keyFile);
      return pair;
    });
    const epochs = new Map(planned.both.map((s) => [s.agent, s.epoch]));
    try {
      const live = new Set(planned.live.map((l) => l.agent));
      // Read again: a gateway that is running may have admitted a job, or finished one, since the plan. Each owner write takes the
      // history's writer lock for itself, so none covers this look and the signature; the two follow each other without a wait here.
      if (live.size > 0) {
        const again = openHistory();
        try { waiting = waitingJobs(again.state(), live, now()); } finally { again.close(); }
        if (!perCall && waiting.length !== planned.waiting.length) throw waitingRefusal(waiting.length, planned.waiting.length);
      }
      // The last moment at which nothing has been signed.
      before({ agents: planned.both.map((s) => ({ whose: s.whose, agent: s.agent, session: s.from })), fence: live.size > 0, waitingJobs: perCall ? [] : waiting, callsWithoutOutcome: perCall ? waiting : [] });
      for (const [agent, epoch] of [...epochs]) if (live.has(agent)) { await owner.advanceEpoch({ agent, from: epoch, to: epoch + 1 }); at("FENCED"); epochs.set(agent, epoch + 1); }
      for (const [i, s] of planned.both.entries()) { await owner.admitRuntime({ agent: s.agent, session: s.to, epoch: epochs.get(s.agent)!, key: `key:${s.to}`, credential: keys[i]!.credential, expiresAt }); if (live.size === 0) at("ADMITTED"); }
    } catch (error) {
      if (codeOf(error) === "KEY_UNAVAILABLE") throw new GatewayError("KEY_UNAVAILABLE", false, NO_OWNER_KEY);
      throw error;
    }
    owner.close(); owner = undefined;
    // In one step, and only over the file that was read: an edit made meanwhile is not lost.
    check(same(readPrivate<Json>(path), raw), "FILE_CHANGED", "gateway.json was changed while the sessions were renewed");
    const temp = `${path}.${randomUUID()}.tmp`;
    try { createPrivateFile(temp, text); replaceFileSync(temp, path); used = true; at("REPLACED"); syncDirectory(folder); } finally { try { unlinkSync(temp); } catch { /* renamed, or never made */ } }
    await loadWitnessedGatewayConfig(path); // the new keys are the admitted ones
    return { configFile: path, fenced: planned.live.length > 0, expiresAt, grants: planned.grants, historyFile: config.historyFile, ...(planned.relay === undefined ? {} : { relay: planned.relay }), ...(waiting.length === 0 ? {} : perCall ? { callsWithoutOutcome: waiting } : { waitingJobs: waiting }),
      sessions: planned.both.map((s) => ({ whose: s.whose, from: s.from, to: s.to, keyFile: basename(s.keyFile), oldKeyFile: s.oldKeyFile })) };
  } finally {
    try { owner?.close(); } catch { /* the failure above is what is reported */ }
    if (!used) for (const file of made) { try { unlinkSync(file); } catch { /* gone already */ } } // made here; no gateway.json names them
  }
}

/**
 * The offboarding report over a replayed state: the same derivation as
 * `LocalOwner.handover` in the core (packages/core/src/owner.ts), computed here
 * from the store's state so that histories written under another owner
 * profile (a migrated archive, a fixture) get the same report. The CLI test
 * compares this against the core's report on the demo history.
 */
import { publicQueryDisclosure, survivesState, type HandoverReport, type PermissionGrant, type ProhibitionGrant, type ReplayState } from "@ramex-labs/irontrellis";
import { CliError } from "./history.ts";

const OPEN_STATUSES: ReadonlySet<string> = new Set(["OPEN", "OUTCOME_UNKNOWN", "DISPUTED"]);
const live = (expiresAt: number | undefined, notBefore: number | undefined, at: number): boolean =>
  (expiresAt === undefined || at < expiresAt) && (notBefore === undefined || at >= notBefore);

export function handoverReport(state: ReplayState, agentId: string, at: number): HandoverReport {
  const agent = state.agents.get(agentId);
  if (agent === undefined) throw new CliError("INVALID_INPUT", `the history has no agent "${agentId}"`);
  const tenures = [...(state.currentTenureIdsByAgent.get(agentId) ?? [])].map((id) => state.tenures.get(id)).filter((t) => t !== undefined)
    .map((t) => Object.freeze({ roleId: t.roleId, tenureId: t.id, tenureNumber: t.tenureNumber, ...(t.successionRuleId === undefined ? {} : { successionRuleId: t.successionRuleId }) }));
  const sessions = (state.runtimeSessionIdsByAgent.get(agentId) ?? []).map((id) => state.runtimeSessions.get(id)).filter((s) => s !== undefined)
    .map((s) => Object.freeze({
      sessionId: s.id, controlEpoch: s.controlEpoch, credentialKeyId: s.credentialKeyId, ...(s.expiresAt === undefined ? {} : { expiresAt: s.expiresAt }),
      current: !agent.terminated && s.controlEpoch === agent.currentControlEpoch && (s.expiresAt === undefined || at < s.expiresAt),
    }));
  const openDuties = [
    ...[...state.obligations.values()].filter((o) => o.performanceAssigneeId === agentId && OPEN_STATUSES.has(o.status)).map((o) => Object.freeze({
      kind: "OBLIGATION" as const, id: o.record.obligationId, status: o.status, assignee: o.performanceAssigneeId, description: o.record.description,
      deadline: o.record.deadline, sourceIntentId: o.record.sourceIntentId, successionRuleId: o.record.successionRuleId,
    })),
    ...[...state.attemptDuties.values()].filter((d) => d.currentAssigneeId === agentId && OPEN_STATUSES.has(String(d.record.status))).map((d) => Object.freeze({
      kind: "ATTEMPT_DUTY" as const, id: d.record.dutyId, status: String(d.record.status), assignee: d.currentAssigneeId, description: String(d.record.description),
      deadline: Number(d.record.deadline), sourceIntentId: d.record.sourceIntentId,
    })),
  ];
  const liveGrants: HandoverReport["liveGrants"][number][] = [], delegationsIssued: HandoverReport["delegationsIssued"][number][] = [];
  for (const a of state.authorities.values()) {
    const g = a.grant;
    if (g.kind !== "PERMISSION" || a.revocationEventId !== undefined || !live(g.constraints.expiresAt, g.constraints.notBefore, at)) continue;
    const expiry = g.constraints.expiresAt === undefined ? {} : { expiresAt: g.constraints.expiresAt };
    if (g.granteeId === agentId) liveGrants.push(Object.freeze({
      authorityId: g.authorityId, grantorId: g.grantorId, rootAuthorityId: g.rootAuthorityId, delegated: g.parentAuthorityId !== undefined,
      actions: g.constraints.actions, resources: g.constraints.resources, ...expiry, followsSuccession: false as const,
    }));
    if (g.grantorId === agentId) delegationsIssued.push(Object.freeze({ authorityId: g.authorityId, granteeId: g.granteeId, actions: g.constraints.actions, resources: g.constraints.resources, ...expiry }));
  }
  return Object.freeze({
    agent: agentId, terminated: agent.terminated, asOf: at, head: state.head, tenures, sessions, openDuties, liveGrants, delegationsIssued,
    survives: survivesState(state, { targetAgentId: agentId, evaluationTime: at, disclosure: publicQueryDisclosure("SURVIVES", state.format) }),
  });
}

/** Said by `succeed` and `handover` when it matters for this agent. */
export const LIMITS_BY_NAME = "A budget or grant limit that names the old agent does not limit a successor that it does not name: set it again before the successor starts work.";
/** The sentence when a budget in force, or a limit on a live grant, names `agentId`; a budget that names `successor` too goes on for it. */
export function limitsByName(state: ReplayState, agentId: string, at: number, successor?: string): string | undefined {
  const budget = [...state.budgets.values()].some((b) => {
    const named = (b.subjects as Readonly<{ actorIds: readonly string[] | null }>).actorIds, ends = b.expiresAt as number | null;
    return b.status === "ACTIVE" && (ends === null || at < ends) && named !== null && named.includes(agentId) && (successor === undefined || !named.includes(successor));
  });
  const grant = (): boolean => [...state.authorities.values()].some(({ grant: g, revocationEventId }) => g.kind === "PERMISSION" && g.granteeId === agentId && revocationEventId === undefined && live(g.constraints.expiresAt, undefined, at)
    && (g.constraints.maxAmount !== undefined || g.constraints.maxCumulativeAmount !== undefined || g.constraints.maxTransactions !== undefined));
  return budget || grant() ? LIMITS_BY_NAME : undefined;
}

/** The agent's permissions that are recorded and start after `at`: whoever revokes only the live ones leaves these, and each becomes ALLOW by itself. */
export const permissionsStartingLater = (state: ReplayState, at: number, agentId: string) => [...state.authorities.values()].flatMap(({ grant: g, revocationEventId }) => {
  const { notBefore, expiresAt, actions, resources } = g.constraints;
  if (g.kind !== "PERMISSION" || g.granteeId !== agentId || revocationEventId !== undefined || notBefore === undefined || notBefore <= at) return [];
  return [Object.freeze({ authorityId: g.authorityId, grantorId: g.grantorId, actions, resources, startsAt: notBefore, ...(expiresAt === undefined ? {} : { expiresAt }) })];
});

/** The names that look like a pattern. Every name is compared literally, so `*` and `?` match nothing but themselves. */
export const patternLike = (names: readonly string[]): readonly string[] => names.filter((name) => /[*?]/.test(name));

/** The permission `id` and every permission it was delegated from, up to the root grant. */
const pathOf = (state: ReplayState, id: string | undefined): PermissionGrant[] => {
  const path: PermissionGrant[] = [];
  for (let grant = id === undefined ? undefined : state.authorities.get(id)?.grant; grant?.kind === "PERMISSION"; grant = grant.parentAuthorityId === undefined ? undefined : state.authorities.get(grant.parentAuthorityId)?.grant) path.push(grant);
  return path;
};
/**
 * The prohibitions that refuse calls at `at`, or will from a later start: not withdrawn, not ended, and, for one an agent issued
 * under its own permission, that permission and those above it still in force (authority.ts prohibitionIsActive). With `agentId`,
 * only those that can apply to this agent: its own or everybody's, and under a root only when it holds a permission there.
 */
export function prohibitionsInForce(state: ReplayState, at: number, agentId?: string): readonly ProhibitionGrant[] {
  const ended = (grant: PermissionGrant | ProhibitionGrant): boolean => state.authorities.get(grant.authorityId)?.revocationEventId !== undefined || (grant.constraints.expiresAt ?? Infinity) <= at;
  const gone = (id: string): boolean => state.agents.get(id)?.terminated === true;
  const held = agentId === undefined ? [] : [...state.authorities.values()].flatMap(({ grant }) => grant.kind === "PERMISSION" && grant.granteeId === agentId && !ended(grant) ? [grant] : []);
  return [...state.authorities.values()].flatMap(({ grant: p }): ProhibitionGrant[] => {
    if (p.kind !== "PROHIBITION" || ended(p) || (agentId !== undefined && (p.subjectActorId ?? agentId) !== agentId)) return [];
    if (p.scope === "GLOBAL") return [p];
    if (pathOf(state, p.parentAuthorityId).some((g) => ended(g) || gone(g.grantorId) || gone(g.granteeId))) return [];
    const under = (g: PermissionGrant): boolean => g.rootAuthorityId === p.rootAuthorityId && (p.parentAuthorityId === undefined || pathOf(state, g.authorityId).some((x) => x.authorityId === p.parentAuthorityId));
    return agentId === undefined || held.some(under) ? [p] : [];
  });
}

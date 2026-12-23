import type { CanonicalEvent, ReplayState } from "./types.ts";
import { createHash } from "node:crypto";
import { codePointLength, isIdentifier } from "./canonical.ts";

export const reservedHookId = (id: string): boolean => id.startsWith("grant-sha256:") || id.startsWith("tenure-sha256:");

// These two linked names describe a generated record on disk. A new append
// must also originate from the Core owner constructor for that record.
export const hookCreationId = (id: string): string => "hook-init:" + id;

export function compactHookId(kind: "grant" | "tenure", subject: string, suffix: number): string | undefined {
  if (!isIdentifier(subject) || reservedHookId(subject) || codePointLength(subject, 128) > 128 ||
      !Number.isSafeInteger(suffix) || suffix < 0 || Object.is(suffix, -0)) return undefined;
  const ordinary = kind + ":" + subject + ":" + suffix;
  if (isIdentifier(ordinary) && codePointLength(ordinary, 128) <= 128) return undefined;
  return kind + "-sha256:" + createHash("sha256").update(subject, "utf8").digest("hex") + ":" + suffix;
}

// Inspect only definitions in a schema-checked effect. Controller epoch
// advances, revocation and other references keep resolving by exact ID.
export function validHookNames(type: string, eventId: string, data: Readonly<Record<string, unknown>>, state?: ReplayState): boolean {
  const ordinary = (id: unknown): boolean => typeof id === "string" && !reservedHookId(id);
  switch (type) {
    case "PRINCIPAL_CREATED": return ordinary(data.principalId);
    case "AGENT_CREATED": {
      if (!ordinary(data.agentId)) return false;
      if (ordinary(data.controllerId)) return true;
      // A controller is first recorded on an agent. An older, already
      // recorded controller for this principal can be referenced again.
      if (state === undefined || typeof data.controllerId !== "string") return false;
      for (const agent of state.agents.values()) {
        if (agent.controllerId === data.controllerId && agent.principalId === data.principalId) return true;
      }
      return false;
    }
    case "ROLE_CREATED": return ordinary(data.roleId);
    case "ROLE_TRANSFERRED": return ordinary(data.toRoleTenureId);
    case "AGENT_APPOINTED": {
      const id = data.roleTenureId as string;
      return !reservedHookId(id) || (eventId === hookCreationId(id) && !Object.hasOwn(data, "successionRuleId") &&
        (data.tenureNumber as number) > 0 && id === compactHookId("tenure", data.roleId as string, data.tenureNumber as number));
    }
    case "AUTHORITY_GRANTED": {
      const grant = data.grant as Readonly<Record<string, unknown>>;
      const id = grant.authorityId as string;
      if (!reservedHookId(id)) return true;
      if (eventId !== hookCreationId(id) || grant.kind !== "PERMISSION" || grant.rootAuthorityId !== id ||
          Object.hasOwn(grant, "parentAuthorityId") || grant.independent !== true) return false;
      return id === compactHookId("grant", grant.granteeId as string, Number(id.slice(id.lastIndexOf(":") + 1)));
    }
    default: return true;
  }
}

function recordId(event: CanonicalEvent): string | undefined {
  if (event.type === "AUTHORITY_GRANTED") return (event.data.grant as { authorityId: string }).authorityId;
  if (event.type === "AGENT_APPOINTED") return event.data.roleTenureId as string;
  return undefined;
}

// Only a new compact creation pays the cost of checking historical controller
// names. Identity, grant and tenure maps keep closed and revoked entries too.
export function usedHookId(state: ReplayState, id: string): boolean {
  if (state.authorities.has(id) || state.tenures.has(id) || state.principals.has(id) ||
      state.agents.has(id) || state.roles.has(id) || state.eventPositionsById.has(id) ||
      state.eventPositionsById.has(hookCreationId(id))) return true;
  for (const agent of state.agents.values()) if (agent.controllerId === id) return true;
  return false;
}

// The caller passes the captured, schema-checked event and its pre-event state.
// Reading existing records, including snapshot resume, never invokes this rule.
export function hookWriteFailure(state: ReplayState, event: CanonicalEvent, generated: boolean): string | undefined {
  const { type, id, data } = event;
  if (!validHookNames(type, id, data, state)) return "reserved hook identifier";
  const name = recordId(event);
  if (name === undefined || !reservedHookId(name)) return undefined;
  if (!generated) return "reserved hook identifier requires Core generation";
  if (type === "AUTHORITY_GRANTED" && !state.agents.has((data.grant as { granteeId: string }).granteeId))
    return "a generated hook grant needs an agent";
  if (usedHookId(state, name)) return "generated hook identifier already exists in this history";
  return undefined;
}

// Doctor reports distinct names only. References do not count again. A
// historical event matching the complete generated format is indistinguishable
// from a generated record on disk. Either way it occupies the name.
export function legacyHookIdCount(events: readonly CanonicalEvent[]): number {
  const ids = new Set<string>();
  const add = (id: unknown): void => { if (typeof id === "string" && reservedHookId(id)) ids.add(id); };
  for (const event of events) {
    const { type, id, data } = event;
    switch (type) {
      case "PRINCIPAL_CREATED": add(data.principalId); break;
      case "AGENT_CREATED": add(data.agentId); add(data.controllerId); break;
      case "ROLE_CREATED": add(data.roleId); break;
      case "ROLE_TRANSFERRED": add(data.toRoleTenureId); break;
      case "AGENT_APPOINTED":
      case "AUTHORITY_GRANTED":
        if (!validHookNames(type, id, data)) add(recordId(event));
    }
  }
  return ids.size;
}

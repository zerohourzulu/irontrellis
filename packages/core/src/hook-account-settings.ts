/** Settings for one verified POSIX event, shared with Core reads in
 * that event only. No module initialization reads an account file.
 * Explicit absence never falls through to the ambient environment. */
import { AsyncLocalStorage } from "node:async_hooks";

export type HookAccountSettings = Readonly<{
  stateHome: string;
  minimum: Readonly<{ path: string; sha256: string }> | null;
  agentSocket: string | null;
  profile: "g3" | "frozen-r2.3";
  threads: string | null;
}>;
type Tool = Readonly<{ host: string; event: string }>;
type Invocation = Readonly<{ settings: HookAccountSettings; tool?: Tool & { appended: Set<string> } }>;
const active = new AsyncLocalStorage<Invocation>();

/** Internal operator entry. The hook supplies a projection of the
 * validated deciding record. Do not expose a general environment map. */
export function withHookAccountSettings<T>(settings: HookAccountSettings, run: () => T, tool?: Tool): T {
  const { stateHome, agentSocket, profile, threads, minimum } = settings;
  const bound = minimum && Object.freeze({ path: minimum.path, sha256: minimum.sha256 });
  const values = Object.freeze({ stateHome, agentSocket, profile, threads, minimum: bound });
  return active.run({ settings: values, ...(tool ? {
    tool: { host: tool.host, event: tool.event, appended: new Set<string>() },
  } : {}) }, run);
}

export const hookAccountSettings = () => active.getStore()?.settings;

/** Keep the same operation for all handlers of this event. Never
 * synthesize a per-call identity from a session or a time window. */
export function accountRefusalOperation(session: string, call: string): string | undefined {
  const tool = active.getStore()?.tool;
  return tool && JSON.stringify(["hook-refusal/1", tool.host, tool.event, session, call]);
}

/** The durable authority is Core's refusal index. This per-invocation
 * observation only distinguishes a new append from a returned earlier
 * event when deciding whether to add the optional rendered side line. */
export function noteHookRefusalAppend(id: string): void {
  active.getStore()?.tool?.appended.add(id);
}
/** Only the new append may consume the side-line permission. Legacy
 * and standalone callers retain their existing recording behavior. */
export function takeRenderedRefusal(id: string): boolean {
  const tool = active.getStore()?.tool;
  return !tool || tool.appended.delete(id);
}

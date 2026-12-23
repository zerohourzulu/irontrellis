/** Operator display only. No authority, file reads or history opens.
 * Show changes by field, without copying policy text or signer data
 * from a configuration into the report. */
import { dirname, isAbsolute, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";

type Document = Readonly<Record<string, unknown>>;
type Binding = Readonly<{ history: string; historyId: string }>;
export type PolicySource = Readonly<{ path: string; document: Document; binding?: Binding }>;
export type PolicyBaseline = Readonly<{
  entry: number; host: string; route: string; source: PolicySource | null;
}>;

const object = (raw: unknown): Document | undefined =>
  raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Document : undefined;

type HookCoverage = Readonly<{
  host: string;
  route: string;
  entriesDigest: string;
  pluginPin: Readonly<{ sha256: string }> | null;
  project: Readonly<{ path: string; identity: string }> | null;
}>;

/** Every currently installed bundle includes session events without a
 * stable per-occurrence ID. A session ID alone can cover many stops.
 * Report each affected row once, in file order, with linear storage.
 * Callers supply only rows whose scope and binding were checked. */
export function overlappingHookEntries<T extends HookCoverage>(entries: readonly T[]): T[] {
  // Direct installations create distinct host handlers. A plugin with
  // a common runtime pin and identical installed command files has one
  // handler, even when it has more than one policy. entriesDigest binds
  // the release, both absolute paths and both file digests.
  const handlers = entries.map((entry, i) => entry.route === "plugin" && entry.pluginPin
    ? JSON.stringify([entry.pluginPin.sha256, entry.entriesDigest]) : String(i));
  type Coverage = Map<string, string | null>;
  const all: Coverage = new Map(), users: Coverage = new Map();
  const paths: Coverage = new Map(), identities: Coverage = new Map();
  const key = (host: string, name: string) => JSON.stringify([host, name]);
  // Absent means uncovered, null means multiple distinct handlers.
  const other = (map: Coverage, name: string, handler: string) => map.has(name) && map.get(name) !== handler;
  const add = (map: Coverage, name: string, handler: string) => map.set(name, other(map, name, handler) ? null : handler);
  for (const [i, { host, project }] of entries.entries()) {
    const handler = handlers[i]!;
    add(all, host, handler);
    if (!project) add(users, host, handler);
    else {
      add(paths, key(host, project.path), handler);
      add(identities, key(host, project.identity), handler);
    }
  }
  return entries.filter(({ host, project }, i) => {
    const handler = handlers[i]!;
    return !project ? other(all, host, handler) : other(users, host, handler) ||
      other(paths, key(host, project.path), handler) || other(identities, key(host, project.identity), handler);
  });
}

/** Compare the project with the entry that would decide for this
 * host under account policy alone. Never fall back on a read error. */
export function decidingUserPolicies<T extends { host: string; route: string; scope: string }>(entries: readonly T[]) {
  const order = ["hook", "client", "plugin"];
  const selected = new Map<string, T>();
  for (const entry of entries) {
    if (entry.scope !== "user" || !order.includes(entry.route)) continue;
    const current = selected.get(entry.host);
    if (!current || order.indexOf(entry.route) < order.indexOf(current.route)) selected.set(entry.host, entry);
  }
  return [...selected.values()];
}

function snapshot({ path, document: raw, binding }: PolicySource) {
  if (!isAbsolute(path) || typeof raw.history !== "string" || !raw.history ||
      /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(raw.history)) return;
  // Use the same spelling as validateConfig. An absolute history is
  // already a choice, while a relative name uses the policy directory.
  const history = isAbsolute(raw.history) ? raw.history : resolve(dirname(path), raw.history);
  const historyId = raw.historyId === undefined ? binding?.historyId ?? null : raw.historyId;
  if (raw.historyId === null || (historyId !== null && (typeof historyId !== "string" || !/^0x[0-9a-f]{64}$/.test(historyId))) ||
      (binding && (history !== binding.history || historyId !== binding.historyId))) return;
  const policy = object(raw.policy);
  const decisions = raw.decisions === undefined ? {} : object(raw.decisions);
  if (!policy || !decisions || !Array.isArray(policy.sideEffecting) || !Array.isArray(policy.readOnly)) return;
  // Normalize documented defaults while preserving rule order. The
  // project file's failOpen field is never an account policy choice.
  const fields = {
    owner: raw.owner, controller: raw.controller ?? "controller:irontrellis-hook", domain: raw.domain,
    agentId: raw.agentId, roleId: raw.roleId, connector: raw.connector, protocol: raw.protocol,
    sessionTtlMs: raw.sessionTtlMs ?? 86_400_000, askFallback: raw.askFallback ?? "deny",
    enforceFromReadOnlyHistory: raw.enforceFromReadOnlyHistory ?? false,
    "decisions.onAllow": decisions.onAllow ?? "defer", "decisions.onReadOnly": decisions.onReadOnly ?? "defer",
    "policy.unmapped": policy.unmapped ?? "ask", "policy.sideEffecting": policy.sideEffecting,
    "policy.readOnly": policy.readOnly,
  };
  return { history, historyId, fields };
}

/** The caller checks a baseline's ownership and digest before supplying
 * its document. No host action is authorized by a comparison. */
export function projectPolicyReview(project: PolicySource, accounts: readonly PolicyBaseline[]) {
  const current = snapshot(project);
  if (!current) return;
  const { history, historyId, fields } = current;
  const labels = Object.keys(fields) as (keyof typeof fields)[];
  const comparisons = accounts.map(({ entry, host, route, source }) => {
    const row = { entry, host, route };
    try {
      if (source?.binding) {
        const account = snapshot(source);
        if (!account || (account.fields.protocol !== undefined && account.fields.protocol !== host))
          return { ...row, available: false } as const;
        return { ...row, available: true, history: account.history, historyId: account.historyId,
          historyDiffers: history !== account.history,
          historyIdDiffers: historyId === null ? null : historyId !== account.historyId,
          changedFields: labels.filter(key => !isDeepStrictEqual(fields[key], account.fields[key])) } as const;
      }
    } catch { /* No field values or parser details from an unverified source. */ }
    return { ...row, available: false } as const;
  });
  return {
    history, historyId, comparisons,
    ...(comparisons.length ? {} : { note: "No applicable account policy is recorded for comparison." }),
  };
}

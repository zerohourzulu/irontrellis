/** Experimental cold snapshot reader. No stored result or cross-open state. */
const FLAG = "IRONTRELLIS_SNAPSHOT_COMPARE";
export function snapshotCompareEnabled(): boolean {
  if (!Object.hasOwn(process.env, FLAG) || process.env[FLAG] !== "1") return false;
  // Windows can resolve a differently cased environment name. Require the actual uppercase spelling.
  return process.platform !== "win32" || Object.keys(process.env).includes(FLAG);
}

// A strict subset of A-34. A plain string has no escapes, control characters or surrogate units.
// Fifteen decimal digits always fit U53. The enclosing literal punctuation terminates every token.
const PLAIN_CHARS = /[^"\\\u0000-\u001f\ud800-\udfff]*/.source;
const PLAIN = new RegExp("^" + PLAIN_CHARS + "$");
const QUOTED = '"' + PLAIN_CHARS + '"';
const ATOM = '(?:' + QUOTED + '|null|0|[1-9][0-9]{0,14})';
function shape(kind: string, names: readonly string[]) {
  // These fixed ASCII member names occur exactly once. No user data enters the expression.
  const body = names.map(name => '"' + name + '":' + ATOM).join(",");
  const pattern = new RegExp('\\{"kind":"' + kind + '","key":' + QUOTED + ',"record":\\{' + body + '\\}\\}', "y");
  return { names, pattern, canonical: [...names].sort() };
}
const EVENT = shape("event", ["position", "eventId", "type", "timestamp", "eventHash", "recordHash", "actorId", "subjectId"]);
const AGENT = shape("agent", ["agentId", "principalId", "controllerId", "controlEpoch", "status", "eventId", "position", "terminatedEventId", "terminatedPosition"]);

/** Match two whole object levels at this exact value offset. The caller checks depth and surrounding grammar. */
export function snapshotEntryEnd(text: string, at: number): number | undefined {
  const pattern = text.startsWith('{"kind":"event",', at) ? EVENT.pattern
    : text.startsWith('{"kind":"agent",', at) ? AGENT.pattern : undefined;
  if (pattern === undefined) return undefined;
  pattern.lastIndex = at;
  return pattern.test(text) ? pattern.lastIndex : undefined;
}

/** Recheck the parsed object independently, including any journal updates. Anything else uses canonicalRecordText. */
export function snapshotRecordText(kind: string, record: Readonly<Record<string, unknown>>): string | undefined {
  const known = kind === "event" ? EVENT : kind === "agent" ? AGENT : undefined;
  if (known === undefined || Array.isArray(record)) return undefined;
  const proto = Object.getPrototypeOf(record);
  if (proto !== Object.prototype && proto !== null) return undefined;
  if (Object.getOwnPropertySymbols(record).length !== 0) return undefined;
  const keys = Object.keys(record);
  if (keys.length !== known.names.length) return undefined;
  for (let i = 0; i < keys.length; i++) if (keys[i] !== known.names[i]) return undefined;
  let out = "{", separator = "";
  for (const name of known.canonical) {
    const value = record[name];
    out += separator + '"' + name + '":';
    if (typeof value === "string" && PLAIN.test(value)) out += '"' + value + '"';
    else if (value === null) out += "null";
    else if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0)) out += String(value);
    else return undefined;
    separator = ",";
  }
  return out + "}";
}

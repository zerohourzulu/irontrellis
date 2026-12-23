/** H8/H9. Shared wire forms only. No guard configuration, protocol or Core imports. */
export const declines = Object.freeze(["CLIENT_VERSION", "MALFORMED_INPUT", "PROTECTIVE", "WITNESS_POLICY", "NO_VERIFIED_HANDLE"] as const);
export type DeclineReason = typeof declines[number];
export type Decline<Reason extends string = DeclineReason> = Readonly<{ v: 2; kind: "decline"; id: string; reason: Reason }>;
export type Withdrawal = Readonly<{ v: 2; kind: "withdraw"; id: string; reason: "CHANGED_DURING_DECISION" }>;
export type HandBack = Decline | Withdrawal;
/** A future decline name is opaque to the client. The sender and its
 * accounting remain restricted to the five declared names. */
export type ReceivedHandBack = Decline<string> | Withdrawal;

const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
export const exchange = (v: unknown): v is string => typeof v === "string" && v.length === 32 && /^[0-9a-f]+$/.test(v);

/** Exact v2 forms shared by the sender and the client. An unusable answer
 * never permits another hook call. The client also enforces the deadline. */
function encoded(answer: ReceivedHandBack): Buffer {
  const { kind, id, reason } = answer;
  return Buffer.from(JSON.stringify({ v: 2, kind, id, reason }) + "\n");
}

export function handBackLine(answer: HandBack): Buffer | undefined {
  try {
    if (!object(answer) || Object.keys(answer).length !== 4 ||
        !["v", "kind", "id", "reason"].every(k => Object.hasOwn(answer, k))) return;
    const { v, kind, id, reason } = answer;
    if (!exchange(id) || v !== 2) return;
    if (kind === "decline" && declines.includes(reason)) return encoded({ v, kind, id, reason });
    if (kind === "withdraw" && reason === "CHANGED_DURING_DECISION") return encoded({ v, kind, id, reason });
    return;
  } catch { return; }
}

export function readHandBack(line: Buffer, id: string): ReceivedHandBack | undefined {
  if (!Buffer.isBuffer(line) || !exchange(id) || line.length > 128 || line.at(-1) !== 10) return;
  try {
    const parsed: unknown = JSON.parse(line.toString("utf8"));
    if (!object(parsed) || parsed.v !== 2 || parsed.id !== id) return;
    const { kind, reason } = parsed;
    if (typeof reason !== "string" || reason.length === 0) return;
    let answer: ReceivedHandBack;
    if (kind === "decline") answer = { v: 2, kind, id, reason };
    else if (kind === "withdraw" && reason === "CHANGED_DURING_DECISION") answer = { v: 2, kind, id, reason };
    else return;
    // Rebuild only the four bound fields in order. Exact byte equality
    // also checks UTF-8, escaping, unique keys and the single final LF.
    return line.equals(encoded(answer)) ? answer : undefined;
  } catch { return; }
}

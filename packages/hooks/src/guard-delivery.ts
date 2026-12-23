/**
 * MR-539 H10. Guard side only, after a local decision. No alternative
 * decision, connection or output. Undefined means close without a reply,
 * a hand-back or any recording. The original decision record stays local.
 */
import { hostFormProblem, isDenialForm } from "./front.ts";
import { exchange } from "./guard-handback-wire.ts";
import { GuardReceipt } from "./guard-receipt.ts";
import { decodeVerdict, encodeVerdict, type VerdictKind } from "./guard-verdict.ts";
import { protocolFor, type HookEvent, type Protocol, type ProtocolId, type Reply } from "./protocols/index.ts";

// Required for every completed denial, even when the reply fits. Pass the
// independently collected warning suffix exactly as appended by the CLI.
export type Denial = Readonly<{ form: "blocking"; reason: string; warnings: string }> |
  Readonly<{ form: "tool"; event: Extract<HookEvent, { kind: "tool" }>; reason: string; warnings: string }>;
export type Decision = Readonly<{
  agent: ProtocolId;
  id: string;
  verdictKind: VerdictKind; // Local formatter selected before compaction.
  reply: Reply; // Final host bytes including CLI newlines and any warnings.
  writes: boolean; // Local intent from the decision, never a received flag.
  denial?: Denial; // Only for an already completed denial.
}>;
export type Delivery = Readonly<{ line: Buffer; compact: boolean; receipt: GuardReceipt }>;

const short = "IronTrellis: call denied. The full reason could not be displayed.";
function render(protocol: Protocol, denial: Denial, reason: string): Reply {
  const raw = denial.form === "tool" ? protocol.replyTool(denial.event, { verdict: "deny", reason })
    : protocol.replyError(reason, true);
  const stderr = raw.stderr && !raw.stderr.endsWith("\n") ? raw.stderr + "\n" : raw.stderr;
  return { ...raw, stderr };
}

export function prepareGuardDelivery(decision: Decision): Delivery | undefined {
  try {
    const { id, agent, verdictKind, reply, writes, denial } = decision;
    if (!exchange(id) || typeof writes !== "boolean" || typeof agent !== "string") return;
    if (verdictKind !== "replyTool" && verdictKind !== "replyError") return;
    const protocol = protocolFor(agent);
    if (!protocol || !reply || typeof reply !== "object" || Array.isArray(reply) ||
        Object.keys(reply).length !== 3 || !Object.hasOwn(reply, "stdout") ||
        !Object.hasOwn(reply, "stderr") || !Object.hasOwn(reply, "exitCode")) return;
    const { stdout, stderr, exitCode } = reply;
    if (typeof stdout !== "string" || typeof stderr !== "string" || Object.is(exitCode, -0)) return;
    const original = { stdout, stderr, exitCode };
    const frame = { ...original, writes };
    if (hostFormProblem(agent, frame) !== undefined || isDenialForm(agent, frame) !== (denial !== undefined)) return;
    let full: Reply | undefined;
    let source: Denial | undefined;
    if (denial !== undefined) {
      const { form, reason, warnings } = denial;
      if (typeof reason !== "string" || typeof warnings !== "string" || (form !== "blocking" && form !== "tool")) return;
      source = form === "tool" ? { form, reason, warnings, event: denial.event } : { form, reason, warnings };
      if (verdictKind !== (source.form === "tool" ? "replyTool" : "replyError")) return;
      if (source.form === "tool" && source.event?.kind !== "tool") return;
      full = render(protocol, source, reason);
      if (full.exitCode !== exitCode || full.stdout !== stdout || full.stderr + warnings !== stderr) return;
    }
    let line = encodeVerdict(id, verdictKind, original, writes);
    const compact = !line;
    if (!line) {
      // Compact only when the explanation alone is unencodable.
      if (!source || !full || encodeVerdict(id, verdictKind, full, writes)) return;
      const brief = render(protocol, source, short);
      const local = { ...brief, stderr: brief.stderr + source.warnings };
      if (local.exitCode !== exitCode || !isDenialForm(agent, { ...local, writes })) return;
      line = encodeVerdict(id, verdictKind, local, writes);
      if (!line) return;
    }
    // Bind recording to the actual selected bytes, including warnings.
    const selected = decodeVerdict(line, id);
    if (!selected || selected.verdictKind !== verdictKind || selected.unverifiedWrites !== writes) return;
    return { line, compact, receipt: new GuardReceipt(id, selected.sha256, writes) };
  } catch { return; }
}

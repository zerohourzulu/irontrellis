/**
 * MR-539 addendum 06. Guard-only local L10 context. No transport, slot
 * management or history write. The caller checks the nonce and reservation
 * independently, then supplies the route and call slot from that reservation.
 * A helper without a worker slot uses null. The v1 worker stays separate.
 */
import { WORKERS_PER_ROUTE } from "../bin/guard-events.mjs";
import { frontRefusal, guardNoticeBody, slotName } from "./front.ts";
import type { HookConfig } from "./config.ts";
import type { recordRefusal } from "@ramex-labs/irontrellis/internal-operator";

type Binding = Readonly<{ route: string; slot: string | null }>;
type Context = Binding & Readonly<{ v: 2; code: "HOOK_NO_ANSWER"; cause: "guard"; effect: "possible" }>;
type Reason = "FORMAT" | "FIELDS" | "VERSION" | "CODE" | "CAUSE" | "EFFECT" | "ROUTE" | "SLOT" | "SIZE";
type Checked = Readonly<{ refused: Reason }> | Readonly<{ context: Context }>;
type Fields = Parameters<typeof recordRefusal>[0];
type Observed = Readonly<{
  config?: Pick<HookConfig, "agentId" | "history" | "historyId">;
  hostSession?: string;
}>;

const fields = Object.freeze(["v", "code", "cause", "effect", "route", "slot"]);
const slots = new Set(Array.from({ length: WORKERS_PER_ROUTE }, (_, i) => slotName(i)));
// The existing local input limit includes the 32-byte header and LF.
const room = 4096 - 33;

export function guardNotice(binding: Binding) {
  const refusal = frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "guard" } });
  const { route, slot } = binding;
  const body = guardNoticeBody(route, slot);
  // The host refusal is unconditional. A missing helper line cannot change it.
  return { refusal, body: "context" in checkGuardNotice(body, binding) ? body : undefined };
}

/** Decode only the bytes after the checked nonce and LF. Neither the envelope
 * nor the context can supply the route chosen by the helper or a session ID. */
export function checkGuardNotice(body: Buffer, binding: Binding): Checked {
  if (!Buffer.isBuffer(body)) return { refused: "FORMAT" };
  if (body.length > room) return { refused: "SIZE" };
  let raw: unknown;
  try { raw = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
  catch { return { refused: "FORMAT" }; }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { refused: "FORMAT" };
  if (Object.keys(raw).length !== fields.length || !fields.every(field => Object.hasOwn(raw, field))) return { refused: "FIELDS" };
  const { v, code, cause, effect, route, slot } = raw as Record<string, unknown>;
  if (v !== 2) return { refused: "VERSION" };
  if (code !== "HOOK_NO_ANSWER") return { refused: "CODE" };
  if (cause !== "guard") return { refused: "CAUSE" };
  if (effect !== "possible") return { refused: "EFFECT" };
  if (typeof route !== "string" || !route || route !== binding.route) return { refused: "ROUTE" };
  if (slot !== binding.slot || (slot !== null && (typeof slot !== "string" || !slots.has(slot)))) return { refused: "SLOT" };
  // Match the one spelling emitted by guardNotice, even for values that
  // parse identically. A valid context cannot hide a second field.
  const context: Context = { v, code, cause, effect, route, slot };
  if (!body.equals(Buffer.from(JSON.stringify(context)))) return { refused: "FORMAT" };
  return { context };
}

/** The same field contract as persistFrontRefusal. Only the verified local
 * observation can add configuration or the call's hashed session. */
export function guardOperatorLine(body: Buffer, binding: Binding, observed: Observed):
  Readonly<{ refused: Reason }> | Readonly<{ fields: Fields }> {
  const checked = checkGuardNotice(body, binding);
  if ("refused" in checked) return checked;
  const { code, effect, slot } = checked.context;
  const { config, hostSession } = observed;
  return { fields: {
    surface: "irontrellis-hook", operation: "tool", code, effect, class: "failure",
    ...(config === undefined ? {} : { agentId: config.agentId, historyPath: config.history,
      ...(config.historyId === undefined ? {} : { historyId: config.historyId }) }),
    ...(slot !== null && typeof hostSession === "string" && /^[0-9a-f]{16}$/.test(hostSession) ? { hostSession } : {}),
  } };
}

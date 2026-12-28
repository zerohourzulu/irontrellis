/** `irontrellis-mcp-gateway renew`: its arguments and what it prints. The work is in renew-case.ts. */
import { printableName } from "@ramex-labs/irontrellis/internal-operator";
import { lasting, whenUtc } from "./create-command.ts";
import { GatewayError } from "./data.ts";
import { visible, visibleJson } from "./foreign-text.ts";
import { shellWord } from "./shell-word.ts";
import { CLOSE_JOB, renewCase, type RenewPlan, type RenewStage, type RenewedCase } from "./renew-case.ts";

const usage = (detail: string): never => { throw new GatewayError("USAGE", false, detail); };
export function parseRenew(args: readonly string[]): Readonly<{ configFile: string; lastsMs?: number; fence: boolean; waitingJobs?: number; json: boolean }> {
  let configFile: string | undefined, lastsMs: number | undefined, waitingJobs: number | undefined, fence = false, json = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--fence") fence = true;
    else if (arg === "--json") json = true;
    else if (arg === "--config" || arg === "--expires") {
      const value = args[i + 1];
      if (value === undefined || value.startsWith("--")) usage(`${arg} needs a value`);
      if ((arg === "--config" ? configFile : lastsMs) !== undefined) usage(`${arg} is given twice`);
      if (arg === "--config") configFile = value; else lastsMs = lasting(value!);
      i += 1;
    } else if (arg === "--confirm-waiting-jobs") {
      const value = args[i + 1];
      if (value === undefined || !/^[1-9]\d{0,8}$/.test(value)) usage(`${arg} needs the number of waiting jobs that renew named`);
      if (waitingJobs !== undefined) usage(`${arg} is given twice`);
      waitingJobs = Number(value);
      i += 1;
    } else usage(`unknown renew option ${JSON.stringify(arg.slice(0, 64))}`);
  }
  if (configFile === undefined) usage("renew needs --config <gateway.json>");
  if (waitingJobs !== undefined && !fence) usage("--confirm-waiting-jobs goes with --fence");
  return { configFile: configFile!, ...(lastsMs === undefined ? {} : { lastsMs }), ...(waitingJobs === undefined ? {} : { waitingJobs }), fence, json };
}
/** A path from gateway.json on a line of its own: as a shell takes it, or with escapes when it has a line break or a character nobody sees. */
const pathLine = (path: string): string => /[\t\n\r]/.test(path) || !visible(path) ? `${visibleJson(path)} (written with escapes)` : shellWord(path);
const relayText = (relay: NonNullable<RenewedCase["relay"]>, session: string): string => `The relay policy in the history names the session ${wholeId(relay.names)} for the gateway. renew does not change that policy, so a gateway with
"relay" in gateway.json does not start now (RELAY_SIGNER). First the owner sets a new one: setRelayPolicy with the connectorSession ${wholeId(session)}${relay.operator === null ? "" : ` and,
as now, the operatorSession ${wholeId(relay.operator)}`}. That is a call of the library; there is no command for it.\n`;
/** Always said: nothing in the history shows that it is an older copy. */
const AFTER_A_RESTORE = "If this history was restored from a backup, keep the client stopped. Compare its head with independent records and recover the latest verified history. Check withdrawn permissions, usage and open operations against your own and the provider's records. Do not repeat calls to rebuild usage. If records disagree or are missing, stay stopped and ask for help.";
/** The grants that ended with the session: the renewal gives none of them again; the owner can. At most ten, so that the text stays short. */
function endedGrants(r: RenewedCase): string {
  const all = r.grants.ended ?? [], again = all.flatMap((g) => g.again === undefined ? [] : [g.again]).slice(0, 10), rest = all.filter((g) => !again.some((a) => a === g.again));
  if (all.length === 0) return "";
  return `${all.length} grant${all.length === 1 ? "" : "s"} of the agent's own ended with its old session or since, and what ${all.length === 1 ? "it" : "they"} allowed is refused now.${again.length === 0 ? "" : `
To give ${again.length === 1 ? "it" : "them"} again for as long as before, if the agent should still have ${again.length === 1 ? "it" : "them"}:
${again.map((g) => `  irontrellis --history ${pathLine(r.historyFile)} grant ${g.id} --to ${g.to} --actions ${g.actions.join(",")} --resources ${g.resources.join(",")} --expires +${g.minutes % 60 === 0 ? `${g.minutes / 60}h` : `${g.minutes}m`}`).join("\n")}`}
${rest.length === 0 ? "" : `Not printed as a command: ${rest.slice(0, 10).map((g) => printableName(g.id)).join(", ")}${rest.length > 10 ? ` and ${rest.length - 10} more` : ""}. Look at ${rest.length === 1 ? "it" : "them"} in the history first.\n`}`;
}
export function renewedText(r: RenewedCase): string {
  const [mine, gate] = r.sessions as readonly [RenewedCase["sessions"][number], RenewedCase["sessions"][number]], until = whenUtc(r.expiresAt);
  const line = (what: string, s: typeof mine): string => `  ${what.padEnd(25)}${s.from} -> ${s.to}, until ${until}\n`;
  const grants = r.grants.count === 0 ? "No permission was changed. The agent has no grant of its own that is in force. What it may do through a role is not counted here."
    : `No permission was changed. ${r.grants.count} grant${r.grants.count === 1 ? "" : "s"} of the agent's own ${r.grants.count === 1 ? "is" : "are"} still in force${r.grants.firstEnds === undefined ? "" : `, the next one to end does so on ${whenUtc(r.grants.firstEnds)}`}:
what ${r.grants.count === 1 ? "it allows" : "they allow"} works again as soon as the client has been restarted. What the agent may do through a role is not counted here.`;
  return `Renewed, signed with your owner key:
${line("the agent's session", mine)}${line("the gateway's session", gate)}gateway.json now names the new key files.
${grants}
${endedGrants(r)}
${AFTER_A_RESTORE}
${r.fenced ? "The old sessions were ended now." : "The old sessions had ended already."} Restart your MCP client: until then a gateway that is running refuses every call.
${r.relay === undefined ? "" : relayText(r.relay, gate.to)}${r.waitingJobs === undefined ? "" : `${jobs(r.waitingJobs.length)} listed above ${r.waitingJobs.length === 1 ? "waits" : "wait"} for you now. For each: ${CLOSE_JOB}\n`}After the restart these two files are no longer used and may be deleted:
  ${pathLine(mine.oldKeyFile)}
  ${pathLine(gate.oldKeyFile)}
`;
}
/** As renew-case.ts reports it, and SIGNING from the plan on: the first signature may be in the history although the write failed. */
let stage: RenewStage | "SIGNING" = "NOTHING";
const HANDOVER = "run irontrellis --history <the historyFile of gateway.json> handover <agent> for each of the two agents."; // works for every case; irontrellis-mcp-ops inspect needs a storage directory
const SHOWS_SESSIONS = `To see which sessions are in force, ${HANDOVER} Then run renew again, with --fence.`;
/** What a refused renewal left, for the refusal's own text. */
export const renewEffect = (): Readonly<{ effect: "none" | "possible"; outcome?: string }> => stage === "NOTHING" ? { effect: "none" } : { effect: "possible", outcome: stage === "SIGNING" ?
  `The first signature was begun, so the history may have changed: a session of these agents may have been ended, or a new one admitted. gateway.json was not changed. ${SHOWS_SESSIONS}` : stage === "REPLACED" ? `gateway.json names the new sessions already. Before you start the gateway, check that both are in force: ${HANDOVER}`
  : stage === "FENCED" ? "The old sessions were ended and gateway.json was not changed, so the gateway refuses every call. Run renew again, with --fence."
  : "gateway.json was not changed; it still names the old sessions, which have ended. Run renew again, with --fence: a new session that was admitted is in force but not used." };
/** An operation id whole, since the owner copies it (printableName shortens): plain ones as they are, any other as a JSON string. */
const wholeId = (id: string): string => /^[A-Za-z0-9:._-]+$/.test(id) ? id : visibleJson(id);
const callsText = (ids: readonly string[]): string => { const one = ids.length === 1; return `${ids.length} call${one ? "" : "s"} whose outcome isn't recorded in the history, made under these sessions. The reply may have been lost, or the call may be running just now:
${ids.map((id) => `  ${wholeId(id)}\n`).join("")}Look at the provider for ${one ? "a call" : "calls"} of that time and content, and decide with what you find there. To see when a call was made, with which action and on what,
run irontrellis --history <the historyFile of gateway.json> why --intent <call-id>. No command closes such a call: it stays in the history
with its outcome unknown. For a call whose reply was lost the renewal changes nothing. A call that is still running gets its answer, but
its outcome is no longer recorded, because its session ends here.\n`; };
const jobs = (n: number): string => `${n} job${n === 1 ? "" : "s"}`;
export const planText = (p: RenewPlan): string => `This admits a new session for each of these two agents, signed with your owner key:
${p.agents.map((a) => `  ${a.whose === "agent" ? "the agent" : "the gateway itself"}: ${printableName(a.agent)}, now with the session ${printableName(a.session)}\n`).join("")}${p.fence ? `It first ends every session of these two agents, also one that another gateway.json or a hook uses. From here on a gateway that
is running refuses every call, until you restart your MCP client.\n` : ""}${p.waitingJobs.length === 0 ? "" : `${jobs(p.waitingJobs.length)} admitted under these sessions ${p.waitingJobs.length === 1 ? "has" : "have"} no result in the history yet. The gateway does not go on with ${p.waitingJobs.length === 1 ? "it" : "them"} afterwards:
${p.waitingJobs.map((id) => `  ${wholeId(id)}\n`).join("")}For each: ${CLOSE_JOB}\n`}${p.callsWithoutOutcome.length === 0 ? "" : callsText(p.callsWithoutOutcome)}`;
export async function renewCommand(args: readonly string[], io: Readonly<{ out: (text: string) => void; err: (text: string) => void }>): Promise<void> {
  const { json, ...request } = parseRenew(args), out = io.out;
  // This is printed before the first signature; with --json on stderr, so that stdout holds the one object.
  const r = await renewCase(request, Date.now, (reached) => { stage = reached; }, (plan) => { (json ? io.err : io.out)(planText(plan)); stage = "SIGNING"; });
  out(json ? JSON.stringify({ status: "RENEWED", config: r.configFile, fenced: r.fenced, sessionsEnd: new Date(r.expiresAt).toISOString(), grantsInForce: r.grants.count,
    nextGrantEnds: r.grants.firstEnds === undefined ? null : new Date(r.grants.firstEnds).toISOString(), afterARestore: AFTER_A_RESTORE, sessions: r.sessions, ...(r.relay === undefined ? {} : { relayPolicyNames: r.relay.names }), ...(r.waitingJobs === undefined ? {} : { waitingJobs: r.waitingJobs }), ...(r.callsWithoutOutcome === undefined ? {} : { callsWithoutOutcome: r.callsWithoutOutcome }) }, null, 2) + "\n" : renewedText(r));
}

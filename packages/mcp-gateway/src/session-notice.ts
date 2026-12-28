/**
 * What the operator reads on the gateway's stderr about the end of the two sessions. The agent's own answer to a call after the end
 * stays as it is (RUNTIME_NOT_CURRENT) and names nothing of the operator's side.
 */
import { visible } from "./foreign-text.ts";
import { shellWord } from "./shell-word.ts";

/** The command with this gateway's own file in it; a path with a character nobody can see is not printed. While the sessions are in force, renew needs --fence. */
const renewStep = (configFile: string, inForce: boolean, early = false): string => `Run irontrellis-mcp-gateway renew --config ${visible(configFile) ? shellWord(configFile) : "<gateway.json>"}${inForce ? " --fence" : ""} where the owner key is, then restart the MCP client.${inForce ? " It ends the present sessions first, so wait until running calls have ended." : ""}${early ? EARLY : ""}`;
const BY_HAND = "Admit a new session with irontrellis session admit where the owner key is, name it and its key file in gateway.json, then restart the MCP client. (This gateway.json has no \"connector\" or no \"historyId\", so irontrellis-mcp-gateway renew cannot be used.)";
/** With the renew command, while the sessions are still in force: what renewing before their end does. */
const EARLY = " This warning changes nothing. Before expiry, the owner should finish waiting jobs and plan a restart. Early renewal requires --fence and ends other current sessions for both agents too.";
const DAY = 86_400_000;
/** Whether renew takes this gateway.json (renew-case.ts refuses one without either field): only then is it advised. */
export const canRenew = (config: Readonly<{ connector?: unknown; historyId?: unknown }>): boolean => config.connector !== undefined && config.historyId !== undefined;
/** One session of gateway.json as the history has it at the start; `retired`: the owner ended it, whatever its end date says; `agentEnded`: its agent was ended, so it gets no new one. */
export type SessionEnd = Readonly<{ at: number | undefined; retired: boolean; agentEnded?: boolean }>;
export type SessionEnds = Readonly<{ agent: SessionEnd; gateway?: SessionEnd }>;
/** What to do when an agent of the case was ended in the history: said the same here and by the command's refusal (renew-case.ts). */
export const AGENT_ENDED = Object.freeze({
  agent: "The agent of this case was ended in the history and gets no new session. To go on in this case with another agent, for example the one that took over: 1. admit a session for it with a new key: irontrellis --history <historyFile> session admit <session> --agent <agent> --epoch <its epoch> --key <key-id> --expires +7d --new-key <file>. 2. in gateway.json set \"session\" to it, \"keyFile\" to that file and, if it is there, \"tenure\" to the agent's tenure in the role. 3. grant the agent what it may do. A budget or grant limit that names the old agent does not limit the successor: set it again before the restart. 4. restart the MCP client. docs/OPERATIONS.md shows the commands under \"After a handover\".",
  gateway: "The gateway's own agent was ended in the history and gets no new session. Make a new case with irontrellis-mcp-gateway create.",
});
/** Without its own agent the gateway can't go on with any agent, so that comes first. */
const endedStep = (s: SessionEnds | undefined): string | undefined => s?.gateway?.agentEnded === true ? AGENT_ENDED.gateway : s?.agent.agentEnded === true ? AGENT_ENDED.agent : undefined;
const line = (notice: string, detail: string, renew: string | undefined, fence = false, first = "", instead?: string): string => JSON.stringify({ notice, detail, nextStep: instead ?? first + (renew === undefined ? BY_HAND : renewStep(renew, fence, notice === "SESSIONS_END_SOON")) }) + "\n";
const over = (s: SessionEnd, now: number): boolean => s.retired || (s.at !== undefined && s.at <= now);
const AGENTS = "the agent's session", GATEWAYS = "the gateway's own session";
const said = (whose: string, s: SessionEnd, now: number): string => s.agentEnded === true ? `${whose} was ended with its agent` : s.retired ? `${whose} was ended by the owner` : s.at === undefined ? `${whose} has no end date` : `${whose} ${s.at <= now ? "ended" : "ends"} at ${new Date(s.at).toISOString()}`;
/** At a start (`renew`: the full path of a gateway.json that renew takes, else undefined): sessions that have ended, or end within a day. */
export function sessionsEndNotice(end: number | undefined, now: number, renew: string | undefined, sessions?: SessionEnds): string | undefined {
  if (end === undefined || end - now > DAY) return undefined;
  if (sessions !== undefined) {
    // The agent's session decides about calls. renew asks for --fence while either session is in force, so it is printed then.
    const { agent, gateway } = sessions, ended = over(agent, now), each = [said(AGENTS, agent, now), ...(gateway === undefined ? [] : [said(GATEWAYS, gateway, now)])].join(", ");
    const fence = !ended || (gateway !== undefined && !over(gateway, now)), first = agent.at !== undefined && agent.at === end;
    return end <= now || ended ? line("SESSIONS_ENDED", `${each}; ${ended ? "every call is refused" : "the agent's calls go on until its own session ends"}`, renew, fence, "", endedStep(sessions))
      : line("SESSIONS_END_SOON", `${each}; ${first ? "every call is refused from then on" : "the agent's calls go on until its own session ends"}`, renew, fence, "", endedStep(sessions));
  }
  const when = new Date(end).toISOString();
  return end <= now ? line("SESSIONS_ENDED", `a session of this gateway ended at ${when}; every call is refused`, renew) : line("SESSIONS_END_SOON", `the sessions of this gateway end at ${when}; every call is refused from then on`, renew, true);
}
/** While the gateway ran: with an agent's session that should still be in force, the owner ended it, perhaps by a renewal that waits for the restart. */
const step = (s: SessionEnds | undefined, now: number): [boolean, string] => s === undefined ? [false, ""]
  : over(s.agent, now) ? [s.gateway !== undefined && !over(s.gateway, now), ""] : [true, "If you have renewed the sessions already, only restart the MCP client. If not: "];
/** After a call that was refused because a session is not current: said once. */
export function notCurrentNotice(renew: string | undefined, sessions?: SessionEnds, now: () => number = Date.now): (result: unknown) => string | undefined {
  let told = false;
  return (result) => {
    if (told || result === null || typeof result !== "object" || (result as { reason?: unknown }).reason !== "RUNTIME_NOT_CURRENT") return undefined;
    told = true;
    return line("SESSIONS_NOT_CURRENT", "a call was refused because a session of this gateway is not current: it has ended, or the owner ended it", renew, ...step(sessions, now()), endedStep(sessions));
  };
}

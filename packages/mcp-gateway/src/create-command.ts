/** `irontrellis-mcp-gateway create`: its arguments and what it prints. The work is in create-case.ts. */
import { join } from "node:path";
import { DISCOVERY_MS, MAX_SESSION_DAYS, MAX_SHOWN_CHARACTERS, discoverTools, leftInHistory, planCase, writeCase, type CasePlan, type CreateRequest, type CreatedCase, type DiscoveredTool, type Discovery, CALL_MS } from "./create-case.ts";
import { GatewayError, type Json } from "./data.ts";
import { visibleJson } from "./foreign-text.ts";
import { listingLines } from "./listing-lines.ts";
import { shellWord } from "./shell-word.ts";
import { ENVIRONMENT_NAME_SENTENCES, judgeEnvironmentName } from "./upstream-environment.ts";

export { shellWord };
const usage = (detail: string): never => { throw new GatewayError("USAGE", false, detail); };
const SHOWN = 300;

/** "+7d", "+12h" or "+30m" in milliseconds. */
export function lasting(text: string): number {
  const m = /^\+(\d{1,6})([mhd])$/.exec(text);
  if (m === null) return usage(`--expires needs a length such as +7d or +12h, at most +${MAX_SESSION_DAYS}d`);
  return Number(m[1]) * (m[2] === "d" ? 86_400_000 : m[2] === "h" ? 3_600_000 : 60_000);
}
export function parseCreate(args: readonly string[]): Readonly<{ request: CreateRequest; json: boolean }> {
  const split = args.indexOf("--"), own = split === -1 ? args : args.slice(0, split), program = split === -1 ? [] : args.slice(split + 1);
  const values: Record<string, string> = {}, env: string[] = [], envReviewed: string[] = [];
  let directory: string | undefined, json = false, recordCalls = false;
  for (let i = 0; i < own.length; i += 1) {
    const arg = own[i]!;
    if (arg === "--json" || arg === "--record-calls") { if (arg === "--json") json = true; else recordCalls = true; continue; }
    if (arg === "--server" || arg === "--expires" || arg === "--history" || arg === "--agent" || arg === "--env" || arg === "--env-reviewed") {
      const value = own[i + 1];
      if (value === undefined || value.startsWith("--")) usage(`${arg} needs a value`);
      i += 1;
      if (arg === "--env") env.push(value!);
      else if (arg === "--env-reviewed") envReviewed.push(value!);
      else { if (values[arg] !== undefined) usage(`${arg} is given twice`); values[arg] = value!; }
      continue;
    }
    if (arg.startsWith("-")) usage(`unknown create option ${JSON.stringify(arg.slice(0, 64))}`);
    if (directory !== undefined) usage("create takes one new folder; the program and its arguments come after --");
    directory = arg;
  }
  if (directory === undefined) usage("create needs the new folder to make");
  if (values["--server"] === undefined) usage("create needs --server <name>, a short name for the server");
  if (program.length === 0) usage("create needs the server's program and its arguments after --");
  // Named by place: what stands there may be a value somebody typed in the wrong form.
  env.forEach((name, i) => {
    const verdict = judgeEnvironmentName(name);
    if (verdict !== "KNOWN") throw new GatewayError("INVALID_INPUT", false, `--env number ${i + 1} ${ENVIRONMENT_NAME_SENTENCES[verdict]}`);
  });
  envReviewed.forEach((name, i) => {
    const verdict = judgeEnvironmentName(name);
    if (verdict === "REFUSED" || verdict === "NOT_A_NAME") throw new GatewayError("INVALID_INPUT", false, `--env-reviewed number ${i + 1} ${ENVIRONMENT_NAME_SENTENCES[verdict]}`);
  });
  return { json, request: { directory: directory!, server: values["--server"]!, command: program[0]!, args: program.slice(1), env, envReviewed, recordCalls,
    ...(values["--expires"] === undefined ? {} : { lastsMs: lasting(values["--expires"]!) }), ...(values["--history"] === undefined ? {} : { history: values["--history"]! }), ...(values["--agent"] === undefined ? {} : { agent: values["--agent"]! }) } };
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export function whenUtc(ms: number): string {
  const d = new Date(ms), two = (n: number): string => String(n).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${two(d.getUTCHours())}:${two(d.getUTCMinutes())} UTC`;
}
/** Which arguments (counted from 1) look like a credential: by the option's name, by a known beginning, or as one long random word. */
export function secretLooking(args: readonly string[]): readonly number[] {
  const named = /(token|secret|passw|api[-_]?key|credential)/i;
  return args.flatMap((arg, i) => {
    const before = args[i - 1] ?? "", at = arg.indexOf("=");
    const found = (at > 0 && at < arg.length - 1 && named.test(arg.slice(0, at))) || (!arg.startsWith("-") && before.startsWith("-") && !before.includes("=") && named.test(before))
      || /^(gh[pousr]_|github_pat_|glpat-|sk-|xox[a-z]-|AKIA|eyJ)[A-Za-z0-9]/.test(arg) || /:\/\/[^/@\s]+:[^/@\s]+@/.test(arg)
      || (/^[A-Za-z0-9+/_=-]{32,}$/.test(arg) && !arg.startsWith("/") && /[0-9]/.test(arg) && /[A-Za-z]/.test(arg));
    return found ? [i + 1] : [];
  });
}
export function planText(plan: CasePlan): string {
  const secrets = secretLooking(plan.upstream.args), { command, args, cwd, envReviewed = [] } = plan.upstream, names = [...(plan.upstream.env ?? []), ...envReviewed];
  return `This starts the program below once, as you, to ask it for its list of tools. It calls none of them.
  ${[command, ...args].map((w) => shellWord(w)).join(" ")}
  in the folder ${plan.startedIn}${cwd === undefined ? ", which gateway.json does not record: later it runs where your MCP client starts the gateway" : ", which gateway.json records as the program's working folder"}
It gets a short standard environment (HOME, PATH and the like)${names.length === 0 ? "" : ` and ${names.join(", ")}`}, not your other variables, and ${DISCOVERY_MS / 1000} seconds to answer.
${envReviewed.length === 0 ? "" : `You gave ${envReviewed.join(", ")} as reviewed. A variable can decide which code the program loads; the gateway does not know what the
program does with ${envReviewed.length === 1 ? "this one" : "these"}.\n`}${secrets.map((n) => `Argument ${n} looks like a token or a password. Arguments are printed here and stored in gateway.json, and with recorded calls in
the record files too. Put it into a variable instead and name that with --env.\n`).join("")}${plan.exposed === undefined ? "" : `Calls will work here, but irontrellis-mcp-ops inspect and snapshot will refuse this case, so they can't check it or back it up:
${plan.exposed}
Moving a case later takes several steps. It is easier to create it in a folder inside your home folder now.
`}`;
}
/** A text as the agent gets it, on one line: quotes, tabs and line breaks are escaped. What nobody can see is not here (judgeTools). */
const quoted = (value: unknown): string => JSON.stringify(value);
const cut = (text: string): string => { const line = [...text.replace(/\s+/gu, " ").trim()]; return line.length > SHOWN ? `${quoted(line.slice(0, SHOWN).join(""))} (shortened)` : quoted(line.join("")); };
function toolText(t: DiscoveredTool): string {
  const unasked = "so a client may call it without asking you first";
  const kind = t.readOnly ? `the server says it only reads, ${unasked}` : t.listing.annotations.destructiveHint === false ? `changes things, but the server says it destroys nothing, ${unasked}` : "changes things (the server does not say it only reads)";
  const lines = [`  ${t.tool}${t.name === t.tool ? "" : ` (the agent sees the name ${t.name})`}: ${kind}`];
  if (t.said === undefined) lines.push("      (the server gives no description)");
  else if (t.description === undefined) lines.push("      The server's description is longer than 1,000 characters, so it is not written and the agent does not get it. To give the agent", "      one, write it by hand: one line of at most 1,000 characters, as \"description\" in this tool's entry in gateway.json. It begins:", `        ${cut(t.said)}`);
  // The name is in the first line; the description is shown as the server's words, without the gateway's own sentence before it.
  const { name: _name, description: _description, ...rest } = t.listing;
  return [...lines, ...listingLines({ ...(t.description === undefined ? {} : { description: t.description }), ...rest }, t.approval.annotations)].join("\n");
}
const LEFT_OUT = Object.freeze({ NAME: "its name cannot be used in a grant, or another tool has it already",
  DEFINITION: "its definition is not one the gateway can check calls against, or one of its texts or names has a character that nobody can see, or more than 4,096 of them",
  LENGTH: `its texts are too long to be shown whole (more than ${MAX_SHOWN_CHARACTERS} characters)` });
export function toolsText(plan: CasePlan, found: Discovery): string {
  const n = found.tools.length, out = found.leftOut.length, reading = found.tools.filter((t) => t.readOnly).length;
  return `
The server "${plan.upstream.id}" offers ${n} tool${n === 1 ? "" : "s"} the gateway can serve. Left out: ${out}. Said by the server to only read: ${reading}.

Below is all that is written about them and given to the agent. What is in quotation marks is the server's own.
The agent reads these texts as soon as the client is connected, also before you grant anything. It takes them as instructions.
If you don't want one of them read, take its tool out of gateway.json before you connect the client.

${found.tools.map(toolText).join("\n\n")}
${out === 0 ? "" : `\n${out} of the server's ${n + out} tools ${out === 1 ? "is" : "are"} left out; the agent cannot call ${out === 1 ? "it" : "them"}.\n`}${found.leftOut.map((t) => `\n  Left out: number ${t.number} in the server's list, because ${LEFT_OUT[t.why]}.\n`).join("")}`;
}
export const grantCommand = (made: CreatedCase, g: CreatedCase["grants"][number]): string =>
  `irontrellis --history ${shellWord(made.historyFile)} grant ${g.id} --to ${g.to} --actions ${g.action} --resources ${g.resource} --expires +7d`;
const NEXT_KEY = `The next key is for a planned change of the owner key, which needs both keys. It does not replace a lost owner key unless
recovery was enabled before. So keep a second copy of the owner key itself. More: docs/OPERATOR.md, section 4.3.`;
const REFUSED = `A call refused for lack of a right is recorded without its arguments. The same refusal again within a minute makes no new
entry, and when many come at once the rest are only counted.`;
export function createdText(plan: CasePlan, made: CreatedCase, windows = process.platform === "win32"): string {
  const until = whenUtc(made.expiresAt), config = shellWord(made.configFile), pad = Math.max(...made.keyFiles.map((f) => f.length), 34) + 2, row = (file: string, what: string): string => `  ${file.padEnd(pad)}${what}\n`;
  return `
Created ${made.directory}${windows ? ".\nWindows gives it the access rights of the folder above it. Check who can read that one: whoever reads these keys can use them.\nIt holds:" : " (only you can read it):"}
${made.ownHistory ? row("history.jsonl", "the signed record of who may do what") + row("history.jsonl.owner-key.json", "YOUR key, the owner key. Whoever has it can grant anything")
    + row("history.jsonl.owner-next-key.json", "the next key. Move it off this machine now") : ""}${row(made.keyFiles[0]!, `the agent's session, until ${until}`)}${row(made.keyFiles[1]!, `the gateway's own session, until ${until}`)}${row("gateway.json", "the settings, with each tool as the server defines it today")}${made.storage === undefined ? "" : row("records", "the recorded calls")}${made.ownHistory ? `\n${NEXT_KEY}\n` : `It uses the history ${made.historyFile}, which has two new agents, ${plan.agent} and ${plan.gatewayAgent}.\n`}
Nothing is allowed yet: every call will be refused until you grant it.
${plan.recordCalls ? `Allowed calls are recorded in the history.\n${REFUSED}\nThe history grows with each entry, and a long one makes the gateway start slower.`
    : `Allowed calls are not recorded in the history. With --record-calls they are; the history then grows with each call and the\ngateway starts slower.\n${REFUSED}`}
Of a refused call the history keeps which tool, when and why, not the arguments (a file's path, for example).
The gateway waits at most ${CALL_MS / 1000} seconds for a tool's answer. A slower call ends as OUTCOME_UNKNOWN with the reason UPSTREAM_TIMEOUT, though the tool
may have done its work. No setting makes this longer.

Next:
  1. Allow what you want to allow, one line for each tool. The command irontrellis comes in its own package:
     npm install -g irontrellis@next
     Then:
${made.grants.map((g) => `     ${grantCommand(made, g)}`).join("\n")}
  2. Put this command into your MCP client's settings, and remove the server's own entry there. If that entry stays, the agent
     can go around the gateway.
     irontrellis-mcp-gateway --config ${config}
${plan.upstream.env === undefined && plan.upstream.envReviewed === undefined ? "" : `     The gateway needs ${[...(plan.upstream.env ?? []), ...(plan.upstream.envReviewed ?? [])].join(", ")} in its environment; most clients have a field for that beside the command.\n`}  3. Both sessions end on ${until}. The gateway then refuses every call. To renew them, and then restart
     the client:
     irontrellis-mcp-gateway renew --config ${config} --fence
${made.storage === undefined ? "" : `  4. If this machine is started again while the gateway runs, this case does not start again before you have checked by hand that
     nothing else uses its records. Your client then only shows that the gateway failed. This command changes nothing; it says
     what to check and what to add once you have:
     irontrellis-mcp-ops recover-dead-host --storage ${shellWord(made.storage)}\n`}
The agent runs as you. It could read your owner key and give itself rights. For anything that matters keep the key elsewhere. In the
IronTrellis repository, read docs/CUSTODY.md.
`;
}
/** The same facts as one object. The server's texts are whole here and stand under names that say whose they are. */
export function createdJson(plan: CasePlan, found: Discovery, made: CreatedCase): Json {
  return { status: "CREATED", directory: made.directory, history: made.historyFile, config: made.configFile, keyFiles: made.keyFiles.map((f) => join(made.directory, f)), agent: made.agent, sessionsEnd: new Date(made.expiresAt).toISOString(),
    recordCalls: plan.recordCalls, environment: [...(plan.upstream.env ?? [])], environmentReviewed: [...(plan.upstream.envReviewed ?? [])], granted: [], grantCommands: made.grants.map((g) => grantCommand(made, g)), serveCommand: `irontrellis-mcp-gateway --config ${shellWord(made.configFile)}`,
    tools: found.tools.map((t) => ({ name: t.name, tool: t.tool, serverSaysReadOnly: t.readOnly, serverDescription: t.said ?? null, descriptionWritten: t.description !== undefined, serverDefinition: t.approval, givenToAgent: t.listing })), leftOut: found.leftOut.map((t) => ({ number: t.number, why: t.why, reason: LEFT_OUT[t.why] })) } as unknown as Json;
}
/** What a refused create left, for the refusal's own text: its folder is removed, but that can fail too; only a history that was there keeps what it got. */
let intoSharedHistory: CasePlan | undefined;
export const createEffect = (): Readonly<{ effect: "none" | "possible"; outcome?: string }> => intoSharedHistory !== undefined
  ? { effect: "possible", outcome: "Check whether the case folder remains. Keep it private until you have checked the history. The history may have a new agent or session from this command." + ` ${leftInHistory(intoSharedHistory.agent, intoSharedHistory.gatewayAgent)}.` } : { effect: "none" };
export async function createCommand(args: readonly string[], io: Readonly<{ out: (text: string) => void; err: (text: string) => void }>): Promise<void> {
  const { request, json } = parseCreate(args), plan = planCase(request);
  // Said before the program is started; with --json on stderr, so that stdout holds the one object.
  (json ? io.err : io.out)(planText(plan));
  const found = await discoverTools(plan);
  if (!json) io.out(toolsText(plan, found));
  intoSharedHistory = plan.history === undefined ? undefined : plan;
  const made = await writeCase(plan, found);
  io.out(json ? visibleJson(createdJson(plan, found, made)) + "\n" : createdText(plan, made));
}

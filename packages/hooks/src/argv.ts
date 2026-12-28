/**
 * The start step and the command graph use the same grammar. This module
 * has no imports. In particular, checking an init plan never loads Core.
 */
export type Options = { positionals: string[]; flags: Map<string, string | true>; problem?: string };
export const accountPlatform = process.platform === "darwin" || process.platform === "linux";
// Match identifiers() in Core's input.ts without loading Core during startup.
export const MAX_GRANT_ACTIONS = 32;
export function grantActionCountProblem(count: number): string | undefined {
  if (count > MAX_GRANT_ACTIONS) return `--allow accepts at most ${MAX_GRANT_ACTIONS} actions`;
  return undefined;
}
const CHOICES = ["status", "decline", "use-hook", "reset"];
type Rule = Readonly<{ words: number; switches: readonly string[]; values: readonly string[] }>;
const rule = (words: number, switches: string[] = [], values: string[] = []): Rule => ({ words, switches, values });
// words includes the command. Choose and session release also have a
// positional alternative to their switches, checked below.
export const COMMAND_GRAMMAR = new Map<string, Rule>([
  ["init", rule(1, ["i-understand-same-user-risk", "force", "verbose", "json"],
    ["agent", "dir", "history", "renew-connector", "history-id", "owner", "controller", "agent-id", "role", "connector-name", "allow", "expires"])],
  ["install", accountPlatform ?
    rule(2, ["write", "dry-run", "plugin", "client", "json", "break-stale-lock", "fail-open", "no-fail-open", "record-only", "remove"],
      ["scope", "dir", "account-policy"]) :
    rule(2, ["write", "dry-run", "allow-disabled", "json"], ["dir", "command", "replace-command"])],
  ["check", rule(3, ["json"], ["input", "dir"])],
  ["session list", rule(2, ["json"], ["dir"])],
  ["session release", rule(2, ["all"], ["dir", "host-id-hex"])],
  ["choose", rule(1, [...CHOICES, "json", "verbose"], ["dir"])],
  ["statusline", rule(1, [], ["dir"])],
  ["pin-runtime", rule(1)],
  ["daemon", rule(1, [], ["socket"])],
  ["help", rule(1)],
  ["version", rule(1)],
]);
const information = (name: string): boolean => name === "help" || name === "version";
const agents = ["claude-code", "codex", "cursor"];
export const identifier = (value: string): boolean => /^(?!.*\p{Cs})[^\u0000-\u001f\u007f]{1,128}$/u.test(value) && Buffer.byteLength(value) <= 256;
export const reservedHookId = (value: string): boolean => value.startsWith("grant-sha256:") || value.startsWith("tenure-sha256:");

/** `init --connector-name`: the characters and length a computer's name is folded to, so every later step takes the id it makes. */
export const connectorNameProblem = (value: string): string | undefined => reservedHookId(value) ? "reserved identifier prefix for --connector-name" :
  /^[a-z0-9.-]{1,64}$/.test(value) ? undefined : "--connector-name needs 1 to 64 characters from a-z, 0-9, . and -";

/** The CLI splits --resources on commas and trims each item after shell quoting. */
export function singleGrantResource(resource: string): boolean {
  return identifier(resource) && !resource.includes(",") && resource.trim() === resource;
}

const display = (name: string): string => /^[a-z0-9-]{1,60}$/.test(name) ? " --" + name : "";
const duration = /^\+(\d+)(ms|s|m|h|d)$/;
const units: Readonly<Record<string, number>> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };
// Check the written day before applying a time zone or a valid end-of-day 24:00.
// Date.parse can carry a nonexistent day into the following month.
function rolledDay(text: string): boolean {
  const date = /^(\d{4}-\d\d-(\d\d))(?:T|$)/.exec(text);
  if (!date) return false;
  const day = new Date(date[1]! + "T00:00:00Z").getUTCDate();
  return Number.isFinite(day) && day !== Number(date[2]);
}
export function expiryTime(text: string, now: number): number {
  const span = duration.exec(text);
  return span ? now + Number(span[1]) * units[span[2]!]! : /^\d+$/.test(text) ? Number(text) :
    /^\d{4}-\d\d-\d\d(?:T.*)?$/.test(text) && !rolledDay(text) ? Date.parse(text) : NaN;
}

// Keep simple IDs readable. A single ASCII argument also works for IDs with
// spaces or a leading hyphen. UTF-16LE preserves the exact JS string on all hosts.
export function sessionReleaseArgument(id: string): string {
  return /^[A-Za-z0-9_][A-Za-z0-9_:.+-]*$/.test(id) ? id : "--host-id-hex=" + Buffer.from(id, "utf16le").toString("hex");
}

export const parse = (argv: readonly string[]): Options => {
  const positionals: string[] = [], flags = new Map<string, string | true>();
  const options: Options = { positionals, flags };
  const command = argv[0] === "session" ? "session " + argv[1] : argv[0];
  const grammar = command === undefined ? undefined : COMMAND_GRAMMAR.get(command);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith("--")) {
      if (flags.size) options.problem ??= "positional arguments must precede options";
      if (!arg.trim() || arg.startsWith("-")) options.problem ??= "invalid argument";
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const name = eq < 0 ? arg.slice(2) : arg.slice(2, eq);
    const label = display(name);
    if (flags.has(name)) options.problem ??= "duplicate option" + label;
    if (grammar?.values.includes(name)) {
      const next = argv[i + 1];
      const value = eq >= 0 ? arg.slice(eq + 1) :
        next !== undefined && !next.startsWith("-") ? argv[++i]! : "";
      if (!value.trim()) options.problem ??= "--" + name + " needs a value";
      flags.set(name, value);
    } else {
      // Never consume a word after an unknown option. In particular an
      // unrecognized preview or target must not hide an agent or a path.
      if (!information(name) && !grammar?.switches.includes(name)) options.problem ??= "unknown option" + label;
      else if (eq >= 0) options.problem ??= "--" + name + " takes no value";
      flags.set(name, true);
    }
  }
  if (command === "session release" && flags.has("host-id-hex")) {
    const hex = flags.get("host-id-hex");
    if (flags.has("all") || positionals.length !== 2) options.problem ??= "choose exactly one session release target";
    else if (typeof hex !== "string" || !hex || hex.length % 4 !== 0 || /[^0-9a-f]/.test(hex))
      options.problem ??= "use the complete --host-id-hex value from session list";
    // Decode after parsing. The ID is always a single operand, never another option.
    else positionals.push(Buffer.from(hex, "hex").toString("utf16le"));
  }
  return options;
};
export const str = (o: Options, name: string): string | undefined => { const v = o.flags.get(name); return typeof v === "string" ? v : undefined; };
export const flag = (o: Options, name: string): boolean => o.flags.get(name) === true;

export function configurationProblem(o: Options): string | undefined {
  if (o.problem) return o.problem;
  const [first, second] = o.positionals;
  const info = flag(o, "help") || flag(o, "version");
  if (flag(o, "help") && flag(o, "version")) return "choose either --help or --version";
  if (first === undefined) return undefined;
  if (first === "uninstall") return "uninstall is not a supported command";
  if (first === "session" && second === undefined && info) return undefined;
  const command = first === "session" ? "session " + second : first;
  const grammar = COMMAND_GRAMMAR.get(command);
  if (!grammar) {
    if (first === "session") return "session needs list or release";
    if (first === "plugin" || agents.includes(first)) {
      const count = first === "plugin" ? 3 : 2;
      if (o.flags.size || o.positionals.length !== count) return "the hook entry needs only its agent and event";
      if (first === "plugin" && second !== "claude-code") return "the plugin requires claude-code";
      return undefined;
    }
    return "unknown command or agent";
  }
  if (first === "install" && flag(o, "break-stale-lock")) {
    if (process.platform !== "linux" && process.platform !== "darwin") return "lock review requires macOS or Linux";
    return o.positionals.length === 1 && [...o.flags.keys()].every(k => k === "break-stale-lock" || k === "write") ?
      undefined : "use install --break-stale-lock with only the optional --write flag";
  }
  const numbered = first === "choose" && second !== undefined;
  const releaseId = command === "session release" && !flag(o, "all");
  const words = grammar.words + Number(numbered || releaseId);
  if (o.positionals.length > words) return "unexpected argument for " + command;
  if (!info && o.positionals.length < words) return releaseId ? "session release needs a host session id or --all" : "missing argument for " + command;
  if (first === "install" || first === "check" || first === "init") {
    const agent = first === "init" ? str(o, "agent") : second;
    if (agent !== undefined && !agents.includes(agent)) return "the agent must be one of " + agents.join(", ");
  }
  if (first === "install" && accountPlatform && !info) {
    if (flag(o, "client") && flag(o, "plugin")) return "choose only one route";
    const remove = flag(o, "remove");
    if (flag(o, "client") && !remove) return "--client is not available in this release";
    const scope = str(o, "scope");
    if (scope !== "project" && scope !== "user") return "install requires --scope project or --scope user";
    if (scope === "project" && (!str(o, "dir") || o.flags.has("account-policy")))
      return "use --scope project with --dir <project> and no --account-policy";
    if (scope === "user" && (!str(o, "account-policy") || o.flags.has("dir")))
      return "use --scope user with --account-policy <file> and no --dir";
    if (flag(o, "plugin") && second !== "claude-code") return "--plugin requires claude-code";
    if (flag(o, "fail-open") && flag(o, "no-fail-open")) return "choose either --fail-open or --no-fail-open";
    if (remove) {
      if (flag(o, "fail-open") || flag(o, "no-fail-open") || flag(o, "record-only"))
        return "--remove cannot change the error policy or use --record-only";
      if (!str(o, scope === "project" ? "dir" : "account-policy")?.startsWith("/"))
        return "--remove requires the exact absolute path recorded at installation";
    }
    if (flag(o, "record-only")) {
      if (!flag(o, "no-fail-open")) return "--record-only requires --no-fail-open";
      if (!str(o, scope === "project" ? "dir" : "account-policy")?.startsWith("/"))
        return "--record-only requires the exact absolute path recorded at installation";
    }
    if (flag(o, "dry-run") && flag(o, "write")) return "choose either --dry-run or --write";
  }
  if (first === "init") {
    if (o.flags.has("renew-connector") || o.flags.has("history-id")) {
      if (!/^hooks:[a-z0-9.-]{1,64}(:connector)?$/.test(str(o, "renew-connector") ?? "") ||
          !str(o, "history") || !/^0x[0-9a-f]{64}$/.test(str(o, "history-id") ?? "") ||
          ![...o.flags.keys()].every(key => ["renew-connector", "history", "history-id", "json"].includes(key)))
        return "use init --renew-connector <connector agent> --history <absolute path> --history-id <verified ID> with optional --json";
      return undefined;
    }
    for (const name of ["owner", "controller", "agent-id", "role"]) {
      const value = str(o, name);
      if (value !== undefined && !identifier(value)) return "invalid identifier for --" + name;
      if (value !== undefined && reservedHookId(value)) return "reserved identifier prefix for --" + name;
    }
    const connector = str(o, "connector-name");
    const connectorProblem = connector === undefined ? undefined : connectorNameProblem(connector);
    if (connectorProblem) return connectorProblem;
    const allow = str(o, "allow")?.split(",").map(a => a.trim());
    if (allow && (!allow.every(identifier) || new Set(allow).size !== allow.length)) return "--allow needs distinct action names";
    const countProblem = grantActionCountProblem(allow?.length ?? 0);
    if (countProblem) return countProblem;
    const expires = str(o, "expires");
    if (expires !== undefined) {
      const time = expiryTime(expires, Date.now());
      if (Number.isNaN(time) && rolledDay(expires)) return "--expires needs a valid calendar date";
      if (!Number.isSafeInteger(time) || time < 0 || time > 8_640_000_000_000_000) return "--expires needs milliseconds, an ISO-8601 date or a duration like +7d";
      if (allow === undefined) return "--expires sets the end of the grant that --allow makes. Add --allow, or leave --expires out";
    }
  }
  if (first === "choose") {
    if (numbered && !["1", "2", "3"].includes(second!)) return "choose expects 1, 2 or 3";
    const count = CHOICES.filter(name => flag(o, name)).length + Number(numbered);
    if (count > 1 || (!count && !info)) return "choose needs exactly one choice";
    if (flag(o, "verbose") && second !== "2") return "--verbose is for choose 2";
    if (flag(o, "json") && !flag(o, "status")) return "--json is for choose --status";
  }
  return undefined;
}

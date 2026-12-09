/**
 * The hook command's tiny option parser. It has no dependencies, so the start step's plan parses with it before the command graph
 * loads (Astra-Sec finding 2, AS-2); cli.ts parses with the same.
 */
export type Options = { positionals: string[]; flags: Map<string, string | true> };
export const parse = (argv: readonly string[]): Options => {
  const positionals: string[] = [], flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith("--")) { positionals.push(arg); continue; }
    const eq = arg.indexOf("=");
    const name = eq < 0 ? arg.slice(2) : arg.slice(2, eq);
    if (eq >= 0) { flags.set(name, arg.slice(eq + 1)); continue; }
    const next = argv[i + 1];
    if (BOOLEAN.has(name) || next === undefined || next.startsWith("--")) flags.set(name, true);
    else { flags.set(name, next); i += 1; }
  }
  return { positionals, flags };
};
const BOOLEAN: ReadonlySet<string> = new Set(["write", "dry-run", "allow-disabled", "force", "json", "help", "version", "i-understand-same-user-risk", "all", "verbose"]);
export const str = (o: Options, name: string): string | undefined => { const v = o.flags.get(name); return typeof v === "string" ? v : undefined; };
export const flag = (o: Options, name: string): boolean => o.flags.get(name) === true;

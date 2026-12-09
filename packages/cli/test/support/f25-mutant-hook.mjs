// f25 (SPEC-F25-02 section 17): the source mutants of the briefing tests, applied to the BUILT modules (the CLI is spawned from
// dist) through a module load hook: node --import <this file>, with IT_F25_MUTANT naming the mutants and IT_F25_MUTANT_LOG a
// file where each applied mutant is written. Each fragment must match exactly once in its module, or the process exits 97, so a
// contrast can never pass vacuously; the test then checks the log names every mutant it asked for.
import { appendFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { MUTANTS } from "./f25-mutants.mjs";

const names = (process.env.IT_F25_MUTANT ?? "").split(",").filter((n) => n !== "");
const wanted = names.flatMap((name) => {
  const list = MUTANTS[name];
  if (list === undefined) { process.stderr.write("F25-MUTANT-UNKNOWN " + name + "\n"); process.exit(97); }
  return list.map(([file, from, to]) => ({ name, file, from, to }));
});
registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context);
    const mine = wanted.filter((m) => url.endsWith(m.file));
    if (mine.length === 0) return result;
    let source = typeof result.source === "string" ? result.source : Buffer.from(result.source).toString("utf8");
    for (const m of mine) {
      const count = source.split(m.from).length - 1;
      if (count !== 1) { process.stderr.write("F25-MUTANT-NOT-APPLIED " + m.name + " (" + count + " matches in " + m.file + ")\n"); process.exit(97); }
      source = source.replace(m.from, () => m.to);
      if (process.env.IT_F25_MUTANT_LOG) appendFileSync(process.env.IT_F25_MUTANT_LOG, m.name + "\n");
    }
    return { ...result, source };
  },
});

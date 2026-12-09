// f25 (SPEC-F25-02 test 55): an INSTRUMENT, not a contrast. Loaded with node --import, it points the built CLI's shipped
// known-issues list (dist/briefing-commands.js KNOWN_ISSUES_FILE) at the file IT_F25_KI_FILE names, so a test can give the
// command a list with one more entry without touching packages/cli/known-issues.json. The fragment must match exactly once,
// or the process exits 97; each application is written to IT_F25_KI_LOG, so a run can show the instrument took effect.
import { appendFileSync } from "node:fs";
import { registerHooks } from "node:module";

const FILE = "/packages/cli/dist/briefing-commands.js";
const FROM = 'fileURLToPath(new URL("../known-issues.json", import.meta.url))';
const TO = '(process.env.IT_F25_KI_FILE ?? fileURLToPath(new URL("../known-issues.json", import.meta.url)))';
registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context);
    if (!decodeURIComponent(url).replaceAll("\\", "/").endsWith(FILE)) return result;
    const source = typeof result.source === "string" ? result.source : Buffer.from(result.source).toString("utf8");
    const count = source.split(FROM).length - 1;
    if (count !== 1) { process.stderr.write("F25-KI-HOOK-NOT-APPLIED (" + count + " matches in " + FILE + ")\n"); process.exit(97); }
    if (process.env.IT_F25_KI_LOG) appendFileSync(process.env.IT_F25_KI_LOG, "known-issues-file\n");
    return { ...result, source: source.replace(FROM, () => TO) };
  },
});

// Astra-Sec finding 2 (AS-2; SPEC-HEAP-SELF-RAISE-05 R1): the evaluation-time observer of the start-module tests. A test runs
// this file as the entry in place of a command's bin (HEAPB_EVAL_BIN); the restart re-runs it, since it is argv[1]. It records
// one line per process image, with the restart marker as the image starts, and, through a module hook registered at run time
// (not a preload: nothing is added to the start options the step reads), one line per module as that module's own code starts
// to run, with the marker as it is then (HEAPB_EVAL_LOG). Each probe is put in front of the module's code (after a "#!" line), so
// it runs once the module's imports have evaluated and before anything of its own.
import { appendFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

const log = process.env.HEAPB_EVAL_LOG, self = import.meta.url;
appendFileSync(log, JSON.stringify({ image: true, marker: process.env.IRONTRELLIS_HEAP_RAISE ?? null }) + "\n");
const probe = (url) => "process.getBuiltinModule(\"node:fs\").appendFileSync(" + JSON.stringify(log) + ", JSON.stringify({ url: " + JSON.stringify(url)
  + ", marker: process.env.IRONTRELLIS_HEAP_RAISE ?? null }) + \"\\n\");";
registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    if (!url.startsWith("file:") || url === self || loaded.format !== "module" || loaded.source == null) return loaded;
    const text = typeof loaded.source === "string" ? loaded.source : Buffer.from(loaded.source).toString("utf8");
    const at = text.startsWith("#!") ? text.indexOf("\n") + 1 : 0;
    return { ...loaded, source: text.slice(0, at) + probe(url) + text.slice(at) };
  },
});
await import(pathToFileURL(process.env.HEAPB_EVAL_BIN).href);

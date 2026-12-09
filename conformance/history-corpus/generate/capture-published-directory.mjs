// Run with the unpacked, integrity-checked public @ramex-labs/continuity@0.3.0-preview.10 SDK.
// Arguments are its package directory, a fresh neutral output directory, and the frozen E6 input folder.
import {copyFileSync, mkdirSync, readFileSync, writeFileSync} from "node:fs";
import {join, resolve} from "node:path";
import {pathToFileURL} from "node:url";
const [sdk, destination, input] = process.argv.slice(2).map(arg => resolve(arg));
const pkg = JSON.parse(readFileSync(join(sdk, "package.json")));
if (pkg.name !== "@ramex-labs/continuity" || pkg.version !== "0.3.0-preview.10") throw new Error("wrong historical SDK");
const writer = await import(pathToFileURL(join(sdk, "dist/core-0.3/src/history-store/index.js")));
mkdirSync(destination, {mode: 0o700});
const sourceFile = join(destination, "history.jsonl");
copyFileSync(join(input, "portable.jsonl"), sourceFile);
const planFile = join(destination, "plan.json");
const expectedHead = JSON.parse(readFileSync(join(input, "plan.json"))).sourceHead;
writer.prepareMigration({sourceFile, targetDirectory: join(destination, "store"), planFile, expectedHead,
  configurationFiles: [join(destination, "binding.json")], artifactFiles: [], quiesced: true});
writer.stageMigration(planFile, {quiesced: true});
const active = writer.activateMigration(planFile, {quiesced: true});
const marker = JSON.parse(readFileSync(sourceFile));
const result = {package: pkg.name, version: pkg.version, migrationId: marker.migrationId, instance: marker.instance,
  head: active.history.head, count: active.history.eventCount, dispatchReady: writer.inspectMigration(planFile).dispatchReady};
if (!result.dispatchReady || result.head.hash !== expectedHead.hash) throw new Error("writer did not activate at the expected head");
writeFileSync(join(destination, "writer.json"), JSON.stringify(result, null, 2) + "\n", {flag: "wx"});
console.log(JSON.stringify(result));

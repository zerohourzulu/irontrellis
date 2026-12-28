#!/usr/bin/env node
/**
 * `irontrellis-evidence-demo /absolute/private/gateway.json`: starts the
 * server over stdio with the SDK client (protocol revision 2026-07-28), lists its tool and collects the same
 * operation twice (RECORDED, then RECONCILIATION_ONLY).
 */
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { SERVER_INFO, TOOL_NAME, recordEvidenceCommandRefusal } from "./server.ts";
import { describeConfigError, loadWitnessedEvidenceTool } from "./config.ts";
import { isEntryPoint } from "./entry.ts";

/**
 * The evidence server's environment: the SDK's default one (getDefaultEnvironment: HOME, PATH and the like) and every IRONTRELLIS_*
 * setting of this process (its IronTrellis home, its witness policy, ...), so the server it starts keeps this operator's state and
 * records where this process does. A test seam (IRONTRELLIS_TEST_*) never rides along into the child. (Without it the SDK's
 * default dropped IRONTRELLIS_HOME, and the server wrote to the default home: a split state.)
 */
export const serverEnvironment = (env: Readonly<Record<string, string | undefined>> = process.env): Record<string, string> => ({
  ...getDefaultEnvironment(),
  ...Object.fromEntries(Object.entries(env).filter((e): e is [string, string] => e[1] !== undefined && /^IRONTRELLIS_/.test(e[0]) && !/^IRONTRELLIS_TEST_/.test(e[0]))),
});

export async function runDemo(configFile: string, log: (line: string) => void = console.log): Promise<void> {
  const client = new Client({ name: "irontrellis-example-client", version: "1.0.0" }, { versionNegotiation: { mode: { pin: "2026-07-28" } } });
  const transport = new StdioClientTransport({ command: process.execPath, args: [fileURLToPath(new URL("./server.js", import.meta.url)), "--config", configFile], stderr: "pipe", env: serverEnvironment() });
  try {
    await client.connect(transport);
    log("Tools: " + (await client.listTools()).tools.map((t) => t.name).join(", "));
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await client.callTool({ name: TOOL_NAME, arguments: { operationId: "example:collection", resource: "incident:42" } });
      log(JSON.stringify(result.structuredContent ?? result.content, null, 2));
    }
  } finally {
    await client.close();
  }
}

const USAGE = `◆ IronTrellis evidence demo

Usage: irontrellis-evidence-demo /absolute/private/gateway.json
       irontrellis-evidence-demo --help | --version

Starts the evidence server with that configuration over stdio, lists its tool and
collects the same operation twice (RECORDED, then RECONCILIATION_ONLY). Create a
configuration first with irontrellis-evidence-setup <new-directory>.

A refusal is one JSON line on stderr, exit code 2: {"status":"REFUSED","reason":<CODE>,"detail":<why>}
`;
const refuse = (reason: string, detail: string, usage = false): void => {
  if (usage) process.stderr.write(USAGE);
  // f22 step 5 (G12): keys added only: the next step and the effect sentence.
  process.stderr.write(JSON.stringify({ status: "REFUSED", reason, ...(detail === "" ? {} : { detail }), nextStep: usage ? "Run irontrellis-evidence-demo <gateway.json> with the configuration irontrellis-evidence-setup wrote." : reason === "GATEWAY_CONFIGURATION_UNAVAILABLE" ? "Fix the configuration the detail names (irontrellis-evidence-setup <new-directory> writes a fresh one), then run the demo again." : "Run the demo again; if it fails again, report this to the maintainers.", outcome: "Nothing was dispatched." }) + "\n");
  process.exitCode = 2;
  // f25 P2: one operator-record line after the refusal is written (USAGE is not persisted, P4).
  recordEvidenceCommandRefusal("demo", reason);
};

/** The `irontrellis-evidence-demo` command line. Called without `await` below, so this module (and the package index) has no top-level await and `require()` of the package works. */
export async function cli(args: readonly string[]): Promise<void> {
  if (args.length === 1 && args.some((a) => a === "--help" || a === "-h" || a === "help")) process.stdout.write(USAGE);
  else if (args.length === 1 && args[0] === "--version") process.stdout.write(`irontrellis-evidence-demo ${SERVER_INFO.version}\n`);
  else if (args.length !== 1) refuse("USAGE", args.length === 0 ? "missing the path of gateway.json" : "expected exactly one configuration path", true);
  else if (args[0]!.startsWith("-")) refuse("USAGE", `unknown option ${JSON.stringify(args[0]!.slice(0, 64))}`, true);
  else {
    // Check the configuration here first, so a wrong path or file is reported with its cause instead of a closed connection.
    let ready = true;
    try {
      await loadWitnessedEvidenceTool(args[0]!);
    } catch (error) {
      ready = false;
      refuse("GATEWAY_CONFIGURATION_UNAVAILABLE", describeConfigError(error));
    }
    if (ready) {
      try {
        await runDemo(args[0]!);
      } catch (error) {
        refuse("DEMO_FAILED", error instanceof Error ? error.message.slice(0, 300) : "the demo could not complete");
      }
    }
  }
}
if (isEntryPoint(import.meta.url)) void cli(process.argv.slice(2));

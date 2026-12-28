// A small MCP server over stdio without any library, for the rows of `create`: what it offers and how it behaves come from the JSON
// file named first ({ tools, stay, exit, noise }). It writes one line into <file>.log for each request, so a row can say what it was asked.
import { appendFileSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
const file = process.argv[2], says = JSON.parse(readFileSync(file, "utf8")), log = (text) => appendFileSync(file + ".log", text + "\n");
log("start " + (process.env.NOTES_TOKEN === undefined ? "without" : "with") + " NOTES_TOKEN; UNNAMED_TOKEN " + (process.env.UNNAMED_TOKEN === undefined ? "absent" : "present"));
if (says.exit !== undefined) process.exit(says.exit);
if (says.noise !== undefined) process.stdout.write(says.noise);
createInterface({ input: process.stdin }).on("line", (line) => {
  const m = JSON.parse(line); log(m.method);
  if (says.stay || m.id === undefined) return;
  const result = m.method === "initialize" ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "notes", version: "1" } }
    : m.method === "tools/list" ? { tools: says.tools, ...(says.nextCursor === undefined ? {} : { nextCursor: says.nextCursor }) }
      : { content: [{ type: "text", text: "synthetic reply of " + m.params?.name }] };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\n");
}).on("close", () => process.exit(0));

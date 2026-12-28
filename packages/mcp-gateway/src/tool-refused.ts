/**
 * A server can change after the operator approved its tools: a tool has another definition, or the list is too long or names a tool twice. Then
 * every call is refused before anything is sent (upstream.ts verify), also after a restart. This file says so to the operator, once for each
 * tool and start. It decides nothing. A line holds names only: the server's and the tool's as gateway.json has them, and the parts from the
 * closed list below. What the server says now is not approved, and none of it is repeated.
 */
import { same, type Json } from "./data.ts";

const PARTS = ["inputSchema", "outputSchema", "annotations", "execution"] as const;
const equal = (a: unknown, b: unknown): boolean => { try { return same({ value: a ?? null }, { value: b ?? null }); } catch { return false; } }; // what can't be read isn't what was approved
/** The parts of an approval that differ. */
export function approvalChanges(before: Json, now: Json): readonly string[] {
  return PARTS.filter((part) => !equal(before[part], now[part]))
    .map((part) => `"${part}" ${before[part] === undefined ? "was added" : now[part] === undefined ? "was taken out" : "changed"}`);
}
const LINES = Object.freeze({
  TOOL_CHANGED: { detail: "the server no longer lists this tool as it was approved in gateway.json; every call of it is refused and nothing is sent, also after a restart",
    nextStep: "Find out what changed in the server. To approve the tool as it is now, follow docs/OPERATIONS.md, \"When a tool of the server has changed\", and read the new definition before you copy it." },
  CATALOG_LIMIT: { detail: "the server now lists more than 64 tools, or lists them on more than one page; the gateway cannot check such a list, so every call of every tool of this server is refused and nothing is sent, also after a restart",
    nextStep: "gateway.json cannot shorten the server's list. Make the server offer fewer tools with its own settings, or go back to its older version, then restart the MCP client." },
  CATALOG_CONFLICT: { detail: "the server now lists two tools of the same name; the gateway cannot tell which one was approved, so every call of every tool of this server is refused and nothing is sent, also after a restart",
    nextStep: "gateway.json cannot change the server's list. Make the server offer each name once with its own settings, or go back to its older version, then restart the MCP client." },
});
/** Lines about refused checks, each said once in the gateway's life. */
export class RefusedToolWatch {
  readonly #told = new Set<string>();
  /** `code`: why the check was refused; `now`: the tool's definition today, absent when the server no longer lists it. */
  line(upstream: string, code: string | undefined, approved: Json & Readonly<{ name: string }>, now: Json | undefined): string | undefined {
    if (code !== "TOOL_CHANGED" && code !== "CATALOG_LIMIT" && code !== "CATALOG_CONFLICT") return undefined;
    const tool = code === "TOOL_CHANGED" ? approved.name : undefined, key = JSON.stringify([code, upstream, tool ?? null]);
    if (this.#told.has(key)) return undefined;
    this.#told.add(key);
    return JSON.stringify({ notice: code, upstream, ...(tool === undefined ? {} : { tool, changes: now === undefined ? ["the server no longer lists it"] : approvalChanges(approved, now) }), ...LINES[code] }) + "\n";
  }
}

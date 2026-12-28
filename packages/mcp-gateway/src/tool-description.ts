/**
 * The approved description of a tool: what the operator lets the agent read about it. The gateway shows its own fixed sentence,
 * then this text from gateway.json, and never a server's present text: a description steers an agent. When the server
 * later describes the tool in other words than at the approval, the operator gets one line on stderr for each tool and start, and
 * calls go on: a program can change what it does without changing its text, so refusing here would only look like protection.
 * "Than at the approval" is judged by a digest of the server's text of that day ("descriptionDigest"), never against the
 * operator's own text: one written by hand would differ at every start, and a line that always comes is one nobody reads.
 */
import { createHash } from "node:crypto";
import { printable } from "@ramex-labs/irontrellis/internal-operator";
import { check } from "./data.ts";

export const MAX_DESCRIPTION = 1000;
/** A server's text as one line: every run of white space is one space. */
const oneLine = (text: string): string => text.replace(/\s+/gu, " ").trim();
/** The text as gateway.json may hold it, or undefined: too long, empty, or with characters a reader of the file would not see. */
export function approvableDescription(text: unknown): string | undefined {
  if (typeof text !== "string") return undefined;
  const line = oneLine(text);
  return line !== "" && [...line].length <= MAX_DESCRIPTION && printable(line, MAX_DESCRIPTION) === line ? line : undefined;
}
/** The digest of what a server says about a tool, as one line; a tool without a text has the digest of the empty one. */
export const descriptionDigest = (text: unknown): string => createHash("sha256").update(typeof text === "string" ? oneLine(text) : "").digest("hex");
export function checkDescription(value: unknown, digest: unknown, where: string): void {
  check(digest === undefined || (typeof digest === "string" && /^[0-9a-f]{64}$/.test(digest)), "INVALID_INPUT", `${where}: "descriptionDigest" must be the 64 digits (0-9, a-f) the gateway prints or create writes`);
  if (value === undefined) return;
  check(typeof value === "string" && approvableDescription(value) === value, "INVALID_INPUT",
    `${where}: "description" must be one line of at most ${MAX_DESCRIPTION} characters, without control or invisible characters and without double spaces`);
}
/** What the agent reads. Without an approved text it is the fixed sentence, unchanged. */
export const describedTool = (fixed: string, approved: string | undefined): string => approved === undefined ? fixed : `${fixed} Description: ${approved}`;

type Described = Readonly<{ name: string; upstream: string; tool: string; description?: string; descriptionDigest?: string }>;
/** One line for each configured tool whose server now describes it in other words than at the approval; each said once in the
 * gateway's life. A text without a digest cannot be judged: one line for each server says how to add it, and nothing is reported. */
export class DescriptionWatch {
  readonly #tools: readonly Described[];
  readonly #told = new Set<string>();
  readonly #hinted = new Set<string>();
  constructor(tools: Iterable<Described>) { this.#tools = [...tools].filter((t) => t.description !== undefined || t.descriptionDigest !== undefined); }
  /** `listed`: the tools the server lists now. Nothing of the server's text is in a line: it is not approved, and it is foreign. */
  lines(upstream: string, listed: readonly Readonly<{ name: string; description?: unknown }>[]): string[] {
    const out: string[] = [], without: Record<string, string> = {};
    for (const t of this.#tools) {
      if (t.upstream !== upstream || this.#told.has(t.name)) continue;
      const now = listed.find((l) => l.name === t.tool);
      if (now === undefined) continue;
      const digest = descriptionDigest(now.description);
      if (t.descriptionDigest === undefined) { without[t.name] = digest; continue; }
      if (digest === t.descriptionDigest) continue;
      this.#told.add(t.name);
      out.push(JSON.stringify({ notice: "TOOL_DESCRIPTION_DIFFERS", upstream, tool: t.name, detail: "the server describes this tool in other words than when it was approved; agents still read what gateway.json says, and calls go on", digest,
        nextStep: "Look at what the server says now and whether the tool still does what you approved. Then change \"description\" in gateway.json if you want to, and write the digest of this line into \"descriptionDigest\"." }) + "\n");
    }
    if (Object.keys(without).length > 0 && !this.#hinted.has(upstream)) {
      this.#hinted.add(upstream);
      out.push(JSON.stringify({ notice: "TOOL_DESCRIPTION_NOT_WATCHED", upstream, detail: "gateway.json has a \"description\" but no \"descriptionDigest\" for these tools, so a change of the server's own text is not reported", digests: without,
        nextStep: "Read what the server says about these tools now. If it is what you approved, write each digest into \"descriptionDigest\" of its tool in gateway.json; this line then stops." }) + "\n");
    }
    return out;
  }
}

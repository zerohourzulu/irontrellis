/**
 * Lines Core has for the operator of the program it runs in. Core is a library: it sets no listener on the program's streams and decides
 * nothing about them. A program that wants the lines gives Core a function; irontrellis-mcp-gateway gives the one its own lines use.
 */
export type OperatorOutput = (line: string) => void;
let output: OperatorOutput | undefined;

/**
 * The function that takes each line (with its line break); undefined takes it away again. It should return at once. With `onlyIfNone` a
 * function that is there already stays: a part of the program, such as the gateway, offers its own and never replaces the program's.
 */
export function setOperatorOutput(write: OperatorOutput | undefined, options: Readonly<{ onlyIfNone?: boolean }> = {}): void {
  if (options.onlyIfNone !== true || output === undefined) output = write;
}

/** Hands `line` to the program's function; without one, to `otherwise`, or nowhere. Never throws: a line changes no result. */
export function tellOperator(line: string, otherwise?: (line: string) => void): void {
  try { (output ?? otherwise)?.(line); } catch { /* best effort */ }
}
/** For the lines Core has always written itself (a lost refusal count, a lock file that stays): unchanged without a function. */
export const toStandardError = (line: string): void => { process.stderr.write(line); };

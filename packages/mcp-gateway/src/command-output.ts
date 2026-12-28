/**
 * The output of a command that ends by itself (create, renew). A pipe takes only what fits, Node keeps the rest, and process.exit would
 * throw it away: the command ends when its output is written. A reader that goes away doesn't stop the command in the middle of its work;
 * the command then finishes and says that not all of its output arrived.
 */
export type CommandOutput = Readonly<{ out: (text: string) => void; err: (text: string) => void; end: () => Promise<number> }>;
export function commandOutput(command: string, stdout: NodeJS.WriteStream = process.stdout, stderr: NodeJS.WriteStream = process.stderr): CommandOutput {
  let lost = false;
  stdout.on("error", () => { lost = true; });
  stderr.on("error", () => {});
  // The callback has the error before the stream's own "error" event comes.
  const written = (stream: NodeJS.WriteStream): Promise<boolean> => new Promise((done) => { stream.write("", (error) => done(error === undefined || error === null)); });
  return {
    out: (text) => { stdout.write(text); }, err: (text) => { stderr.write(text); },
    /** Waits until everything is written; the exit code. */
    async end() {
      if (!await written(stdout)) lost = true;
      if (lost) stderr.write(JSON.stringify({ notice: "OUTPUT_NOT_WRITTEN", detail: `${command} finished its work, but whatever read its output stopped before the end` }) + "\n");
      await written(stderr);
      return lost ? 1 : 0;
    },
  };
}

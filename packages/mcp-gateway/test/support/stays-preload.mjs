// Loaded into a server program with --import: the program then goes on after the end of its input, as some servers do (at most two
// minutes, so that no row can leave one for good). Options (JSON in the query): `pids`, the file it adds its process id to; `endsAfter`,
// the milliseconds after the end of its input when it ends after all; `pause`, a tool's reply is written in two parts with so many
// milliseconds between them; `noise`, a tool's reply is a line that is not JSON.
import { appendFileSync } from "node:fs";

const says = JSON.parse(new URL(import.meta.url).searchParams.get("says")), write = process.stdout.write.bind(process.stdout), exit = process.exit.bind(process);
appendFileSync(says.pids, process.pid + "\n");
setTimeout(() => exit(0), 120_000);
process.exit = () => {};
if (says.endsAfter !== undefined) process.stdin.once("end", () => setTimeout(() => exit(0), says.endsAfter));
process.stdout.write = (chunk, ...rest) => {
  const line = chunk.toString();
  if (!line.includes('"content":[')) return write(chunk, ...rest);
  if (says.noise === true) return write("this is not JSON\n", ...rest);
  if (says.pause === undefined) return write(chunk, ...rest);
  const half = Math.floor(line.length / 2);
  setTimeout(() => write(line.slice(half)), says.pause);
  return write(line.slice(0, half), ...rest);
};

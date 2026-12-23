// Preload for a CLI child (node --import): its clocks jump forward by DEADLINE_JUMP_MS once the file DEADLINE_JUMP_FILE exists.
// NEXT-RELEASE 21 (c): a test of "the co-signing deadline passes AFTER the request was published" gives the command a long
// deadline, waits for the request file, then makes the deadline pass. A short real deadline raced the machine instead.
// Both clocks move: the command's deadline is the earlier of Date.now() and performance.now() (cosign.ts remainingMs).
import { existsSync } from "node:fs";

const file = process.env.DEADLINE_JUMP_FILE, ms = Number(process.env.DEADLINE_JUMP_MS);
if (!file || !(ms > 0)) throw new Error("deadline-jump.mjs needs DEADLINE_JUMP_FILE and DEADLINE_JUMP_MS");
const watch = setInterval(() => {
  if (!existsSync(file)) return;
  clearInterval(watch);
  const wall = Date.now, mono = performance.now.bind(performance);
  Date.now = () => wall() + ms;
  performance.now = () => mono() + ms;
}, 20);
watch.unref(); // it never keeps the command alive

// The configuration side of leaving-upstream.mjs: one upstream of a case, started through that program.
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PROGRAM = fileURLToPath(new URL("./leaving-upstream.mjs", import.meta.url));
export function leavingUpstream(directory, upstreams, id) {
  const leaveFile = join(directory, "leave"), goneFile = join(directory, "gone");
  /** The server's process is gone, and this process has been told so. */
  const over = () => { if (!existsSync(goneFile)) return false; const pid = Number(readFileSync(goneFile, "utf8")); if (!(pid > 0)) return false; try { process.kill(pid, 0); return false; } catch { return true; } };
  return {
    upstreams: upstreams.map((u) => (u.id === id ? { ...u, args: [PROGRAM, leaveFile, goneFile, ...u.args] } : u)),
    /** It ends before a call reaches it. */
    leaves: () => existsSync(leaveFile) && readFileSync(leaveFile, "utf8") !== "answer",
    leave: (how = "") => writeFileSync(leaveFile, how),
    /** The program that still holds its output, if one was left, is ended. */
    release: () => { try { process.kill(Number(readFileSync(goneFile + ".holder", "utf8"))); } catch { /* none, or gone */ } },
    stay: () => { rmSync(leaveFile); rmSync(goneFile, { force: true }); },
    async ended() {
      for (let i = 0; i < 3000; i++) { if (over()) { await new Promise((resolve) => setTimeout(resolve, 100)); return; } await new Promise((resolve) => setTimeout(resolve, 10)); }
      throw new Error("the server did not end");
    },
  };
}

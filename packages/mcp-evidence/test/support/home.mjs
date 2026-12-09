// MR-464 (the Coordinator's real-home rule): a child this package's tests start gets its own home and IronTrellis home, never the
// account's. MCP's StdioClientTransport starts its server with a short default environment (HOME, PATH, USER and the like, no
// IRONTRELLIS_HOME), so without this a refusal the server records went to <real home>/.irontrellis (pre95, test129).
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./tmp.mjs";

/** The environment for a child: this process's, with a fresh home (HOME, USERPROFILE; HOMEDRIVE and HOMEPATH on Windows) and
 * IRONTRELLIS_HOME inside it. The folder is removed after the test file. */
export function ownHomeEnv(extra = {}) {
  const home = tracked(mkdtempSync(join(tmpdir(), "ite-home-")));
  const env = { ...process.env, HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: join(home, ".irontrellis"), ...extra };
  if (process.platform === "win32" && /^[A-Za-z]:/.test(home)) { env.HOMEDRIVE = home.slice(0, 2); env.HOMEPATH = home.slice(2); }
  return env;
}

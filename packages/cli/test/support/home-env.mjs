// MR-464 (the Coordinator's rule): a test never runs against the account's real profile. The one helper is the hooks package's
// (HOME, USERPROFILE and, on Windows, HOMEDRIVE and HOMEPATH set to the test's own folder); the cli tests use it from here.
import { after } from "node:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { homeEnv } from "../../../hooks/test/support/home-env.mjs";
export { homeEnv };

/**
 * MR-464 (the suite guard): gives this whole test file its own home. HOME, USERPROFILE (and HOMEDRIVE/HOMEPATH on Windows) and
 * IRONTRELLIS_HOME point at a fresh folder in this process, so every CLI, hook or server the file starts inherits them and
 * nothing is written into the real profile (~/.irontrellis: briefings, operator records, the operator state). Restored, and the
 * folder removed, after the file's tests. Call once at the top of a test file. Returns the home.
 */
export function isolateHome(prefix = "it-home-") {
  const home = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  mkdirSync(join(home, ".irontrellis"), { mode: 0o700 });
  const vars = { ...homeEnv(home), IRONTRELLIS_HOME: join(home, ".irontrellis") };
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  Object.assign(process.env, vars);
  after(() => {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    rmSync(home, { recursive: true, force: true, maxRetries: 10 });
  });
  return home;
}

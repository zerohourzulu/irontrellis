// MR-464 (the Coordinator's rule): a test never runs against the account's real profile. Its home is a folder it made, given in
// every variable a process reads it from: HOME (POSIX, and IronTrellis's own code), USERPROFILE (Windows: os.homedir() reads it,
// not HOME) and, on Windows, HOMEDRIVE and HOMEPATH. The same rule as packages/hooks/test/support/home-env.mjs (core and cli tests
// use this copy; core does not depend on the hooks package).
const HOME_VARS = ["HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH"];
export function homeEnv(home) {
  const env = { HOME: home, USERPROFILE: home };
  if (process.platform === "win32" && /^[A-Za-z]:/.test(home)) { env.HOMEDRIVE = home.slice(0, 2); env.HOMEPATH = home.slice(2) || "\\"; }
  return env;
}
/** Points this process's home variables at `home` (all of them, as homeEnv); returns the function that restores each as it was. */
export function setProcessHome(home) {
  const saved = Object.fromEntries(HOME_VARS.map((name) => [name, process.env[name]]));
  const next = homeEnv(home);
  for (const name of HOME_VARS) { if (next[name] === undefined) delete process.env[name]; else process.env[name] = next[name]; }
  return () => { for (const name of HOME_VARS) { if (saved[name] === undefined) delete process.env[name]; else process.env[name] = saved[name]; } };
}

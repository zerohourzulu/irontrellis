// MR-464 (the Coordinator's rule): a test never runs against the account's real profile. Its home is a folder it made, given in
// every variable a process reads it from: HOME (POSIX, and IronTrellis's own code), USERPROFILE (Windows: os.homedir() reads it,
// not HOME) and, on Windows, HOMEDRIVE and HOMEPATH (for anything that builds the home from them).
export function homeEnv(home) {
  const env = { HOME: home, USERPROFILE: home };
  if (process.platform === "win32" && /^[A-Za-z]:/.test(home)) { env.HOMEDRIVE = home.slice(0, 2); env.HOMEPATH = home.slice(2) || "\\"; }
  return env;
}

/**
 * verify-install --confirmed-install (MR-545 addenda 03, 12 and 14): the rule that decides whether the mode may start, and
 * the terminal driver it types confirmations with. Kept here, apart from the script, so the rule can be tested with made-up
 * accounts: the test never starts the mode.
 */

/** A host session around the run (the product refuses install --write there too; the mode says so first). */
export const HOST_SESSION_MARKERS = Object.freeze(["CLAUDECODE", "CLAUDE_PROJECT_DIR", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PLUGIN_ROOT", "CODEX_THREAD_ID", "CODEX_SANDBOX", "CODEX_SHELL", "CURSOR_AGENT", "CURSOR_SESSION_ID", "CURSOR_TRACE_ID"]);

const underUsers = (path) => typeof path === "string" && /^\/Users(\/|$)/i.test(path);

/**
 * Why the confirmed-install mode may not start: an empty list means it may. It writes real installs into the account's own
 * home, so it starts only when ALL of these hold; no option relaxes any of them:
 *   - --confirmed-install together with --disposable-account-home <home>, and <home> is exactly the OS account's home;
 *   - HOME is that same home;
 *   - no home involved (the account's, HOME, the option's value) is under /Users: never a Mac account;
 *   - Linux or macOS; not root; real and effective user the same; the home is not reached through a link;
 *   - no host session (Claude Code, Codex, Cursor) around the run.
 * opt: { confirmed, disposableHome, accountPreview }; account: { homedir, uid, realUid, effectiveUid, realHome }.
 */
export function confirmedInstallRefusals(opt, account, env, platform) {
  const why = [];
  if (!opt.confirmed) why.push("--disposable-account-home is only for --confirmed-install");
  if (opt.confirmed && opt.accountPreview === false) why.push("--confirmed-install and --no-account-preview contradict each other");
  if (platform !== "linux" && platform !== "darwin") why.push(`the confirmed-install mode is for Linux and macOS accounts, not ${platform}`);
  if (typeof account.homedir !== "string" || !account.homedir.startsWith("/") || account.homedir === "/") why.push(`the OS gives no usable home for this account (${account.homedir})`);
  if (opt.disposableHome === undefined) why.push("--disposable-account-home <home> is required: it is the statement that this whole account is disposable");
  else if (opt.disposableHome !== account.homedir) why.push(`--disposable-account-home ${opt.disposableHome} is not this account's home (${account.homedir})`);
  if (env.HOME !== account.homedir) why.push(`HOME (${env.HOME ?? "unset"}) is not this account's own home (${account.homedir})`);
  for (const home of new Set([account.homedir, env.HOME, opt.disposableHome, account.realHome])) {
    if (underUsers(home)) why.push(`${home} is under /Users: this mode never runs in a Mac account`);
  }
  if (!Number.isSafeInteger(account.uid) || account.uid <= 0 || account.realUid !== account.uid || account.effectiveUid !== account.uid) why.push("the account is root, or the real and effective users differ");
  if (account.realHome !== account.homedir) why.push(`the home ${account.homedir} is reached through a link or cannot be resolved`);
  const markers = HOST_SESSION_MARKERS.filter((name) => Object.hasOwn(env, name));
  if (markers.length > 0) why.push(`a host session is around this run (${markers.join(", ")}): run it in your own terminal`);
  return why;
}

/**
 * The terminal driver (python3): runs a command on a real pseudo-terminal (pty.fork: the command's stdin, stdout and stderr
 * are the terminal), waits for the product's own prompt "Type <phrase> to confirm this change.", and types the phrase only
 * when the whole phrase matches the pattern the caller expects; anything else gets an empty line, which cancels. No seam and
 * no bypass: the product sees a terminal because there is one. Usage: python3 driver.py <pattern> <seconds> <command...>;
 * prints { code, typed, timedOut, output } as JSON.
 */
export const PTY_DRIVER = [
  "import json, os, pty, re, select, signal, sys, time",
  "expect, limit, argv = sys.argv[1], float(sys.argv[2]), sys.argv[3:]",
  "pid, fd = pty.fork()",
  "if pid == 0:",
  "    try:",
  "        os.execvpe(argv[0], argv, os.environ)",
  "    finally:",
  "        os._exit(127)",
  "prompt = re.compile(rb'Type ([^\\r\\n]{1,200}?) to confirm this change\\. ')",
  "buf, typed, deadline, timed_out = b'', None, time.time() + limit, False",
  "while True:",
  "    if time.time() > deadline:",
  "        timed_out = True",
  "        os.kill(pid, signal.SIGKILL)",
  "        break",
  "    ready, _, _ = select.select([fd], [], [], 0.5)",
  "    if fd not in ready:",
  "        continue",
  "    try:",
  "        data = os.read(fd, 65536)",
  "    except OSError:",
  "        data = b''",
  "    if not data:",
  "        break",
  "    buf += data",
  "    if typed is None:",
  "        found = prompt.search(buf)",
  "        if found:",
  "            phrase = found.group(1).decode('utf-8', 'replace')",
  "            if re.fullmatch(expect, phrase):",
  "                typed = phrase",
  "                os.write(fd, phrase.encode() + b'\\r')",
  "            else:",
  "                typed = ''",
  "                os.write(fd, b'\\r')",
  "_, status = os.waitpid(pid, 0)",
  "code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)",
  "print(json.dumps({'code': code, 'typed': typed, 'timedOut': timed_out, 'output': buf.decode('utf-8', 'replace')}))",
  "",
].join("\n");

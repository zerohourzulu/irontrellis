/**
 * The environment variables an upstream server gets beside the short standard set (HOME, PATH and the like): gateway.json
 * names them, never their values. A value is read once from the gateway's own environment, before anything is served, and goes
 * only to the server that names it. It is held here and not on the server's entry, because that entry is recorded with every
 * recorded call.
 *
 * The rule for names. A variable can decide which code an approved program loads, and the environment comes from whoever starts
 * the gateway, not from the operator who approved the program. So names that are known to steer loading are always refused; names
 * that end in a word for a credential, an account or an address are taken in "env"; any other name is taken only in
 * "envReviewed", which the operator writes by hand after looking up what the program does with it.
 */
import { check } from "./data.ts";

export const MAX_ENVIRONMENT_NAMES = 16;
/** Runtimes, loaders, package managers, git, and IronTrellis itself: a name that begins so is never passed on. */
export const REFUSED_BEGINNINGS = Object.freeze([
  // From a manual that names at least one such variable (read 24 December 2026): Node's cli page (NODE_, OPENSSL_CONF), npm's config
  // page, Python's cmdline page, pip's configuration page, ld.so(8) (LD_, GCONV_PATH), Bash Variables, perlrun, git(1), java(1)
  // (JDK_JAVA_OPTIONS, JAVA_TOOL_OPTIONS in examples only, DYLD_LIBRARY_PATH), .NET's environment and profiling pages, and Ruby's
  // options page (RUBYOPT by name only; RUBYLIB is on no page that was read).
  "NODE_", "OPENSSL_", "NPM_", "PYTHON", "PIP_", "LD_", "GCONV_", "BASH_", "PERL", "GIT_", "JAVA_", "JDK_", "DYLD_", "DOTNET_", "CORECLR_", "MSBUILD", "NUGET_", "RUBY",
  // From general knowledge, not looked up in a manual: uv, RubyGems, Bundler, glibc's tunables and .NET Framework's older names.
  "UV_", "GEM_", "BUNDLE_", "GLIBC_", "COR_", "COMPLUS_",
  // IronTrellis's own.
  "IRONTRELLIS_"]);
export const REFUSED_ENDINGS = Object.freeze(["_OPTIONS", "_PRELOAD", "PATH", "_PROXY", "_CA_CERTS", "_CA_BUNDLE", "_CERT_FILE", "_CERT_DIR"]);
/** The standard set is passed on without being named; the others steer a shell or a loader and have no telling beginning or ending. */
export const REFUSED_NAMES = Object.freeze([
  // The standard set of the MCP library.
  "HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER", "APPDATA", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATHEXT",
  "PROCESSOR_ARCHITECTURE", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMW6432", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "USERNAME", "USERPROFILE", "WINDIR",
  // From the manuals above and curl(1) (SSLKEYLOGFILE).
  "ENV", "BASHOPTS", "SHELLOPTS", "INPUTRC", "PROMPT_COMMAND", "EDITOR", "VISUAL", "PAGER", "SSLKEYLOGFILE",
  // From general knowledge: the page of the Bourne shell's variables was not read.
  "IFS",
  // From the security reading of 24 December 2026, not from a manual: a start-up file, a project's settings, or options and
  // wrappers of an interpreter or a build tool. Several end in a word that would let them pass.
  "R_PROFILE_USER", "R_ENVIRON_USER", "R_LIBS_USER", "TS_NODE_PROJECT", "JULIA_PROJECT", "ZDOTDIR", "PHPRC", "LUA_INIT", "ERL_FLAGS", "MAVEN_OPTS", "GRADLE_OPTS",
  "LESSOPEN", "ELECTRON_RUN_AS_NODE", "RUSTC_WRAPPER"]);
/** These choose the service or the program a server works with. Servers need them, so they pass, but only as reviewed names. */
export const REVIEWED_NAMES = Object.freeze(["DOCKER_HOST", "CONTAINER_HOST", "KUBECONFIG", "BROWSER", "AWS_ENDPOINT_URL"]);
export const KNOWN_ENDINGS = Object.freeze(["TOKEN", "KEY", "SECRET", "PASSWORD", "CREDENTIALS", "ID", "URL", "HOST", "PORT", "USER", "REGION", "ACCOUNT", "PROJECT", "WORKSPACE"]);

const NAME = /^[A-Z][A-Z0-9_]{0,127}$/;
export type EnvironmentNameVerdict = "KNOWN" | "UNKNOWN" | "REFUSED" | "NOT_A_NAME";
export function judgeEnvironmentName(name: unknown): EnvironmentNameVerdict {
  if (typeof name !== "string" || !NAME.test(name)) return "NOT_A_NAME";
  if (REFUSED_NAMES.includes(name) || REFUSED_BEGINNINGS.some((b) => name.startsWith(b)) || REFUSED_ENDINGS.some((e) => name.endsWith(e))) return "REFUSED";
  return !REVIEWED_NAMES.includes(name) && KNOWN_ENDINGS.includes(name.slice(name.lastIndexOf("_") + 1)) ? "KNOWN" : "UNKNOWN";
}
export const ENVIRONMENT_NAME_SENTENCES = Object.freeze({
  NOT_A_NAME: "is not the name of a variable: capital letters, digits and _ only, the name alone and never NAME=value",
  REFUSED: "names a variable that can decide which code or settings a program loads, one that sets a proxy or its certificates, or one that every server gets anyway; the gateway never passes it on by name",
  UNKNOWN: "is not passed on without a review: a variable can decide which code the approved program loads, or which service it works with. Look up what the program does with it, then name it in \"envReviewed\" (create: --env-reviewed)",
});
/**
 * The names of one upstream entry, checked. A refused entry is named by its place in the list and never repeated: what stands
 * there may be a value somebody put in the wrong field.
 */
export function checkEnvironmentNames(entry: Readonly<{ env?: unknown; envReviewed?: unknown }>, where: string): void {
  const seen = new Set<string>();
  for (const field of ["env", "envReviewed"] as const) {
    const list = entry[field];
    if (list === undefined) continue;
    check(Array.isArray(list) && list.length > 0, "INVALID_INPUT", `${where}: "${field}" must be a list of variable names`);
    (list as unknown[]).forEach((name, i) => {
      const verdict = judgeEnvironmentName(name), at = `${where}: entry ${i + 1} of "${field}"`;
      check(verdict !== "NOT_A_NAME", "INVALID_INPUT", `${at} ${ENVIRONMENT_NAME_SENTENCES.NOT_A_NAME}`);
      check(verdict !== "REFUSED", "INVALID_INPUT", `${at} ${ENVIRONMENT_NAME_SENTENCES.REFUSED}`);
      check(verdict !== "UNKNOWN" || field === "envReviewed", "INVALID_INPUT", `${at} ${ENVIRONMENT_NAME_SENTENCES.UNKNOWN}`);
      check(!seen.has(name as string), "INVALID_INPUT", `${at} is there twice`);
      seen.add(name as string);
    });
  }
  check(seen.size <= MAX_ENVIRONMENT_NAMES, "INVALID_INPUT", `${where}: at most ${MAX_ENVIRONMENT_NAMES} variables can be named`);
}

/** One server's values. They are in a private field, so printing, inspecting or serializing this object shows none of them. */
export class UpstreamEnvironment {
  readonly #values: ReadonlyMap<string, string>;
  constructor(values: ReadonlyMap<string, string>) { this.#values = new Map(values); Object.freeze(this); }
  /** The environment to start the server with: the standard set, then the named variables. */
  over(standard: Readonly<Record<string, string>>): Record<string, string> { return { ...standard, ...Object.fromEntries(this.#values) }; }
}
/** Read the variables one checked entry names; a missing or empty one is refused by name. */
export function readUpstreamEnvironment(config: Readonly<{ id: string; env?: readonly string[]; envReviewed?: readonly string[] }>, source: NodeJS.ProcessEnv = process.env): UpstreamEnvironment {
  const values = new Map<string, string>();
  for (const name of [...(config.env ?? []), ...(config.envReviewed ?? [])]) {
    const value = source[name];
    check(value !== undefined && value !== "", "INVALID_INPUT", `the server "${config.id}" needs the environment variable ${name}, and it is not set where the gateway was started`);
    // As for the standard set: an exported shell function is never handed to a program.
    check(!value!.startsWith("()"), "INVALID_INPUT", `the environment variable ${name} for the server "${config.id}" holds a shell function, which the gateway does not pass on`);
    values.set(name, value!);
  }
  return new UpstreamEnvironment(values);
}

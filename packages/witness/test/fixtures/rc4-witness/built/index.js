/**
 * `@ramex-labs/irontrellis-witness`: the IronTrellis witness server as a
 * library. The command (`irontrellis-witness`) is a thin layer over these.
 */
export { Witness, WITNESS_PROTOCOL_VERSION, epochsWire } from "./witness.js";
export { createWitnessServer, clientAddress, RateLimiter, BODY_LIMIT, REGISTER_BODY_LIMIT } from "./server.js";
export { ERROR_CODES, emptyState, applyEntry, decideRegister, decideHead, decideKeyEvent, MAX_EQUIVOCATIONS_PER_HISTORY, headOf } from "./state.js";
export { loadConfig, normalizeConfig, loadWitnessKey, initDataDir, hashToken, newAdminToken, tokenMatches, parseListen, defaultOrigin, isValidWitnessName, isValidOrigin, ConfigError, DEFAULTS, DEFAULT_LISTEN, KEY_FILE_VERSION, } from "./config.js";
export { checkLog } from "./check.js";
export { DataError, LOG_FILE, CHECKPOINTS_FILE, LOCK_FILE, KEY_FILE, CONFIG_FILE, acquireServerLock } from "./log.js";
export { main, serve, importKeyEvents, jsonLogger, VERSION, SOFTWARE, HELP, reloadAdminTokens, watchAdminTokens, serveSignals, defaultReloadIntervalMs } from "./cli.js";
//# sourceMappingURL=index.js.map
/** MR-317/318: the INVALID_HISTORY reader-text allow-list and the absolute-path guard live in Core (history-reader-text.ts), so
 * the gateway and the CLI print the same texts; this module keeps the gateway's import path. */
export { ABSOLUTE_PATH, historyReaderText, INTERNAL_INVARIANT_STEP, INVALID_HISTORY_REASONS, LINE_REFUSAL_TEMPLATES } from '@ramex-labs/irontrellis/internal-memory/gateway';

// MR-90, B3 §13 and the snapshot verify evidence step.
export const packedRecovery = {
  RECORDS_AHEAD_OF_HISTORY: 'The record directory has acted on a later history than this file holds. Nothing was deleted and no call is sent. Put the newer history file back. If the older history is the one to keep, the owner accepts that with `irontrellis verify --accept-rollback`, then runs `irontrellis-mcp-ops recover-storage --config <gateway.json> --new`; calls admitted before then stay reconcile-only.',
  RECORD_HEAD_MISMATCH: 'The history file may have been replaced. Stop writers and preserve the history, its pin and packed/ as evidence. Restore a verified history that contains the recorded heads and the pinned head. Never edit or remove packed records to match this history. If the owner deliberately keeps this history after investigating the mismatch, the owner runs `irontrellis verify --accept-rollback`, then `irontrellis-mcp-ops recover-storage --config <gateway.json> --new`. Calls admitted before then stay reconcile-only.',
};
export const unusableSnapshot = 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.';

// MR-221 L4 (host-lease-l1-l5.test.mjs): the early reader's unfinished-frame wait is 100 ms, and each server/discover answer
// waits 400 ms first, so the wait ends while an answer is being made. Loaded with --import under --conditions=irontrellis-test.
const { EARLY_READER } = await import("./seams-live.mjs");
if (EARLY_READER !== undefined) { EARLY_READER.frameTimeoutMs = 100; EARLY_READER.beforeAnswer = () => new Promise((resolve) => setTimeout(resolve, 400)); }

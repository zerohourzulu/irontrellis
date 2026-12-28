// Preload for a doctor process that reads a recorded, signed history whose last event is dated 2027-01-15T08:00:00Z: until that
// date the process's clock stands one minute after it, as when the history was read in its own time. Without this doctor says
// HISTORY_TIME_AHEAD (FAIL), rightly, and these rows are about other findings. After that date it changes nothing.
const behind = Date.UTC(2027, 0, 15, 8, 1) - Date.now(), now = Date.now;
if (behind > 0) Date.now = () => now() + behind;

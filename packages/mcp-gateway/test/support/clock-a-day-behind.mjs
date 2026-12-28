// Preloaded into a command: this machine's clock is a day behind the history.
const now = Date.now; Date.now = () => now() - 86_400_000;

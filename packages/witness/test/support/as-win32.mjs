// Test support (MR-351, MR-389): loaded with node --import, it makes the process report process.platform "win32". On a POSIX
// host this is the stand-in for Windows used by tests whose Windows branch reads process.platform in a child process; the file
// system stays POSIX, so only branches that do not need native Windows calls can run this way. Never loaded on Windows.
Object.defineProperty(process, "platform", { ...Object.getOwnPropertyDescriptor(process, "platform"), value: "win32" });

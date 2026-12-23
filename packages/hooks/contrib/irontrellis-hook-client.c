/* Unsupported development entry, excluded from the rc.4 package.
 * There is no approved account route for this client. Emit only a fixed
 * reply, without reading the request, contacting a daemon or running a hook.
 * Keep the two messages in sync with src/guard-entry.ts. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#define REFUSAL "IronTrellis could not verify this project's hook configuration. The call is refused. " \
                "Upgrading means reinstalling. Run irontrellis-hook install in your own terminal."
#define REINSTALL "IronTrellis needs a new hook installation for this account. " \
                  "Upgrading means reinstalling. Run irontrellis-hook install in your own terminal."

int main(int argc, char **argv) {
  const int plugin = argc > 1 && strcmp(argv[1], "plugin") == 0;
  const int first = plugin ? 2 : 1;
  const char *host = argc > first ? argv[first] : "";
  const char *event = argc > first + 1 ? argv[first + 1] : "";
  const int claude = strcmp(host, "claude-code") == 0;
  const int cursor = !plugin && strcmp(host, "cursor") == 0;
  const int opening = argc == first + 2 &&
    (((claude || (!plugin && strcmp(host, "codex") == 0)) && strcmp(event, "SessionStart") == 0) ||
     (cursor && strcmp(event, "sessionStart") == 0));

#ifdef SIGPIPE
  signal(SIGPIPE, SIG_IGN);
#endif
#ifdef _WIN32
  _setmode(_fileno(stdout), _O_BINARY);
  _setmode(_fileno(stderr), _O_BINARY);
#endif
  if (cursor && (strcmp(event, "beforeShellExecution") == 0 ||
                 strcmp(event, "beforeMCPExecution") == 0 || strcmp(event, "preToolUse") == 0)) {
    fputs("{\"permission\":\"deny\",\"user_message\":\"" REFUSAL "\",\"agent_message\":\"" REFUSAL "\"}\n", stdout);
  }
  if (claude && strcmp(event, "PreToolUse") == 0) fputs("\nIronTrellis \302\267 DENY: ", stderr);
  fputs(opening ? REINSTALL "\n" : REFUSAL "\n", stderr);
  return 2;
}

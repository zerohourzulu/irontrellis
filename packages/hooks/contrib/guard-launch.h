/* MR-539 addendum 09 item 5. Resolve the same package's private C entry.
 * A false return always requires a local refusal. Never substitute the
 * ordinary launcher for a timed handoff. No search path or shell.
 * On Linux enable _XOPEN_SOURCE=700 before system headers. */
#ifndef IRONTRELLIS_GUARD_LAUNCH_H
#define IRONTRELLIS_GUARD_LAUNCH_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ITL_CLIENT_VERSION "1.0.0-rc.4"
#define ITL_HEADER "#!/usr/bin/env node\n// framed stdin input2\nconst clientBuild = \"" ITL_CLIENT_VERSION "\";\n"

typedef struct { char paired[PATH_MAX]; } itl_launcher;

/* This is an installation compatibility check, not authentication. Resolve
 * a normal bin link to its package target. Shims need the absolute target. */
static inline int itl_ordinary(char file[PATH_MAX], const char *fallback, size_t *root) {
    static const char ordinary[] = "/bin/irontrellis-hook.mjs";
    if (!fallback || fallback[0] != '/' || !realpath(fallback, file)) return 0;
    size_t size = strlen(file);
    if (size < sizeof ordinary - 1) return 0;
    size_t prefix = size - (sizeof ordinary - 1);
    struct stat st;
    if (strcmp(file + prefix, ordinary) || stat(file, &st) || !S_ISREG(st.st_mode) ||
        access(file, X_OK)) return 0;
    if (root) *root = prefix;
    return 1;
}

static inline int itl_pair(itl_launcher *result, const char *fallback) {
    static const char timed[] = "/bin/irontrellis-hook-c-v2.mjs";
    char file[PATH_MAX];
    size_t root;
    struct stat st;
    result->paired[0] = 0;
    if (!itl_ordinary(file, fallback, &root) || sizeof timed > sizeof file - root) return 0;
    memcpy(file + root, timed, sizeof timed);
    if (lstat(file, &st) || !S_ISREG(st.st_mode) || access(file, X_OK)) return 0;
    int fd = open(file, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return 0;
    char observed[sizeof ITL_HEADER - 1];
    size_t used = 0;
    struct stat current;
    if (!fstat(fd, &current) && S_ISREG(current.st_mode) &&
        current.st_dev == st.st_dev && current.st_ino == st.st_ino) {
        while (used < sizeof observed) {
            ssize_t n = read(fd, observed + used, sizeof observed - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            used += (size_t)n;
        }
    }
    if (close(fd) || used != sizeof observed || memcmp(observed, ITL_HEADER, sizeof observed)) return 0;
    memcpy(result->paired, file, root + sizeof timed);
    return 1;
}
#endif

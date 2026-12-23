/* Ordinary complete calls only. The parent runs the production cold
 * selector on descriptor 3. Standard input and both host outputs belong
 * to this process. No listener, installed client, or verdict delivery. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include "../../contrib/guard-native-route.h"
#include "../../contrib/guard-startup.h"
#include "step1b-digest.h"

static itn_route route;

static int ready(short events) {
    struct pollfd p = { .fd = 3, .events = events };
    for (;;) {
        int ms = itn_wait_ms(&route);
        if (!ms) return 0;
        int count = poll(&p, 1, ms);
        if (count < 0 && errno == EINTR) continue;
        if (!count) continue;
        return count > 0 && (p.revents & events) && itn_wait_ms(&route);
    }
}

static int ordinary_exchange(void) {
    int flags = fcntl(3, F_GETFL);
    if (flags < 0 || fcntl(3, F_SETFL, flags | O_NONBLOCK)) return 0;
    if (!ready(POLLOUT)) return 0;
    size_t left;
    const uint8_t *next = itn_begin(&route, &left);
    if (!next || !left) return 0;
    while (left) {
        ssize_t n = write(3, next, left);
        if (n > 0) { next += (size_t)n; left -= (size_t)n; }
        else if (!n || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) return 0;
        if (left && !ready(POLLOUT)) return 0;
    }
    while (route.phase == ITN_EXCHANGE) {
        uint8_t response[4096];
        if (!ready(POLLIN)) return 0;
        ssize_t n = read(3, response, sizeof response);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return 0;
        itn_receive(&route, response, (size_t)n);
    }
    return route.phase == ITN_LOCAL && route.result == ITD_FULL_HOOK;
}

int main(int argc, char **argv) {
    if (argc != 3 || !itq_tool(2, (const char *[]){ argv[1], argv[2] })) return 1;
    itn_phase selection = itn_prepare(&route, argc, argv, hash_reply);
    if (selection == ITN_CONNECT) {
        if (!ordinary_exchange()) return 1;
    } else if (selection != ITN_LOCAL) return 1;
    if (close(3) || itn_take(&route) != ITN_LOCAL || route.request || route.count) return 1;
    its_result result = its_local(&route.entry, &route.input, route.args);
    return result.exit_code;
}

/* Offline ordinary route check. No socket, host delivery or client install.
 * For an eligible entry report only its budget and leave input untouched.
 * All other entries use the real ordinary executable from the checkout. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include "../../contrib/guard-entry.h"
int main(int argc, char **argv) {
    ite_call call;
    if (ite_enter(&call, argc, argv) != ITE_TOOL) return 2;
    return printf("%d\n", call.limit_ms) < 0 ? 1 : 0;
}

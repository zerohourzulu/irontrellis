/* Platform digest provider for the two offline readers only. */
#ifndef IRONTRELLIS_TEST_STEP1B_DIGEST_H
#define IRONTRELLIS_TEST_STEP1B_DIGEST_H

#include "../../contrib/guard-verdict.h"
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
static int hash_reply(const uint8_t *p, size_t n, uint8_t out[32]) {
    return n <= ITV_REPLY_LIMIT && CC_SHA256(p, (CC_LONG)n, out) != NULL;
}
#else
#include <openssl/evp.h>
static int hash_reply(const uint8_t *p, size_t n, uint8_t out[32]) {
    unsigned int length = 0;
    return n <= ITV_REPLY_LIMIT && EVP_Digest(p, n, out, &length, EVP_sha256(), NULL) == 1 && length == 32;
}
#endif

#endif

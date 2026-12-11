/*!
 *
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <check.h>

Suite *cjose_version_suite(void);
Suite *cjose_util_suite(void);
Suite *cjose_base64_suite(void);
Suite *cjose_jwk_suite(void);
Suite *cjose_jwe_suite(void);
Suite *cjose_jws_suite(void);
Suite *cjose_header_suite(void);
Suite *cjose_utils_suite(void);
Suite *cjose_concatkdf_suite(void);

// Whether OpenSSL takes its algorithms from a FIPS provider alone in this run:
// the provider is loaded, and the default provider is not loaded beside it or
// is kept out by "fips=yes" as the default property query
bool cjose_test_fips(void);

// Adds a test that such a run leaves out, because it uses what a FIPS provider
// does not have, or not for who asks for "fips=yes": the curve secp256k1,
// X25519 or X448, the random number generator that OpenSSL has for tests, or,
// where the provider was installed with -pedantic, an HMAC under a key of
// fewer than 112 bits, which is what cjose_jwk_hkdf makes of a salt that
// short. TEST is passed on as it is written: Check 0.12 makes the name of the
// test from it
#define tcase_add_test_no_fips(TC, TEST) \
    do                                   \
    {                                    \
        if (!cjose_test_fips())          \
        {                                \
            tcase_add_test(TC, TEST);    \
        }                                \
    } while (0)

#define _ck_assert_bin(X, OP, Y, LEN)                                                                                       \
    do                                                                                                                      \
    {                                                                                                                       \
        const void *_chk_x = (X);                                                                                           \
        const void *_chk_y = (Y);                                                                                           \
        const size_t _chk_len = (LEN);                                                                                      \
        ck_assert_msg(0 OP memcmp(_chk_x, _chk_y, _chk_len),                                                                \
                      "Assertion '" #X #OP #Y "' failed: " #LEN "==%zu, " #X "==%p, " #Y "==%p", _chk_len, _chk_x, _chk_y); \
    } while (0);

#define ck_assert_bin_eq(X, Y, LEN) _ck_assert_bin(X, ==, Y, LEN)

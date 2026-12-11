/*!
 *
 */

#include "check_cjose.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cjose/util.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

Suite *cjose_suite(void)
{
    Suite *suite = suite_create("CJOSE");

    return suite;
}

bool cjose_test_fips(void)
{
    // asked of what OpenSSL fetches, as the tests will: SHA-256 comes from the
    // provider "fips", and there is no MD5, which the default provider would
    // bring if it were loaded beside it and not kept out by "fips=yes"
    static int fips = -1;
    if (fips < 0)
    {
        ERR_set_mark();
        EVP_MD *sha256 = EVP_MD_fetch(NULL, "SHA256", NULL);
        EVP_MD *md5 = EVP_MD_fetch(NULL, "MD5", NULL);
        fips
            = (NULL != sha256 && NULL == md5 && 0 == strcmp("fips", OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(sha256)))) ? 1 : 0;
        EVP_MD_free(md5);
        EVP_MD_free(sha256);
        ERR_pop_to_mark();
    }
    return 1 == fips;
}

int main(void)
{
    // OpenSSL takes other allocators only before it has allocated anything.
    // Hand it cjose's here, which follow whatever is installed at the time,
    // so that a test that installs its own later on sees what OpenSSL frees as
    // well, whichever tests ran before it
    cjose_set_alloc_funcs(NULL, NULL, NULL);

    // A run that is meant to test with a FIPS provider says so by setting
    // CJOSE_TEST_FIPS to anything but the empty string: an OpenSSL
    // configuration that did not take effect would otherwise pass as the
    // ordinary run that it then is
    const char *fips = getenv("CJOSE_TEST_FIPS");
    if (NULL != fips && '\0' != fips[0] && !cjose_test_fips())
    {
        fprintf(stderr, "CJOSE_TEST_FIPS is set, and OpenSSL does not have a FIPS provider as its only provider of algorithms\n");
        return EXIT_FAILURE;
    }

    // setup suites
    SRunner *runner = srunner_create(cjose_suite());

    srunner_set_fork_status(runner, CK_NOFORK);

    srunner_add_suite(runner, cjose_version_suite());
    srunner_add_suite(runner, cjose_util_suite());
    srunner_add_suite(runner, cjose_base64_suite());
    srunner_add_suite(runner, cjose_concatkdf_suite());
    srunner_add_suite(runner, cjose_jwk_suite());
    srunner_add_suite(runner, cjose_jwe_suite());
    srunner_add_suite(runner, cjose_jws_suite());
    srunner_add_suite(runner, cjose_header_suite());

    srunner_run_all(runner, CK_VERBOSE);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);

    return (0 == failed) ? EXIT_SUCCESS : EXIT_FAILURE;
}

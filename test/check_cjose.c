/*!
 *
 */

#include "check_cjose.h"

#include <stdlib.h>
#include <cjose/util.h>

Suite *cjose_suite(void)
{
    Suite *suite = suite_create("CJOSE");

    return suite;
}

int main(void)
{
    // OpenSSL takes other allocators only before it has allocated anything.
    // Hand it cjose's here, which follow whatever is installed at the time,
    // so that a test that installs its own later on sees what OpenSSL frees as
    // well, whichever tests ran before it
    cjose_set_alloc_funcs(NULL, NULL, NULL);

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

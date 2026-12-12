/*!
 *
 */

#include "check_cjose.h"

#include <stdlib.h>
#include <stdio.h>
#include <check.h>
#include <cjose/cjose.h>
#include <jansson.h>
#include "include/jwk_int.h"
#include "include/jwe_int.h"
#include "include/util_int.h"
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <cjose/error.h>

// a JWK of type RSA
static const char *JWK_RSA
    = "{ \"kty\": \"RSA\", "
      "\"e\": \"AQAB\", "
      "\"n\": "
      "\"wsqJbopx18NQFYLYOq4ZeMSE89yGiEankUpf25yV8QqroKUGrASj_OeqTWUjwPGKTN1vGFFuHYxiJeAUQH2qQPmg9Oqk6-"
      "ATBEKn9COKYniQ5459UxCwmZA2RL6ufhrNyq0JF3GfXkjLDBfhU9zJJEOhknsA0L_c-X4AI3d_NbFdMqxNe1V_"
      "UWAlLcbKdwO6iC9fAvwUmDQxgy6R0DC1CMouQpenMRcALaSHar1cm4K-syoNobv3HEuqgZ3s6-hOOSqauqAO0GUozPpaIA7OeruyRl5sTWT0r-"
      "iz39bchID2bIKtcqLiFcSYPLBcxmsaQCqRlGhmv6stjTCLV1yT9w\", "
      "\"kid\": \"ff3c5c96-392e-46ef-a839-6ff16027af78\", "
      "\"d\": "
      "\"b9hXfQ8lOtw8mX1dpqPcoElGhbczz_-xq2znCXQpbBPSZBUddZvchRSH5pSSKPEHlgb3CSGIdpLqsBCv0C_XmCM9ViN8uqsYgDO9uCLIDK5plWttbkqA_"
      "EufvW03R9UgIKWmOL3W4g4t-"
      "C2mBb8aByaGGVNjLnlb6i186uBsPGkvaeLHbQcRQKAvhOUTeNiyiiCbUGJwCm4avMiZrsz1r81Y1Z5izo0ERxdZymxM3FRZ9vjTB-"
      "6DtitvTXXnaAm1JTu6TIpj38u2mnNLkGMbflOpgelMNKBZVxSmfobIbFN8CHVc1UqLK2ElsZ9RCQANgkMHlMkOMj-XT0wHa3VBUQ\", "
      "\"p\": "
      "\"8mgriveKJAp1S7SHqirQAfZafxVuAK_A2QBYPsAUhikfBOvN0HtZjgurPXSJSdgR8KbWV7ZjdJM_eOivIb_XiuAaUdIOXbLRet7t9a_"
      "NJtmX9iybhoa9VOJFMBq_rbnbbte2kq0-FnXmv3cukbC2LaEw3aEcDgyURLCgWFqt7M0\", "
      "\"q\": "
      "\"zbbTv5421GowOfKVEuVoA35CEWgl8mdasnEZac2LWxMwKExikKU5LLacLQlcOt7A6n1ZGUC2wyH8mstO5tV34Eug3fnNrbnxFUEE_ZB_njs_"
      "rtZnwz57AoUXOXVnd194seIZF9PjdzZcuwXwXbrZ2RSVW8if_ZH5OVYEM1EsA9M\", "
      "\"dp\": "
      "\"1BaIYmIKn1X3InGlcSFcNRtSOnaJdFhRpotCqkRssKUx2qBlxs7ln_5dqLtZkx5VM_UE_GE7yzc6BZOwBxtOftdsr8HVh-14ksSR9rAGEsO2zVBiEuW4qZf_"
      "aQM-ScWfU--wcczZ0dT-Ou8P87Bk9K9fjcn0PeaLoz3WTPepzNE\", "
      "\"dq\": "
      "\"kYw2u4_UmWvcXVOeV_VKJ5aQZkJ6_sxTpodRBMPyQmkMHKcW4eKU1mcJju_"
      "deqWadw5jGPPpm5yTXm5UkAwfOeookoWpGa7CvVf4kPNI6Aphn3GBjunJHNpPuU6w-wvomGsxd-NqQDGNYKHuFFMcyXO_zWXglQdP_1o1tJ1M-BM\", "
      "\"qi\": "
      "\"j94Ens784M8zsfwWoJhYq9prcSZOGgNbtFWQZO8HP8pcNM9ls7YA4snTtAS_"
      "B4peWWFAFZ0LSKPCxAvJnrq69ocmEKEk7ss1Jo062f9pLTQ6cnhMjev3IqLocIFt5Vbsg_PWYpFSR7re6FRbF9EYOM7F2-HRv1idxKCWoyQfBqk\" }";

// a JWK of type EC
static const char *JWK_EC = "{ \"kty\": \"EC\", "
                            "\"crv\": \"P-256\", "
                            "\"x\": \"DxaAKzwruXJh4IkdieycIJER6w8M1TYMCV3qOa-l9CM\", "
                            "\"y\": \"_kRI1aD7-PMFwhUpXmcRzw6hALF_xdKwADuKOM-xsak\", "
                            "\"d\":\"SOu5eRc40yn5yVrg069VjWNH4wsoErN8_AxmH4cI88s\" }";

// a JWK of type oct
static const char *JWK_OCT_16 = "{\"kty\":\"oct\", "
                                "\"k\":\"3921VrO5TrLvPQ-NFLlghQ\"}";
static const char *JWK_OCT_24 = "{\"kty\":\"oct\", "
                                "\"k\":\"dC4ZvqLVuS-esAz331EEd8HiwCBM1dih\"}";
static const char *JWK_OCT_32 = "{\"kty\":\"oct\", "
                                "\"k\":\"ZMpktzGq1g6_r4fKVdnx9OaYr4HjxPjIs7l7SwAsgsg\"}";
static const char *JWK_OCT_48 = "{\"kty\":\"oct\", "
                                "\"k\":\"2xAZsjSXMTg6XtY5AESrM3slgXzUaXHFEaGrALThNPyC_9JeO8Hg4PZpLDdhDIlk\"}";
static const char *JWK_OCT_64 = "{\"kty\":\"oct\", "
                                "\"k\":\"Jc2RE4DiwDGZsDTVt0Am3ZI_6IhSuoeQdRaHs_XKl_WnmFkHuvGr8px7h_2rme4rpYGHx93I7jl4p9swfJwlzQ\"}";

// a JWE encrypted with the above JWK_RSA key (using node-jose)
static const char *JWE_RSA
    = "eyJraWQiOiJmZjNjNWM5Ni0zOTJlLTQ2ZWYtYTgzOS02ZmYxNjAyN2FmNzgiLCJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
      "FGQ9IUhjmSJr4dAntH0DP-dAJiZPfKCRhg-SjUywNFqmG-ruhRvio1K7qy2Z0joatZxdJmkOInlsGvGIZeyapTtOndshCsfTlazHH-4fqFyepIm6o-gZ8gfntDG_"
      "sa9hi9uw1KxeJfNmaL94JMjq-QVmocdCeruIE7_bL90MNflQ8qf5vhuh_hF_Ea_vUnHlIbbQsF1ZF4rRsEGBR7CxTBxusMgErct0kp3La6qQbnX8fDJMqL_"
      "aeot4xZRm3zobIYqKePaGBaSJ7wooWslM1w57IrYXN0UVODRAFO6L5ldF_PHpWbBnFx4k_-FWCOVb-iVpQmLtBkniKG6iItXVUQ.ebcXmjWfUMq-brIT."
      "BPt7F9tcIwQpoAjlyguagOGftJE392-j3kSnP5I6nB-WhWKfpPAeChIW23oWTUHlUbadOeBaiI6r-2TLTZzf3jFKc8Wwr-F0q_iEUQjmg3om-PKR_Pgl_"
      "ncDTXjkxSQjbHOAV1JByh61G-WFuEC1UItyib0AOq9R.Mlo2kQF8Zn2hwwdDl_4Lnw";

// the plaintext payload of the above JWE object(s)
static const char PLAINTEXT[] = "If you reveal your secrets to the wind, you should not blame the "
                                "wind for revealing them to the trees. — Kahlil Gibran";

static const cjose_jwk_t *cjose_multi_key_locator(cjose_jwe_t *jwe, cjose_header_t *hdr, void *data)
{
    const char *kid = cjose_header_get(hdr, CJOSE_HDR_KID, NULL);
    if (NULL != kid)
    {

        ;
        for (cjose_jwe_recipient_t *recs = data; recs->jwk; recs++)
        {
            const char *t_kid = cjose_jwk_get_kid(recs->jwk, NULL);
            if (NULL != t_kid && !strcmp(t_kid, kid))
            {
                return recs->jwk;
            }
        }
    }

    return NULL;
}

static const cjose_jwk_t *cjose_multi_key_locator_none(cjose_jwe_t *jwe, cjose_header_t *hdr, void *data) { return NULL; }

static const cjose_jwk_t *cjose_multi_key_locator_fixed(cjose_jwe_t *jwe, cjose_header_t *hdr, void *data) { return data; }

START_TEST(test_cjose_jwe_node_jose_encrypt_self_decrypt)
{
    cjose_err err;

    // import the JWK
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // import the JWE
    cjose_jwe_t *jwe = cjose_jwe_import(JWE_RSA, strlen(JWE_RSA), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain2_len = 0;
    uint8_t *plain2 = cjose_jwe_decrypt(jwe, jwk, &plain2_len, &err);
    ck_assert_msg(NULL != plain2,
                  "cjose_jwe_get_plaintext failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // confirm plain2 == PLAINTEXT
    ck_assert_msg(plain2_len == sizeof(PLAINTEXT) - 1,
                  "length of decrypted plaintext does not match length of original, "
                  "expected: %zu, found: %zu",
                  sizeof(PLAINTEXT) - 1, plain2_len);
    ck_assert_msg(memcmp(PLAINTEXT, plain2, plain2_len) == 0, "decrypted plaintext does not match encrypted plaintext");

    cjose_get_dealloc()(plain2);
    cjose_jwk_release(jwk);
    cjose_jwe_release(jwe);
}
END_TEST

static void
_self_encrypt_self_decrypt_with_key(const char *alg, const char *enc, const char *key, const uint8_t *plain1, size_t plain1_len)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // set header for JWE
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // create the JWE
    cjose_jwe_t *jwe1 = cjose_jwe_encrypt(jwk, hdr, plain1, plain1_len, &err);
    ck_assert_msg(NULL != jwe1, "cjose_jwe_encrypt failed: %s, file: %s, function: %s, line: %ld", err.message, err.file,
                  err.function, err.line);
    // ck_assert(hdr == cjose_jwe_get_protected(jwe1));

    // get the compact serialization of JWE
    char *compact = cjose_jwe_export(jwe1, &err);
    ck_assert_msg(NULL != compact, "cjose_jwe_export failed: %s, file: %s, function: %s, line: %ld", err.message, err.file,
                  err.function, err.line);

    // deserialize the compact representation to a new JWE
    cjose_jwe_t *jwe2 = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe2,
                  "cjose_jwe_import failed for algo %s, method %s: "
                  "%s, file: %s, function: %s, line: %ld",
                  alg, enc, err.message, err.file, err.function, err.line);

    // get the decrypted plaintext
    uint8_t *plain2 = NULL;
    size_t plain2_len = 0;
    plain2 = cjose_jwe_decrypt(jwe2, jwk, &plain2_len, &err);
    ck_assert_msg(NULL != plain2,
                  "cjose_jwe_decrypt failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // confirm plain2 == plain1
    ck_assert(json_equal((json_t *)cjose_jwe_get_protected(jwe1), (json_t *)cjose_jwe_get_protected(jwe2)));
    ck_assert_msg(plain2_len == plain1_len,
                  "length of decrypted plaintext does not match length of original, "
                  "expected: %zu, found: %zu",
                  plain1_len, plain2_len);
    ck_assert_msg(memcmp(plain1, plain2, plain2_len) == 0, "decrypted plaintext does not match encrypted plaintext");

    cjose_get_dealloc()(plain2);
    cjose_header_release(hdr);
    cjose_jwe_release(jwe1);
    cjose_jwe_release(jwe2);
    cjose_jwk_release(jwk);
    cjose_get_dealloc()(compact);
}

static void _self_encrypt_self_decrypt(const uint8_t *plain1, size_t plain1_len)
{
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ENC_A128GCM, JWK_RSA, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ENC_A192GCM, JWK_RSA, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ENC_A256GCM, JWK_RSA, plain1, plain1_len);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP_256, CJOSE_HDR_ENC_A128GCM, JWK_RSA, plain1, plain1_len);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP_256, CJOSE_HDR_ENC_A256GCM, JWK_RSA, plain1, plain1_len);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP_256, CJOSE_HDR_ENC_A128CBC_HS256, JWK_RSA, plain1, plain1_len);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA_OAEP_256, CJOSE_HDR_ENC_A256CBC_HS512, JWK_RSA, plain1, plain1_len);

#ifdef HAVE_RSA_PKCS1_PADDING
    // a FIPS provider that was installed with -pedantic refuses to encrypt
    // with the padding
    if (!cjose_test_fips())
    {
        _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_RSA1_5, CJOSE_HDR_ENC_A256GCM, JWK_RSA, plain1, plain1_len);
    }
#endif

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A192GCM, JWK_OCT_24, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_32, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_48, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_64, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_24, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A256KW, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_32, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ENC_A192GCM, JWK_OCT_24, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A128GCM, JWK_EC, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A192GCM, JWK_EC, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A256GCM, JWK_EC, plain1, plain1_len);
}

START_TEST(test_cjose_jwe_self_encrypt_self_decrypt)
{
    static const uint8_t plain[] = "Sed ut perspiciatis unde omnis iste natus error sit voluptatem "
                                   "doloremque laudantium, totam rem aperiam, eaque ipsa quae ab illo "
                                   "veritatis et quasi architecto beatae vitae dicta sunt explicabo. Nemo "
                                   "ipsam voluptatem quia voluptas sit aspernatur aut odit aut fugit, sed "
                                   "consequuntur magni dolores eos qui ratione voluptatem sequi nesciunt. "
                                   "porro quisquam est, qui dolorem ipsum quia dolor sit amet, "
                                   "adipisci velit, sed quia non numquam eius modi tempora incidunt ut "
                                   "dolore magnam aliquam quaerat voluptatem. Ut enim ad minima veniam, "
                                   "nostrum exercitationem ullam corporis suscipit laboriosam, nisi ut "
                                   "ea commodi consequatur? Quis autem vel eum iure reprehenderit qui in "
                                   "voluptate velit esse quam nihil molestiae consequatur, vel illum qui "
                                   "eum fugiat quo voluptas nulla pariatur?";
    _self_encrypt_self_decrypt(plain, sizeof(plain) - 1);
}
END_TEST

static void _self_encrypt_self_decrypt_with_key_iv(
    const char *alg, const char *enc, const char *key, size_t iv_len, const uint8_t *plain1, size_t plain1_len)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // set header for JWE
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // generate a random IV
    uint8_t *iv = (uint8_t *)malloc(iv_len);
    ck_assert(NULL != iv);
    ck_assert_msg(RAND_bytes_ex(NULL, iv, iv_len, 0) == 1, "RAND_bytes failed");

    // create the JWE with the supplied IV
    cjose_jwe_t *jwe1 = cjose_jwe_encrypt_iv(jwk, hdr, iv, iv_len, plain1, plain1_len, &err);
    ck_assert_msg(NULL != jwe1, "cjose_jwe_encrypt_iv failed: %s, file: %s, function: %s, line: %ld", err.message, err.file,
                  err.function, err.line);

    // the IV must have been used as-is
    ck_assert_msg(jwe1->enc_iv.raw_len == iv_len && memcmp(jwe1->enc_iv.raw, iv, iv_len) == 0,
                  "cjose_jwe_encrypt_iv did not use the supplied IV for algo %s, method %s", alg, enc);

    // get the compact serialization of JWE
    char *compact = cjose_jwe_export(jwe1, &err);
    ck_assert_msg(NULL != compact, "cjose_jwe_export failed: %s, file: %s, function: %s, line: %ld", err.message, err.file,
                  err.function, err.line);

    // deserialize the compact representation to a new JWE
    cjose_jwe_t *jwe2 = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe2,
                  "cjose_jwe_import failed for algo %s, method %s: "
                  "%s, file: %s, function: %s, line: %ld",
                  alg, enc, err.message, err.file, err.function, err.line);

    // get the decrypted plaintext
    uint8_t *plain2 = NULL;
    size_t plain2_len = 0;
    plain2 = cjose_jwe_decrypt(jwe2, jwk, &plain2_len, &err);
    ck_assert_msg(NULL != plain2,
                  "cjose_jwe_decrypt failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // confirm plain2 == plain1
    ck_assert(json_equal((json_t *)cjose_jwe_get_protected(jwe1), (json_t *)cjose_jwe_get_protected(jwe2)));
    ck_assert_msg(plain2_len == plain1_len,
                  "length of decrypted plaintext does not match length of original, "
                  "expected: %lu, found: %lu",
                  (unsigned long)plain1_len, (unsigned long)plain2_len);
    ck_assert_msg(memcmp(plain1, plain2, plain2_len) == 0, "decrypted plaintext does not match encrypted plaintext");

    cjose_get_dealloc()(plain2);
    cjose_header_release(hdr);
    free(iv);
    cjose_jwe_release(jwe1);
    cjose_jwe_release(jwe2);
    cjose_jwk_release(jwk);
    cjose_get_dealloc()(compact);
}

static void _self_encrypt_self_decrypt_iv(const uint8_t *plain1, size_t plain1_len)
{
    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ENC_A256GCM, JWK_RSA, 12, plain1, plain1_len);
    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_RSA_OAEP_256, CJOSE_HDR_ENC_A256GCM, JWK_RSA, 12, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16, 12, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A192GCM, JWK_OCT_24, 12, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32, 12, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_32, 16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_48, 16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_64, 16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_16, 16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_24, 16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_A256KW, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_32, 16, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_16, 12, plain1, plain1_len);

    _self_encrypt_self_decrypt_with_key_iv(CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A256GCM, JWK_EC, 12, plain1, plain1_len);
}

START_TEST(test_cjose_jwe_self_encrypt_self_decrypt_iv)
{
    static const uint8_t plain[] = "Sed ut perspiciatis unde omnis iste natus error sit voluptatem "
                                   "doloremque laudantium, totam rem aperiam, eaque ipsa quae ab illo "
                                   "veritatis et quasi architecto beatae vitae dicta sunt explicabo. Nemo "
                                   "ipsam voluptatem quia voluptas sit aspernatur aut odit aut fugit, sed "
                                   "consequuntur magni dolores eos qui ratione voluptatem sequi nesciunt. "
                                   "porro quisquam est, qui dolorem ipsum quia dolor sit amet, "
                                   "adipisci velit, sed quia non numquam eius modi tempora incidunt ut "
                                   "dolore magnam aliquam quaerat voluptatem. Ut enim ad minima veniam, "
                                   "nostrum exercitationem ullam corporis suscipit laboriosam, nisi ut "
                                   "ea commodi consequatur? Quis autem vel eum iure reprehenderit qui in "
                                   "voluptate velit esse quam nihil molestiae consequatur, vel illum qui "
                                   "eum fugiat quo voluptas nulla pariatur?";
    _self_encrypt_self_decrypt_iv(plain, sizeof(plain) - 1);
}
END_TEST

static void _encrypt_with_bad_iv_length(const char *alg, const char *enc, const char *key, size_t iv_len)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err));

    uint8_t iv[64];
    ck_assert(iv_len <= sizeof(iv));
    memset(iv, 0xA5, sizeof(iv));

    cjose_jwe_t *jwe = cjose_jwe_encrypt_iv(jwk, hdr, iv, iv_len, (const uint8_t *)PLAINTEXT, strlen(PLAINTEXT), &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt_iv succeeded with a %lu-byte IV for enc %s", (unsigned long)iv_len, enc);
    ck_assert_msg(CJOSE_ERR_INVALID_ARG == err.code, "expected CJOSE_ERR_INVALID_ARG, got %d for enc %s", err.code, enc);

    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}

// a caller-supplied IV of the wrong length for the content encryption
// algorithm must be rejected up front
START_TEST(test_cjose_jwe_encrypt_iv_bad_length)
{
    _encrypt_with_bad_iv_length(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32, 8);
    _encrypt_with_bad_iv_length(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32, 16);
    _encrypt_with_bad_iv_length(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16, 16);
    _encrypt_with_bad_iv_length(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_32, 8);
    _encrypt_with_bad_iv_length(CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_32, 12);
}
END_TEST

START_TEST(test_cjose_jwe_self_encrypt_self_decrypt_short)
{
    static const uint8_t plain[] = "Setec Astronomy";
    _self_encrypt_self_decrypt(plain, sizeof(plain) - 1);
}
END_TEST

START_TEST(test_cjose_jwe_ecdh_es_kw_self_encrypt_self_decrypt)
{
    static const uint8_t plain[] = "Setec Astronomy";

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A128KW, CJOSE_HDR_ENC_A128CBC_HS256, JWK_EC, plain,
                                        sizeof(plain) - 1);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A192KW, CJOSE_HDR_ENC_A192CBC_HS384, JWK_EC, plain,
                                        sizeof(plain) - 1);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A256KW, CJOSE_HDR_ENC_A256CBC_HS512, JWK_EC, plain,
                                        sizeof(plain) - 1);

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A128KW, CJOSE_HDR_ENC_A256GCM, JWK_EC, plain, sizeof(plain) - 1);
}
END_TEST

START_TEST(test_cjose_jwe_aes_gcm_kw_self_encrypt_self_decrypt)
{
    static const uint8_t plain[] = "Setec Astronomy";

    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A128GCMKW, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16, plain, sizeof(plain) - 1);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A128GCMKW, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_16, plain, sizeof(plain) - 1);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A192GCMKW, CJOSE_HDR_ENC_A192GCM, JWK_OCT_24, plain, sizeof(plain) - 1);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A192GCMKW, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_24, plain, sizeof(plain) - 1);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A256GCMKW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32, plain, sizeof(plain) - 1);
    _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_A256GCMKW, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_32, plain, sizeof(plain) - 1);
}
END_TEST

// re-encode the compact serialization with the protected header modified by
// the given function; the AAD changes with it, but the checks under test run
// before the content is authenticated
static char *_jwe_with_modified_header(const char *compact, void (*modify)(json_t *hdr))
{
    cjose_err err;
    const char *dot = strchr(compact, '.');
    ck_assert(NULL != dot);
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    ck_assert(cjose_base64url_decode(compact, dot - compact, &raw, &raw_len, &err));
    json_t *hdr = json_loadb((const char *)raw, raw_len, 0, NULL);
    ck_assert(NULL != hdr);
    modify(hdr);
    char *hdr_str = json_dumps(hdr, JSON_COMPACT);
    ck_assert(NULL != hdr_str);
    char *hdr_b64u = NULL;
    size_t hdr_b64u_len = 0;
    ck_assert(cjose_base64url_encode((const uint8_t *)hdr_str, strlen(hdr_str), &hdr_b64u, &hdr_b64u_len, &err));
    char *result = malloc(hdr_b64u_len + strlen(dot) + 1);
    ck_assert(NULL != result);
    memcpy(result, hdr_b64u, hdr_b64u_len);
    strcpy(result + hdr_b64u_len, dot);
    cjose_get_dealloc()(hdr_b64u);
    cjose_get_dealloc()(hdr_str);
    json_decref(hdr);
    cjose_get_dealloc()(raw);
    return result;
}

static void _jwe_hdr_short_iv(json_t *hdr) { json_object_set_new(hdr, CJOSE_HDR_IV, json_string("AAAAAAAAAAA")); }
static void _jwe_hdr_short_tag(json_t *hdr) { json_object_set_new(hdr, CJOSE_HDR_TAG, json_string("AAAAAAAAAAAAAAAAAAAA")); }
static void _jwe_hdr_drop_tag(json_t *hdr) { json_object_del(hdr, CJOSE_HDR_TAG); }
static void _jwe_hdr_integer_iv(json_t *hdr) { json_object_set_new(hdr, CJOSE_HDR_IV, json_integer(12)); }
static void _jwe_hdr_flip_tag(json_t *hdr)
{
    const char *tag = json_string_value(json_object_get(hdr, CJOSE_HDR_TAG));
    char copy[64];
    ck_assert(NULL != tag && strlen(tag) < sizeof(copy));
    strcpy(copy, tag);
    copy[0] = ('A' == copy[0]) ? 'B' : 'A';
    json_object_set_new(hdr, CJOSE_HDR_TAG, json_string(copy));
}

// the "iv" and "tag" parameters live with the recipient and are checked
// before the encrypted key is touched
static void _decrypt_expect(const char *compact, const char *key, cjose_errcode expected)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert(NULL != jwk);
    cjose_jwe_t *jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL == plain, "cjose_jwe_decrypt succeeded unexpectedly");
    ck_assert_int_eq(expected, err.code);
    cjose_jwe_release(jwe);
    cjose_jwk_release(jwk);
}

START_TEST(test_cjose_jwe_aes_gcm_kw_bad_params)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(NULL != hdr);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));

    // the key encryption key must be an oct key of the size the alg names
    cjose_jwk_t *jwk32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != jwk32);
    ck_assert(NULL == cjose_jwe_encrypt(jwk32, hdr, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert(NULL != ec);
    ck_assert(NULL == cjose_jwe_encrypt(ec, hdr, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // a good JWE, whose protected header carries the "iv" and "tag" parameters
    cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != jwk16);
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk16, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    ck_assert(NULL != cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_IV, &err));
    ck_assert(NULL != cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_TAG, &err));
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    // ... is refused with the wrong key size, the wrong key type and a
    // tampered, missing, short or non-string parameter
    _decrypt_expect(compact, JWK_OCT_32, CJOSE_ERR_INVALID_ARG);
    _decrypt_expect(compact, JWK_EC, CJOSE_ERR_INVALID_ARG);
    struct
    {
        void (*modify)(json_t *);
        cjose_errcode expected;
    } cases[] = {
        { _jwe_hdr_flip_tag, CJOSE_ERR_CRYPTO },        { _jwe_hdr_drop_tag, CJOSE_ERR_INVALID_ARG },
        { _jwe_hdr_short_iv, CJOSE_ERR_INVALID_ARG },   { _jwe_hdr_short_tag, CJOSE_ERR_INVALID_ARG },
        { _jwe_hdr_integer_iv, CJOSE_ERR_INVALID_ARG },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        char *modified = _jwe_with_modified_header(compact, cases[i].modify);
        _decrypt_expect(modified, JWK_OCT_16, cases[i].expected);
        free(modified);
    }

    // an encrypted key of any other length than the CEK is refused up front
    size_t len = strlen(compact);
    char *longer = malloc(len + 12);
    ck_assert(NULL != longer);
    const char *ek_end = strchr(strchr(compact, '.') + 1, '.');
    size_t prefix = ek_end - compact;
    memcpy(longer, compact, prefix);
    memcpy(longer + prefix, "AAAAAAAAAAA", 11);
    strcpy(longer + prefix + 11, ek_end);
    _decrypt_expect(longer, JWK_OCT_16, CJOSE_ERR_INVALID_ARG);
    free(longer);

    cjose_get_dealloc()(compact);
    cjose_jwk_release(jwk16);
    cjose_jwk_release(jwk32);
    cjose_jwk_release(ec);
    cjose_header_release(hdr);
}
END_TEST

// with several recipients the "iv" and "tag" of each go into its own header
START_TEST(test_cjose_jwe_aes_gcm_kw_multiple_recipients)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    cjose_jwk_t *jwk32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != jwk16 && NULL != jwk32);
    ck_assert(cjose_jwk_set_kid(jwk16, "k16", 3, &err));
    ck_assert(cjose_jwk_set_kid(jwk32, "k32", 3, &err));

    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *hdr16 = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr16, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
    ck_assert(cjose_header_set(hdr16, CJOSE_HDR_KID, "k16", &err));
    cjose_header_t *hdr32 = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr32, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A256GCMKW, &err));
    ck_assert(cjose_header_set(hdr32, CJOSE_HDR_KID, "k32", &err));
    cjose_jwe_recipient_t recipients[] = { { jwk16, hdr16 }, { jwk32, hdr32 } };

    cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(recipients, 2, protected_header, NULL, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
    // the caller's headers are left alone
    ck_assert(NULL == cjose_header_get(hdr16, CJOSE_HDR_IV, &err));
    ck_assert(NULL == cjose_header_get(protected_header, CJOSE_HDR_IV, &err));
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);
    cjose_jwe_release(jwe);

    json_t *form = json_loads(json, 0, NULL);
    ck_assert(NULL != form);
    json_t *recs = json_object_get(form, "recipients");
    ck_assert(json_is_array(recs) && 2 == json_array_size(recs));
    for (size_t i = 0; i < 2; i++)
    {
        json_t *header = json_object_get(json_array_get(recs, i), "header");
        ck_assert(json_is_string(json_object_get(header, CJOSE_HDR_IV)));
        ck_assert(json_is_string(json_object_get(header, CJOSE_HDR_TAG)));
    }
    json_decref(form);

    // each recipient decrypts on its own
    cjose_jwe_recipient_t rec16[] = { { jwk16, NULL }, { NULL, NULL } };
    cjose_jwe_recipient_t rec32[] = { { jwk32, NULL }, { NULL, NULL } };
    cjose_jwe_recipient_t *locators[] = { rec16, rec32 };
    for (size_t i = 0; i < 2; i++)
    {
        jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
        size_t plain_len = 0;
        uint8_t *plain2 = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, locators[i], &plain_len, &err);
        ck_assert_msg(NULL != plain2, "cjose_jwe_decrypt_multi failed (%zu): %s", i, err.message);
        ck_assert_int_eq(sizeof(plain) - 1, plain_len);
        ck_assert(0 == memcmp(plain, plain2, plain_len));
        cjose_get_dealloc()(plain2);
        cjose_jwe_release(jwe);
    }

    cjose_get_dealloc()(json);
    cjose_header_release(hdr16);
    cjose_header_release(hdr32);
    cjose_header_release(protected_header);
    cjose_jwk_release(jwk16);
    cjose_jwk_release(jwk32);
}
END_TEST

static void _jwe_hdr_crit_alg(json_t *hdr)
{
    json_t *crit = json_array();
    json_array_append_new(crit, json_string(CJOSE_HDR_ALG));
    json_object_set_new(hdr, "crit", crit);
}

// RFC 7515 section 4.1.11: cjose implements no extension, and a producer may
// not list a name the JOSE specifications define, so a "crit" list is refused
// whatever it holds, for every algorithm and in every header location
START_TEST(test_cjose_jwe_crit_refused)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    struct
    {
        const char *alg;
        const char *enc;
        const char *key;
    } algs[] = {
        { CJOSE_HDR_ALG_A128GCMKW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_16 },
        { CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_16 },
        { CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A128CBC_HS256, JWK_EC },
        { CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32 },
    };
    static const char *const lists[] = { "[\"alg\"]", "[\"iv\"]", "[\"epk\"]", "[\"b64\"]" };

    for (size_t a = 0; a < sizeof(algs) / sizeof(algs[0]); a++)
    {
        for (size_t l = 0; l < sizeof(lists) / sizeof(lists[0]); l++)
        {
            memset(&err, 0, sizeof(err));
            cjose_header_t *hdr = cjose_header_new(&err);
            ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, algs[a].alg, &err));
            ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, algs[a].enc, &err));
            ck_assert(cjose_header_set_raw(hdr, "crit", lists[l], &err));
            cjose_jwk_t *jwk = cjose_jwk_import(algs[a].key, strlen(algs[a].key), &err);
            ck_assert(NULL != jwk);
            ck_assert_msg(NULL == cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err), "crit %s accepted for %s", lists[l],
                          algs[a].alg);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            cjose_jwk_release(jwk);
            cjose_header_release(hdr);
        }
    }

    // an imported JWE that carries the list in its protected header is refused
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != jwk16);
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk16, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    char *modified = _jwe_with_modified_header(compact, _jwe_hdr_crit_alg);
    ck_assert_msg(NULL == cjose_jwe_import(modified, strlen(modified), &err), "cjose_jwe_import accepted a crit list");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    free(modified);

    // ... and so is one that carries it in an unprotected header
    memset(&err, 0, sizeof(err));
    cjose_jwe_recipient_t rec[] = { { jwk16, NULL } };
    jwe = cjose_jwe_encrypt_multi(rec, 1, hdr, NULL, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert(NULL != json);
    cjose_jwe_release(jwe);

    json_t *form = json_loads(json, 0, NULL);
    ck_assert(NULL != form);
    json_t *unprotected = json_object();
    json_t *crit = json_array();
    json_array_append_new(crit, json_string(CJOSE_HDR_ALG));
    json_object_set_new(unprotected, "crit", crit);
    json_object_set_new(form, "unprotected", unprotected);
    char *tampered = json_dumps(form, JSON_COMPACT);
    ck_assert(NULL != tampered);
    ck_assert_msg(NULL == cjose_jwe_import_json(tampered, strlen(tampered), &err),
                  "cjose_jwe_import_json accepted a crit list in an unprotected header");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    free(tampered);
    json_decref(form);

    cjose_get_dealloc()(json);
    cjose_get_dealloc()(compact);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk16);
}
END_TEST

// the "iv" and "tag" parameters are produced by the encryption: a caller that
// supplies them itself would get the same name in two header locations, which
// RFC 7516 section 7.2.1 does not allow
START_TEST(test_cjose_jwe_aes_gcm_kw_caller_supplied_params)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    static const char *const params[] = { CJOSE_HDR_IV, CJOSE_HDR_TAG };

    cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    cjose_jwk_t *jwk32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != jwk16 && NULL != jwk32);

    for (size_t p = 0; p < sizeof(params) / sizeof(params[0]); p++)
    {
        // in the protected header, with a single recipient
        memset(&err, 0, sizeof(err));
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
        ck_assert(cjose_header_set(hdr, params[p], "AAAAAAAAAAAAAAAA", &err));
        ck_assert_msg(NULL == cjose_jwe_encrypt(jwk16, hdr, plain, sizeof(plain) - 1, &err), "caller supplied %s accepted",
                      params[p]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        cjose_header_release(hdr);

        // in the shared unprotected header
        memset(&err, 0, sizeof(err));
        hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
        cjose_header_t *shared = cjose_header_new(&err);
        ck_assert(cjose_header_set(shared, params[p], "AAAAAAAAAAAAAAAA", &err));
        cjose_jwe_recipient_t one[] = { { jwk16, NULL } };
        ck_assert_msg(NULL == cjose_jwe_encrypt_multi(one, 1, hdr, shared, plain, sizeof(plain) - 1, &err), "shared %s accepted",
                      params[p]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        cjose_header_release(shared);

        // in a per-recipient header, with several recipients
        memset(&err, 0, sizeof(err));
        cjose_header_t *hdr16 = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr16, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
        cjose_header_t *hdr32 = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr32, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A256GCMKW, &err));
        ck_assert(cjose_header_set(hdr32, params[p], "AAAAAAAAAAAAAAAA", &err));
        cjose_header_t *shared_enc = cjose_header_new(&err);
        ck_assert(cjose_header_set(shared_enc, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
        cjose_jwe_recipient_t two[] = { { jwk16, hdr16 }, { jwk32, hdr32 } };
        ck_assert_msg(NULL == cjose_jwe_encrypt_multi(two, 2, shared_enc, NULL, plain, sizeof(plain) - 1, &err),
                      "per-recipient %s accepted", params[p]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        // the first recipient, which carried no parameter of its own, is untouched
        ck_assert(NULL == cjose_header_get(hdr16, CJOSE_HDR_IV, &err));
        cjose_header_release(hdr16);
        cjose_header_release(hdr32);
        cjose_header_release(shared_enc);
        cjose_header_release(hdr);
    }

    cjose_jwk_release(jwk16);
    cjose_jwk_release(jwk32);
}
END_TEST

// a parameter the algorithm produces itself must not come from the caller, and
// the JWE that leaves the encryption has to be one that can be imported again
START_TEST(test_cjose_jwe_generated_params)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert(NULL != ec);
    static const char *const EPK = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"BB\"}";

    // in the protected header, where the key agreement would replace it
    memset(&err, 0, sizeof(err));
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128CBC_HS256, &err));
    ck_assert(cjose_header_set_raw(hdr, CJOSE_HDR_EPK, EPK, &err));
    ck_assert_msg(NULL == cjose_jwe_encrypt(ec, hdr, plain, sizeof(plain) - 1, &err), "caller supplied epk accepted");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(hdr);

    // in a per-recipient header, which would leave "epk" in two locations
    memset(&err, 0, sizeof(err));
    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128CBC_HS256, &err));
    cjose_header_t *rec_hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(rec_hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
    ck_assert(cjose_header_set_raw(rec_hdr, CJOSE_HDR_EPK, EPK, &err));
    cjose_jwe_recipient_t one[] = { { ec, rec_hdr } };
    ck_assert_msg(NULL == cjose_jwe_encrypt_multi(one, 1, protected_header, NULL, plain, sizeof(plain) - 1, &err),
                  "epk in a recipient header accepted");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // in the shared unprotected header
    memset(&err, 0, sizeof(err));
    cjose_header_t *shared = cjose_header_new(&err);
    ck_assert(cjose_header_set_raw(shared, CJOSE_HDR_EPK, EPK, &err));
    cjose_header_t *plain_rec = cjose_header_new(&err);
    ck_assert(cjose_header_set(plain_rec, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
    cjose_jwe_recipient_t one_shared[] = { { ec, plain_rec } };
    ck_assert_msg(NULL == cjose_jwe_encrypt_multi(one_shared, 1, protected_header, shared, plain, sizeof(plain) - 1, &err),
                  "epk in the shared header accepted");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(plain_rec);
    cjose_header_release(shared);
    cjose_header_release(rec_hdr);
    cjose_header_release(protected_header);
    cjose_jwk_release(ec);

    // the AES GCM key wrapping parameters keep the same treatment, and what the
    // encryption produces imports and decrypts again
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != jwk16);
    hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128GCMKW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk16, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_t *back = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != back, "cjose_jwe_import failed: %s", err.message);
    size_t plain_len = 0;
    uint8_t *decrypted = cjose_jwe_decrypt(back, jwk16, &plain_len, &err);
    ck_assert_msg(NULL != decrypted, "cjose_jwe_decrypt failed: %s", err.message);
    cjose_get_dealloc()(decrypted);
    cjose_jwe_release(back);
    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk16);
}
END_TEST

// rewrite the "protected" member of a JSON serialization and import the result
static bool _import_json_modified(const char *json, void (*modify)(json_t *form), cjose_err *err)
{
    json_t *form = json_loads(json, 0, NULL);
    ck_assert(NULL != form);
    modify(form);
    char *modified = json_dumps(form, JSON_COMPACT);
    ck_assert(NULL != modified);
    cjose_jwe_t *jwe = cjose_jwe_import_json(modified, strlen(modified), err);
    const bool imported = (NULL != jwe);
    cjose_jwe_release(jwe);
    free(modified);
    json_decref(form);
    return imported;
}

// the same name in the protected header and in a recipient header
static void _json_duplicate_name(json_t *form)
{
    json_t *header = json_object_get(json_array_get(json_object_get(form, "recipients"), 0), "header");
    json_object_set_new(header, CJOSE_HDR_ENC, json_string(CJOSE_HDR_ENC_A128GCM));
}

// the same name in the shared unprotected header and in a recipient header
static void _json_duplicate_shared(json_t *form)
{
    json_t *shared = json_object();
    json_object_set_new(shared, CJOSE_HDR_KID, json_string("k16"));
    json_object_set_new(form, "unprotected", shared);
}

// a "crit" list in a header that is not integrity protected
static void _json_crit_unprotected(json_t *form)
{
    json_t *header = json_object_get(json_array_get(json_object_get(form, "recipients"), 0), "header");
    json_t *crit = json_array();
    json_array_append_new(crit, json_string(CJOSE_HDR_ALG));
    json_object_set_new(header, "crit", crit);
}

// RFC 7516 section 7.2.1: the names of the three header locations of a JSON
// serialization must be disjoint, and RFC 7515 section 4.1.11 keeps "crit" in
// the protected header
START_TEST(test_cjose_jwe_json_header_rules)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    cjose_jwk_t *jwk32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != jwk16 && NULL != jwk32);
    ck_assert(cjose_jwk_set_kid(jwk16, "k16", 3, &err));
    ck_assert(cjose_jwk_set_kid(jwk32, "k32", 3, &err));

    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *hdr16 = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr16, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
    ck_assert(cjose_header_set(hdr16, CJOSE_HDR_KID, "k16", &err));
    cjose_header_t *hdr32 = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr32, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A256KW, &err));
    ck_assert(cjose_header_set(hdr32, CJOSE_HDR_KID, "k32", &err));
    cjose_jwe_recipient_t recipients[] = { { jwk16, hdr16 }, { jwk32, hdr32 } };

    cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(recipients, 2, protected_header, NULL, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert(NULL != json);
    cjose_jwe_release(jwe);

    // what cjose produces itself imports again
    memset(&err, 0, sizeof(err));
    jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    cjose_jwe_release(jwe);

    void (*const cases[])(json_t *) = { _json_duplicate_name, _json_duplicate_shared, _json_crit_unprotected };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        memset(&err, 0, sizeof(err));
        ck_assert_msg(!_import_json_modified(json, cases[i], &err), "cjose_jwe_import_json accepted case %zu", i);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    }

    // the same names are refused when encrypting, not only when importing
    memset(&err, 0, sizeof(err));
    ck_assert(cjose_header_set(hdr16, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    ck_assert_msg(NULL == cjose_jwe_encrypt_multi(recipients, 2, protected_header, NULL, plain, sizeof(plain) - 1, &err),
                  "cjose_jwe_encrypt_multi accepted a duplicate header name");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    json_object_del((json_t *)hdr16, CJOSE_HDR_ENC);

    // ... including against the shared unprotected header, which the
    // encryption path did not look at before
    memset(&err, 0, sizeof(err));
    cjose_header_t *shared = cjose_header_new(&err);
    ck_assert(cjose_header_set(shared, CJOSE_HDR_KID, "k16", &err));
    ck_assert_msg(NULL == cjose_jwe_encrypt_multi(recipients, 2, protected_header, shared, plain, sizeof(plain) - 1, &err),
                  "cjose_jwe_encrypt_multi accepted a name shared with a recipient header");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(shared);

    cjose_get_dealloc()(json);
    cjose_header_release(hdr16);
    cjose_header_release(hdr32);
    cjose_header_release(protected_header);
    cjose_jwk_release(jwk16);
    cjose_jwk_release(jwk32);
}
END_TEST

START_TEST(test_cjose_jwe_self_encrypt_self_decrypt_empty)
{
    static const uint8_t plain[] = "";
    _self_encrypt_self_decrypt(plain, sizeof(plain) - 1);
}
END_TEST

START_TEST(test_cjose_jwe_self_encrypt_self_decrypt_large)
{
    // encrypt and decrypt a 4MB buffer of z's
    size_t len = 1024 * 4096;
    char *plain = malloc(len);
    memset(plain, 'z', len);
    plain[len - 1] = 0;
    // _self_encrypt_self_decrypt(plain);
    free(plain);
}
END_TEST

START_TEST(test_cjose_jwe_self_encrypt_self_decrypt_many)
{
    // encrypt and decrypt a whole lot of randomly sized payloads
    for (int i = 0; i < 100; ++i)
    {
        size_t len = (size_t)(rand() % 1024) + 1;
        uint8_t *plain = malloc(len);
        ck_assert_msg(RAND_bytes_ex(NULL, plain, len, 0) == 1, "RAND_bytes failed");
        plain[len - 1] = 0;
        _self_encrypt_self_decrypt(plain, len);
        free(plain);
    }
}
END_TEST

START_TEST(test_cjose_jwe_encrypt_with_bad_header)
{
    cjose_header_t *hdr = NULL;
    cjose_jwe_t *jwe = NULL;
    cjose_err err;

    static const uint8_t plain[] = "The mind is everything. What you think you become.";
    size_t plain_len = sizeof(plain) - 1;

    static const char *JWK
        = "{ \"kty\": \"RSA\", "
          "\"kid\": \"9ebf9edb-3a24-48b4-b2cb-21f0cf747ea7\", "
          "\"e\": \"AQAB\", "
          "\"n\": "
          "\"0a5nKJLjaB1xdebYWfhvlhYhgfzkw49HAUIjyvb6fNPKhwlBQMoAS5jM3kI17_OMGrHxL7ZP00OE-24__"
          "VWDCAhOQsSvlgCvw2XOOCtSWWLpb03dTrCMFeemqS4S9jrKd3NbUk3UJ2dVb_EIbQEC_BVjZStr_"
          "HcCrKsj4AluaQUn09H7TuK0yZFBzZMhJ1J8Yi3nAPkxzdGah0XuWhLObMAvANSVmHzRXwnTDw9Dh_"
          "bJ4G1xd1DE7W94uoUlcSDx59aSdzTpQzJh1l3lXc6JRUrXTESYgHpMv0O1n0gbIxX8X1ityBlMiccDjfZIKLnwz6hQObvRtRIpxEdq4SYS-w\" }";

    cjose_jwk_t *jwk = cjose_jwk_import(JWK, strlen(JWK), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // set header for JWE with bad alg
    hdr = cjose_header_new(&err);
    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ALG, "Cayley-Purser", &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // create a JWE
    jwe = cjose_jwe_encrypt(jwk, hdr, plain, plain_len, &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with bad header");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

    // set header for JWE with bad enc
    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ENC, "Twofish", &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // create a JWE
    jwe = cjose_jwe_encrypt(jwk, hdr, plain, plain_len, &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with bad header");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwe_encrypt_with_bad_key)
{
    cjose_header_t *hdr = NULL;
    cjose_jwe_t *jwe = NULL;
    cjose_err err;

    static const uint8_t plain[] = "The mind is everything. What you think you become.";
    size_t plain_len = sizeof(plain) - 1;

    // some bad keys to test with
    static const char *JWK_BAD[] = {

        // importing private key with a missing public part 'e' fails at cjose_jwk_import

        // currently unsupported key type (EC)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"4E34BAFD-E5D9-479C-964D-009C419C38DB\" }",

        NULL
    };

    // set header for JWE
    hdr = cjose_header_new(&err);
    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // attempt encryption with each bad key
    for (int i = 0; NULL != JWK_BAD[i]; ++i)
    {
        cjose_jwk_t *jwk = cjose_jwk_import(JWK_BAD[i], strlen(JWK_BAD[i]), &err);
        ck_assert_msg(NULL != jwk,
                      "cjose_jwk_import failed: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);

        jwe = cjose_jwe_encrypt(jwk, hdr, plain, plain_len, &err);
        ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with bad key");
        ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

        cjose_jwk_release(jwk);
    }

    jwe = cjose_jwe_encrypt(NULL, hdr, plain, plain_len, &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with bad key");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

    cjose_header_release(hdr);
}
END_TEST

START_TEST(test_cjose_jwe_encrypt_with_bad_content)
{
    cjose_header_t *hdr = NULL;
    cjose_jwe_t *jwe = NULL;
    cjose_err err;

    static const char *JWK
        = "{ \"kty\": \"RSA\", "
          "\"kid\": \"9ebf9edb-3a24-48b4-b2cb-21f0cf747ea7\", "
          "\"e\": \"AQAB\", "
          "\"n\": "
          "\"0a5nKJLjaB1xdebYWfhvlhYhgfzkw49HAUIjyvb6fNPKhwlBQMoAS5jM3kI17_OMGrHxL7ZP00OE-24__"
          "VWDCAhOQsSvlgCvw2XOOCtSWWLpb03dTrCMFeemqS4S9jrKd3NbUk3UJ2dVb_EIbQEC_BVjZStr_"
          "HcCrKsj4AluaQUn09H7TuK0yZFBzZMhJ1J8Yi3nAPkxzdGah0XuWhLObMAvANSVmHzRXwnTDw9Dh_"
          "bJ4G1xd1DE7W94uoUlcSDx59aSdzTpQzJh1l3lXc6JRUrXTESYgHpMv0O1n0gbIxX8X1ityBlMiccDjfZIKLnwz6hQObvRtRIpxEdq4SYS-w\" }";

    // import the key
    cjose_jwk_t *jwk = cjose_jwk_import(JWK, strlen(JWK), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // set header for JWE
    hdr = cjose_header_new(&err);
    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    jwe = cjose_jwe_encrypt(jwk, hdr, NULL, 1024, &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with NULL plaintext");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

    jwe = cjose_jwe_encrypt(jwk, hdr, NULL, 0, &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with NULL plaintext");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

    // AES CBC went and read the 1024 octets it was told of
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256CBC_HS512, &err));
    memset(&err, 0, sizeof(err));
    jwe = cjose_jwe_encrypt(jwk, hdr, NULL, 1024, &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt created with NULL plaintext");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_encrypt returned bad err.code");

    cjose_jwk_release(jwk);
    cjose_header_release(hdr);
}
END_TEST

START_TEST(test_cjose_jwe_import_export_compare)
{
    cjose_err err;

    // import the common key
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // import the jwe created with the common key
    cjose_jwe_t *jwe = cjose_jwe_import(JWE_RSA, strlen(JWE_RSA), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // re-export the jwe object
    char *cser = cjose_jwe_export(jwe, &err);
    ck_assert_msg(NULL != cser,
                  "re-export of imported JWE failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // compare the re-export to the original serialization
    ck_assert_msg(strncmp(JWE_RSA, cser, strlen(JWE_RSA)) == 0, "export of imported JWE doesn't match original");

    cjose_jwk_release(jwk);
    cjose_jwe_release(jwe);
    cjose_get_dealloc()(cser);
}
END_TEST

// a JWE is decrypted after it was exported as it is before. The export freed
// the raw parts, which a decryption reads, and kept their lengths
START_TEST(test_cjose_jwe_decrypt_after_export)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    const char *const cases[][3] = {
        { CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16 },    { CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_32 },
        { CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16 }, { CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ENC_A256GCM, JWK_RSA },
        { CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A128GCM, JWK_EC },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        const char *alg = cases[i][0];
        const char *enc = cases[i][1];
        cjose_jwk_t *jwk = cjose_jwk_import(cases[i][2], strlen(cases[i][2]), &err);
        ck_assert(NULL != jwk);
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err));

        // the JWE that was encrypted, exported in both serializations
        cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed (%s, %s): %s", alg, enc, err.message);
        char *compact = cjose_jwe_export(jwe, &err);
        ck_assert_msg(NULL != compact, "cjose_jwe_export failed (%s, %s): %s", alg, enc, err.message);
        char *json = cjose_jwe_export_json(jwe, &err);
        ck_assert_msg(NULL != json, "cjose_jwe_export_json failed (%s, %s): %s", alg, enc, err.message);
        size_t len = 0;
        uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
        ck_assert_msg(NULL != out, "not decrypted after its export (%s, %s): %s", alg, enc, err.message);
        ck_assert_int_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);
        cjose_jwe_release(jwe);

        // one that was imported from the compact serialization
        jwe = cjose_jwe_import(compact, strlen(compact), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%s, %s): %s", alg, enc, err.message);
        char *again = cjose_jwe_export(jwe, &err);
        ck_assert(NULL != again);
        ck_assert_str_eq(compact, again);
        cjose_get_dealloc()(again);
        out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
        ck_assert_msg(NULL != out, "not decrypted after import and export (%s, %s): %s", alg, enc, err.message);
        ck_assert_int_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);
        cjose_jwe_release(jwe);

        // and one from the JSON serialization
        jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed (%s, %s): %s", alg, enc, err.message);
        again = cjose_jwe_export_json(jwe, &err);
        ck_assert(NULL != again);
        cjose_get_dealloc()(again);
        out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
        ck_assert_msg(NULL != out, "not decrypted after JSON import and export (%s, %s): %s", alg, enc, err.message);
        ck_assert_int_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);
        cjose_jwe_release(jwe);

        cjose_get_dealloc()(json);
        cjose_get_dealloc()(compact);
        cjose_header_release(hdr);
        cjose_jwk_release(jwk);
    }

    // without a JWE there is nothing to export, in either serialization
    memset(&err, 0, sizeof(err));
    ck_assert(NULL == cjose_jwe_export_json(NULL, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    memset(&err, 0, sizeof(err));
    ck_assert(NULL == cjose_jwe_export(NULL, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
}
END_TEST

// the five segments of a compact JWE go through the base64url decoder, which
// stopped at the first '=' and did not look at what followed: an initialization
// vector, a ciphertext or an authentication tag with anything behind a '=' was
// taken for the one in front of it, and the JWE decrypted. A header parameter
// that is base64url, such as "apu", was read the same way
START_TEST(test_cjose_jwe_import_data_after_padding)
{
    cjose_err err;
    static const char *PLAIN = "data after padding";
    static const char *const seg_name[] = { "header", "encrypted key", "initialization vector", "ciphertext", "tag" };

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(NULL != hdr);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_DIR, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, (const uint8_t *)PLAIN, strlen(PLAIN), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);

    const size_t len = strlen(compact);
    size_t seg_end[5];
    size_t nseg = 0;
    for (size_t i = 0; i < len; i++)
    {
        if ('.' == compact[i])
        {
            ck_assert(nseg < 4);
            seg_end[nseg++] = i;
        }
    }
    ck_assert(4 == nseg);
    seg_end[nseg++] = len;

    for (size_t s = 0; s < nseg; s++)
    {
        // a '=' and one or two more characters behind the segment; a length of
        // one more than a multiple of four is refused whatever it holds
        const size_t seg_len = seg_end[s] - (0 == s ? 0 : seg_end[s - 1] + 1);
        const char *tail = (1 != (seg_len + 2) % 4) ? "=A" : "=AA";
        char *changed = (char *)malloc(len + strlen(tail) + 1);
        ck_assert(NULL != changed);
        memcpy(changed, compact, seg_end[s]);
        memcpy(changed + seg_end[s], tail, strlen(tail));
        memcpy(changed + seg_end[s] + strlen(tail), compact + seg_end[s], len - seg_end[s] + 1);

        memset(&err, 0, sizeof(err));
        cjose_jwe_t *bad = cjose_jwe_import(changed, strlen(changed), &err);
        ck_assert_msg(NULL == bad, "a JWE whose %s has data after padding was imported: %s", seg_name[s], changed);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        free(changed);
    }

    // padding and nothing else behind the tag is tolerated as it was
    char *padded = (char *)malloc(len + 3);
    ck_assert(NULL != padded);
    memcpy(padded, compact, len);
    memcpy(padded + len, "==", 3);
    cjose_jwe_t *same = cjose_jwe_import(padded, strlen(padded), &err);
    ck_assert_msg(NULL != same, "a JWE with a padded tag was refused: %s", err.message);
    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(same, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "a JWE with a padded tag did not decrypt: %s", err.message);
    ck_assert(strlen(PLAIN) == plain_len && 0 == memcmp(PLAIN, plain, plain_len));
    cjose_get_dealloc()(plain);
    cjose_jwe_release(same);
    free(padded);

    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);

    // "apu" is decoded for the key derivation, on encryption as on decryption
    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert_msg(NULL != ec, "cjose_jwk_import failed: %s", err.message);
    static const char *const apu[] = { "QUJD=REV", "QUJDREVG" };
    for (size_t i = 0; i < sizeof(apu) / sizeof(apu[0]); i++)
    {
        hdr = cjose_header_new(&err);
        ck_assert(NULL != hdr);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_APU, apu[i], &err));
        memset(&err, 0, sizeof(err));
        jwe = cjose_jwe_encrypt(ec, hdr, (const uint8_t *)PLAIN, strlen(PLAIN), &err);
        if (0 == i)
        {
            ck_assert_msg(NULL == jwe, "an \"apu\" with data after padding was accepted: %s", apu[i]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        }
        else
        {
            ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed with \"apu\" %s: %s", apu[i], err.message);
            cjose_jwe_release(jwe);
        }
        cjose_header_release(hdr);
    }
    cjose_jwk_release(ec);
}
END_TEST

// allocators that fail every request for one size
static size_t _fail_alloc_size = 0;
static size_t _fail_alloc_hits = 0;

static void *_fail_alloc(size_t n)
{
    if (0 != _fail_alloc_size && n == _fail_alloc_size)
    {
        _fail_alloc_hits++;
        return NULL;
    }
    return malloc(n);
}

static void *_fail_realloc(void *p, size_t n) { return realloc(p, n); }

static void _fail_dealloc(void *p) { free(p); }

// the recipients of a JWE are counted before they are allocated, and a JWE
// whose recipients could not be allocated was released by walking that many
// of them
START_TEST(test_cjose_jwe_recipients_not_allocated)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != jwk);

    // one recipient in the compact serialization, three in the JSON one
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *recipient_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(recipient_header, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
    cjose_jwe_recipient_t recipients[] = { { jwk, recipient_header }, { jwk, recipient_header }, { jwk, recipient_header } };
    jwe = cjose_jwe_encrypt_multi(recipients, 3, protected_header, NULL, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert(NULL != json);
    cjose_jwe_release(jwe);

    // the failing size is taken back before anything is asserted, so that a
    // failed assertion does not leave it behind for the tests that follow
    cjose_set_alloc_funcs(_fail_alloc, _fail_realloc, _fail_dealloc);

    memset(&err, 0, sizeof(err));
    _fail_alloc_hits = 0;
    _fail_alloc_size = sizeof(_jwe_int_recipient_t);
    jwe = cjose_jwe_import(compact, strlen(compact), &err);
    _fail_alloc_size = 0;
    ck_assert_msg(NULL == jwe, "cjose_jwe_import succeeded without its recipient");
    ck_assert_int_eq(CJOSE_ERR_NO_MEMORY, err.code);
    ck_assert_int_eq(1, _fail_alloc_hits);

    memset(&err, 0, sizeof(err));
    _fail_alloc_hits = 0;
    _fail_alloc_size = 3 * sizeof(_jwe_int_recipient_t);
    jwe = cjose_jwe_import_json(json, strlen(json), &err);
    _fail_alloc_size = 0;
    ck_assert_msg(NULL == jwe, "cjose_jwe_import_json succeeded without its recipients");
    ck_assert_int_eq(CJOSE_ERR_NO_MEMORY, err.code);
    ck_assert_int_eq(1, _fail_alloc_hits);

    memset(&err, 0, sizeof(err));
    _fail_alloc_hits = 0;
    _fail_alloc_size = 3 * sizeof(_jwe_int_recipient_t);
    jwe = cjose_jwe_encrypt_multi(recipients, 3, protected_header, NULL, plain, sizeof(plain) - 1, &err);
    _fail_alloc_size = 0;
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt_multi succeeded without its recipients");
    ck_assert_int_eq(CJOSE_ERR_NO_MEMORY, err.code);
    ck_assert_int_eq(1, _fail_alloc_hits);

    cjose_set_alloc_funcs(NULL, NULL, NULL);

    cjose_get_dealloc()(json);
    cjose_get_dealloc()(compact);
    cjose_header_release(recipient_header);
    cjose_header_release(protected_header);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}
END_TEST

// RAND_set0_public arrived with OpenSSL 3.1
#if OPENSSL_VERSION_NUMBER >= 0x30100000L
// a content encryption key or an IV that could not be drawn was freed where
// it was allocated and freed again with the JWE, which still pointed at it
START_TEST(test_cjose_jwe_encrypt_random_failure)
{
    cjose_err err_kw, err_dir, err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != jwk);

    // AES Key Wrap draws a content encryption key first, Direct Encryption
    // has the key for one and draws the IV only
    cjose_header_t *hdr_kw = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr_kw, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
    ck_assert(cjose_header_set(hdr_kw, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *hdr_dir = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr_dir, CJOSE_HDR_ALG, CJOSE_HDR_ALG_DIR, &err));
    ck_assert(cjose_header_set(hdr_dir, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));

    // the test random number generator of OpenSSL generates nothing until it
    // is set up to
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    ck_assert(NULL != rand);
    EVP_RAND_CTX *ctx = EVP_RAND_CTX_new(rand, NULL);
    EVP_RAND_free(rand);
    ck_assert(NULL != ctx);

    // it is the public generator of this thread for these two calls only:
    // OpenSSL owns it from here and makes its own again when it finds none
    memset(&err_kw, 0, sizeof(err_kw));
    memset(&err_dir, 0, sizeof(err_dir));
    ck_assert(1 == RAND_set0_public(NULL, ctx));
    cjose_jwe_t *jwe_kw = cjose_jwe_encrypt(jwk, hdr_kw, plain, sizeof(plain) - 1, &err_kw);
    cjose_jwe_t *jwe_dir = cjose_jwe_encrypt(jwk, hdr_dir, plain, sizeof(plain) - 1, &err_dir);
    ck_assert(1 == RAND_set0_public(NULL, NULL));
    ERR_clear_error();

    ck_assert_msg(NULL == jwe_kw, "encrypted without a content encryption key");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err_kw.code);
    ck_assert_msg(NULL == jwe_dir, "encrypted without an IV");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err_dir.code);

    // and with the generator back
    jwe_kw = cjose_jwe_encrypt(jwk, hdr_kw, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe_kw, "cjose_jwe_encrypt failed: %s", err.message);
    cjose_jwe_release(jwe_kw);

    cjose_header_release(hdr_dir);
    cjose_header_release(hdr_kw);
    cjose_jwk_release(jwk);
}
END_TEST
#endif

START_TEST(test_cjose_jwe_import_invalid_serialization)
{
    cjose_err err;

    static const char *JWE_BAD[]
        = { "eyJraWQiOiI5ZWJmOWVkYi0zYTI0LTQ4YjQtYjJjYi0yMWYwY2Y3NDdlYTciLCJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
            "D4Od2xiHoO5SYtoUXt_I_oZvxFfCA29dxbyz21Uw6sP-uQpoPxu-jQ7NUJtmzZIf4VIWHN5YOrV0-UqKkP-Woipug26blBPkIV4YzoNFJD3sMW3Bbc91M_"
            "Rwd03QID6eGv0REkCo1KbbLnw_u56PGBtPVHJNIMwNTKdU-FJwxEkahZGU3FS8RLw8-0BeFvLbjg3yTCUVuZex2mZ3QL_sXrCYADSMpYDWC41nxEWt26Z_"
            "cxGhGmRU_5fjsE_AWHrIWS1-qdZcAlYrv-wMg0pRqsElGVVcFSkfXBfyGFURcAqB-a2ge2IxxQ-G3Jkhl7EFIWhhD1ZtQWGEpBVjHZeH3w."
            "NnDIbUkIHi1suUKk.jUGOQ2vKzL_nrjbaK6qwnDBTtU26Ut9HiyUsblnEs_0aO0aJ50f13bu2EBic5e0e50Lu8jVUlMSfwPgfqKePV9xbHmE6GPn_"
            "E59VxnzJpMVoxohjqezkG50ydvqXg_lJ84BLk8R0dR_LtUZxJdbzNo-B8YRloiKPOee7zyZ6tU9h-_"
            "so37XgLBy6uDDeGxGlK6TnG8q9oqLB7zLF03Seyv8XBl-Bved7V8sor_sr4efoyW_"
            "oKneqqBSqnaQ0OApMnFTQ7yudwfI19R9CvYI62bfluDSknai0Lwm3cGDOSningMxKpPVja_Ieyb5cJNHsnR5u5bCYjBl5l7wL7ttXBBURaFDO6i67KxHq-"
            "K02AAxyAWkJM9DWt_IXsx4vxvYCgUQQxmMvZRAzxdrT1UOvpyJoh64LcuKuj4LGY_b6xaSV72CpeNQWXaSJDSNtQKsoO3-S4QAcqHTUXb9-_"
            "HKIi8sZJgqxeyHYs2oJRD0WItq0BUVoHvaQmR2gRm-rhXuujOWJW_xk9Wp8lpbJR8tANdcai7O84WR9noA0-z3BdYdLOftK-YAR1Fa8OEE1-"
            "VSAI7TfRjMdAMw01pGJZmwn4VhbcE60QS0uESnNPRq9abpVqVlEA6WdFtAgv6oUJ34YpSQ5hXEXbTSz0XL948q58QZ0oadVeR-"
            "1JOm3fjCgvJgvvcdmDs1kZy2iPPmMhsmwiTQCBXlgwbj7xUxuA9EtcVcIylL3X1BmRqDJG8kyJLBFvRtBwe6OC0uApr_"
            "74evzbnihMFk1bBEeL0H8yJWvWpl20SHF6gjlEHb7OqF1fMGj3oqxRjYrRcNj2EV-Acq8WVbRuizYSxREnBt5_"
            "sWoiUHtbSpgNeMEv3Go9fzVsa93KKF6llT2KBo6V8Vx4XxjmGG6U5oUS_SX1S3bnHPqepv9izstL2Stlz8_"
            "UwxqVER1aotgywX1ez70YGA37Ikr6gO9LPKCYVQtcRG7P597mka0STnYFf6arOF0DUC_hyWYLjwoiTj9QVg9JPqMuxSo8JFTpkGeNQf6slLiYc9WDd4J-"
            "QfFmSZBBguWmxq3ch_sg9YfPlBXir5oCVu3GDTZX2oH1h5gGwWHCgqM8qv2fsQoLwAZR9EhThb6zi1u12WxyLlwApw5O32GiJpOj1bWr-_"
            "69Lo4Mpc66EYdmoKDXl4qmp6b0yhCUVS9e1Miu0vsXFq2NJwP4HUUnN_FojhS1F5EYOSW8ue1K3ESyqVrKKoF5sVqGJZESiveiR5ypVpmAOSfmZltJ-"
            "GVO5cOcGKvtYG4PQz_wN7T_I0g9XWP9hBW5G0BZTR-rvT8mwobLT2ijFA_5TMkRualT2NzAttEbx7ThGwEJoU3-2k3_hqykZtfQv7KxwwYdezVsxV-"
            "ukbMfzrOsOU517tIZ9wNdf1BV4c1sINlWfllAi9Sm54KqoLyqTtzvtM54InuknS4H-mEMMK3J7geH3GKpuAz-RUiim6OKihuOJvKSsyLxRL32u-"
            "HnszlczfShAOfWA_1nfWzRYzVxtqfv3PXPQguF8A4-VhE_YSPQc6Bnwh_LzliqA-8Vk5WZiAwDN_"
            "WybhPmZg5UnwVh5x7tnBPq82HSuCU4uefjaLBfjYnfRul2UY86HlHlpXVgyZEAvhRFPQwklqcfmlf3lCFz-g6P9wKYj0uncG3T9NUs28Oksy-"
            "o9MdC3aekP-0LszrxQbfwps0nq45dVsnURJCGyT7vwCObUTPDGFCMg.B4xpiaoieUnluhz5U4ivTg.x",
            "eyJraWQiOiI5ZWJmOWVkYi0zYTI0LTQ4YjQtYjJjYi0yMWYwY2Y3NDdlYTciLCJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
            "D4Od2xiHoO5SYtoUXt_I_oZvxFfCA29dxbyz21Uw6sP-uQpoPxu-jQ7NUJtmzZIf4VIWHN5YOrV0-UqKkP-Woipug26blBPkIV4YzoNFJD3sMW3Bbc91M_"
            "Rwd03QID6eGv0REkCo1KbbLnw_u56PGBtPVHJNIMwNTKdU-FJwxEkahZGU3FS8RLw8-0BeFvLbjg3yTCUVuZex2mZ3QL_sXrCYADSMpYDWC41nxEWt26Z_"
            "cxGhGmRU_5fjsE_AWHrIWS1-qdZcAlYrv-wMg0pRqsElGVVcFSkfXBfyGFURcAqB-a2ge2IxxQ-G3Jkhl7EFIWhhD1ZtQWGEpBVjHZeH3w."
            "NnDIbUkIHi1suUKk.jUGOQ2vKzL_nrjbaK6qwnDBTtU26Ut9HiyUsblnEs_0aO0aJ50f13bu2EBic5e0e50Lu8jVUlMSfwPgfqKePV9xbHmE6GPn_"
            "E59VxnzJpMVoxohjqezkG50ydvqXg_lJ84BLk8R0dR_LtUZxJdbzNo-B8YRloiKPOee7zyZ6tU9h-_"
            "so37XgLBy6uDDeGxGlK6TnG8q9oqLB7zLF03Seyv8XBl-Bved7V8sor_sr4efoyW_"
            "oKneqqBSqnaQ0OApMnFTQ7yudwfI19R9CvYI62bfluDSknai0Lwm3cGDOSningMxKpPVja_Ieyb5cJNHsnR5u5bCYjBl5l7wL7ttXBBURaFDO6i67KxHq-"
            "K02AAxyAWkJM9DWt_IXsx4vxvYCgUQQxmMvZRAzxdrT1UOvpyJoh64LcuKuj4LGY_b6xaSV72CpeNQWXaSJDSNtQKsoO3-S4QAcqHTUXb9-_"
            "HKIi8sZJgqxeyHYs2oJRD0WItq0BUVoHvaQmR2gRm-rhXuujOWJW_xk9Wp8lpbJR8tANdcai7O84WR9noA0-z3BdYdLOftK-YAR1Fa8OEE1-"
            "VSAI7TfRjMdAMw01pGJZmwn4VhbcE60QS0uESnNPRq9abpVqVlEA6WdFtAgv6oUJ34YpSQ5hXEXbTSz0XL948q58QZ0oadVeR-"
            "1JOm3fjCgvJgvvcdmDs1kZy2iPPmMhsmwiTQCBXlgwbj7xUxuA9EtcVcIylL3X1BmRqDJG8kyJLBFvRtBwe6OC0uApr_"
            "74evzbnihMFk1bBEeL0H8yJWvWpl20SHF6gjlEHb7OqF1fMGj3oqxRjYrRcNj2EV-Acq8WVbRuizYSxREnBt5_"
            "sWoiUHtbSpgNeMEv3Go9fzVsa93KKF6llT2KBo6V8Vx4XxjmGG6U5oUS_SX1S3bnHPqepv9izstL2Stlz8_"
            "UwxqVER1aotgywX1ez70YGA37Ikr6gO9LPKCYVQtcRG7P597mka0STnYFf6arOF0DUC_hyWYLjwoiTj9QVg9JPqMuxSo8JFTpkGeNQf6slLiYc9WDd4J-"
            "QfFmSZBBguWmxq3ch_sg9YfPlBXir5oCVu3GDTZX2oH1h5gGwWHCgqM8qv2fsQoLwAZR9EhThb6zi1u12WxyLlwApw5O32GiJpOj1bWr-_"
            "69Lo4Mpc66EYdmoKDXl4qmp6b0yhCUVS9e1Miu0vsXFq2NJwP4HUUnN_FojhS1F5EYOSW8ue1K3ESyqVrKKoF5sVqGJZESiveiR5ypVpmAOSfmZltJ-"
            "GVO5cOcGKvtYG4PQz_wN7T_I0g9XWP9hBW5G0BZTR-rvT8mwobLT2ijFA_5TMkRualT2NzAttEbx7ThGwEJoU3-2k3_hqykZtfQv7KxwwYdezVsxV-"
            "ukbMfzrOsOU517tIZ9wNdf1BV4c1sINlWfllAi9Sm54KqoLyqTtzvtM54InuknS4H-mEMMK3J7geH3GKpuAz-RUiim6OKihuOJvKSsyLxRL32u-"
            "HnszlczfShAOfWA_1nfWzRYzVxtqfv3PXPQguF8A4-VhE_YSPQc6Bnwh_LzliqA-8Vk5WZiAwDN_"
            "WybhPmZg5UnwVh5x7tnBPq82HSuCU4uefjaLBfjYnfRul2UY86HlHlpXVgyZEAvhRFPQwklqcfmlf3lCFz-g6P9wKYj0uncG3T9NUs28Oksy-"
            "o9MdC3aekP-0LszrxQbfwps0nq45dVsnURJCGyT7vwCObUTPDGFCMg.B4xpiaoieUnluhz5U4ivTg.",
            "eyJraWQiOiI5ZWJmOWVkYi0zYTI0LTQ4YjQtYjJjYi0yMWYwY2Y3NDdlYTciLCJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
            "D4Od2xiHoO5SYtoUXt_I_oZvxFfCA29dxbyz21Uw6sP-uQpoPxu-jQ7NUJtmzZIf4VIWHN5YOrV0-UqKkP-Woipug26blBPkIV4YzoNFJD3sMW3Bbc91M_"
            "Rwd03QID6eGv0REkCo1KbbLnw_u56PGBtPVHJNIMwNTKdU-FJwxEkahZGU3FS8RLw8-0BeFvLbjg3yTCUVuZex2mZ3QL_sXrCYADSMpYDWC41nxEWt26Z_"
            "cxGhGmRU_5fjsE_AWHrIWS1-qdZcAlYrv-wMg0pRqsElGVVcFSkfXBfyGFURcAqB-a2ge2IxxQ-G3Jkhl7EFIWhhD1ZtQWGEpBVjHZeH3w."
            "NnDIbUkIHi1suUKk..jUGOQ2vKzL_nrjbaK6qwnDBTtU26Ut9HiyUsblnEs_0aO0aJ50f13bu2EBic5e0e50Lu8jVUlMSfwPgfqKePV9xbHmE6GPn_"
            "E59VxnzJpMVoxohjqezkG50ydvqXg_lJ84BLk8R0dR_LtUZxJdbzNo-B8YRloiKPOee7zyZ6tU9h-_"
            "so37XgLBy6uDDeGxGlK6TnG8q9oqLB7zLF03Seyv8XBl-Bved7V8sor_sr4efoyW_"
            "oKneqqBSqnaQ0OApMnFTQ7yudwfI19R9CvYI62bfluDSknai0Lwm3cGDOSningMxKpPVja_Ieyb5cJNHsnR5u5bCYjBl5l7wL7ttXBBURaFDO6i67KxHq-"
            "K02AAxyAWkJM9DWt_IXsx4vxvYCgUQQxmMvZRAzxdrT1UOvpyJoh64LcuKuj4LGY_b6xaSV72CpeNQWXaSJDSNtQKsoO3-S4QAcqHTUXb9-_"
            "HKIi8sZJgqxeyHYs2oJRD0WItq0BUVoHvaQmR2gRm-rhXuujOWJW_xk9Wp8lpbJR8tANdcai7O84WR9noA0-z3BdYdLOftK-YAR1Fa8OEE1-"
            "VSAI7TfRjMdAMw01pGJZmwn4VhbcE60QS0uESnNPRq9abpVqVlEA6WdFtAgv6oUJ34YpSQ5hXEXbTSz0XL948q58QZ0oadVeR-"
            "1JOm3fjCgvJgvvcdmDs1kZy2iPPmMhsmwiTQCBXlgwbj7xUxuA9EtcVcIylL3X1BmRqDJG8kyJLBFvRtBwe6OC0uApr_"
            "74evzbnihMFk1bBEeL0H8yJWvWpl20SHF6gjlEHb7OqF1fMGj3oqxRjYrRcNj2EV-Acq8WVbRuizYSxREnBt5_"
            "sWoiUHtbSpgNeMEv3Go9fzVsa93KKF6llT2KBo6V8Vx4XxjmGG6U5oUS_SX1S3bnHPqepv9izstL2Stlz8_"
            "UwxqVER1aotgywX1ez70YGA37Ikr6gO9LPKCYVQtcRG7P597mka0STnYFf6arOF0DUC_hyWYLjwoiTj9QVg9JPqMuxSo8JFTpkGeNQf6slLiYc9WDd4J-"
            "QfFmSZBBguWmxq3ch_sg9YfPlBXir5oCVu3GDTZX2oH1h5gGwWHCgqM8qv2fsQoLwAZR9EhThb6zi1u12WxyLlwApw5O32GiJpOj1bWr-_"
            "69Lo4Mpc66EYdmoKDXl4qmp6b0yhCUVS9e1Miu0vsXFq2NJwP4HUUnN_FojhS1F5EYOSW8ue1K3ESyqVrKKoF5sVqGJZESiveiR5ypVpmAOSfmZltJ-"
            "GVO5cOcGKvtYG4PQz_wN7T_I0g9XWP9hBW5G0BZTR-rvT8mwobLT2ijFA_5TMkRualT2NzAttEbx7ThGwEJoU3-2k3_hqykZtfQv7KxwwYdezVsxV-"
            "ukbMfzrOsOU517tIZ9wNdf1BV4c1sINlWfllAi9Sm54KqoLyqTtzvtM54InuknS4H-mEMMK3J7geH3GKpuAz-RUiim6OKihuOJvKSsyLxRL32u-"
            "HnszlczfShAOfWA_1nfWzRYzVxtqfv3PXPQguF8A4-VhE_YSPQc6Bnwh_LzliqA-8Vk5WZiAwDN_"
            "WybhPmZg5UnwVh5x7tnBPq82HSuCU4uefjaLBfjYnfRul2UY86HlHlpXVgyZEAvhRFPQwklqcfmlf3lCFz-g6P9wKYj0uncG3T9NUs28Oksy-"
            "o9MdC3aekP-0LszrxQbfwps0nq45dVsnURJCGyT7vwCObUTPDGFCMg.B4xpiaoieUnluhz5U4ivTg",
            ".eyJraWQiOiI5ZWJmOWVkYi0zYTI0LTQ4YjQtYjJjYi0yMWYwY2Y3NDdlYTciLCJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
            "D4Od2xiHoO5SYtoUXt_I_oZvxFfCA29dxbyz21Uw6sP-uQpoPxu-jQ7NUJtmzZIf4VIWHN5YOrV0-UqKkP-Woipug26blBPkIV4YzoNFJD3sMW3Bbc91M_"
            "Rwd03QID6eGv0REkCo1KbbLnw_u56PGBtPVHJNIMwNTKdU-FJwxEkahZGU3FS8RLw8-0BeFvLbjg3yTCUVuZex2mZ3QL_sXrCYADSMpYDWC41nxEWt26Z_"
            "cxGhGmRU_5fjsE_AWHrIWS1-qdZcAlYrv-wMg0pRqsElGVVcFSkfXBfyGFURcAqB-a2ge2IxxQ-G3Jkhl7EFIWhhD1ZtQWGEpBVjHZeH3w."
            "NnDIbUkIHi1suUKk.jUGOQ2vKzL_nrjbaK6qwnDBTtU26Ut9HiyUsblnEs_0aO0aJ50f13bu2EBic5e0e50Lu8jVUlMSfwPgfqKePV9xbHmE6GPn_"
            "E59VxnzJpMVoxohjqezkG50ydvqXg_lJ84BLk8R0dR_LtUZxJdbzNo-B8YRloiKPOee7zyZ6tU9h-_"
            "so37XgLBy6uDDeGxGlK6TnG8q9oqLB7zLF03Seyv8XBl-Bved7V8sor_sr4efoyW_"
            "oKneqqBSqnaQ0OApMnFTQ7yudwfI19R9CvYI62bfluDSknai0Lwm3cGDOSningMxKpPVja_Ieyb5cJNHsnR5u5bCYjBl5l7wL7ttXBBURaFDO6i67KxHq-"
            "K02AAxyAWkJM9DWt_IXsx4vxvYCgUQQxmMvZRAzxdrT1UOvpyJoh64LcuKuj4LGY_b6xaSV72CpeNQWXaSJDSNtQKsoO3-S4QAcqHTUXb9-_"
            "HKIi8sZJgqxeyHYs2oJRD0WItq0BUVoHvaQmR2gRm-rhXuujOWJW_xk9Wp8lpbJR8tANdcai7O84WR9noA0-z3BdYdLOftK-YAR1Fa8OEE1-"
            "VSAI7TfRjMdAMw01pGJZmwn4VhbcE60QS0uESnNPRq9abpVqVlEA6WdFtAgv6oUJ34YpSQ5hXEXbTSz0XL948q58QZ0oadVeR-"
            "1JOm3fjCgvJgvvcdmDs1kZy2iPPmMhsmwiTQCBXlgwbj7xUxuA9EtcVcIylL3X1BmRqDJG8kyJLBFvRtBwe6OC0uApr_"
            "74evzbnihMFk1bBEeL0H8yJWvWpl20SHF6gjlEHb7OqF1fMGj3oqxRjYrRcNj2EV-Acq8WVbRuizYSxREnBt5_"
            "sWoiUHtbSpgNeMEv3Go9fzVsa93KKF6llT2KBo6V8Vx4XxjmGG6U5oUS_SX1S3bnHPqepv9izstL2Stlz8_"
            "UwxqVER1aotgywX1ez70YGA37Ikr6gO9LPKCYVQtcRG7P597mka0STnYFf6arOF0DUC_hyWYLjwoiTj9QVg9JPqMuxSo8JFTpkGeNQf6slLiYc9WDd4J-"
            "QfFmSZBBguWmxq3ch_sg9YfPlBXir5oCVu3GDTZX2oH1h5gGwWHCgqM8qv2fsQoLwAZR9EhThb6zi1u12WxyLlwApw5O32GiJpOj1bWr-_"
            "69Lo4Mpc66EYdmoKDXl4qmp6b0yhCUVS9e1Miu0vsXFq2NJwP4HUUnN_FojhS1F5EYOSW8ue1K3ESyqVrKKoF5sVqGJZESiveiR5ypVpmAOSfmZltJ-"
            "GVO5cOcGKvtYG4PQz_wN7T_I0g9XWP9hBW5G0BZTR-rvT8mwobLT2ijFA_5TMkRualT2NzAttEbx7ThGwEJoU3-2k3_hqykZtfQv7KxwwYdezVsxV-"
            "ukbMfzrOsOU517tIZ9wNdf1BV4c1sINlWfllAi9Sm54KqoLyqTtzvtM54InuknS4H-mEMMK3J7geH3GKpuAz-RUiim6OKihuOJvKSsyLxRL32u-"
            "HnszlczfShAOfWA_1nfWzRYzVxtqfv3PXPQguF8A4-VhE_YSPQc6Bnwh_LzliqA-8Vk5WZiAwDN_"
            "WybhPmZg5UnwVh5x7tnBPq82HSuCU4uefjaLBfjYnfRul2UY86HlHlpXVgyZEAvhRFPQwklqcfmlf3lCFz-g6P9wKYj0uncG3T9NUs28Oksy-"
            "o9MdC3aekP-0LszrxQbfwps0nq45dVsnURJCGyT7vwCObUTPDGFCMg.B4xpiaoieUnluhz5U4ivTg",
            "AAAA.BBBB.CCCC.DDDD",
            "AAAA.BBBB.CCCC",
            "AAAA.BBBB",
            "AAAA",
            "",
            "....",
            "this test is dedicated to swhitsel",
            NULL };

    for (int i = 0; NULL != JWE_BAD[i]; ++i)
    {
        cjose_jwe_t *jwe = cjose_jwe_import(JWE_BAD[i], strlen(JWE_BAD[i]), &err);
        ck_assert_msg(NULL == jwe, "cjose_jwe_import of bad JWE succeeded (%d)", i);
        ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_import returned wrong err.code");
    }
}
END_TEST

START_TEST(test_cjose_jwe_decrypt_bad_params)
{
    cjose_err err;
    size_t len = 0;

    // some bad keys to test with
    static const char *JWK_BAD[] = {

        // missing private part 'd' needed for encryption
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"0a5nKJLjaB1xdebYWfhvlhYhgfzkw49HAUIjyvb6fNPKhwlBQMoAS5jM3kI17_OMGrHxL7ZP00OE-24__"
        "VWDCAhOQsSvlgCvw2XOOCtSWWLpb03dTrCMFeemqS4S9jrKd3NbUk3UJ2dVb_EIbQEC_BVjZStr_"
        "HcCrKsj4AluaQUn09H7TuK0yZFBzZMhJ1J8Yi3nAPkxzdGah0XuWhLObMAvANSVmHzRXwnTDw9Dh_"
        "bJ4G1xd1DE7W94uoUlcSDx59aSdzTpQzJh1l3lXc6JRUrXTESYgHpMv0O1n0gbIxX8X1ityBlMiccDjfZIKLnwz6hQObvRtRIpxEdq4SYS-w\", "
        "\"kid\": \"9ebf9edb-3a24-48b4-b2cb-21f0cf747ea7\" }",

        // currently unsupported key type (EC)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"4E34BAFD-E5D9-479C-964D-009C419C38DB\" }",

        NULL
    };

    // import the common key
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // import the jwe created with the common key
    cjose_jwe_t *jwe = cjose_jwe_import(JWE_RSA, strlen(JWE_RSA), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // try to decrypt a NULL jwe
    ck_assert_msg(!cjose_jwe_decrypt(NULL, jwk, &len, &err), "cjose_jwe_decrypt succeeded with NULL jwe");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_decrypt returned wrong err.code");

    // try to decrypt with a NULL jwk
    ck_assert_msg(!cjose_jwe_decrypt(jwe, NULL, &len, &err), "cjose_jwe_decrypt succeeded with NULL jwk");
    ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_decrypt returned wrong err.code");

    // try to decrypt with bad/wrong/unsupported keys
    for (int i = 0; NULL != JWK_BAD[i]; ++i)
    {
        cjose_jwk_t *jwk_bad = cjose_jwk_import(JWK_BAD[i], strlen(JWK_BAD[i]), &err);
        ck_assert_msg(NULL != jwk_bad, "cjose_jwk_import failed");

        ck_assert_msg(!cjose_jwe_decrypt(jwe, NULL, &len, &err), "cjose_jwe_decrypt succeeded with bad jwk");
        ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwe_decrypt returned wrong err.code");

        cjose_jwk_release(jwk_bad);
    }

    cjose_jwe_release(jwe);
    cjose_jwk_release(jwk);
}
END_TEST

// a JWE whose content is encrypted with AES GCM under a content encryption key
// of 16 zero octets, which is what the buffer of that key holds when the
// encrypted key of a recipient did not decrypt into it. The encrypted key is
// ek_len octets that decrypt to nothing. The result is to be freed with free()
static char *_jwe_under_zero_cek(const char *alg, size_t ek_len, bool json, const uint8_t *plain, size_t plain_len)
{
    cjose_err err;
    static const uint8_t cek[16] = { 0 };
    static const uint8_t iv[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    uint8_t ek[512], ct[64], tag[16];
    char hdr[64];
    char *b64u[5] = { NULL, NULL, NULL, NULL, NULL };
    size_t len = 0, total = 0;
    int outl = 0, finl = 0;

    ck_assert(ek_len <= sizeof(ek) && plain_len <= sizeof(ct));
    snprintf(hdr, sizeof(hdr), "{\"alg\":\"%s\",\"enc\":\"A128GCM\"}", alg);
    ck_assert(cjose_base64url_encode((const uint8_t *)hdr, strlen(hdr), &b64u[0], &len, &err));

    // the additional authenticated data is the encoded protected header
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ck_assert(NULL != ctx);
    ck_assert(1 == EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, cek, iv));
    ck_assert(1 == EVP_EncryptUpdate(ctx, NULL, &outl, (const uint8_t *)b64u[0], (int)len));
    ck_assert(1 == EVP_EncryptUpdate(ctx, ct, &outl, plain, (int)plain_len));
    ck_assert(1 == EVP_EncryptFinal_ex(ctx, ct + outl, &finl));
    ck_assert(1 == EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag));
    EVP_CIPHER_CTX_free(ctx);

    memset(ek, 0xab, sizeof(ek));
    ck_assert(cjose_base64url_encode(ek, ek_len, &b64u[1], &len, &err));
    ck_assert(cjose_base64url_encode(iv, sizeof(iv), &b64u[2], &len, &err));
    ck_assert(cjose_base64url_encode(ct, plain_len, &b64u[3], &len, &err));
    ck_assert(cjose_base64url_encode(tag, sizeof(tag), &b64u[4], &len, &err));

    for (size_t i = 0; i < 5; i++)
    {
        total += strlen(b64u[i]);
    }
    total += 128;
    char *result = malloc(total);
    ck_assert(NULL != result);
    snprintf(result, total,
             json ? "{\"protected\":\"%s\",\"encrypted_key\":\"%s\",\"iv\":\"%s\",\"ciphertext\":\"%s\",\"tag\":\"%s\"}"
                  : "%s.%s.%s.%s.%s",
             b64u[0], b64u[1], b64u[2], b64u[3], b64u[4]);
    for (size_t i = 0; i < 5; i++)
    {
        cjose_get_dealloc()(b64u[i]);
    }
    return result;
}

// with Direct Encryption the key a call is given is the content encryption
// key. The one of an earlier call on the same JWE was kept and used in its
// place: a wrong key of the right size locked the right one out, and after
// the right one any oct key decrypted, whatever its size
START_TEST(test_cjose_jwe_decrypt_dir_key_of_the_call)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    static const char *const encs[] = { CJOSE_HDR_ENC_A128GCM, CJOSE_HDR_ENC_A128CBC_HS256 };
    const char *const keys[] = { JWK_OCT_16, JWK_OCT_32 };
    static const size_t bits[] = { 128, 256 };

    for (size_t i = 0; i < 2; i++)
    {
        cjose_jwk_t *key = cjose_jwk_import(keys[i], strlen(keys[i]), &err);
        cjose_jwk_t *other = cjose_jwk_create_oct_random(bits[i], &err);
        cjose_jwk_t *longer = cjose_jwk_create_oct_random(2 * bits[i], &err);
        ck_assert(NULL != key && NULL != other && NULL != longer);
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_DIR, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, encs[i], &err));
        cjose_jwe_t *jwe = cjose_jwe_encrypt(key, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed (%s): %s", encs[i], err.message);
        char *compact = cjose_jwe_export(jwe, &err);
        ck_assert(NULL != compact);
        cjose_jwe_release(jwe);

        jwe = cjose_jwe_import(compact, strlen(compact), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%s): %s", encs[i], err.message);
        size_t len = 0;

        // a wrong key, then the right one
        ck_assert(NULL == cjose_jwe_decrypt(jwe, other, &len, &err));
        ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
        uint8_t *out = cjose_jwe_decrypt(jwe, key, &len, &err);
        ck_assert_msg(NULL != out, "the right key is refused after a wrong one (%s): %s", encs[i], err.message);
        ck_assert_int_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);

        // and a wrong one after the right one, of the right size or not
        out = cjose_jwe_decrypt(jwe, other, &len, &err);
        ck_assert_msg(NULL == out, "a wrong key decrypts after the right one (%s)", encs[i]);
        ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
        out = cjose_jwe_decrypt(jwe, key, &len, &err);
        ck_assert_msg(NULL != out, "cjose_jwe_decrypt failed (%s): %s", encs[i], err.message);
        cjose_get_dealloc()(out);
        out = cjose_jwe_decrypt(jwe, longer, &len, &err);
        ck_assert_msg(NULL == out, "a key of another size decrypts after the right one (%s)", encs[i]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

        cjose_jwe_release(jwe);
        cjose_get_dealloc()(compact);
        cjose_header_release(hdr);
        cjose_jwk_release(longer);
        cjose_jwk_release(other);
        cjose_jwk_release(key);
    }
}
END_TEST

// a decryption that fails leaves no content encryption key on the JWE. One in
// which the encrypted key did not decrypt left the buffer for that key there,
// holding zeros, and cjose_jwe_decrypt_multi takes a key on the JWE for a
// recipient having been decrypted: a second call that located no key at all
// decrypted the content with 16 zero octets, which whoever made the JWE knows
START_TEST(test_cjose_jwe_decrypt_no_cek_after_failure)
{
    cjose_err err;
    static const uint8_t forged[] = "not from the sender";
    size_t len = 0;

    cjose_jwk_t *oct = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    cjose_jwk_t *rsa = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert(NULL != oct && NULL != rsa);

    // AES Key Wrap, JSON serialization, cjose_jwe_decrypt_multi both times
    char *json = _jwe_under_zero_cek(CJOSE_HDR_ALG_A128KW, 24, true, forged, sizeof(forged) - 1);
    cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);

    // no key located and nothing decrypted before: refused
    ck_assert(NULL == cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_none, NULL, &len, &err));
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);

    // the encrypted key does not unwrap
    ck_assert(NULL == cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_fixed, oct, &len, &err));
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);

    uint8_t *out = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_none, NULL, &len, &err);
    ck_assert_msg(NULL == out, "decrypted without a key after a decryption that failed (A128KW)");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    ck_assert(NULL == jwe->cek);
    cjose_jwe_release(jwe);
    free(json);

    // RSA-OAEP, compact serialization, cjose_jwe_decrypt first
    char *compact
        = _jwe_under_zero_cek(CJOSE_HDR_ALG_RSA_OAEP, cjose_jwk_get_keysize(rsa, &err) / 8, false, forged, sizeof(forged) - 1);
    jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    ck_assert(NULL == cjose_jwe_decrypt(jwe, rsa, &len, &err));
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);

    out = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_none, NULL, &len, &err);
    ck_assert_msg(NULL == out, "decrypted without a key after a decryption that failed (RSA-OAEP)");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    ck_assert(NULL == jwe->cek);
    cjose_jwe_release(jwe);
    free(compact);

    cjose_jwk_release(rsa);
    cjose_jwk_release(oct);
}
END_TEST

// nor does a decryption that succeeds: cjose_jwe_decrypt_multi decrypted again
// when a second call located no key, and ECDH-ES put the key it derived in the
// place of the one before without releasing that
START_TEST(test_cjose_jwe_decrypt_no_cek_after_success)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    size_t len = 0;

    // AES Key Wrap through cjose_jwe_decrypt_multi
    cjose_jwk_t *oct = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != oct);
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(oct, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert(NULL != json);
    cjose_jwe_release(jwe);

    jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    uint8_t *out = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_fixed, oct, &len, &err);
    ck_assert_msg(NULL != out, "cjose_jwe_decrypt_multi failed: %s", err.message);
    ck_assert_int_eq(sizeof(plain) - 1, len);
    ck_assert(0 == memcmp(plain, out, len));
    cjose_get_dealloc()(out);

    out = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_none, NULL, &len, &err);
    ck_assert_msg(NULL == out, "decrypted without a key after a decryption that succeeded");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    ck_assert(NULL == jwe->cek);
    cjose_jwe_release(jwe);
    cjose_get_dealloc()(json);
    cjose_header_release(hdr);
    cjose_jwk_release(oct);

    // ECDH-ES, twice
    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert(NULL != ec);
    hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    jwe = cjose_jwe_encrypt(ec, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    for (int i = 0; i < 2; i++)
    {
        out = cjose_jwe_decrypt(jwe, ec, &len, &err);
        ck_assert_msg(NULL != out, "cjose_jwe_decrypt failed (%d): %s", i, err.message);
        ck_assert_int_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);
        ck_assert(NULL == jwe->cek);
    }
    cjose_jwe_release(jwe);
    cjose_get_dealloc()(compact);
    cjose_header_release(hdr);
    cjose_jwk_release(ec);
}
END_TEST

// an allocator that fails one allocation, the one that is
// _countdown_alloc_left allocations away, and a key locator that arms it
static size_t _countdown_alloc_left = 0;

static void *_countdown_alloc(size_t n)
{
    if (_countdown_alloc_left > 0 && 0 == --_countdown_alloc_left)
    {
        return NULL;
    }
    return malloc(n);
}

static const cjose_jwk_t *cjose_multi_key_locator_alloc_failure(cjose_jwe_t *jwe, cjose_header_t *hdr, void *data)
{
    // with Direct Encryption the first allocation after this is the content
    // encryption key of the JWE and the second the copy of it that
    // cjose_jwe_decrypt_multi compares the other recipients with
    _countdown_alloc_left = 2;
    return data;
}

// nor does a decryption that runs out of memory once the key is there
START_TEST(test_cjose_jwe_decrypt_no_cek_after_alloc_failure)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    size_t len = 0;

    cjose_jwk_t *oct = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
    ck_assert(NULL != oct);
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_DIR, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(oct, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);
    jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);

    // the allocators are the default ones again before anything is asserted
    memset(&err, 0, sizeof(err));
    cjose_set_alloc_funcs(_countdown_alloc, NULL, NULL);
    uint8_t *out = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_alloc_failure, oct, &len, &err);
    const size_t left = _countdown_alloc_left;
    _countdown_alloc_left = 0;
    cjose_set_alloc_funcs(NULL, NULL, NULL);
    ck_assert(NULL == out);
    ck_assert_int_eq(CJOSE_ERR_NO_MEMORY, err.code);
    ck_assert_int_eq(0, left);

    out = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_none, NULL, &len, &err);
    ck_assert_msg(NULL == out, "decrypted without a key after a decryption that ran out of memory");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    ck_assert(NULL == jwe->cek);

    cjose_jwe_release(jwe);
    cjose_get_dealloc()(compact);
    cjose_header_release(hdr);
    cjose_jwk_release(oct);
}
END_TEST

START_TEST(test_cjose_jwe_decrypt_aes)
{
    // https://tools.ietf.org/html/rfc7516#appendix-A.3
    // JWE Using AES Key Wrap and AES_128_CBC_HMAC_SHA_256
    static const char *JWK_S = "{\"kty\":\"oct\", \"k\":\"GawgguFyGrWKav7AX4VKUg\"}";
    static const char *JWE_S = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
                               "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
                               "AxY8DCtDaGlsbGljb3RoZQ."
                               "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
                               "U0m_YmjN04DJvceFICbCVQ";
    static const char *PLAINTEXT_S = "Live long and prosper.";

    cjose_err err;

    // import the JWK
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_S, strlen(JWK_S), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // import the JWE
    cjose_jwe_t *jwe = cjose_jwe_import(JWE_S, strlen(JWE_S), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain1_len = 0;
    uint8_t *plain1 = cjose_jwe_decrypt(jwe, jwk, &plain1_len, &err);
    ck_assert_msg(NULL != plain1,
                  "cjose_jwe_get_plaintext failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // confirm plain == PLAINTEXT_S
    ck_assert_msg(plain1_len == strlen(PLAINTEXT_S),
                  "length of decrypted plaintext does not match length of original, "
                  "expected: %zu, found: %zu",
                  strlen(PLAINTEXT_S), plain1_len);
    ck_assert_msg(memcmp(PLAINTEXT_S, plain1, plain1_len) == 0, "decrypted plaintext does not match encrypted plaintext");

    cjose_get_dealloc()(plain1);
    cjose_jwe_release(jwe);

    static const char *JWE_TAMPERED_AT = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
                                         "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
                                         "AxY8DCtDaGlsbGljb3RoZQ."
                                         "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
                                         "U0m_YmjN04DJvceFICbCVq";

    // import the JWE
    jwe = cjose_jwe_import(JWE_TAMPERED_AT, strlen(JWE_TAMPERED_AT), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain2_len = 0;
    uint8_t *plain2 = cjose_jwe_decrypt(jwe, jwk, &plain2_len, &err);
    ck_assert_msg(NULL == plain2, "cjose_jwe_get_plaintext succeeded for tampered authentication tag");

    cjose_jwe_release(jwe);

    static const char *JWE_TAMPERED_CIPHERTEXT = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
                                                 "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
                                                 "AxY8DCtDaGlsbGljb3RoZQ."
                                                 "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGy."
                                                 "U0m_YmjN04DJvceFICbCVQ";

    // import the JWE
    jwe = cjose_jwe_import(JWE_TAMPERED_CIPHERTEXT, strlen(JWE_TAMPERED_CIPHERTEXT), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain3_len = 0;
    uint8_t *plain3 = cjose_jwe_decrypt(jwe, jwk, &plain3_len, &err);
    ck_assert_msg(NULL == plain3, "cjose_jwe_get_plaintext succeeded for tampered ciphertext");

    cjose_jwe_release(jwe);

    static const char *JWE_TAMPERED_IV = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
                                         "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
                                         "AxY8DCtDaGlsbGljb3RoZq."
                                         "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
                                         "U0m_YmjN04DJvceFICbCVQ";

    // import the JWE
    jwe = cjose_jwe_import(JWE_TAMPERED_IV, strlen(JWE_TAMPERED_IV), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain4_len = 0;
    uint8_t *plain4 = cjose_jwe_decrypt(jwe, jwk, &plain4_len, &err);
    ck_assert_msg(NULL == plain4, "cjose_jwe_get_plaintext succeeded for tampered IV");

    cjose_jwe_release(jwe);

    static const char *JWE_TAMPERED_CEK = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
                                          "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOq."
                                          "AxY8DCtDaGlsbGljb3RoZQ."
                                          "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
                                          "U0m_YmjN04DJvceFICbCVQ";

    // import the JWE
    jwe = cjose_jwe_import(JWE_TAMPERED_CEK, strlen(JWE_TAMPERED_CEK), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain5_len = 0;
    uint8_t *plain5 = cjose_jwe_decrypt(jwe, jwk, &plain5_len, &err);
    ck_assert_msg(NULL == plain5, "cjose_jwe_get_plaintext succeeded for tampered content encryption key");

    cjose_jwe_release(jwe);

    static const char *JWE_TAMPERED_HDR = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiB9."
                                          "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
                                          "AxY8DCtDaGlsbGljb3RoZQ."
                                          "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
                                          "U0m_YmjN04DJvceFICbCVQ";

    // import the JWE
    jwe = cjose_jwe_import(JWE_TAMPERED_HDR, strlen(JWE_TAMPERED_HDR), &err);
    ck_assert_msg(NULL != jwe,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    // decrypt the imported JWE
    size_t plain6_len = 0;
    uint8_t *plain6 = cjose_jwe_decrypt(jwe, jwk, &plain6_len, &err);
    ck_assert_msg(NULL == plain6, "cjose_jwe_get_plaintext succeeded for tampered header");

    cjose_jwe_release(jwe);
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwe_decrypt_aes_gcm)
{
    cjose_err err;

    const char *key = JWK_OCT_32;
    const char *plain1 = "Live long and prosper.";
    char *compact1
        = "eyJhbGciOiAiZGlyIiwgImVuYyI6ICJBMjU2R0NNIn0..Du_9fxxV-zrReaWC.aS_rpokeuxkaPc2sykcQDCQuJCYoww.GpeKGEqd8KQ0v6JNea5aSA";
    char *compact2 = "eyJhbGciOiAiZGlyIiwgImVuYyI6ICJBMjU2R0NNIn0..Du_9fxxV-zrReaWC.aS_rpokeuxkaPc2sykcQDCQuJCYoww.Gp";

    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    cjose_jwe_t *jwe1 = cjose_jwe_import(compact1, strlen(compact1), &err);
    ck_assert_msg(NULL != jwe1,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    uint8_t *plain2 = NULL;
    size_t plain2_len = 0;
    plain2 = cjose_jwe_decrypt(jwe1, jwk, &plain2_len, &err);
    ck_assert_msg(NULL != plain2,
                  "cjose_jwe_decrypt failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    ck_assert_msg(plain2_len == strlen(plain1),
                  "length of decrypted plaintext does not match length of original, "
                  "expected: %zu, found: %zu",
                  strlen(plain1), plain2_len);
    ck_assert_msg(memcmp(plain1, plain2, plain2_len) == 0, "decrypted plaintext does not match encrypted plaintext");

    cjose_get_dealloc()(plain2);
    cjose_jwe_release(jwe1);

    cjose_jwe_t *jwe2 = cjose_jwe_import(compact2, strlen(compact2), &err);
    ck_assert_msg(NULL != jwe2,
                  "cjose_jwe_import failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    uint8_t *plain3 = NULL;
    size_t plain3_len = 0;
    plain3 = cjose_jwe_decrypt(jwe2, jwk, &plain3_len, &err);
    ck_assert_msg(NULL == plain3,
                  "cjose_jwe_decrypt succeeded where it should have failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    cjose_jwe_release(jwe2);
    cjose_jwk_release(jwk);
}
END_TEST

// build a compact JWE from a valid AES-KW JWE but with the encrypted_key segment
// replaced by an oversized (attacker-controlled) base64url blob, then confirm that
// importing parses fine but decryption fails gracefully instead of overflowing the
// fixed-size CEK buffer (RFC 3394 wrapped key is always cek_len + 8)
static void _decrypt_oversized_aes_kw_ek(const char *alg, const char *enc, const char *key)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err));

    static const uint8_t plain[] = "Setec Astronomy";
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);

    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert_msg(NULL != compact, "cjose_jwe_export failed: %s", err.message);

    // locate the boundaries of the encrypted_key (second) segment
    char *first_dot = strchr(compact, '.');
    ck_assert(NULL != first_dot);
    char *second_dot = strchr(first_dot + 1, '.');
    ck_assert(NULL != second_dot);

    // craft an oversized encrypted_key: 1024 raw bytes base64url-encoded; this decodes
    // to far more than any CEK length (16/24/32 ... 64) + 8 bytes
    uint8_t oversized[1024];
    memset(oversized, 0x41, sizeof(oversized));
    char *oversized_b64u = NULL;
    size_t oversized_b64u_len = 0;
    ck_assert(cjose_base64url_encode(oversized, sizeof(oversized), &oversized_b64u, &oversized_b64u_len, &err));

    // reassemble: <header>.<oversized_ek>.<iv>.<ciphertext>.<tag>
    size_t header_len = first_dot - compact;
    const char *tail = second_dot; // includes the leading '.'
    size_t tail_len = strlen(tail);
    size_t tampered_len = header_len + 1 + oversized_b64u_len + tail_len;
    char *tampered = malloc(tampered_len + 1);
    ck_assert(NULL != tampered);
    memcpy(tampered, compact, header_len);
    tampered[header_len] = '.';
    memcpy(tampered + header_len + 1, oversized_b64u, oversized_b64u_len);
    memcpy(tampered + header_len + 1 + oversized_b64u_len, tail, tail_len);
    tampered[tampered_len] = '\0';

    // import must still succeed (parsing the oversized segment is legal)
    cjose_jwe_t *jwe_bad = cjose_jwe_import(tampered, tampered_len, &err);
    ck_assert_msg(NULL != jwe_bad, "cjose_jwe_import of oversized encrypted_key failed for alg %s: %s", alg, err.message);

    // decryption must fail cleanly (no heap overflow) with CJOSE_ERR_INVALID_ARG
    size_t plain_len = 0;
    uint8_t *decrypted = cjose_jwe_decrypt(jwe_bad, jwk, &plain_len, &err);
    ck_assert_msg(NULL == decrypted, "cjose_jwe_decrypt succeeded on oversized encrypted_key for alg %s", alg);
    ck_assert_msg(CJOSE_ERR_INVALID_ARG == err.code, "cjose_jwe_decrypt returned wrong err.code %d for alg %s", err.code, alg);

    free(tampered);
    cjose_get_dealloc()(oversized_b64u);
    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe_bad);
    cjose_jwe_release(jwe);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}

START_TEST(test_cjose_jwe_decrypt_aes_kw_oversized_ek)
{
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_16);
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_24);
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A256KW, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_32);
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16);
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ENC_A192GCM, JWK_OCT_24);
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_16);
    _decrypt_oversized_aes_kw_ek(CJOSE_HDR_ALG_A256KW, CJOSE_HDR_ENC_A256GCM, JWK_OCT_32);
}
END_TEST

START_TEST(test_cjose_jwe_decrypt_rsa)
{
    struct cjose_jwe_decrypt_rsa
    {
        const char *jwe;
        const char *plaintext;
        const char *jwk;
    };

    static const struct cjose_jwe_decrypt_rsa JWE_RSA[] = {

        // https://tools.ietf.org/html/rfc7516#appendix-A.1
        // JWE using RSAES-OAEP and AES GCM
        { "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
          "OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGe"
          "ipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDb"
          "Sv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaV"
          "mqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je8"
          "1860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi"
          "6UklfCpIMfIjf7iGdXKHzg."
          "48V1_ALb6US04U3b."
          "5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6ji"
          "SdiwkIr3ajwQzaBtQD_A."
          "XFBoMYUZodetZdvTiFvSkQ",

          "The true sign of intelligence is not knowledge but imagination.",

          "{\"kty\":\"RSA\","
          "\"n\":\"oahUIoWw0K0usKNuOR6H4wkf4oBUXHTxRvgb48E-BVvxkeDNjbC4he8rUW"
          "cJoZmds2h7M70imEVhRU5djINXtqllXI4DFqcI1DgjT9LewND8MW2Krf3S"
          "psk_ZkoFnilakGygTwpZ3uesH-PFABNIUYpOiN15dsQRkgr0vEhxN92i2a"
          "sbOenSZeyaxziK72UwxrrKoExv6kc5twXTq4h-QChLOln0_mtUZwfsRaMS"
          "tPs6mS6XrgxnxbWhojf663tuEQueGC-FCMfra36C9knDFGzKsNa7LZK2dj"
          "YgyD3JR_MB_4NUJW_TqOQtwHYbxevoJArm-L5StowjzGy-_bq6Gw\","
          "\"e\":\"AQAB\","
          "\"d\":\"kLdtIj6GbDks_ApCSTYQtelcNttlKiOyPzMrXHeI-yk1F7-kpDxY4-WY5N"
          "WV5KntaEeXS1j82E375xxhWMHXyvjYecPT9fpwR_M9gV8n9Hrh2anTpTD9"
          "3Dt62ypW3yDsJzBnTnrYu1iwWRgBKrEYY46qAZIrA2xAwnm2X7uGR1hghk"
          "qDp0Vqj3kbSCz1XyfCs6_LehBwtxHIyh8Ripy40p24moOAbgxVw3rxT_vl"
          "t3UVe4WO3JkJOzlpUf-KTVI2Ptgm-dARxTEtE-id-4OJr0h-K-VFs3VSnd"
          "VTIznSxfyrj8ILL6MG_Uv8YAu7VILSB3lOW085-4qE3DzgrTjgyQ\","
          "\"p\":\"1r52Xk46c-LsfB5P442p7atdPUrxQSy4mti_tZI3Mgf2EuFVbUoDBvaRQ-"
          "SWxkbkmoEzL7JXroSBjSrK3YIQgYdMgyAEPTPjXv_hI2_1eTSPVZfzL0lf"
          "fNn03IXqWF5MDFuoUYE0hzb2vhrlN_rKrbfDIwUbTrjjgieRbwC6Cl0\","
          "\"q\":\"wLb35x7hmQWZsWJmB_vle87ihgZ19S8lBEROLIsZG4ayZVe9Hi9gDVCOBm"
          "UDdaDYVTSNx_8Fyw1YYa9XGrGnDew00J28cRUoeBB_jKI1oma0Orv1T9aX"
          "IWxKwd4gvxFImOWr3QRL9KEBRzk2RatUBnmDZJTIAfwTs0g68UZHvtc\","
          "\"dp\":\"ZK-YwE7diUh0qR1tR7w8WHtolDx3MZ_OTowiFvgfeQ3SiresXjm9gZ5KL"
          "hMXvo-uz-KUJWDxS5pFQ_M0evdo1dKiRTjVw_x4NyqyXPM5nULPkcpU827"
          "rnpZzAJKpdhWAgqrXGKAECQH0Xt4taznjnd_zVpAmZZq60WPMBMfKcuE\","
          "\"dq\":\"Dq0gfgJ1DdFGXiLvQEZnuKEN0UUmsJBxkjydc3j4ZYdBiMRAy86x0vHCj"
          "ywcMlYYg4yoC4YZa9hNVcsjqA3FeiL19rk8g6Qn29Tt0cj8qqyFpz9vNDB"
          "UfCAiJVeESOjJDZPYHdHY8v1b-o-Z2X5tvLx-TCekf7oxyeKDUqKWjis\","
          "\"qi\":\"VIMpMYbPf47dT1w_zDUXfPimsSegnMOA1zTaX7aGk_8urY6R8-ZW1FxU7"
          "AlWAyLWybqq6t16VFd7hQd0y6flUK4SlOydB61gwanOsXGOAOv82cHq0E3"
          "eL4HrtZkUuKvnPrMnsUUFlfUdybVzxyjz9JF_XyaY14ardLSjf4L_FNY\" }" },

#ifdef HAVE_RSA_PKCS1_PADDING
        // https://tools.ietf.org/html/rfc7516#appendix-A.2
        // JWE using RSAES-PKCS1-v1_5 and AES_128_CBC_HMAC_SHA_256
        { "eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
          "UGhIOguC7IuEvf_NPVaXsGMoLOmwvc1GyqlIKOK1nN94nHPoltGRhWhw7Zx0-kFm"
          "1NJn8LE9XShH59_i8J0PH5ZZyNfGy2xGdULU7sHNF6Gp2vPLgNZ__deLKxGHZ7Pc"
          "HALUzoOegEI-8E66jX2E4zyJKx-YxzZIItRzC5hlRirb6Y5Cl_p-ko3YvkkysZIF"
          "NPccxRU7qve1WYPxqbb2Yw8kZqa2rMWI5ng8OtvzlV7elprCbuPhcCdZ6XDP0_F8"
          "rkXds2vE4X-ncOIM8hAYHHi29NX0mcKiRaD0-D-ljQTP-cFPgwCp6X-nZZd9OHBv"
          "-B3oWh2TbqmScqXMR4gp_A."
          "AxY8DCtDaGlsbGljb3RoZQ."
          "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
          "9hH0vgRfYgPnAHOd8stkvw",

          "Live long and prosper.",

          "{\"kty\":\"RSA\","
          "\"n\":\"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1Wl"
          "UzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDpre"
          "cbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_"
          "7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBI"
          "Y2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU"
          "7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw\","
          "\"e\":\"AQAB\","
          "\"d\":\"VFCWOqXr8nvZNyaaJLXdnNPXZKRaWCjkU5Q2egQQpTBMwhprMzWzpR8Sxq"
          "1OPThh_J6MUD8Z35wky9b8eEO0pwNS8xlh1lOFRRBoNqDIKVOku0aZb-ry"
          "nq8cxjDTLZQ6Fz7jSjR1Klop-YKaUHc9GsEofQqYruPhzSA-QgajZGPbE_"
          "0ZaVDJHfyd7UUBUKunFMScbflYAAOYJqVIVwaYR5zWEEceUjNnTNo_CVSj"
          "-VvXLO5VZfCUAVLgW4dpf1SrtZjSt34YLsRarSb127reG_DUwg9Ch-Kyvj"
          "T1SkHgUWRVGcyly7uvVGRSDwsXypdrNinPA4jlhoNdizK2zF2CWQ\","
          "\"p\":\"9gY2w6I6S6L0juEKsbeDAwpd9WMfgqFoeA9vEyEUuk4kLwBKcoe1x4HG68"
          "ik918hdDSE9vDQSccA3xXHOAFOPJ8R9EeIAbTi1VwBYnbTp87X-xcPWlEP"
          "krdoUKW60tgs1aNd_Nnc9LEVVPMS390zbFxt8TN_biaBgelNgbC95sM\","
          "\"q\":\"uKlCKvKv_ZJMVcdIs5vVSU_6cPtYI1ljWytExV_skstvRSNi9r66jdd9-y"
          "BhVfuG4shsp2j7rGnIio901RBeHo6TPKWVVykPu1iYhQXw1jIABfw-MVsN"
          "-3bQ76WLdt2SDxsHs7q7zPyUyHXmps7ycZ5c72wGkUwNOjYelmkiNS0\","
          "\"dp\":\"w0kZbV63cVRvVX6yk3C8cMxo2qCM4Y8nsq1lmMSYhG4EcL6FWbX5h9yuv"
          "ngs4iLEFk6eALoUS4vIWEwcL4txw9LsWH_zKI-hwoReoP77cOdSL4AVcra"
          "Hawlkpyd2TWjE5evgbhWtOxnZee3cXJBkAi64Ik6jZxbvk-RR3pEhnCs\","
          "\"dq\":\"o_8V14SezckO6CNLKs_btPdFiO9_kC1DsuUTd2LAfIIVeMZ7jn1Gus_Ff"
          "7B7IVx3p5KuBGOVF8L-qifLb6nQnLysgHDh132NDioZkhH7mI7hPG-PYE_"
          "odApKdnqECHWw0J-F0JWnUd6D2B_1TvF9mXA2Qx-iGYn8OVV1Bsmp6qU\","
          "\"qi\":\"eNho5yRBEBxhGBtQRww9QirZsB66TrfFReG_CcteI1aCneT0ELGhYlRlC"
          "tUkTRclIfuEPmNsNDPbLoLqqCVznFbvdB7x-Tl-m0l_eFTj2KiqwGqE9PZ"
          "B9nNTwMVvH3VRRSLWACvPnSiwP8N5Usy-WRXS-V7TbpxIhvepTfE0NNo\" }" },

#endif // HAVE_RSA_PKCS1_PADDING

        { NULL, NULL, NULL }
    };

    for (int i = 0; NULL != JWE_RSA[i].jwe; ++i)
    {
        cjose_err err;

        // import the JWK
        cjose_jwk_t *jwk = cjose_jwk_import(JWE_RSA[i].jwk, strlen(JWE_RSA[i].jwk), &err);
        ck_assert_msg(NULL != jwk,
                      "cjose_jwk_import failed: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);

        // import the JWE
        cjose_jwe_t *jwe = cjose_jwe_import(JWE_RSA[i].jwe, strlen(JWE_RSA[i].jwe), &err);
        ck_assert_msg(NULL != jwe,
                      "cjose_jwe_import failed: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);

        // decrypt the imported JWE
        size_t plain1_len = 0;
        uint8_t *plain1 = cjose_jwe_decrypt(jwe, jwk, &plain1_len, &err);
        ck_assert_msg(NULL != plain1,
                      "cjose_jwe_get_plaintext failed: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);

        // confirm plain == PLAINTEXT_S
        ck_assert_msg(plain1_len == strlen(JWE_RSA[i].plaintext),
                      "length of decrypted plaintext does not match length of original, "
                      "expected: %zu, found: %zu",
                      strlen(JWE_RSA[i].plaintext), plain1_len);
        ck_assert_msg(memcmp(JWE_RSA[i].plaintext, plain1, plain1_len) == 0,
                      "decrypted plaintext does not match encrypted plaintext");

        cjose_get_dealloc()(plain1);
        cjose_jwe_release(jwe);
        cjose_jwk_release(jwk);
    }
}
END_TEST

#ifdef HAVE_RSA_PKCS1_PADDING

static void _cjose_test_json_serial(const char *json, const char *match_json, cjose_jwe_recipient_t *rec)
{

    cjose_jwe_t *jwe;
    cjose_err err;

    jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe,
                  "failed to import multi-recipient json: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    size_t decoded_len;
    uint8_t *decoded = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, rec, &decoded_len, &err);
    ck_assert_msg(NULL != decoded,
                  "failed to decrypt for multiple recipients: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    ck_assert_msg(memcmp(decoded, PLAINTEXT, decoded_len) == 0 && decoded_len == sizeof(PLAINTEXT),
                  "decrypted plaintext does not match");
    cjose_get_dealloc()(decoded);

    char *encoded = cjose_jwe_export_json(jwe, &err);
    ck_assert_msg(NULL != encoded,
                  "failed to serialize JWE into json: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    ck_assert_msg(strcmp(encoded, match_json) == 0, "serialized json doesn't match expectation");

    cjose_get_dealloc()(encoded);

    cjose_jwe_release(jwe);
}

#endif // HAVE_RSA_PKCS1_PADDING

static void _cjose_test_empty_headers(const cjose_jwk_t *key)
{

    cjose_jwe_t *jwe;
    cjose_err err;
    cjose_header_t *hdr;

    // regression test - if we created json without unprotected headers, we must
    // be able to read it back.

    hdr = cjose_header_new(&err);
    cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err);
    cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256CBC_HS512, &err);

    cjose_jwe_recipient_t rec = { .jwk = key, .unprotected_header = 0 };

    static const uint8_t plain[] = "";
    jwe = cjose_jwe_encrypt_multi(&rec, 1, hdr, 0, plain, sizeof(plain), &err);
    ck_assert_msg(NULL != jwe,
                  "failed to encrypt test data: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert_msg(NULL != json,
                  "failed to serialize test data: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    cjose_jwe_release(jwe);
    cjose_header_release(hdr);

    // import the json back

    jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe,
                  "failed to import test data: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    size_t len;
    uint8_t *test = cjose_jwe_decrypt(jwe, key, &len, &err);
    ck_assert_msg(NULL != test,
                  "failed to decrypt test data: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    ck_assert_msg((len == 1) && (*test == 0), "Decrypted data does not match original");

    cjose_get_dealloc()(test);
    cjose_get_dealloc()(json);
    cjose_jwe_release(jwe);
}

START_TEST(test_cjose_jwe_multiple_recipients)
{

    char *rsa[] = { "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"pXldOFJS1PKXlkkkcCKtBt6efl84jkZinEzVF1HcksvO_b"
                    "QUFJbUPcZwyzKk8fYnGbu0LwnY3hhCSDk-Ki8S2h_8VOiR7AY2ptI_TjeGp0DDqSnmJEdDrwIbw0yGTgOHZ63xms0aE4"
                    "fv9tdrw5U4v_A3AfOwUtCyxuyZP_7WlNj0sMsWwiyp0BGvCUB4xuhVtsEsbSWvSAO8CYHEy3fVGZ6bLXh7DbF7WlbfZ9K"
                    "bZCiLhP4RAmNtBQQ8jYpzTedr6qGvAz8TNl7mSfG7aQk465xCHOCrk0TLrHMDI1G4ZaFAkhXeg-KsoC8C1Mktaz3zLZwam_"
                    "ZsMHyl5UNxl4MzZQ\",\"d\":\"Zgss2JGz8QxVPOGILfrEVysr9GSGPP7cyuR6uHHMI166HCxUAcptwlbAsh5eJ7STskPVv"
                    "vhEm9m77kwWsO7sokT9V-NAMZw3UbLwRSzqxfOjdYuYGCE2dRNIyaxEWpHEi8Rx7PO0s_ytl7yLAUbhg0QAuBxuTPPUe-XmL"
                    "9fYvlr6mxbA0Pxtr_ZcisDOL5gUWhpb-rWzIUH_G9519J_Th7z9_C5v3q88UiA7VomBiMg8TKz23GKsG4TPmGnAW7ctHKP"
                    "2b3xl6b868IuPOr1YqqlnOCh6T9-mKuOlCMcU89UR5TTgRn0HoRQBumbw3qYGn8YbxcW38jbR9imKTcbrPQ\",\""
                    "p\":\"1v7ar4cL2Jh0h9DigLcyC1F8-MlDKtDzrqhpJsk49aYoc4vsdsBYUQCKbnarxhmItbLMq178p8nu31qSYXhkg0D-YeL"
                    "o3RIbLqfC1HElVp6E3U41L7AGSjg6WdwInfqwfRfiCNNPKKtb-gHbtEP54PezqdcIXfjSlFim1vBmCA0\",\""
                    "q\":\"xQigtlXLQX8J93V_PK2ZRGvTAFHDTZkJ-1CUPphOXZNezvMzEgv4tPsHJPUZU_muFjwlEs17qGO8xaZlfU-ohD13h"
                    "kpVh_xqJj6Cl5kOVXIW6COE_M6dGGJDzCIiXurN3QjQXututMlhO-anmRspaI3v6vby2JXjZIdJqpm6ark\","
                    "\"dp\":\"C4VswqtB_0FsPTr8aFlo3SJoyAxBBTJdXKa5u9Jcsw1MbaS570MveGfHA1RosBz-Ln5-aVCVyYgQvPdlkMO"
                    "a303EVAqM4AvwWPe0gR3vGk00YYenYf7U13Vb6yTXcV_VxV5aRo7MVymXrDYdR_O8mEmt3xQe5qpG3pxBlJMdZKE\","
                    "\"dq\":\"nIyBXL4H868jVRlnEegAeeuNx5gvK-1nj-VzE9Thltnrn1R-BF28qtc00vlmuWENH5-D-U-Ia79rEkNmKc1r4"
                    "D4SRIG1OYmlMWPDUP4L9Hnkl2b5WAA1s1UH9x473tyC2pcRMAmxeTTz66sVCMIbAXac5Dx3sPxOouYW8tSX2Ak\","
                    "\"qi\":\"PphvSiKY95wBif4o2AUOxk9p7v2KdMZ9FY92v-moGML8k5_Gy7xHYUIzoeGGwzp_4V4kI1zTct76K-Q"
                    "zDebf2wv1_v4AKFjcAUleEpDVVnGPQ3-ftftkc0UFmkoKorHLZ5Q5ZjKxa313V1pYQwbdra54xabl7LvPStYJ3asw2Yc\"}",

                    "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"zi97QZsWWOkQ1x1gnZvcJPh1jse60KxJMHruvWI0D3klI3_"
                    "29gamVgkdl9M0_t0OCq0PZZB2jzXp7b7M07sYg6MEyjOQ61KznN-fEm1QKjXznIUQghOll5u04Tjmm8dXtWNV6on2LpsN1"
                    "J9hz3088ekOaYwdTntx2fZPDRmxYOBJOoX9sswW6iL-PrFCcLtwcpsyJsU_A9Am7whHQSS2dmzM5ruz7P6d9NDwlPhGLXV"
                    "qRYlPc1kr3_vzwLDI8Yo1GUEzdEQ2HWWP7dL2ySl8s8ExoUTcl8AKT5w805ZmpfmhK1mxixFpbCTvJX3WPo3GWJ614XO6"
                    "lZZRoh5ypt0Rsw\","
                    "\"d\":\"vpmIAFrEasZwydqfYLMe65I-4hFicdqCAe3yWmG4rIEZwtpdSotVIn1kvOACwoNIorfeXs4Pu01khWF26Vew"
                    "TqfZGq5WjiMyZJcX7qncjFi5bXxYiVZuIltO91BpZaH-Q3CjkJ-eUvEE9QOtIGiueRYvO4TJ5q4YzhtycjLJFTo3vIDX"
                    "woOb4R4TW5qtSlzg0baW4qEyMzqiink9kT6OvXwt6FC6RMquLlPtOYzr5KvoaBf-qbBUU9L5M9bfmPUjgk_Suz9QLYOgE"
                    "ZDxUj0jyJiXgCnjidqd094iCHpBIevByfhLJmBqjIlPAZ9O1svHeA0jpE73E6ZZyKDOES3qgQ\","
                    "\"p\":\"6oIBg20lS5YIESnUM7SpGLaWCMem-c-IRolnN6gRLHkpb_mudUhO-RuQNYUzB8we5dmBkVyJxR2W4J79rFj"
                    "bmilUO_8NcGYvGPYM_rOzPIP02Sltaea_vrNr-dS6-Q-lICL6845E8VeTBKRRKRr-uf-AWZfrr-ncNZaTuqa9rsE\","
                    "\"q\":\"4RT608xr6KN1Q2uj9ADXu5ZY3k1-Lf7RrtwXO-5U56777Ww7POvZi5EZoySEgWeBA426Ty5QIm0oqClCSlS0s"
                    "CkYwrno0zEePsvJ9nb0BHRi_x1NVL_1iuL0dy3g5LgThhvaoMTQwiSNRRFveQhRYgB89eHIHxPw_FYSFl780XM\","
                    "\"dp\":\"rPrUzvM1rXmv3akzJCjBCr-0ECnlWyPga9dy0bUhZeLB1B0iuNRrnIjeaPwl1jyVFgrI7kaKQWJAJtRgXj"
                    "71TdPqlI7ghOZ7Gzh0AXTgY2UauQ077gANtEd5AEIQ4SLPNNNYtUteQ3_LrILgcye8ecqkDHJpocspakX2FppkFIE\","
                    "\"dq\":\"hgBAiGG2iKzv_jCSTo1F4pdS1x5ZlbaUTT8Y0gRFJh3GPIZoCg_71xyOn9L41DWz2FLDbaqL6MMGJn9RyQD"
                    "_BbWh2SRnWXxvnkEjPwl4o0JLQcjHJkKWQ5Z0ppN4xZJVhU0F7xrdkgfC1zDXJb5u_SJ_Qr-lreLoYMI5SHpKl8M\","
                    "\"qi\":\"Boxvcq8bIswXo8BPCcZurLjacS0TlUzbs2mLJD3noJKd361fgGoO2XdG94bqkbGg-5wbGDZL2YqGKlA2Y"
                    "j8yU8ZiULaLsm3HadNVxkLTy90j59urbf0MSnMkljACZUfH2yfxVbzgZd0DWS7eDtMBP4VrQ_tQmR_djRaLOMh5yxg\"}" };

#ifdef HAVE_RSA_PKCS1_PADDING
    char *multi_json
        = "{\"protected\": \"eyJlbmMiOiAiQTI1NkdDTSJ9\", \"iv\": \"cGHj6gmN4kC0cLTh\", \"ciphertext\": "
          "\"ffgBXOZoYfCxPrbXXe4qOK0bll4F74wo3qGObUqllCdM6Vp4SyOagnFDUFMAwSA_-vVCYW37dJIBOExDQgGK0Q48cVKfiTQ5R6iKIFs6Fkc6FfXfTNKa_"
          "M46Ay66lY3kFHGqWMtS6DcQs9nYltUf8uo0hEsUl1D1eA\", \"tag\": \"5LF0d_O23WKHq4c1ijaJqg\", \"recipients\": [{\"header\": "
          "{\"kid\": \"test-0\", \"alg\": \"RSA-OAEP\"}, \"encrypted_key\": "
          "\"hfrpxvv57nnZKJ5Whic5nEvMp2Iob5JSkht25fGRbRBj3Q9_hgbCKiMV10sSX5qVLwIsfdfSYH3QvvsI_aPV4qB326cp7SuHDgvqdKnQs-"
          "qDwHrg7Erc9tJFjpR-t_VfnV8wZvEP92xvCaZ4-kx86718Op2Gb82M7ojaHufwoxN_"
          "Al5oNrBNZgLZgvKROT7HmvlxHSCr0XamI8txtOt7pawZ4ENqVc1VKGYu7il-h4htMvYT7Ix0OSBWoAG1NxW-tqcD75dR_"
          "SEmPkgbeC8ofbulq1lL22PLAQzpi1Op69tOIvBQ3j0JZDOUpSQajYNAyZdD26BHV_STVb-hkUCFmA\"}, {\"header\": {\"kid\": \"test-1\", "
          "\"alg\": \"RSA1_5\"}, \"encrypted_key\": "
          "\"Hro4KVp4KfI-7NBtAPJ67N9Oas0RrU8qs01o6fOGiVtAO9yvfvzmC6dSYOAmrhMfASm5EI3K_miQT40agyRUC5wpfV6x5NKTFaJRgGJeF5xdQyE_"
          "fVNthG67GLcc-_LY5Shu2Jm5Ih1pSb4mRl6zOVBVw0HroPJLiMmRU3ai5YFLNp7M87igWHznkFWFljLONVcgV7QTJ4KDEhJUmasDqCpQ_kf5_"
          "b5u4aNWqNv4FMMTgQ5XcfCVHOnYjhD3HkeqsWe4VnL3GFKBU96Lwtff-qzC55DLxtUKDrP5ZRdFKnxJX1t_X7DzgYQYxr19fx6Y-aXmflBAqIdN5-"
          "OyENlWxQ\"}]}";
    char *single_json = "{\"protected\":\"eyJlbmMiOiAiQTI1NkdDTSJ9\",\"iv\":\"cGHj6gmN4kC0cLTh\",\"ciphertext\":"
                        "\"ffgBXOZoYfCxPrbXXe4qOK0bll4F74wo3qGObUqllCdM6Vp4SyOagnFDUFMAwSA_-"
                        "vVCYW37dJIBOExDQgGK0Q48cVKfiTQ5R6iKIFs6Fkc6FfXfTNKa_M46Ay66lY3kFHGqWMtS6DcQs9nYltUf8uo0hEsUl1D1eA\","
                        "\"tag\":\"5LF0d_O23WKHq4c1ijaJqg\",\"recipients\":[{\"header\":{\"kid\":\"test-1\",\"alg\":\"RSA1_5\"},"
                        "\"encrypted_key\":\"Hro4KVp4KfI-7NBtAPJ67N9Oas0RrU8qs01o6fOGiVtAO9yvfvzmC6dSYOAmrhMfASm5EI3K_"
                        "miQT40agyRUC5wpfV6x5NKTFaJRgGJeF5xdQyE_fVNthG67GLcc-_"
                        "LY5Shu2Jm5Ih1pSb4mRl6zOVBVw0HroPJLiMmRU3ai5YFLNp7M87igWHznkFWFljLONVcgV7QTJ4KDEhJUmasDqCpQ_kf5_"
                        "b5u4aNWqNv4FMMTgQ5XcfCVHOnYjhD3HkeqsWe4VnL3GFKBU96Lwtff-qzC55DLxtUKDrP5ZRdFKnxJX1t_X7DzgYQYxr19fx6Y-"
                        "aXmflBAqIdN5-OyENlWxQ\"}]}";
    char *single_flat_json
        = "{\"protected\": \"eyJlbmMiOiAiQTI1NkdDTSJ9\", \"iv\": \"cGHj6gmN4kC0cLTh\", \"ciphertext\": "
          "\"ffgBXOZoYfCxPrbXXe4qOK0bll4F74wo3qGObUqllCdM6Vp4SyOagnFDUFMAwSA_-vVCYW37dJIBOExDQgGK0Q48cVKfiTQ5R6iKIFs6Fkc6FfXfTNKa_"
          "M46Ay66lY3kFHGqWMtS6DcQs9nYltUf8uo0hEsUl1D1eA\", \"tag\": \"5LF0d_O23WKHq4c1ijaJqg\", \"header\": {\"kid\": \"test-1\", "
          "\"alg\": \"RSA1_5\"}, \"encrypted_key\": "
          "\"Hro4KVp4KfI-7NBtAPJ67N9Oas0RrU8qs01o6fOGiVtAO9yvfvzmC6dSYOAmrhMfASm5EI3K_miQT40agyRUC5wpfV6x5NKTFaJRgGJeF5xdQyE_"
          "fVNthG67GLcc-_LY5Shu2Jm5Ih1pSb4mRl6zOVBVw0HroPJLiMmRU3ai5YFLNp7M87igWHznkFWFljLONVcgV7QTJ4KDEhJUmasDqCpQ_kf5_"
          "b5u4aNWqNv4FMMTgQ5XcfCVHOnYjhD3HkeqsWe4VnL3GFKBU96Lwtff-qzC55DLxtUKDrP5ZRdFKnxJX1t_X7DzgYQYxr19fx6Y-aXmflBAqIdN5-"
          "OyENlWxQ\"}";

#endif // HAVE_RSA_PKCS1_PADDING

#ifdef HAVE_RSA_PKCS1_PADDING
    // RSA-OAEP for both recipients as well where a FIPS provider that was
    // installed with -pedantic refuses to encrypt with the padding of RSA1_5
    const char *algs[2] = { CJOSE_HDR_ALG_RSA_OAEP, cjose_test_fips() ? CJOSE_HDR_ALG_RSA_OAEP : CJOSE_HDR_ALG_RSA1_5 };
#else
    // RSA1_5 is compiled out: exercise the multi-recipient path with RSA-OAEP for both recipients
    const char *algs[2] = { CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ALG_RSA_OAEP };
#endif

    cjose_err err;

    cjose_jwe_recipient_t rec[2];
    cjose_jwk_t *jwks[2] = { NULL, NULL };

    for (int i = 0; i < 2; i++)
    {

        char kid[32];

        cjose_jwk_t *jwk = cjose_jwk_import(rsa[i], strlen(rsa[i]), &err);
        ck_assert_msg(NULL != jwk,
                      "cjose_jwk_import failed: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);

        memset(kid, 0, 32);
        snprintf(kid, 31, "test-%d", i);

        ck_assert_msg(cjose_jwk_set_kid(jwk, kid, strlen(kid), &err),
                      "cjose_jwk_set_kid failed: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);

        jwks[i] = jwk;
        rec[i].jwk = jwk;

        cjose_header_t *unprotected;

        ck_assert_msg((unprotected = cjose_header_new(&err)) && cjose_header_set(unprotected, "kid", kid, &err)
                          && cjose_header_set(unprotected, CJOSE_HDR_ALG, algs[i], &err),
                      "failed to set KID into a header: "
                      "%s, file: %s, function: %s, line: %ld",
                      err.message, err.file, err.function, err.line);
        rec[i].unprotected_header = unprotected;
    }

    cjose_header_t *protected_header = cjose_header_new(&err);

    ck_assert_msg(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err),
                  "cjose_header_set failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    static const uint8_t plaintext[] = "If you reveal your secrets to the wind, you should not blame the "
                                       "wind for revealing them to the trees. — Kahlil Gibran";
    cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(rec, 2, protected_header, NULL, plaintext, sizeof(plaintext), &err);
    ck_assert_msg(NULL != jwe,
                  "failed to encrypt to multiple recipients:"
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);

    size_t decoded_len;

    CJOSE_ERROR(&err, CJOSE_ERR_NONE);
    uint8_t *decoded = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_none, rec, &decoded_len, &err);
    ck_assert_msg(NULL == decoded, "did not expect to decode with selected key");
    ck_assert_msg(err.code == CJOSE_ERR_CRYPTO, "expected error to be set to CRYPTO");

    decoded = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, rec, &decoded_len, &err);
    ck_assert_msg(NULL != decoded,
                  "failed to decrypt for multiple recipients: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    ck_assert_msg(memcmp(decoded, plaintext, decoded_len) == 0 && decoded_len == sizeof(plaintext),
                  "decrypted plaintext does not match");

    char *ser = cjose_jwe_export(jwe, &err);
    ck_assert_msg(ser == NULL && err.code == CJOSE_ERR_INVALID_ARG,
                  "succeeded in creating compact serialization for multiple recipients");

    cjose_jwe_release(jwe);
    cjose_get_dealloc()(decoded);

#ifdef HAVE_RSA_PKCS1_PADDING
    _cjose_test_json_serial(multi_json, multi_json, rec);
    _cjose_test_json_serial(single_json, single_flat_json, rec);
    _cjose_test_json_serial(single_flat_json, single_flat_json, rec);
#endif
    _cjose_test_empty_headers(rec[0].jwk);

    for (int i = 0; i < 2; i++)
    {
        cjose_jwk_release(jwks[i]);
        cjose_header_release(rec[i].unprotected_header);
    }

    cjose_header_release(protected_header);
}
END_TEST

// regression test for the AES-CBC-HMAC content-encryption key (CEK): it must
// be generated from fresh random bytes on every encryption. A previous bug
// zero-filled it (inverted random flag); because AES key wrap is deterministic,
// that produced a byte-identical encrypted_key on every encryption with the
// same KEK. Encrypt the same plaintext twice and assert the encrypted_key (the
// 2nd compact field) differs.
static void _assert_cbc_cek_random(const char *alg, const char *enc, const char *jwk_str)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(jwk_str, strlen(jwk_str), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert_msg(NULL != hdr, "cjose_header_new failed: %s", err.message);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err));

    char ek[2][512];

    static const uint8_t plain[] = "Setec Astronomy";
    for (int i = 0; i < 2; i++)
    {
        cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed (%s/%s): %s", alg, enc, err.message);

        char *cser = cjose_jwe_export(jwe, &err);
        ck_assert_msg(NULL != cser, "cjose_jwe_export failed: %s", err.message);

        // the encrypted_key is the 2nd of the 5 dot-separated compact parts
        const char *d1 = strchr(cser, '.');
        const char *d2 = (NULL != d1) ? strchr(d1 + 1, '.') : NULL;
        ck_assert_msg(NULL != d1 && NULL != d2, "malformed compact serialization");
        size_t n = (size_t)(d2 - (d1 + 1));
        ck_assert_msg(n > 0 && n < sizeof(ek[i]), "unexpected encrypted_key length");
        memcpy(ek[i], d1 + 1, n);
        ek[i][n] = '\0';

        cjose_get_dealloc()(cser);
        cjose_jwe_release(jwe);
    }

    ck_assert_msg(0 != strcmp(ek[0], ek[1]),
                  "AES-CBC-HMAC CEK is not random: identical encrypted_key across two encryptions (%s/%s)", alg, enc);

    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}

START_TEST(test_cjose_jwe_encrypt_cbc_cek_random)
{
    _assert_cbc_cek_random(CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128CBC_HS256, JWK_OCT_16);
    _assert_cbc_cek_random(CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ENC_A192CBC_HS384, JWK_OCT_24);
    _assert_cbc_cek_random(CJOSE_HDR_ALG_A256KW, CJOSE_HDR_ENC_A256CBC_HS512, JWK_OCT_32);
}
END_TEST

// regression: an RSA-OAEP / RSA1_5 encrypted_key that unwraps to a CEK of the
// wrong length for the enc algorithm must be rejected. The recovered length
// used to be accepted as-is, so an encrypted_key wrapping the real CEK plus
// trailing garbage still decrypted because the content cipher only read the
// key-size prefix (RFC 7518 sections 4.2 and 4.3 require an exact match).
START_TEST(test_cjose_jwe_decrypt_rsa_wrong_cek_length)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));

    const char *plain = "Setec Astronomy";
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, (const uint8_t *)plain, strlen(plain), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);

    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert_msg(NULL != compact, "cjose_jwe_export failed: %s", err.message);

    char *first_dot = strchr(compact, '.');
    ck_assert(NULL != first_dot);
    char *second_dot = strchr(first_dot + 1, '.');
    ck_assert(NULL != second_dot);

    // recover the real 32-byte A256GCM CEK by unwrapping the encrypted_key
    // segment with the private key
    EVP_PKEY *rsa = _cjose_jwk_rsa_key(jwk);
    size_t ek_len = EVP_PKEY_get_size(rsa);
    uint8_t *orig_ek = NULL;
    size_t orig_ek_len = 0;
    ck_assert(cjose_base64url_decode(first_dot + 1, second_dot - first_dot - 1, &orig_ek, &orig_ek_len, &err));
    ck_assert_uint_eq(ek_len, orig_ek_len);
    uint8_t cek[256];
    size_t cek_len = sizeof(cek);
    EVP_PKEY_CTX *rsa_ctx = EVP_PKEY_CTX_new(rsa, NULL);
    ck_assert(NULL != rsa_ctx);
    ck_assert_int_eq(1, EVP_PKEY_decrypt_init(rsa_ctx));
    ck_assert_int_eq(1, EVP_PKEY_CTX_set_rsa_padding(rsa_ctx, RSA_PKCS1_OAEP_PADDING));
    ck_assert_int_eq(1, EVP_PKEY_decrypt(rsa_ctx, cek, &cek_len, orig_ek, orig_ek_len));
    ck_assert_uint_eq(32, cek_len);
    EVP_PKEY_CTX_free(rsa_ctx);

    // RSA-OAEP-encrypt that CEK followed by 8 trailing bytes (40 bytes in
    // total) with the same public key
    uint8_t bad_cek[40];
    memcpy(bad_cek, cek, 32);
    memset(bad_cek + 32, 0x42, sizeof(bad_cek) - 32);
    uint8_t *ek = (uint8_t *)malloc(ek_len);
    ck_assert(NULL != ek);
    size_t encrypted_len = ek_len;
    rsa_ctx = EVP_PKEY_CTX_new(rsa, NULL);
    ck_assert(NULL != rsa_ctx);
    ck_assert_int_eq(1, EVP_PKEY_encrypt_init(rsa_ctx));
    ck_assert_int_eq(1, EVP_PKEY_CTX_set_rsa_padding(rsa_ctx, RSA_PKCS1_OAEP_PADDING));
    ck_assert_int_eq(1, EVP_PKEY_encrypt(rsa_ctx, ek, &encrypted_len, bad_cek, sizeof(bad_cek)));
    ck_assert_uint_eq(ek_len, encrypted_len);
    EVP_PKEY_CTX_free(rsa_ctx);

    char *ek_b64u = NULL;
    size_t ek_b64u_len = 0;
    ck_assert(cjose_base64url_encode(ek, ek_len, &ek_b64u, &ek_b64u_len, &err));

    // splice the wrong-length encrypted CEK into the compact serialization

    size_t header_len = first_dot - compact;
    size_t tail_len = strlen(second_dot);
    size_t tampered_len = header_len + 1 + ek_b64u_len + tail_len;
    char *tampered = (char *)malloc(tampered_len + 1);
    ck_assert(NULL != tampered);
    memcpy(tampered, compact, header_len);
    tampered[header_len] = '.';
    memcpy(tampered + header_len + 1, ek_b64u, ek_b64u_len);
    memcpy(tampered + header_len + 1 + ek_b64u_len, second_dot, tail_len);
    tampered[tampered_len] = '\0';

    // import must succeed; decryption must fail on the CEK length mismatch
    cjose_jwe_t *jwe_bad = cjose_jwe_import(tampered, tampered_len, &err);
    ck_assert_msg(NULL != jwe_bad, "cjose_jwe_import failed: %s", err.message);

    size_t plain_len = 0;
    uint8_t *decrypted = cjose_jwe_decrypt(jwe_bad, jwk, &plain_len, &err);
    ck_assert_msg(NULL == decrypted, "cjose_jwe_decrypt accepted a 40-byte CEK for A256GCM");
    ck_assert_msg(CJOSE_ERR_CRYPTO == err.code, "expected CJOSE_ERR_CRYPTO, got %d", err.code);

    free(tampered);
    free(ek);
    cjose_get_dealloc()(orig_ek);
    cjose_get_dealloc()(ek_b64u);
    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe_bad);
    cjose_jwe_release(jwe);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}
END_TEST

// regression: ECDH-ES key agreement must not dereference a NULL cjose_err.
// cjose_concatkdf_create_otherinfo() used to memset(err, ...) unconditionally,
// crashing when the public JWE API was invoked with a NULL err argument.
START_TEST(test_cjose_jwe_ecdh_es_null_err)
{
    // the trailing cjose_err is optional throughout the public API, so every
    // ECDH-ES variant has to survive a NULL one: the key agreement inspects
    // err->code to tell an absent "epk" header from a real failure
    static const char *const algs[]
        = { CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ALG_ECDH_ES_A128KW, CJOSE_HDR_ALG_ECDH_ES_A192KW, CJOSE_HDR_ALG_ECDH_ES_A256KW };

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_EC, strlen(JWK_EC), NULL);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed for EC key");

    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++)
    {
        cjose_header_t *hdr = cjose_header_new(NULL);
        ck_assert_msg(NULL != hdr, "cjose_header_new failed");
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, algs[i], NULL));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, NULL));

        // encrypt with a NULL err: must not crash in the ConcatKDF otherinfo path
        cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, (const uint8_t *)PLAINTEXT, strlen(PLAINTEXT), NULL);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt (%s) failed with NULL err", algs[i]);

        char *compact = cjose_jwe_export(jwe, NULL);
        ck_assert_msg(NULL != compact, "cjose_jwe_export failed");

        cjose_jwe_t *jwe2 = cjose_jwe_import(compact, strlen(compact), NULL);
        ck_assert_msg(NULL != jwe2, "cjose_jwe_import failed");

        // decrypt with a NULL err: again exercises the ConcatKDF path
        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe2, jwk, &plain_len, NULL);
        ck_assert_msg(NULL != plain, "cjose_jwe_decrypt (%s) failed with NULL err", algs[i]);
        ck_assert(plain_len == strlen(PLAINTEXT));
        ck_assert(strncmp(PLAINTEXT, (const char *)plain, plain_len) == 0);

        cjose_get_dealloc()(plain);
        cjose_get_dealloc()(compact);
        cjose_jwe_release(jwe);
        cjose_jwe_release(jwe2);
        cjose_header_release(hdr);
    }

    cjose_jwk_release(jwk);
}
END_TEST

// regression: cjose_jwe_import_json() must parse the shared "unprotected"
// header that cjose_jwe_export_json() writes (RFC 7516 section 7.2.1); an
// "alg" that lives there was dropped on import, so the JWE could no longer
// be decrypted and a re-export lost the header
START_TEST(test_cjose_jwe_import_json_shared_unprotected)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(NULL != protected_header);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));

    // "alg" goes into the per-recipient unprotected header, not the protected one
    cjose_header_t *unprotected_header = cjose_header_new(&err);
    ck_assert(NULL != unprotected_header);
    ck_assert(cjose_header_set(unprotected_header, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err));

    cjose_jwe_recipient_t rec = { .jwk = jwk, .unprotected_header = unprotected_header };
    cjose_jwe_t *jwe
        = cjose_jwe_encrypt_multi(&rec, 1, protected_header, NULL, (const uint8_t *)PLAINTEXT, strlen(PLAINTEXT), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);

    // the single-recipient JSON serialization is flattened, so the recipient
    // header is emitted as a top-level "header" member; rename it to
    // "unprotected" so that "alg" is only available from the shared
    // unprotected header
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);
    static const char *from = "\"header\"";
    static const char *to = "\"unprotected\"";
    char *at = strstr(json, from);
    ck_assert_msg(NULL != at, "exported JSON lacks a \"header\" member: %s", json);
    ck_assert_msg(NULL == strstr(at + strlen(from), from), "exported JSON has more than one \"header\" member: %s", json);
    size_t shared_len = strlen(json) - strlen(from) + strlen(to);
    char *shared_json = (char *)cjose_get_alloc()(shared_len + 1);
    ck_assert(NULL != shared_json);
    memcpy(shared_json, json, at - json);
    memcpy(shared_json + (at - json), to, strlen(to));
    strcpy(shared_json + (at - json) + strlen(to), at + strlen(from));

    cjose_jwe_t *jwe2 = cjose_jwe_import_json(shared_json, shared_len, &err);
    ck_assert_msg(NULL != jwe2, "cjose_jwe_import_json failed: %s", err.message);

    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(jwe2, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed with alg in the shared unprotected header: %s", err.message);
    ck_assert(plain_len == strlen(PLAINTEXT));
    ck_assert(memcmp(PLAINTEXT, plain, plain_len) == 0);

    // the shared header must survive a re-export as well
    char *json2 = cjose_jwe_export_json(jwe2, &err);
    ck_assert_msg(NULL != json2, "cjose_jwe_export_json failed: %s", err.message);
    ck_assert_msg(NULL != strstr(json2, to), "re-exported JSON lost the shared unprotected header: %s", json2);

    cjose_get_dealloc()(json2);
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe2);
    cjose_get_dealloc()(shared_json);
    cjose_get_dealloc()(json);
    cjose_jwe_release(jwe);
    cjose_header_release(unprotected_header);
    cjose_header_release(protected_header);
    cjose_jwk_release(jwk);
}
END_TEST

// regression: the "epk" of ECDH-ES and the "apu" and "apv" that go into its Concat KDF
// may sit in the protected header, in the shared unprotected header or in the recipient's
// own header (RFC 7516 section 7.2.1; RFC 7518 section 4.6.1). Only the protected header
// was read, so a JWE of another implementation that has them in the recipient header,
// as jwcrypto writes them, was refused with "invalid argument".
// The JWEs below are from jwcrypto 1.6.3, for the EC key JWK_EC_ECDH_ES_HDR. The first two
// have "alg", "apu", "apv" and "epk" in the recipient header and only "enc" protected. The
// third is the first one with "apu", "apv" and "epk" moved into the shared unprotected header.
#define JWK_EC_ECDH_ES_HDR                                                                           \
    "{\"crv\":\"P-256\",\"d\":\"pNYN_kXx9RyiUPGuQ31Oi16gRRo4XSJRlD_u6LMBit8\",\"kty\":\"EC\",\"x\":" \
    "\"hbwSEceVrZA7Z71QGtw7qctL5UCw29wtZ9OkY7q4yaI\",\"y\":\"D9123TWNpWH0jM_yZFkLToVj9Pov94WbuVHgvYarDqA\"}"

#define JWE_ECDH_ES_RECIPIENT_HDR                                                                                        \
    "{\"ciphertext\":\"ODGmnzMVqM9LmSHj2jcDT8hrrOVDtA\",\"header\":{\"alg\":\"ECDH-ES\",\"apu\":\"QWxpY2U\",\"apv\":\""  \
    "Qm9i\",\"epk\":{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"YUIa-g_82ajaHynBFWDwNWbSErTWsE70uqRkdAV07Gk\",\"y\":\"xQX" \
    "j3gihNN0Kb4z9YMKK_u2gR94dWZUP30m_pZfZB3U\"}},\"iv\":\"fsu2wi8ioXZoBsEI\",\"protected\":\"eyJlbmMiOiJBMTI"           \
    "4R0NNIn0\",\"tag\":\"QCx_lAhpgmgjgbaeerAStw\"}"

#define JWE_ECDH_ES_A128KW_RECIPIENT_HDR                                                                                 \
    "{\"ciphertext\":\"0lBDWp3nC2YTI5BP3N42mZ93Un3VRUg6XJurBV0y11c\",\"encrypted_key\":\"TfIGBTB5gIt27b0qndA"            \
    "KPQ_auuhB5cR1ho1Re1ZDgPqAKFopqz4frw\",\"header\":{\"alg\":\"ECDH-ES+A128KW\",\"apu\":\"QWxpY2U\",\"apv\":\"Qm9"     \
    "i\",\"epk\":{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"5Jk-dFudxOgOdYRWJ1FCIghz9Z7g_yOdZ00_5PH3jSo\",\"y\":\"8K3QFz" \
    "yr5miWOvXxStQBc0K-cx86wQPParyCs2q4AQU\"}},\"iv\":\"95tu4Z8ElkIRkkeGDMtyNw\",\"protected\":\"eyJlbmMiOiJB"           \
    "MTI4Q0JDLUhTMjU2In0\",\"tag\":\"d6ysIcKTZ6A2gA8U6gUHzA\"}"

#define JWE_ECDH_ES_SHARED_HDR                                                                                           \
    "{\"ciphertext\":\"ODGmnzMVqM9LmSHj2jcDT8hrrOVDtA\",\"header\":{\"alg\":\"ECDH-ES\"},\"iv\":\"fsu2wi8ioXZoBsEI"      \
    "\",\"protected\":\"eyJlbmMiOiJBMTI4R0NNIn0\",\"tag\":\"QCx_lAhpgmgjgbaeerAStw\",\"unprotected\":{\"apu\":\"QWx"     \
    "pY2U\",\"apv\":\"Qm9i\",\"epk\":{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"YUIa-g_82ajaHynBFWDwNWbSErTWsE70uqRkdAV0" \
    "7Gk\",\"y\":\"xQXj3gihNN0Kb4z9YMKK_u2gR94dWZUP30m_pZfZB3U\"}}}"

static void _ecdh_es_header_locations_check(const char *json, const cjose_jwk_t *jwk, const char *where)
{
    cjose_err err;
    cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed (%s): %s", where, err.message);

    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed with epk, apu and apv in %s: %s", where, err.message);
    ck_assert(plain_len == strlen("Live long and prosper."));
    ck_assert(memcmp("Live long and prosper.", plain, plain_len) == 0);

    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);
}

START_TEST(test_cjose_jwe_import_json_ecdh_es_recipient_header)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_EC_ECDH_ES_HDR, strlen(JWK_EC_ECDH_ES_HDR), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    _ecdh_es_header_locations_check(JWE_ECDH_ES_RECIPIENT_HDR, jwk, "the recipient header (ECDH-ES)");
    _ecdh_es_header_locations_check(JWE_ECDH_ES_A128KW_RECIPIENT_HDR, jwk, "the recipient header (ECDH-ES+A128KW)");
    _ecdh_es_header_locations_check(JWE_ECDH_ES_SHARED_HDR, jwk, "the shared unprotected header (ECDH-ES)");

    cjose_jwk_release(jwk);
}
END_TEST

// the same on the encrypting side: an "apu" and "apv" in the recipient header have to
// go into the Concat KDF, or no other implementation derives the same key
START_TEST(test_cjose_jwe_ecdh_es_recipient_header_roundtrip)
{
    static const char *const algs[] = { CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ALG_ECDH_ES_A128KW };
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_EC_ECDH_ES_HDR, strlen(JWK_EC_ECDH_ES_HDR), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++)
    {
        cjose_header_t *protected_header = cjose_header_new(&err);
        ck_assert(NULL != protected_header);
        ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));

        cjose_header_t *unprotected_header = cjose_header_new(&err);
        ck_assert(NULL != unprotected_header);
        ck_assert(cjose_header_set(unprotected_header, CJOSE_HDR_ALG, algs[i], &err));
        ck_assert(cjose_header_set(unprotected_header, CJOSE_HDR_APU, "QWxpY2U", &err));
        ck_assert(cjose_header_set(unprotected_header, CJOSE_HDR_APV, "Qm9i", &err));

        cjose_jwe_recipient_t rec = { .jwk = jwk, .unprotected_header = unprotected_header };
        cjose_jwe_t *jwe
            = cjose_jwe_encrypt_multi(&rec, 1, protected_header, NULL, (const uint8_t *)PLAINTEXT, strlen(PLAINTEXT), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi (%s) failed: %s", algs[i], err.message);

        char *json = cjose_jwe_export_json(jwe, &err);
        ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);

        cjose_jwe_t *jwe2 = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe2, "cjose_jwe_import_json failed: %s", err.message);

        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe2, jwk, &plain_len, &err);
        ck_assert_msg(NULL != plain, "cjose_jwe_decrypt (%s) failed: %s", algs[i], err.message);
        ck_assert(plain_len == strlen(PLAINTEXT));
        ck_assert(memcmp(PLAINTEXT, plain, plain_len) == 0);

        // the "apv" is part of the key derivation: with another one the decryption has to fail
        const char *apv = strstr(json, "Qm9i");
        ck_assert_msg(NULL != apv, "exported JSON lacks the apv: %s", json);
        ck_assert_msg(NULL == strstr(apv + 1, "Qm9i"), "exported JSON has the apv twice: %s", json);
        char *changed = (char *)cjose_get_alloc()(strlen(json) + 1);
        ck_assert(NULL != changed);
        strcpy(changed, json);
        changed[apv - json] = 'Q';
        changed[apv - json + 1] = '2';
        cjose_jwe_t *jwe3 = cjose_jwe_import_json(changed, strlen(changed), &err);
        ck_assert_msg(NULL != jwe3, "cjose_jwe_import_json failed: %s", err.message);
        size_t plain3_len = 0;
        uint8_t *plain3 = cjose_jwe_decrypt(jwe3, jwk, &plain3_len, &err);
        ck_assert_msg(NULL == plain3, "cjose_jwe_decrypt (%s) succeeded with another apv", algs[i]);
        cjose_jwe_release(jwe3);
        cjose_get_dealloc()(changed);

        cjose_get_dealloc()(plain);
        cjose_jwe_release(jwe2);
        cjose_get_dealloc()(json);
        cjose_jwe_release(jwe);
        cjose_header_release(unprotected_header);
        cjose_header_release(protected_header);
    }

    cjose_jwk_release(jwk);
}
END_TEST

// RFC 7520 section 5: the plaintext of its encryption examples (Figure 72)
static const char *RFC7520_PLAINTEXT = "You can trust us to stick with you through thick and thin\xe2\x80\x93"
                                       "to the bitter end. And you can trust us to keep any secret of yours\xe2\x80\x93"
                                       "closer than you keep it yourself. But you cannot trust us to let you face trouble "
                                       "alone, and go off without a word. We are your friends, Frodo.";

// RFC 7520 section 5.6, Direct Encryption with A128GCM: the key (Figure 130)
// and the JWE in the JSON serialization (Figure 137)
static const char *RFC7520_5_6_JWK
    = "{\"kty\":\"oct\",\"kid\":\"77c7e2b8-6e13-45cf-8672-617b5b45243a\",\"use\":\"enc\",\"alg\":\"A128GCM\",\"k\":\""
      "XctOhJAkA-pD9Lh7ZgW_2A\"}";
static const char *RFC7520_5_6_JSON
    = "{\"protected\":\"eyJhbGciOiJkaXIiLCJraWQiOiI3N2M3ZTJiOC02ZTEzLTQ1Y2YtODY3Mi02MTdiNWI0NTI0M2EiLCJlbmMiOiJBMTI4R"
      "0NNIn0\",\"iv\":\"refa467QzzKx6QAB\",\"ciphertext\":\"JW_i_f52hww_ELQPGaYyeAB6HYGcR559l9TYnSovc23XJoBcW29rHP8y"
      "ZOZG7YhLpT1bjFuvZPjQS-m0IFtVcXkZXdH_lr_FrdYt9HRUYkshtrMmIUAyGmUnd9zMDB2n0cRDIHAzFVeJUDxkUwVAE7_YGRPdcqMyiBoCO-"
      "FBdE-Nceb4h3-FtBP-c_BIwCPTjb9o0SbdcdREEMJMyZBH8ySWMVi1gPD9yxi-aQpGbSv_F9N4IZAxscj5g-NJsUPbjk29-s7LJAGb15wEBtXp"
      "hVCgyy53CoIKLHHeJHXex45Uz9aKZSRSInZI-wjsY0yu3cT4_aQ3i1o-tiE-F8Ios61EKgyIQ4CWao8PFMj8TTnp\",\"tag\":\"vbb32Xvll"
      "ea2OtmHAdccRQ\"}";

// RFC 7520 section 5.5, ECDH-ES with A128CBC-HS256: the recipient's key
// (Figure 120) and the JWE in the JSON serialization (Figure 129)
static const char *RFC7520_5_5_JWK
    = "{\"kty\":\"EC\",\"kid\":\"meriadoc.brandybuck@buckland.example\",\"use\":\"enc\",\"crv\":\"P-256\",\"x\":\"Ze2"
      "loSV3wrroKUN_4zhwGhCqo3Xhu1td4QjeQ5wIVR0\",\"y\":\"HlLtdXARY_f55A3fnzQbPcm6hgr34Mp8p-nuzQCE0Zw\",\"d\":\"r_kHy"
      "Z-a06rmxM3yESK84r1otSg-aQcVStkRhA-iCM8\"}";
static const char *RFC7520_5_5_JSON
    = "{\"protected\":\"eyJhbGciOiJFQ0RILUVTIiwia2lkIjoibWVyaWFkb2MuYnJhbmR5YnVja0BidWNrbGFuZC5leGFtcGxlIiwiZXBrIjp7I"
      "mt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4IjoibVBVS1RfYkFXR0hJaGcwVHBqanFWc1AxclhXUXVfdndWT0hIdE5rZFlvQSIsInkiOiI4QlF"
      "Bc0ltR2VBUzQ2ZnlXdzVNaFlmR1RUMElqQnBGdzJTUzM0RHY0SXJzIn0sImVuYyI6IkExMjhDQkMtSFMyNTYifQ\",\"iv\":\"yc9N8v5sYyv"
      "3iGQT926IUg\",\"ciphertext\":\"BoDlwPnTypYq-ivjmQvAYJLb5Q6l-F3LIgQomlz87yW4OPKbWE1zSTEFjDfhU9IPIOSA9Bml4m7iDFw"
      "A-1ZXvHteLDtw4R1XRGMEsDIqAYtskTTmzmzNa-_q4F_evAPUmwlO-ZG45Mnq4uhM1fm_D9rBtWolqZSF3xGNNkpOMQKF1Cl8i8wjzRli7-IXg"
      "yirlKQsbhhqRzkv8IcY6aHl24j03C-AR2le1r7URUhArM79BY8soZU0lzwI-sD5PZ3l4NDCCei9XkoIAfsXJWmySPoeRb2Ni5UZL4mYpvKDiwm"
      "yzGd65KqVw7MsFfI_K767G9C9Azp73gKZD0DyUn1mn0WW5LmyX_yJ-3AROq8p1WZBfG-ZyJ6195_JGG2m9Csg\",\"tag\":\"WCCkNa-x4BeB"
      "9hIDIfFuhg\"}";

// RFC 7516 section 7.2.1 has the "encrypted_key" member absent when the
// encrypted key is empty, as it is for Direct Encryption and ECDH-ES, and the
// JSON serializations of the examples of RFC 7520 for the two have none. Such
// a JWE was refused for the member it does not have, in the flattened syntax,
// as RFC 7520 gives it, and in the general one. One with an empty
// "encrypted_key", which cjose wrote before, is still taken, and one whose
// member is not a string is not
START_TEST(test_cjose_jwe_import_json_rfc7520)
{
    const char *const cases[][2] = {
        { RFC7520_5_6_JWK, RFC7520_5_6_JSON },
        { RFC7520_5_5_JWK, RFC7520_5_5_JSON },
    };
    const char *const variants[] = {
        "no encrypted_key", "an empty encrypted_key", "encrypted_key null", "encrypted_key 0", "a recipient without encrypted_key",
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        cjose_err err;
        cjose_jwk_t *jwk = cjose_jwk_import(cases[i][0], strlen(cases[i][0]), &err);
        ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

        for (size_t v = 0; v < sizeof(variants) / sizeof(variants[0]); v++)
        {
            json_t *form = json_loads(cases[i][1], 0, NULL);
            ck_assert(NULL != form);
            ck_assert(NULL == json_object_get(form, "encrypted_key") && NULL == json_object_get(form, "recipients"));
            json_t *value = (1 == v) ? json_string("") : (2 == v) ? json_null() : (3 == v) ? json_integer(0) : NULL;
            if (NULL != value)
            {
                ck_assert(0 == json_object_set_new(form, "encrypted_key", value));
            }
            if (4 == v)
            {
                json_t *to = json_array();
                ck_assert(NULL != to && 0 == json_array_append_new(to, json_object()));
                ck_assert(0 == json_object_set_new(form, "recipients", to));
            }
            char *json = json_dumps(form, 0);
            json_decref(form);
            ck_assert(NULL != json);
            cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
            cjose_get_dealloc()(json);
            if (2 == v || 3 == v)
            {
                ck_assert_msg(NULL == jwe, "taken with %s (RFC 7520 example %zu)", variants[v], i);
                continue;
            }
            ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed with %s (RFC 7520 example %zu): %s", variants[v], i,
                          err.message);
            size_t len = 0;
            uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &len, &err);
            ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed with %s (RFC 7520 example %zu): %s", variants[v], i,
                          err.message);
            ck_assert_uint_eq(strlen(RFC7520_PLAINTEXT), len);
            ck_assert(0 == memcmp(RFC7520_PLAINTEXT, plain, len));
            cjose_get_dealloc()(plain);
            cjose_jwe_release(jwe);
        }
        cjose_jwk_release(jwk);
    }
}
END_TEST

// cjose_jwe_export_json writes "encrypted_key" for an encrypted key that is
// not empty, and no such member for one that is (RFC 7516 section 7.2.1); it
// wrote an empty one. Whatever it writes cjose_jwe_import_json takes
START_TEST(test_cjose_jwe_export_json_encrypted_key)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    const char *const cases[][3] = {
        { CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16 },
        { CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A128GCM, JWK_EC },
        { CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16 },
        { CJOSE_HDR_ALG_RSA_OAEP, CJOSE_HDR_ENC_A256GCM, JWK_RSA },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        const char *alg = cases[i][0];
        const bool empty = (0 == strcmp(alg, CJOSE_HDR_ALG_DIR) || 0 == strcmp(alg, CJOSE_HDR_ALG_ECDH_ES));
        cjose_jwk_t *jwk = cjose_jwk_import(cases[i][2], strlen(cases[i][2]), &err);
        ck_assert(NULL != jwk);
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, cases[i][1], &err));
        cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed (%s): %s", alg, err.message);
        char *json = cjose_jwe_export_json(jwe, &err);
        ck_assert_msg(NULL != json, "cjose_jwe_export_json failed (%s): %s", alg, err.message);
        cjose_jwe_release(jwe);

        json_t *form = json_loads(json, 0, NULL);
        ck_assert(NULL != form);
        json_t *ek = json_object_get(form, "encrypted_key");
        if (empty)
        {
            ck_assert_msg(NULL == ek, "an empty encrypted key is written (%s)", alg);
        }
        else
        {
            ck_assert_msg(NULL != ek && json_is_string(ek) && 0 < json_string_length(ek), "the encrypted key is not written (%s)",
                          alg);
        }
        json_decref(form);

        jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed (%s): %s", alg, err.message);
        size_t len = 0;
        uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
        ck_assert_msg(NULL != out, "cjose_jwe_decrypt failed (%s): %s", alg, err.message);
        ck_assert_uint_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);
        cjose_jwe_release(jwe);
        cjose_get_dealloc()(json);
        cjose_header_release(hdr);
        cjose_jwk_release(jwk);
    }

    // with more than one recipient every one of them has its encrypted key
    cjose_jwk_t *jwk[2]
        = { cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err), cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err) };
    ck_assert(NULL != jwk[0] && NULL != jwk[1]);
    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *rhdr[2] = { cjose_header_new(&err), cjose_header_new(&err) };
    ck_assert(cjose_header_set(rhdr[0], CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
    ck_assert(cjose_header_set(rhdr[1], CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP, &err));
    cjose_jwe_recipient_t rec[2]
        = { { .jwk = jwk[0], .unprotected_header = rhdr[0] }, { .jwk = jwk[1], .unprotected_header = rhdr[1] } };
    cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(rec, 2, protected_header, NULL, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert(NULL != json);
    json_t *form = json_loads(json, 0, NULL);
    ck_assert(NULL != form);
    json_t *to = json_object_get(form, "recipients");
    ck_assert_uint_eq(2, json_array_size(to));
    for (size_t r = 0; r < 2; r++)
    {
        json_t *ek = json_object_get(json_array_get(to, r), "encrypted_key");
        ck_assert_msg(NULL != ek && json_is_string(ek) && 0 < json_string_length(ek), "recipient %zu has no encrypted key", r);
    }
    json_decref(form);
    cjose_get_dealloc()(json);
    cjose_jwe_release(jwe);
    cjose_header_release(rhdr[0]);
    cjose_header_release(rhdr[1]);
    cjose_header_release(protected_header);
    cjose_jwk_release(jwk[0]);
    cjose_jwk_release(jwk[1]);
}
END_TEST

#ifdef HAVE_RSA_PKCS1_PADDING
// a JWE made with RSA1_5 and the key, in the compact serialization
static char *_rsa1_5_compact(const cjose_jwk_t *jwk, const char *enc, const uint8_t *plain, size_t plain_len)
{
    cjose_err err;
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA1_5, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, plain_len, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed (%s): %s", enc, err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);
    cjose_header_release(hdr);
    return compact;
}

// the encrypted key of a compact serialization
static uint8_t *_compact_encrypted_key(const char *compact, size_t *ek_len)
{
    cjose_err err;
    const char *first_dot = strchr(compact, '.');
    ck_assert(NULL != first_dot);
    const char *second_dot = strchr(first_dot + 1, '.');
    ck_assert(NULL != second_dot);
    uint8_t *ek = NULL;
    ck_assert(cjose_base64url_decode(first_dot + 1, (size_t)(second_dot - first_dot - 1), &ek, ek_len, &err));
    return ek;
}

// a compact serialization with another encrypted key, to be freed with free()
static char *_compact_with_encrypted_key(const char *compact, const uint8_t *ek, size_t ek_len)
{
    cjose_err err;
    char *ek_b64u = NULL;
    size_t ek_b64u_len = 0;
    ck_assert(cjose_base64url_encode(ek, ek_len, &ek_b64u, &ek_b64u_len, &err));
    const char *first_dot = strchr(compact, '.');
    ck_assert(NULL != first_dot);
    const char *second_dot = strchr(first_dot + 1, '.');
    ck_assert(NULL != second_dot);
    const size_t hdr_len = (size_t)(first_dot - compact) + 1;
    char *result = malloc(hdr_len + ek_b64u_len + strlen(second_dot) + 1);
    ck_assert(NULL != result);
    memcpy(result, compact, hdr_len);
    memcpy(result + hdr_len, ek_b64u, ek_b64u_len);
    strcpy(result + hdr_len + ek_b64u_len, second_dot);
    cjose_get_dealloc()(ek_b64u);
    return result;
}

// encrypted keys to put in the place of the one of a JWE: the first gives a
// key of the right size, which is not the key of that JWE, and none of the
// others gives a key
#define RSA1_5_EKS 6
static const char *const RSA1_5_EK_NAME[RSA1_5_EKS]
    = { "a well-formed key of the right size", "a well-formed key of another size",           "no padding",
        "an integer above the modulus",        "a length that is not the one of the modulus", "no encrypted key" };

static void _rsa1_5_encrypted_keys(
    const cjose_jwk_t *jwk, const char *enc, const char *longer_enc, uint8_t *ek[RSA1_5_EKS], size_t ek_len[RSA1_5_EKS])
{
    cjose_err err;
    static const uint8_t plain[] = "Mother";
    const size_t modulus_len = cjose_jwk_get_keysize(jwk, &err) / 8;

    char *other = _rsa1_5_compact(jwk, enc, plain, sizeof(plain) - 1);
    char *longer = _rsa1_5_compact(jwk, longer_enc, plain, sizeof(plain) - 1);
    ek[0] = _compact_encrypted_key(other, &ek_len[0]);
    ek[1] = _compact_encrypted_key(longer, &ek_len[1]);
    cjose_get_dealloc()(longer);
    cjose_get_dealloc()(other);

    for (size_t i = 2; i < RSA1_5_EKS; i++)
    {
        ek[i] = cjose_get_alloc()(modulus_len);
        ck_assert(NULL != ek[i]);
        ek_len[i] = modulus_len;
    }
    // OpenSSL before 3.2 reports this one as badly padded; 3.2 and newer
    // answer it with a message of their own making, which for this value is
    // not of the size of a key
    memset(ek[2], 0x5a, modulus_len);
    memset(ek[3], 0xff, modulus_len);
    memset(ek[4], 0x5a, modulus_len);
    ek_len[4] = modulus_len - 1;
    ek_len[5] = 0;
}

// the keys of two recipients, which are told by their "kid"
typedef struct
{
    const cjose_jwk_t *a;
    const cjose_jwk_t *b;
} _rsa1_5_keys;

static const cjose_jwk_t *_rsa1_5_locator(cjose_jwe_t *jwe, cjose_header_t *hdr, void *data)
{
    (void)jwe;
    const _rsa1_5_keys *keys = (const _rsa1_5_keys *)data;
    const char *kid = json_string_value(json_object_get((json_t *)hdr, CJOSE_HDR_KID));
    if (NULL == kid)
    {
        return NULL;
    }
    return (0 == strcmp(kid, "a")) ? keys->a : keys->b;
}

// RFC 7516 section 11.5: a recipient "MUST NOT distinguish between format,
// padding, and length errors of encrypted keys", and is recommended to
// substitute a content encryption key and go on. An RSA1_5 encrypted key that
// gives no key was reported where it was found, which told it from one that
// gives a key of the right size: that one fails when the content is decrypted
START_TEST(test_cjose_jwe_rsa1_5_encrypted_key_errors)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    static const uint8_t zeros[64] = { 0 };
    static const struct
    {
        const char *enc;
        const char *longer_enc;
        size_t cek_len;
    } encs[] = { { CJOSE_HDR_ENC_A128GCM, CJOSE_HDR_ENC_A256GCM, 16 },
                 { CJOSE_HDR_ENC_A128CBC_HS256, CJOSE_HDR_ENC_A256CBC_HS512, 32 } };

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    for (size_t e = 0; e < sizeof(encs) / sizeof(encs[0]); e++)
    {
        const char *enc = encs[e].enc;
        const size_t cek_len = encs[e].cek_len;
        char *compact = _rsa1_5_compact(jwk, enc, plain, sizeof(plain) - 1);
        uint8_t *ek[RSA1_5_EKS];
        size_t ek_len[RSA1_5_EKS];
        _rsa1_5_encrypted_keys(jwk, enc, encs[e].longer_enc, ek, ek_len);

        const char *function = NULL;
        unsigned long line = 0;
        char message[256];
        for (size_t i = 0; i < RSA1_5_EKS; i++)
        {
            const char *what = RSA1_5_EK_NAME[i];
            char *tampered = _compact_with_encrypted_key(compact, ek[i], ek_len[i]);
            cjose_jwe_t *jwe = cjose_jwe_import(tampered, strlen(tampered), &err);
            ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%s, %s): %s", enc, what, err.message);

            // every one of them is the same error, the one of the first
            size_t len = 0;
            ERR_clear_error();
            memset(&err, 0, sizeof(err));
            uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
            ck_assert_msg(NULL == out, "decrypted with %s (%s)", what, enc);
            ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
            if (0 == i)
            {
                function = err.function;
                line = err.line;
                snprintf(message, sizeof(message), "%s", err.message);
            }
            ck_assert_msg(0 == strcmp(function, err.function) && line == err.line, "%s (%s) is reported at %s:%lu, not at %s:%lu",
                          what, enc, err.function, err.line, function, line);
            ck_assert_msg(0 == strcmp(message, err.message), "%s (%s) is reported as \"%s\", not as \"%s\"", what, enc, err.message,
                          message);

            // what the encrypted key gives is the same key every time, as it
            // is for one that gives a key: something else than nothing, and
            // not a key that the next JWE gets for the same encrypted key
            uint8_t cek[3][64];
            cjose_jwe_t *again = cjose_jwe_import(tampered, strlen(tampered), &err);
            ck_assert(NULL != again);
            cjose_jwe_t *from[3] = { jwe, jwe, again };
            for (size_t n = 0; n < 3; n++)
            {
                ck_assert_msg(from[n]->to[0].fns.decrypt_ek(from[n]->to, from[n], jwk, &err), "%s (%s) is reported for itself",
                              what, enc);
                ck_assert(NULL != from[n]->cek);
                ck_assert_uint_eq(cek_len, from[n]->cek_len);
                memcpy(cek[n], from[n]->cek, cek_len);
            }
            ck_assert_msg(0 == memcmp(cek[0], cek[1], cek_len), "%s (%s) gives another key the second time", what, enc);
            ck_assert_msg(0 != memcmp(cek[0], zeros, cek_len), "%s (%s) gives a key of zeros", what, enc);
            if (0 == i)
            {
                // the key that it carries
                ck_assert_msg(0 == memcmp(cek[0], cek[2], cek_len), "%s (%s) is not taken", what, enc);
            }
            else
            {
                ck_assert_msg(0 != memcmp(cek[0], cek[2], cek_len), "%s (%s) gives the same key in every JWE", what, enc);
            }

            cjose_jwe_release(again);
            cjose_jwe_release(jwe);
            free(tampered);
        }

        // and the encrypted key it came with still decrypts it
        cjose_jwe_t *jwe = cjose_jwe_import(compact, strlen(compact), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%s): %s", enc, err.message);
        size_t len = 0;
        uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
        ck_assert_msg(NULL != out, "cjose_jwe_decrypt failed (%s): %s", enc, err.message);
        ck_assert_uint_eq(sizeof(plain) - 1, len);
        ck_assert(0 == memcmp(plain, out, len));
        cjose_get_dealloc()(out);
        cjose_jwe_release(jwe);

        for (size_t i = 0; i < RSA1_5_EKS; i++)
        {
            cjose_get_dealloc()(ek[i]);
        }
        cjose_get_dealloc()(compact);
    }

    cjose_jwk_release(jwk);
}
END_TEST

// a second private key for the modulus of JWK_RSA: the first public exponent
// from 17 on that the modulus allows, with its private exponent and no more
static cjose_jwk_t *_rsa1_5_key_other_exponent(void)
{
    cjose_err err;
    static const char *const members[] = { "n", "p", "q" };
    BIGNUM *bn[3] = { NULL, NULL, NULL };

    json_t *src = json_loads(JWK_RSA, 0, NULL);
    ck_assert(NULL != src);
    for (size_t i = 0; i < 3; i++)
    {
        const char *b64u = json_string_value(json_object_get(src, members[i]));
        ck_assert(NULL != b64u);
        uint8_t *raw = NULL;
        size_t raw_len = 0;
        ck_assert(cjose_base64url_decode(b64u, strlen(b64u), &raw, &raw_len, &err));
        bn[i] = BN_bin2bn(raw, (int)raw_len, NULL);
        ck_assert(NULL != bn[i]);
        cjose_get_dealloc()(raw);
    }
    json_decref(src);

    // the exponents are inverses of each other modulo (p - 1)(q - 1)
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *phi = BN_new();
    BIGNUM *gcd = BN_new();
    BIGNUM *e2 = BN_new();
    ck_assert(NULL != ctx && NULL != phi && NULL != gcd && NULL != e2);
    ck_assert(1 == BN_sub_word(bn[1], 1) && 1 == BN_sub_word(bn[2], 1) && 1 == BN_mul(phi, bn[1], bn[2], ctx));
    BN_ULONG word = 15;
    do
    {
        word += 2;
        ck_assert(1 == BN_set_word(e2, word) && 1 == BN_gcd(gcd, e2, phi, ctx));
    } while (!BN_is_one(gcd));
    BIGNUM *d2 = BN_mod_inverse(NULL, e2, phi, ctx);
    ck_assert(NULL != d2);

    uint8_t n_raw[256];
    uint8_t e_raw[sizeof(BN_ULONG)];
    uint8_t d_raw[256];
    ck_assert(sizeof(n_raw) == (size_t)BN_num_bytes(bn[0]) && sizeof(e_raw) >= (size_t)BN_num_bytes(e2)
              && sizeof(d_raw) >= (size_t)BN_num_bytes(d2));
    cjose_jwk_rsa_keyspec spec;
    memset(&spec, 0, sizeof(spec));
    spec.n = n_raw;
    spec.nlen = (size_t)BN_bn2bin(bn[0], n_raw);
    spec.e = e_raw;
    spec.elen = (size_t)BN_bn2bin(e2, e_raw);
    spec.d = d_raw;
    spec.dlen = (size_t)BN_bn2bin(d2, d_raw);
    cjose_jwk_t *jwk = cjose_jwk_create_RSA_spec(&spec, &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_create_RSA_spec failed: %s", err.message);

    OPENSSL_cleanse(d_raw, sizeof(d_raw));
    BN_clear_free(d2);
    BN_free(e2);
    BN_free(gcd);
    BN_clear_free(phi);
    BN_CTX_free(ctx);
    for (size_t i = 0; i < 3; i++)
    {
        BN_clear_free(bn[i]);
    }
    return jwk;
}

// the same through cjose_jwe_decrypt_multi, which compares the keys of the
// recipients it finds a key for before it decrypts the content. Two
// recipients that carry the same encrypted key for the same RSA key agree,
// whether it gives a key or not; two that carry two different ones of these
// six do not, and neither do two that carry the same one for two of the RSA
// keys below that differ, in the modulus or in the exponents alone
START_TEST(test_cjose_jwe_rsa1_5_encrypted_key_errors_multi)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    static const uint8_t e[] = { 0x01, 0x00, 0x01 };
    static const char *const keys_name[] = { "one key", "one key in two JWKs", "two keys", "one modulus with two exponents" };

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    cjose_jwk_t *jwk_again = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk_again, "cjose_jwk_import failed: %s", err.message);
    cjose_jwk_t *jwk_other = cjose_jwk_create_RSA_random(2048, e, sizeof(e), &err);
    ck_assert_msg(NULL != jwk_other, "cjose_jwk_create_RSA_random failed: %s", err.message);
    cjose_jwk_t *jwk_exponent = _rsa1_5_key_other_exponent();
    const _rsa1_5_keys keys[] = { { jwk, jwk }, { jwk, jwk_again }, { jwk, jwk_other }, { jwk, jwk_exponent } };

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA1_5, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *hdr_a = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr_a, CJOSE_HDR_KID, "a", &err));
    cjose_header_t *hdr_b = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr_b, CJOSE_HDR_KID, "b", &err));

    // encrypted keys for the first of the keys
    uint8_t *ek[RSA1_5_EKS];
    size_t ek_len[RSA1_5_EKS];
    _rsa1_5_encrypted_keys(jwk, CJOSE_HDR_ENC_A128GCM, CJOSE_HDR_ENC_A256GCM, ek, ek_len);

    // there are two outcomes, and each of them is the same error every time:
    // that of recipients that agree on a key, which is not the key of the
    // content, and that of recipients that do not
    const char *function[2] = { NULL, NULL };
    unsigned long line[2] = { 0, 0 };
    char message[2][256];
    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++)
    {
        // a JWE for two recipients, in the JSON serialization
        cjose_jwe_recipient_t recipients[] = { { keys[k].a, hdr_a }, { keys[k].b, hdr_b } };
        cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(recipients, 2, hdr, NULL, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
        char *json = cjose_jwe_export_json(jwe, &err);
        ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);
        cjose_jwe_release(jwe);

        // as it is, it decrypts
        jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
        size_t len = 0;
        uint8_t *out = cjose_jwe_decrypt_multi(jwe, _rsa1_5_locator, (void *)&keys[k], &len, &err);
        ck_assert_msg(NULL != out, "cjose_jwe_decrypt_multi failed (%s): %s", keys_name[k], err.message);
        ck_assert_uint_eq(sizeof(plain) - 1, len);
        cjose_get_dealloc()(out);
        cjose_jwe_release(jwe);

        // every pair of the encrypted keys in the place of its two
        const bool two_keys = (keys[k].b == jwk_other || keys[k].b == jwk_exponent);
        for (size_t a = 0; a < RSA1_5_EKS; a++)
        {
            for (size_t b = 0; b < RSA1_5_EKS; b++)
            {
                const size_t pick[2] = { a, b };
                json_t *form = json_loads(json, 0, NULL);
                ck_assert(NULL != form);
                json_t *to = json_object_get(form, "recipients");
                ck_assert_uint_eq(2, json_array_size(to));
                for (size_t r = 0; r < 2; r++)
                {
                    char *ek_b64u = NULL;
                    size_t ek_b64u_len = 0;
                    ck_assert(cjose_base64url_encode(ek[pick[r]], ek_len[pick[r]], &ek_b64u, &ek_b64u_len, &err));
                    ck_assert(0 == json_object_set_new(json_array_get(to, r), "encrypted_key", json_stringn(ek_b64u, ek_b64u_len)));
                    cjose_get_dealloc()(ek_b64u);
                }
                char *tampered = json_dumps(form, JSON_COMPACT);
                ck_assert(NULL != tampered);
                json_decref(form);

                jwe = cjose_jwe_import_json(tampered, strlen(tampered), &err);
                ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed (%s, %s): %s", RSA1_5_EK_NAME[a], RSA1_5_EK_NAME[b],
                              err.message);
                ERR_clear_error();
                memset(&err, 0, sizeof(err));
                out = cjose_jwe_decrypt_multi(jwe, _rsa1_5_locator, (void *)&keys[k], &len, &err);
                ck_assert_msg(NULL == out, "decrypted with %s and %s (%s)", RSA1_5_EK_NAME[a], RSA1_5_EK_NAME[b], keys_name[k]);
                ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);

                const size_t differ = (two_keys || a != b) ? 1 : 0;
                if (NULL == function[differ])
                {
                    function[differ] = err.function;
                    line[differ] = err.line;
                    snprintf(message[differ], sizeof(message[differ]), "%s", err.message);
                }
                ck_assert_msg(0 == strcmp(function[differ], err.function) && line[differ] == err.line,
                              "%s and %s (%s) are reported at %s:%lu, not at %s:%lu", RSA1_5_EK_NAME[a], RSA1_5_EK_NAME[b],
                              keys_name[k], err.function, err.line, function[differ], line[differ]);
                ck_assert_msg(0 == strcmp(message[differ], err.message), "%s and %s (%s) are reported as \"%s\", not as \"%s\"",
                              RSA1_5_EK_NAME[a], RSA1_5_EK_NAME[b], keys_name[k], err.message, message[differ]);

                cjose_jwe_release(jwe);
                cjose_get_dealloc()(tampered);
            }
        }
        cjose_get_dealloc()(json);
    }
    // and the two are not one
    ck_assert(NULL != function[0] && NULL != function[1]);
    ck_assert_msg(0 != strcmp(function[0], function[1]), "recipients that agree on a key and recipients that do not are told at %s",
                  function[0]);

    for (size_t i = 0; i < RSA1_5_EKS; i++)
    {
        cjose_get_dealloc()(ek[i]);
    }
    cjose_header_release(hdr_b);
    cjose_header_release(hdr_a);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk_exponent);
    cjose_jwk_release(jwk_other);
    cjose_jwk_release(jwk_again);
    cjose_jwk_release(jwk);
}
END_TEST

// RAND_set0_private arrived with OpenSSL 3.1
#if OPENSSL_VERSION_NUMBER >= 0x30100000L
// the secret behind the keys that stand in is drawn with the first RSA1_5
// encrypted key. When it cannot be drawn that is an error, the same one
// whatever the encrypted key gives, and it leaves no key behind
START_TEST(test_cjose_jwe_rsa1_5_random_failure)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    char *compact = _rsa1_5_compact(jwk, CJOSE_HDR_ENC_A128GCM, plain, sizeof(plain) - 1);
    uint8_t garbage[256];
    memset(garbage, 0x5a, sizeof(garbage));
    char *tampered = _compact_with_encrypted_key(compact, garbage, sizeof(garbage));
    cjose_jwe_t *jwe[2] = { cjose_jwe_import(compact, strlen(compact), &err), cjose_jwe_import(tampered, strlen(tampered), &err) };
    ck_assert(NULL != jwe[0] && NULL != jwe[1]);

    // the test random number generator of OpenSSL generates nothing until it
    // is set up to
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    ck_assert(NULL != rand);
    EVP_RAND_CTX *ctx = EVP_RAND_CTX_new(rand, NULL);
    EVP_RAND_free(rand);
    ck_assert(NULL != ctx);

    // it is the private generator of this thread for these two calls only:
    // OpenSSL owns it from here and makes its own again when it finds none
    cjose_err errs[2];
    uint8_t *out[2];
    size_t len = 0;
    memset(errs, 0, sizeof(errs));
    ck_assert(1 == RAND_set0_private(NULL, ctx));
    for (size_t i = 0; i < 2; i++)
    {
        out[i] = cjose_jwe_decrypt(jwe[i], jwk, &len, &errs[i]);
    }
    ck_assert(1 == RAND_set0_private(NULL, NULL));
    ERR_clear_error();

    for (size_t i = 0; i < 2; i++)
    {
        ck_assert_msg(NULL == out[i], "decrypted without the secret");
        ck_assert_int_eq(CJOSE_ERR_CRYPTO, errs[i].code);
        ck_assert_msg(0 == strcmp(errs[0].function, errs[i].function) && errs[0].line == errs[i].line,
                      "reported at %s:%lu, not at %s:%lu", errs[i].function, errs[i].line, errs[0].function, errs[0].line);
        ck_assert_msg(NULL == jwe[i]->cek, "a content encryption key is left behind");
        ck_assert_msg(!jwe[i]->has_ek_secret, "a secret that was not drawn counts as drawn");
    }
    // which is not where the content is decrypted
    cjose_get_dealloc()(cjose_jwe_decrypt(jwe[1], jwk, &len, &err));
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    ck_assert_msg(0 != strcmp(errs[1].function, err.function), "not reported before the content is decrypted");

    // and with the generator back
    out[0] = cjose_jwe_decrypt(jwe[0], jwk, &len, &err);
    ck_assert_msg(NULL != out[0], "cjose_jwe_decrypt failed: %s", err.message);
    ck_assert_uint_eq(sizeof(plain) - 1, len);
    ck_assert(0 == memcmp(plain, out[0], len));
    cjose_get_dealloc()(out[0]);

    cjose_jwe_release(jwe[1]);
    cjose_jwe_release(jwe[0]);
    free(tampered);
    cjose_get_dealloc()(compact);
    cjose_jwk_release(jwk);
}
END_TEST
#endif

// the secret that the keys that stand in are derived from is drawn when an
// encrypted key is decrypted, and wiped when the JWE is released
static const cjose_jwe_t *_rsa1_5_watched = NULL;
static bool _rsa1_5_watched_wiped = false;

static void _rsa1_5_watch_dealloc(void *ptr)
{
    if (NULL != ptr && ptr == (const void *)_rsa1_5_watched)
    {
        static const uint8_t zeros[sizeof(_rsa1_5_watched->ek_secret)] = { 0 };
        _rsa1_5_watched_wiped = (0 == memcmp(zeros, _rsa1_5_watched->ek_secret, sizeof(zeros)));
        _rsa1_5_watched = NULL;
    }
    free(ptr);
}

START_TEST(test_cjose_jwe_rsa1_5_secret_wiped)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    static const uint8_t zeros[sizeof(_rsa1_5_watched->ek_secret)] = { 0 };

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    char *compact = _rsa1_5_compact(jwk, CJOSE_HDR_ENC_A128GCM, plain, sizeof(plain) - 1);
    cjose_jwe_t *jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);

    ck_assert(!jwe->has_ek_secret);
    size_t len = 0;
    uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
    ck_assert_msg(NULL != out, "cjose_jwe_decrypt failed: %s", err.message);
    cjose_get_dealloc()(out);
    ck_assert(jwe->has_ek_secret);
    ck_assert(0 != memcmp(zeros, jwe->ek_secret, sizeof(zeros)));

    // what is in the JWE when it is freed
    _rsa1_5_watched = jwe;
    _rsa1_5_watched_wiped = false;
    cjose_set_alloc_funcs(NULL, NULL, _rsa1_5_watch_dealloc);
    cjose_jwe_release(jwe);
    cjose_set_alloc_funcs(NULL, NULL, NULL);
    ck_assert_msg(NULL == _rsa1_5_watched, "the JWE was not freed");
    ck_assert_msg(_rsa1_5_watched_wiped, "the secret of the JWE is freed as it was");

    cjose_get_dealloc()(compact);
    cjose_jwk_release(jwk);
}
END_TEST

// what the key that stands in must not be: the buffer of zeros that the
// content encryption key starts out as, or the front of a decrypted key that
// is longer than a content encryption key
START_TEST(test_cjose_jwe_rsa1_5_no_key_from_encrypted_key)
{
    cjose_err err;
    static const uint8_t plain[] = "chosen by the sender";
    static const uint8_t zero_cek[16] = { 0 };
    static const uint8_t iv[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    static const char *HDR = "{\"alg\":\"RSA1_5\",\"enc\":\"A128GCM\"}";
    size_t len = 0;

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    EVP_PKEY *rsa = _cjose_jwk_rsa_key(jwk);
    const size_t modulus_len = (size_t)EVP_PKEY_get_size(rsa);

    // content that anyone can encrypt, under a key of zeros, behind an
    // encrypted key that gives no key, of the right length and of another
    char *part[5] = { NULL, NULL, NULL, NULL, NULL };
    size_t part_len = 0;
    uint8_t ct[sizeof(plain)], tag[16], garbage[512];
    int outl = 0, finl = 0;
    ck_assert(cjose_base64url_encode((const uint8_t *)HDR, strlen(HDR), &part[0], &part_len, &err));
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ck_assert(NULL != ctx);
    ck_assert(1 == EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, zero_cek, iv));
    ck_assert(1 == EVP_EncryptUpdate(ctx, NULL, &outl, (const uint8_t *)part[0], (int)part_len));
    ck_assert(1 == EVP_EncryptUpdate(ctx, ct, &outl, plain, (int)(sizeof(plain) - 1)));
    ck_assert(1 == EVP_EncryptFinal_ex(ctx, ct + outl, &finl));
    ck_assert(1 == EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag));
    EVP_CIPHER_CTX_free(ctx);
    ck_assert(cjose_base64url_encode(iv, sizeof(iv), &part[2], &part_len, &err));
    ck_assert(cjose_base64url_encode(ct, sizeof(plain) - 1, &part[3], &part_len, &err));
    ck_assert(cjose_base64url_encode(tag, sizeof(tag), &part[4], &part_len, &err));
    ck_assert(modulus_len <= sizeof(garbage));
    memset(garbage, 0x5a, sizeof(garbage));
    for (size_t i = 0; i < 2; i++)
    {
        char compact[2048];
        ck_assert(cjose_base64url_encode(garbage, modulus_len - i, &part[1], &part_len, &err));
        snprintf(compact, sizeof(compact), "%s.%s.%s.%s.%s", part[0], part[1], part[2], part[3], part[4]);
        cjose_get_dealloc()(part[1]);
        cjose_jwe_t *jwe = cjose_jwe_import(compact, strlen(compact), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
        memset(&err, 0, sizeof(err));
        uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
        ck_assert_msg(NULL == out, "decrypted under a key of zeros");
        ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
        cjose_jwe_release(jwe);
    }
    for (size_t i = 0; i < 5; i++)
    {
        if (1 != i)
        {
            cjose_get_dealloc()(part[i]);
        }
    }

    // the rest encrypts with RSA1_5, which a FIPS provider that was installed
    // with -pedantic refuses: up to here the encrypted keys are no more than
    // decrypted, which it does
    if (cjose_test_fips())
    {
        cjose_jwk_release(jwk);
        return;
    }

    // the key of a JWE with 8 octets behind it, encrypted to the recipient:
    // well-formed, and no content encryption key
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA1_5, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);
    jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    ck_assert(jwe->to[0].fns.decrypt_ek(jwe->to, jwe, jwk, &err));
    ck_assert(NULL != jwe->cek);
    ck_assert_uint_eq(16, jwe->cek_len);
    uint8_t longer[24];
    memcpy(longer, jwe->cek, 16);
    memset(longer + 16, 0x42, sizeof(longer) - 16);
    cjose_jwe_release(jwe);

    uint8_t ek[512];
    size_t ek_len = sizeof(ek);
    EVP_PKEY_CTX *rsa_ctx = EVP_PKEY_CTX_new(rsa, NULL);
    ck_assert(NULL != rsa_ctx);
    ck_assert_int_eq(1, EVP_PKEY_encrypt_init(rsa_ctx));
    ck_assert_int_eq(1, EVP_PKEY_CTX_set_rsa_padding(rsa_ctx, RSA_PKCS1_PADDING));
    ck_assert_int_eq(1, EVP_PKEY_encrypt(rsa_ctx, ek, &ek_len, longer, sizeof(longer)));
    EVP_PKEY_CTX_free(rsa_ctx);
    char *tampered = _compact_with_encrypted_key(compact, ek, ek_len);
    jwe = cjose_jwe_import(tampered, strlen(tampered), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    memset(&err, 0, sizeof(err));
    uint8_t *out = cjose_jwe_decrypt(jwe, jwk, &len, &err);
    ck_assert_msg(NULL == out, "decrypted with the front of a key that is too long");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    cjose_jwe_release(jwe);
    free(tampered);

    cjose_get_dealloc()(compact);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}
END_TEST
#endif // HAVE_RSA_PKCS1_PADDING

#ifndef HAVE_RSA_PKCS1_PADDING
// with RSA1_5 compiled out, the algorithm must be refused both when encrypting
// and when a JWE carrying it is imported/decrypted
START_TEST(test_cjose_jwe_rsa1_5_disabled)
{
    cjose_err err;

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA1_5, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128CBC_HS256, &err));

    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, (const uint8_t *)PLAINTEXT, strlen(PLAINTEXT), &err);
    ck_assert_msg(NULL == jwe, "cjose_jwe_encrypt succeeded with RSA1_5 although it is disabled");
    ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);

    // header {"alg":"RSA1_5","enc":"A128CBC-HS256"} (RFC 7516 appendix A.2) with dummy segments
    static const char *cser = "eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.AAAA.AAAA.AAAA.AAAA";
    jwe = cjose_jwe_import(cser, strlen(cser), &err);
    if (NULL != jwe)
    {
        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL == plain, "cjose_jwe_decrypt succeeded with RSA1_5 although it is disabled");
        cjose_jwe_release(jwe);
    }
    ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);

    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}
END_TEST
#endif // HAVE_RSA_PKCS1_PADDING

START_TEST(test_cjose_jwe_direct_rejects_encrypted_key)
{
    // RFC 7516 section 5.2 step 12: with Direct Encryption ("dir") and Direct
    // Key Agreement (ECDH-ES) the JWE Encrypted Key must be the empty octet
    // sequence, like the other key management algorithms check their sizes
    static const uint8_t plain[] = "test";
    static const char *bogus_ek = "AAAAAAAAAAAAAAAAAAAAAA"; // 16 octets
    const struct
    {
        const char *alg;
        const char *enc;
        const char *jwk;
    } cases[]
        = { { CJOSE_HDR_ALG_DIR, CJOSE_HDR_ENC_A128GCM, JWK_OCT_16 }, { CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A128GCM, JWK_EC } };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        cjose_err err;
        cjose_jwk_t *jwk = cjose_jwk_import(cases[i].jwk, strlen(cases[i].jwk), &err);
        ck_assert(NULL != jwk);
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(NULL != hdr);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, cases[i].alg, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, cases[i].enc, &err));
        cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt [%s] failed: %s", cases[i].alg, err.message);
        char *compact = cjose_jwe_export(jwe, &err);
        ck_assert(NULL != compact);

        // the second part, the encrypted key, is empty: splice one in
        const char *dot = strchr(compact, '.');
        ck_assert(NULL != dot && '.' == dot[1]);
        size_t prefix_len = dot + 1 - compact;
        size_t tampered_len = strlen(compact) + strlen(bogus_ek);
        char *tampered = malloc(tampered_len + 1);
        ck_assert(NULL != tampered);
        memcpy(tampered, compact, prefix_len);
        strcpy(tampered + prefix_len, bogus_ek);
        strcpy(tampered + prefix_len + strlen(bogus_ek), compact + prefix_len);

        cjose_jwe_t *jwe2 = cjose_jwe_import(tampered, tampered_len, &err);
        ck_assert_msg(NULL != jwe2, "cjose_jwe_import [%s] failed: %s", cases[i].alg, err.message);
        size_t out_len = 0;
        uint8_t *out = cjose_jwe_decrypt(jwe2, jwk, &out_len, &err);
        ck_assert_msg(NULL == out, "cjose_jwe_decrypt [%s] accepted a non-empty encrypted key", cases[i].alg);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

        cjose_jwe_release(jwe2);
        free(tampered);
        cjose_get_dealloc()(compact);
        cjose_jwe_release(jwe);
        cjose_header_release(hdr);
        cjose_jwk_release(jwk);
    }
}
END_TEST
// RSA-OAEP-256 JWEs produced by python-jwcrypto with the JWK_RSA key over the
// plaintext below: the compact serialization with A256GCM and with
// A128CBC-HS256, and the JSON serialization with two recipients for the same
// key, RSA-OAEP-256 (kid "oaep-256") and RSA-OAEP (kid "oaep")
static const char *PLAINTEXT_RSA_OAEP_256 = "The true sign of intelligence is not knowledge but imagination.";
static const char *JWE_RSA_OAEP_256_A256GCM
    = "eyJhbGciOiAiUlNBLU9BRVAtMjU2IiwgImVuYyI6ICJBMjU2R0NNIn0.IUixexXm7uV_cu6LQNiDPHlg8AHjBTe8hlJBidWM2jrb"
      "myq0zIQI8HBh7vqHc7tESbZla7ATo1xdW2OrLMZi1MhrgUXldxsDujlG4PMhNp_ahCR0bkt-FE-2zaa6qSY8B2rRSx9g21o26uDI"
      "_FthXIp1UuvYPhIUIiYOkdYFHxTwR9W6jfJDmKCgOegDDoLBf_xpVg-TIyx-kApNwqysyPj7n1a9MzbjWb0Lxx3aGwjswGTSS1U7"
      "YO5htSFET2upcz2cTB0TwX4CjLyDHuyh2Rp2yvSTWAi3XhkyqETpqRpK2aXAH131nyV-UXwECtHtkEUPkvfNImjHCJVEOdF9mA.8"
      "xRqkBCx0XUDBpLR.EDLLEkc7Mdkt9uUl0FC_36McPO7CQmtTdMkgSQcEsW_fyQMLpdZYZ1UEbAAQU8LsNedm__ua0F6gl3T8pg6m"
      ".n8Uok7H0hhQ6DlQx6jY1XA";
static const char *JWE_RSA_OAEP_256_A128CBC_HS256
    = "eyJhbGciOiAiUlNBLU9BRVAtMjU2IiwgImVuYyI6ICJBMTI4Q0JDLUhTMjU2In0.p02VMx7WUgKckCmAQYRX7AJB1MFHZeWzcchy"
      "tdXhJCz1v7GPEqmwCn2lVc_u-nuVhBzC6B5iBS9UhToWyhfdGWWESK3uOWIUZbRFWlmfb3BHerwbVi9bz9v9UFH99ekcVgIMun5s"
      "Kgp532CT-4HWeEnNXcvmBO47ELddWnyYfl9tetBgVIFsuekDP1r0qXeL3bw55G5M0u3lDL01uQjDCRimFvZZtHO5QeI9kLifWdqt"
      "TZn3xBaUj9dQAKiJO3I_OyyCM0rT9EWrk_TvtRiwBvsIk-L4Wd-UylmLeRTbBD5iOy_jq1OdTf8qgdWwudmhzxBiShET-j4G9p-M"
      "ntjqvg.YsgM-bEk-X87Y3ywkprZMw.nZayqJERuQoyJ5qZaEqkCGHb7Fj8lm81gMdjdFMFoEGIFIL8JCHepCabAQEvtY2zI1ohSx"
      "qt7oeKCCONSgX9QQ._lPq_jq9OnnpsUya4yL6Bg";
static const char *JWE_JSON_RSA_OAEP_256
    = "{\"ciphertext\":\"6QxH8WVvcYSVe3b3ZbTkXwr4DXhxlzVoW2_Pt0j-VH2ok4881gyQwGbYUTTq0EQdifCopDvjTbAM4mnTG2Gb\""
      ",\"iv\":\"wvA0cV6U6y1w3FLI\",\"protected\":\"eyJlbmMiOiAiQTI1NkdDTSJ9\",\"recipients\":[{\"encrypted_key\":\"e4sc"
      "CA29DQp8QHikFUVXCb-spfnVhHcS7k3F8DZULm9jDeHki6YnipP3xEJ0LRMsjE81s0WRawjZf751PpAETEmM_hi3GtKAjLd_ufOx"
      "Np3eCaolBbGM78ZcaMeqPcyw3JvUGW409RhI_ILueUKBJNXSIMjhhPKVynJ7kYgqzwiCfkf_R44_jRqLSgEJZ4qz7rWjg3LcMDjc"
      "647WLmCbe8zyr2VEvSFoLlY-9MOdR0F43d0Ju5s2Zru0fn7GdcdZBDz1bTUEHK7-x9SDk_THMdNdmLl7ZlnVAPQE800nHcJDgAtA"
      "BxjCE2vIah3Mx7nnHW81wSUPklPKE3dnajqINA\",\"header\":{\"alg\":\"RSA-OAEP-256\",\"kid\":\"oaep-256\"}},{\"encrypte"
      "d_key\":\"wQ8hYWC-wsUn9SBU7YfhPQyoPAD8u2XduGDIRc-Wba57rbgdVxbMl1jq_L9jVnM6nzR2oOicr4ISCr_ruhy2943xj4l2"
      "4srgtkxfh65sKwNdNMUt3jhmUao0zED3tUrESH-AbzQFiEvP8pyLc5KxwzmGGCuM9xji6jo8coEL6ngBXITmQYpYZhFxXKqXXyM8"
      "UnTs4wxDU2GeKXFGBlLnGLLX7-c6gGhYK6cFaDUa5JBTuspmhf5dD_sRSyZBVcw7F_LZN7AThnkrxHRLMTRNn4CS_6rmo5NAJ5TS"
      "kLDnnVrPaHUEUL79-KWMa-8tZ-SN0aHc2SuKQGNtNZsawMO05A\",\"header\":{\"alg\":\"RSA-OAEP\",\"kid\":\"oaep\"}}],\"tag\""
      ":\"Qc5-QsMtp9mUGBa7L0BXaA\"}";

// OKP X25519, X448 and Ed25519 keys and ECDH-ES JWEs produced by python-jwcrypto
// with the X25519 and X448 keys over PLAINTEXT_RSA_OAEP_256 (RFC 8037 section 3.2)
static const char *JWK_OKP_X25519
    = "{\"crv\":\"X25519\",\"d\":\"qHAB5F3M9hxL7ZDQ8TcyOUBNevDnJ5EVMEnWnF3xCFk\",\"kty\":\"OKP\",\"x\":\"gJ2aLU9SQ7QA9Uhaj"
      "NXbHjoN4DXkpeJyqJpR9NlAmW0\"}";
static const char *JWK_OKP_X448
    = "{\"crv\":\"X448\",\"d\":\"pCvG4F8Bj5_mxnXq3nBfCgpKgHzlWPaVDTqwJM_XB4iJqL5zSCZp55wc0Q0idGh1cKWAzFr206w\",\"kty"
      "\":\"OKP\",\"x\":\"VD1oTZcbrZf0ZoIyfWaYNLmCa1Ox2ATbs4vB9CTQP4gleQ0GDQWT1_3-MivY6lXH5sNGeyzcVYQ\"}";
static const char *JWK_OKP_ED25519
    = "{\"crv\":\"Ed25519\",\"d\":\"VMrqr6gioP37bFszQqnpMAAvKh3iAtMMJvNbamEitGw\",\"kty\":\"OKP\",\"x\":\"6vnVE2GuLNtXlOyR"
      "RGWMp2Ayclcow67tt_d26x-ph14\"}";
static const char *JWE_ECDH_ES_X25519_A128GCM
    = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOEdDTSIsImVwayI6eyJjcnYiOiJYMjU1MTkiLCJrdHkiOiJPS1AiLCJ4IjoiV2xJ"
      "YTlIdkJsajNjMDRXazdwR3pKcGtFUWFSRjlHU0w2QVd3M1l4REN6OCJ9fQ..rODMIvHQfm_nIXJK.nEuUN4Hpo-ydZNYfvuwRrS6"
      "b8JK2Cq9lcCHdd1ZPFPUwts3LozFt3heaiLcPJTcodkEl_G7f03T5GJGzuhQ2.yGW2moIVMuWuS10vB42ldA";
static const char *JWE_ECDH_ES_A256KW_X25519_A128CBC_HS256
    = "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsiY3J2IjoiWDI1NTE5Iiwia3R5Ijoi"
      "T0tQIiwieCI6InNWNlgwODB5TjZZVjNzSW8xdHcwbG54VEJ1ckZmUk9qTUFfY0RVbVBsVm8ifX0.TOF545p-jJum_sVmgLHyG70o"
      "OrQAiIbh26FaaWl7BtBmcxRwFIMSOw.2YJ354jtFwx4ziCTPfbVKg.mJ9BzZZ7g8YSGy7Vp6MUmj__IGEVkVspwsdJ_jN-YcMYNu"
      "BUutjKIoKEj2YscHbeWBCbbf3ASxoDnQ2l9rfoXA.SW6bSbJsr2-WBRyueHzPMw";
static const char *JWE_ECDH_ES_X448_A256GCM
    = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkdDTSIsImVwayI6eyJjcnYiOiJYNDQ4Iiwia3R5IjoiT0tQIiwieCI6Ik0teXN2"
      "TnNySm9wWVlGak42cEQzWlZMLU0ybXU3Q0N2YjQ3Qi11WUYxVzQwakl6ZzltbTU0XzVLdnhDQ2dkTVdpQzQ1dzA5MXBUayJ9fQ.."
      "ZiRgVCuUeAlaMRJL.__hVCFR7Q3j6JcdLpXajSyD4CBDgTXMshTkttWX_GA5dVr7S02MXtmzoqFp5sniofG3adyoX4hhp0xqh_1c"
      "3.FDfw04OugrpSTuTLX_QpYw";
static const char *JWE_ECDH_ES_A128KW_X448_A256GCM
    = "eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkEyNTZHQ00iLCJlcGsiOnsiY3J2IjoiWDQ0OCIsImt0eSI6Ik9LUCIsIngi"
      "OiJVd2ZQUWE1ay0ycGZRVEZmTFVIby1JRnlWMnJ1TDBFYzJtdUQ5WjcxT3VlTWlCeTV4akZWSDJRWDA4Z3duaDg5S3J1cElSdHJI"
      "eHcifX0.WeWvw-ve2aynM6NmLqYO-e_Q8cyD1AFwoU187TX8gmLJOQcrb7aDNg.RC5hj4D7Av2dLGNx.1FXtCTZ9P6IrUkbchJ6O"
      "4tC7f_ka8TmobSXnq2Bfvnhs_8dz1gXTItlGaBYqnJGmydpAI7tf8_i6Cp3YIg-Z.9cXIIfIGpq5RK3y5HuCy7g";

START_TEST(test_cjose_jwe_ecdh_es_okp_self_encrypt_self_decrypt)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    const char *keys[] = { JWK_OKP_X25519, JWK_OKP_X448 };
    const char *curves[] = { "X25519", "X448" };

    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
    {
        _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A256GCM, keys[i], plain, sizeof(plain) - 1);
        _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES, CJOSE_HDR_ENC_A128CBC_HS256, keys[i], plain, sizeof(plain) - 1);
        _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A128KW, CJOSE_HDR_ENC_A128GCM, keys[i], plain, sizeof(plain) - 1);
        _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A192KW, CJOSE_HDR_ENC_A192CBC_HS384, keys[i], plain,
                                            sizeof(plain) - 1);
        _self_encrypt_self_decrypt_with_key(CJOSE_HDR_ALG_ECDH_ES_A256KW, CJOSE_HDR_ENC_A256CBC_HS512, keys[i], plain,
                                            sizeof(plain) - 1);

        // the ephemeral key is a public OKP key on the recipient key's curve
        cjose_jwk_t *jwk = cjose_jwk_import(keys[i], strlen(keys[i]), &err);
        ck_assert(NULL != jwk);
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
        cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed for %s: %s", curves[i], err.message);
        json_t *epk = json_object_get((json_t *)cjose_jwe_get_protected(jwe), CJOSE_HDR_EPK);
        ck_assert(json_is_object(epk));
        ck_assert_str_eq("OKP", json_string_value(json_object_get(epk, "kty")));
        ck_assert_str_eq(curves[i], json_string_value(json_object_get(epk, "crv")));
        ck_assert(NULL == json_object_get(epk, "d"));
        cjose_jwe_release(jwe);
        cjose_header_release(hdr);
        cjose_jwk_release(jwk);
    }
}
END_TEST

START_TEST(test_cjose_jwe_ecdh_es_okp_interop)
{
    cjose_err err;
    struct
    {
        const char *jwe;
        const char *key;
        const char *alg;
        const char *crv;
    } vectors[] = {
        { JWE_ECDH_ES_X25519_A128GCM, JWK_OKP_X25519, CJOSE_HDR_ALG_ECDH_ES, "X25519" },
        { JWE_ECDH_ES_A256KW_X25519_A128CBC_HS256, JWK_OKP_X25519, CJOSE_HDR_ALG_ECDH_ES_A256KW, "X25519" },
        { JWE_ECDH_ES_X448_A256GCM, JWK_OKP_X448, CJOSE_HDR_ALG_ECDH_ES, "X448" },
        { JWE_ECDH_ES_A128KW_X448_A256GCM, JWK_OKP_X448, CJOSE_HDR_ALG_ECDH_ES_A128KW, "X448" },
    };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++)
    {
        cjose_jwk_t *jwk = cjose_jwk_import(vectors[i].key, strlen(vectors[i].key), &err);
        ck_assert(NULL != jwk);
        cjose_jwe_t *jwe = cjose_jwe_import(vectors[i].jwe, strlen(vectors[i].jwe), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%zu): %s", i, err.message);
        ck_assert_str_eq(vectors[i].alg, cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, &err));
        json_t *epk = json_object_get((json_t *)cjose_jwe_get_protected(jwe), CJOSE_HDR_EPK);
        ck_assert_str_eq(vectors[i].crv, json_string_value(json_object_get(epk, "crv")));
        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed (%zu): %s", i, err.message);
        ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
        ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
        cjose_get_dealloc()(plain);
        cjose_jwe_release(jwe);
        cjose_jwk_release(jwk);
    }
}
END_TEST

// re-encode the compact serialization with the given "epk" in the protected
// header; the AAD changes with it, but the ephemeral key is checked before the
// content is authenticated
static char *_jwe_with_epk(const char *compact, const char *epk_json)
{
    cjose_err err;
    const char *dot = strchr(compact, '.');
    ck_assert(NULL != dot);
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    ck_assert(cjose_base64url_decode(compact, dot - compact, &raw, &raw_len, &err));
    json_t *hdr = json_loadb((const char *)raw, raw_len, 0, NULL);
    ck_assert(NULL != hdr);
    json_t *epk = json_loads(epk_json, 0, NULL);
    ck_assert(NULL != epk);
    ck_assert(0 == json_object_set_new(hdr, CJOSE_HDR_EPK, epk));
    char *hdr_str = json_dumps(hdr, JSON_COMPACT);
    ck_assert(NULL != hdr_str);
    char *hdr_b64u = NULL;
    size_t hdr_b64u_len = 0;
    ck_assert(cjose_base64url_encode((const uint8_t *)hdr_str, strlen(hdr_str), &hdr_b64u, &hdr_b64u_len, &err));
    char *result = malloc(hdr_b64u_len + strlen(dot) + 1);
    ck_assert(NULL != result);
    memcpy(result, hdr_b64u, hdr_b64u_len);
    strcpy(result + hdr_b64u_len, dot);
    cjose_get_dealloc()(hdr_b64u);
    cjose_get_dealloc()(hdr_str);
    json_decref(hdr);
    cjose_get_dealloc()(raw);
    return result;
}

// import a compact JWE, decrypt it with the given key and check the plaintext
static void _decrypt_plain_ok(const char *compact, const char *key, const uint8_t *expected, size_t expected_len)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert(NULL != jwk);
    cjose_jwe_t *jwe = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed: %s", err.message);
    ck_assert_int_eq(expected_len, plain_len);
    ck_assert(0 == memcmp(expected, plain, plain_len));
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);
    cjose_jwk_release(jwk);
}

// RFC 7518 section 4.6.1.1: the "epk" header carries public key parameters
// only, for EC keys as well as for the OKP curves
START_TEST(test_cjose_jwe_ecdh_es_private_epk)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(NULL != hdr);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES_A128KW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128CBC_HS256, &err));

    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert(NULL != ec);
    cjose_jwe_t *jwe = cjose_jwe_encrypt(ec, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    // the public ephemeral key the encryption published still decrypts
    _decrypt_plain_ok(compact, JWK_EC, plain, sizeof(plain) - 1);

    // the same key with its private part in "epk" is refused, and so is one
    // that merely names "d", which the import would otherwise read as a public
    // key (RFC 7518 section 4.6.1.1 allows public parameters only)
    char *private_epk = cjose_jwk_to_json(ec, true, &err);
    char *public_epk = cjose_jwk_to_json(ec, false, &err);
    ck_assert(NULL != private_epk && NULL != public_epk);
    ck_assert(NULL != strstr(private_epk, "\"d\"") && NULL == strstr(public_epk, "\"d\""));
    char empty_d[512], null_d[512];
    ck_assert(strlen(public_epk) < sizeof(empty_d) - 16);
    snprintf(empty_d, sizeof(empty_d), "%.*s,\"d\":\"\"}", (int)strlen(public_epk) - 1, public_epk);
    snprintf(null_d, sizeof(null_d), "%.*s,\"d\":null}", (int)strlen(public_epk) - 1, public_epk);
    const char *bad_epks[] = { private_epk, empty_d, null_d };
    for (size_t i = 0; i < sizeof(bad_epks) / sizeof(bad_epks[0]); i++)
    {
        char *modified = _jwe_with_epk(compact, bad_epks[i]);
        _decrypt_expect(modified, JWK_EC, CJOSE_ERR_INVALID_ARG);
        free(modified);
    }

    cjose_get_dealloc()(public_epk);
    cjose_get_dealloc()(private_epk);
    cjose_get_dealloc()(compact);
    cjose_jwk_release(ec);
    cjose_header_release(hdr);
}
END_TEST

// import a single-recipient JSON JWE whose "alg" is not in the protected
// header, decrypt it through both cjose_jwe_decrypt and cjose_jwe_decrypt_multi
// and check the plaintext
static void _aes_kw_decrypt_json_ok(const char *json, const char *key, const uint8_t *expected, size_t expected_len)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert(NULL != jwk);

    for (int multi = 0; multi < 2; multi++)
    {
        memset(&err, 0, sizeof(err));
        cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
        ck_assert(NULL == cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, NULL));
        size_t plain_len = 0;
        memset(&err, 0, sizeof(err));
        uint8_t *plain = multi ? cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_fixed, jwk, &plain_len, &err)
                               : cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL != plain, "%s failed: %s", multi ? "cjose_jwe_decrypt_multi" : "cjose_jwe_decrypt", err.message);
        ck_assert_int_eq(expected_len, plain_len);
        ck_assert(0 == memcmp(expected, plain, plain_len));
        cjose_get_dealloc()(plain);
        cjose_jwe_release(jwe);
    }

    cjose_jwk_release(jwk);
}

static void _aes_kw_decrypt_json_expect(const char *json, const char *key, cjose_errcode expected)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *jwk = cjose_jwk_import(key, strlen(key), &err);
    ck_assert(NULL != jwk);

    for (int multi = 0; multi < 2; multi++)
    {
        memset(&err, 0, sizeof(err));
        cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
        ck_assert(NULL == cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, NULL));
        size_t plain_len = 0;
        memset(&err, 0, sizeof(err));
        uint8_t *plain = multi ? cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator_fixed, jwk, &plain_len, &err)
                               : cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL == plain, "%s succeeded unexpectedly", multi ? "cjose_jwe_decrypt_multi" : "cjose_jwe_decrypt");
        ck_assert_int_eq(expected, err.code);
        cjose_jwe_release(jwe);
    }

    cjose_jwk_release(jwk);
}

static void _aes_kw_decrypt_json_multi_ok(const char *json, cjose_jwk_t *jwk, const uint8_t *expected, size_t expected_len)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));
    cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    ck_assert(NULL == cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, NULL));
    cjose_jwe_recipient_t loc[] = { { jwk, NULL }, { NULL, NULL } };
    size_t plain_len = 0;
    memset(&err, 0, sizeof(err));
    uint8_t *plain = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, loc, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt_multi failed: %s", err.message);
    ck_assert_int_eq(expected_len, plain_len);
    ck_assert(0 == memcmp(expected, plain, plain_len));
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);
}

static void _aes_kw_decrypt_json_multi_expect(const char *json, cjose_jwk_t *jwk, cjose_errcode expected)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));
    cjose_jwe_t *jwe = cjose_jwe_import_json(json, strlen(json), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    ck_assert(NULL == cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, NULL));
    cjose_jwe_recipient_t loc[] = { { jwk, NULL }, { NULL, NULL } };
    size_t plain_len = 0;
    memset(&err, 0, sizeof(err));
    uint8_t *plain = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, loc, &plain_len, &err);
    ck_assert_msg(NULL == plain, "cjose_jwe_decrypt_multi succeeded unexpectedly");
    ck_assert_int_eq(expected, err.code);
    cjose_jwe_release(jwe);
}

// RFC 7518 section 4.4: A128KW, A192KW and A256KW wrap with a key of 128, 192
// and 256 bits. The size of the key alone chose the cipher, so that a key of
// any of the three sizes encrypted and decrypted under any of the three names
START_TEST(test_cjose_jwe_aes_kw_key_size)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    static const char *const algs[] = { CJOSE_HDR_ALG_A128KW, CJOSE_HDR_ALG_A192KW, CJOSE_HDR_ALG_A256KW };
    const char *const keys[] = { JWK_OCT_16, JWK_OCT_24, JWK_OCT_32 };

    for (size_t a = 0; a < 3; a++)
    {
        cjose_header_t *hdr = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, algs[a], &err));
        ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));

        for (size_t k = 0; k < 3; k++)
        {
            cjose_jwk_t *jwk = cjose_jwk_import(keys[k], strlen(keys[k]), &err);
            ck_assert(NULL != jwk);
            memset(&err, 0, sizeof(err));
            cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
            if (a != k)
            {
                ck_assert_msg(NULL == jwe, "%s encrypted with a key of %zu bits", algs[a], cjose_jwk_get_keysize(jwk, NULL));
                ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
                cjose_jwk_release(jwk);
                continue;
            }
            ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed (%s): %s", algs[a], err.message);
            char *compact = cjose_jwe_export(jwe, &err);
            ck_assert(NULL != compact);

            // the key of the right size decrypts, one of another size is not
            // tried, where the key wrap itself used to fail on it
            _decrypt_plain_ok(compact, keys[k], plain, sizeof(plain) - 1);
            _decrypt_expect(compact, keys[(k + 1) % 3], CJOSE_ERR_INVALID_ARG);
            _decrypt_expect(compact, keys[(k + 2) % 3], CJOSE_ERR_INVALID_ARG);

            cjose_get_dealloc()(compact);
            cjose_jwe_release(jwe);
            cjose_jwk_release(jwk);
        }
        cjose_header_release(hdr);
    }

    // wherever the "alg" is: in the per-recipient header and in the shared
    // unprotected one the key of the size it names encrypts and decrypts, and
    // no other
    for (int shared = 0; shared < 2; shared++)
    {
        cjose_header_t *protected_header = cjose_header_new(&err);
        ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
        cjose_header_t *alg_header = cjose_header_new(&err);
        ck_assert(cjose_header_set(alg_header, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A192KW, &err));
        for (size_t k = 0; k < 3; k++)
        {
            cjose_jwk_t *jwk = cjose_jwk_import(keys[k], strlen(keys[k]), &err);
            ck_assert(NULL != jwk);
            cjose_jwe_recipient_t recipient = { jwk, shared ? NULL : alg_header };
            memset(&err, 0, sizeof(err));
            cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(&recipient, 1, protected_header, shared ? alg_header : NULL, plain,
                                                       sizeof(plain) - 1, &err);
            if (1 == k)
            {
                ck_assert_msg(NULL != jwe, "A192KW in the %s header did not encrypt with a key of 192 bits: %s",
                              shared ? "shared" : "per-recipient", err.message);
                char *json = cjose_jwe_export_json(jwe, &err);
                ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);

                const char *placed = shared ? "unprotected" : "header";
                const char *absent = shared ? "header" : "unprotected";
                json_t *form = json_loads(json, 0, NULL);
                ck_assert(NULL != form);
                ck_assert_str_eq(CJOSE_HDR_ALG_A192KW,
                                 json_string_value(json_object_get(json_object_get(form, placed), CJOSE_HDR_ALG)));
                ck_assert(NULL == json_object_get(form, absent));

                // matching key decrypts, wrong sizes are refused
                _aes_kw_decrypt_json_ok(json, keys[1], plain, sizeof(plain) - 1);
                _aes_kw_decrypt_json_expect(json, keys[0], CJOSE_ERR_INVALID_ARG);
                _aes_kw_decrypt_json_expect(json, keys[2], CJOSE_ERR_INVALID_ARG);

                // changing the unprotected "alg" to A256KW leaves the wrapped
                // CEK and the GCM tag valid, so the 192-bit key that wrapped
                // the CEK would decrypt it unless decryption checks the size
                // against that header
                ck_assert(0
                          == json_object_set_new(json_object_get(form, placed), CJOSE_HDR_ALG, json_string(CJOSE_HDR_ALG_A256KW)));
                char *retagged = json_dumps(form, JSON_COMPACT);
                ck_assert(NULL != retagged);
                _aes_kw_decrypt_json_expect(retagged, keys[1], CJOSE_ERR_INVALID_ARG);
                cjose_get_dealloc()(retagged);
                json_decref(form);
                cjose_get_dealloc()(json);
                cjose_jwe_release(jwe);
            }
            else
            {
                ck_assert_msg(NULL == jwe, "A192KW in the %s header encrypted with a key of %zu bits",
                              shared ? "shared" : "per-recipient", cjose_jwk_get_keysize(jwk, NULL));
                ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            }
            cjose_jwk_release(jwk);
        }
        cjose_header_release(alg_header);
        cjose_header_release(protected_header);
    }

    // general multi-recipient JSON serialization with per-recipient "alg"
    // values: each recipient decrypts with its matching key size and refuses
    // another size, including when the header is relabelled to another alg
    {
        cjose_jwk_t *jwk16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
        cjose_jwk_t *jwk32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
        cjose_jwk_t *wrong32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
        cjose_jwk_t *wrong16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
        ck_assert(NULL != jwk16 && NULL != jwk32 && NULL != wrong32 && NULL != wrong16);
        ck_assert(cjose_jwk_set_kid(jwk16, "k16", 3, &err));
        ck_assert(cjose_jwk_set_kid(jwk32, "k32", 3, &err));
        ck_assert(cjose_jwk_set_kid(wrong32, "k16", 3, &err));
        ck_assert(cjose_jwk_set_kid(wrong16, "k32", 3, &err));

        cjose_header_t *protected_header = cjose_header_new(&err);
        ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
        cjose_header_t *hdr16 = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr16, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err));
        ck_assert(cjose_header_set(hdr16, CJOSE_HDR_KID, "k16", &err));
        cjose_header_t *hdr32 = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr32, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A256KW, &err));
        ck_assert(cjose_header_set(hdr32, CJOSE_HDR_KID, "k32", &err));
        cjose_jwe_recipient_t recipients[] = { { jwk16, hdr16 }, { jwk32, hdr32 } };

        memset(&err, 0, sizeof(err));
        cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(recipients, 2, protected_header, NULL, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
        char *json = cjose_jwe_export_json(jwe, &err);
        ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);
        cjose_jwe_release(jwe);

        json_t *form = json_loads(json, 0, NULL);
        ck_assert(NULL != form);
        json_t *recs = json_object_get(form, "recipients");
        ck_assert(json_is_array(recs) && 2 == json_array_size(recs));
        ck_assert(NULL == json_object_get(form, "unprotected"));
        ck_assert_str_eq(CJOSE_HDR_ALG_A128KW,
                         json_string_value(json_object_get(json_object_get(json_array_get(recs, 0), "header"), CJOSE_HDR_ALG)));
        ck_assert_str_eq(CJOSE_HDR_ALG_A256KW,
                         json_string_value(json_object_get(json_object_get(json_array_get(recs, 1), "header"), CJOSE_HDR_ALG)));

        _aes_kw_decrypt_json_multi_ok(json, jwk16, plain, sizeof(plain) - 1);
        _aes_kw_decrypt_json_multi_ok(json, jwk32, plain, sizeof(plain) - 1);
        _aes_kw_decrypt_json_multi_expect(json, wrong32, CJOSE_ERR_INVALID_ARG);
        _aes_kw_decrypt_json_multi_expect(json, wrong16, CJOSE_ERR_INVALID_ARG);

        ck_assert(0
                  == json_object_set_new(json_object_get(json_array_get(recs, 1), "header"), CJOSE_HDR_ALG,
                                         json_string(CJOSE_HDR_ALG_A128KW)));
        char *retagged = json_dumps(form, JSON_COMPACT);
        ck_assert(NULL != retagged);
        _aes_kw_decrypt_json_multi_expect(retagged, jwk32, CJOSE_ERR_INVALID_ARG);

        cjose_get_dealloc()(retagged);
        json_decref(form);
        cjose_get_dealloc()(json);
        cjose_header_release(hdr32);
        cjose_header_release(hdr16);
        cjose_header_release(protected_header);
        cjose_jwk_release(wrong16);
        cjose_jwk_release(wrong32);
        cjose_jwk_release(jwk32);
        cjose_jwk_release(jwk16);
    }

    // general multi-recipient JSON serialization with "alg" in the shared
    // unprotected header
    {
        cjose_jwk_t *jwk0 = cjose_jwk_import(JWK_OCT_24, strlen(JWK_OCT_24), &err);
        cjose_jwk_t *jwk1 = cjose_jwk_create_oct_random(192, &err);
        cjose_jwk_t *wrong16 = cjose_jwk_import(JWK_OCT_16, strlen(JWK_OCT_16), &err);
        cjose_jwk_t *wrong32 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
        ck_assert(NULL != jwk0 && NULL != jwk1 && NULL != wrong16 && NULL != wrong32);
        ck_assert(cjose_jwk_set_kid(jwk0, "r0", 2, &err));
        ck_assert(cjose_jwk_set_kid(jwk1, "r1", 2, &err));
        ck_assert(cjose_jwk_set_kid(wrong16, "r1", 2, &err));
        ck_assert(cjose_jwk_set_kid(wrong32, "r1", 2, &err));

        cjose_header_t *protected_header = cjose_header_new(&err);
        ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
        cjose_header_t *shared_header = cjose_header_new(&err);
        ck_assert(cjose_header_set(shared_header, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A192KW, &err));
        cjose_header_t *hdr0 = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr0, CJOSE_HDR_KID, "r0", &err));
        cjose_header_t *hdr1 = cjose_header_new(&err);
        ck_assert(cjose_header_set(hdr1, CJOSE_HDR_KID, "r1", &err));
        cjose_jwe_recipient_t recipients[] = { { jwk0, hdr0 }, { jwk1, hdr1 } };

        memset(&err, 0, sizeof(err));
        cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(recipients, 2, protected_header, shared_header, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
        char *json = cjose_jwe_export_json(jwe, &err);
        ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);
        cjose_jwe_release(jwe);

        json_t *form = json_loads(json, 0, NULL);
        ck_assert(NULL != form);
        json_t *recs = json_object_get(form, "recipients");
        ck_assert(json_is_array(recs) && 2 == json_array_size(recs));
        ck_assert_str_eq(CJOSE_HDR_ALG_A192KW,
                         json_string_value(json_object_get(json_object_get(form, "unprotected"), CJOSE_HDR_ALG)));
        for (size_t i = 0; i < 2; i++)
        {
            ck_assert(NULL == json_object_get(json_object_get(json_array_get(recs, i), "header"), CJOSE_HDR_ALG));
        }

        _aes_kw_decrypt_json_multi_ok(json, jwk0, plain, sizeof(plain) - 1);
        _aes_kw_decrypt_json_multi_ok(json, jwk1, plain, sizeof(plain) - 1);
        _aes_kw_decrypt_json_multi_expect(json, wrong16, CJOSE_ERR_INVALID_ARG);
        _aes_kw_decrypt_json_multi_expect(json, wrong32, CJOSE_ERR_INVALID_ARG);

        ck_assert(0 == json_object_set_new(json_object_get(form, "unprotected"), CJOSE_HDR_ALG, json_string(CJOSE_HDR_ALG_A256KW)));
        char *retagged = json_dumps(form, JSON_COMPACT);
        ck_assert(NULL != retagged);
        _aes_kw_decrypt_json_multi_expect(retagged, jwk1, CJOSE_ERR_INVALID_ARG);

        cjose_get_dealloc()(retagged);
        json_decref(form);
        cjose_get_dealloc()(json);
        cjose_header_release(hdr1);
        cjose_header_release(hdr0);
        cjose_header_release(shared_header);
        cjose_header_release(protected_header);
        cjose_jwk_release(wrong32);
        cjose_jwk_release(wrong16);
        cjose_jwk_release(jwk1);
        cjose_jwk_release(jwk0);
    }

    // and the key is an oct key: one on P-256 has the 256 bits of A256KW
    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert(NULL != ec);
    ck_assert_int_eq(256, cjose_jwk_get_keysize(ec, &err));
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A256KW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    memset(&err, 0, sizeof(err));
    ck_assert_msg(NULL == cjose_jwe_encrypt(ec, hdr, plain, sizeof(plain) - 1, &err), "A256KW encrypted with an EC key");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(hdr);
    cjose_jwk_release(ec);

    // two JWEs that cjose made before the size was held to the name, A256KW
    // with the key of 128 bits and A128KW with the one of 256 bits: the key
    // that made them does not decrypt them any more
    static const char *const A256KW_KEY_16
        = "eyJhbGciOiAiQTI1NktXIiwgImVuYyI6ICJBMTI4R0NNIn0.ffmxcOqVTeuCXOfPY1RRe_EnXWv_X3FT.r7x2Mf5CBCzols2W._EnUrzINbkn6TAu0KwyK."
          "fnoS4HsmXde2hTZ0LS9PuQ";
    static const char *const A128KW_KEY_32
        = "eyJhbGciOiAiQTEyOEtXIiwgImVuYyI6ICJBMjU2R0NNIn0.DBuKEOd59UEwc393MKRF1f8wQ7RbCIAXNUOs4v7lTmTKUQ8ZfnfdQg.QAQWTptCRM1wrknb."
          "WD6r5SzfDVacle8TNTQJ.YtOfF53bEDpn_4Cv5YGogA";
    _decrypt_expect(A256KW_KEY_16, JWK_OCT_16, CJOSE_ERR_INVALID_ARG);
    _decrypt_expect(A128KW_KEY_32, JWK_OCT_32, CJOSE_ERR_INVALID_ARG);
}
END_TEST

START_TEST(test_cjose_jwe_ecdh_es_okp_bad_params)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(NULL != hdr);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));

    // the signature curves do not do key agreement
    cjose_jwk_t *ed = cjose_jwk_import(JWK_OKP_ED25519, strlen(JWK_OKP_ED25519), &err);
    ck_assert(NULL != ed);
    ck_assert(NULL == cjose_jwe_encrypt(ed, hdr, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES_A128KW, &err));
    ck_assert(NULL == cjose_jwe_encrypt(ed, hdr, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ECDH_ES, &err));

    // a good X25519 JWE ...
    cjose_jwk_t *x25519 = cjose_jwk_import(JWK_OKP_X25519, strlen(JWK_OKP_X25519), &err);
    ck_assert(NULL != x25519);
    cjose_jwe_t *jwe = cjose_jwe_encrypt(x25519, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    // ... is refused with a key of another type or curve
    _decrypt_expect(compact, JWK_OKP_ED25519, CJOSE_ERR_INVALID_ARG);
    _decrypt_expect(compact, JWK_OKP_X448, CJOSE_ERR_INVALID_ARG);
    _decrypt_expect(compact, JWK_EC, CJOSE_ERR_INVALID_ARG);

    // ... and with an ephemeral key of another type or curve, or of the wrong size
    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    cjose_jwk_t *x448 = cjose_jwk_import(JWK_OKP_X448, strlen(JWK_OKP_X448), &err);
    ck_assert(NULL != ec && NULL != x448);
    char *ec_epk = cjose_jwk_to_json(ec, false, &err);
    char *x448_epk = cjose_jwk_to_json(x448, false, &err);
    ck_assert(NULL != ec_epk && NULL != x448_epk);
    // ... or one that carries the private part, which RFC 7518 section 4.6.1.1
    // does not allow in the "epk" header
    char *x25519_private_epk = cjose_jwk_to_json(x25519, true, &err);
    ck_assert(NULL != x25519_private_epk);
    static const char *const X25519_PUB
        = "\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"gJ2aLU9SQ7QA9UhajNXbHjoN4DXkpeJyqJpR9NlAmW0\"";
    char okp_empty_d[256], okp_null_d[256];
    snprintf(okp_empty_d, sizeof(okp_empty_d), "{%s,\"d\":\"\"}", X25519_PUB);
    snprintf(okp_null_d, sizeof(okp_null_d), "{%s,\"d\":null}", X25519_PUB);
    const char *epks[]
        = { ec_epk, x448_epk, "{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"AAAA\"}", x25519_private_epk, okp_empty_d, okp_null_d };
    for (size_t i = 0; i < sizeof(epks) / sizeof(epks[0]); i++)
    {
        char *modified = _jwe_with_epk(compact, epks[i]);
        _decrypt_expect(modified, JWK_OKP_X25519, CJOSE_ERR_INVALID_ARG);
        free(modified);
    }

    cjose_get_dealloc()(x25519_private_epk);
    cjose_get_dealloc()(ec_epk);
    cjose_get_dealloc()(x448_epk);
    cjose_get_dealloc()(compact);
    cjose_jwk_release(ec);
    cjose_jwk_release(x448);
    cjose_jwk_release(x25519);
    cjose_jwk_release(ed);
    cjose_header_release(hdr);
}
END_TEST

// AES GCM key wrapping JWEs produced by python-jwcrypto with the JWK_OCT_16,
// JWK_OCT_24 and JWK_OCT_32 keys over PLAINTEXT_RSA_OAEP_256: three compact
// serializations and a JSON serialization carrying "iv" and "tag" in the
// per-recipient header
static const char *JWE_A128GCMKW_A256GCM
    = "eyJhbGciOiJBMTI4R0NNS1ciLCJlbmMiOiJBMjU2R0NNIiwiaXYiOiJMQmhoNUFHZENkV0pfQmlGIiwidGFnIjoicGhBMTJUeDl6"
      "RkhheEdPTnJHVXA3dyJ9.uhEgAJmgwWenubxqB5CoL7YAjwElRrBZoHTMN-mL-yA.OXsulVhRLairug-w.XNgbp7c1mP_f_QlWrA"
      "9cQGhvacOK6NUJRJqNJObmVJGyNiH1Yid28DDvR6apWhepIl0NV0EkL12kvRe9ote9.wiJ-Q5nNu22TlMWoM_sL9g";
static const char *JWE_A192GCMKW_A128CBC_HS256
    = "eyJhbGciOiJBMTkyR0NNS1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiaXYiOiJGTTl3YXBZTThUMFBOYXlfIiwidGFnIjoiMzNN"
      "X3lpUXNwMHhpMEJXaDZZZVAwUSJ9.49QP3-SdJsWD_nEUN6ka59Ov3Z_2OlOaY2yAu4MbflA.PnGQh3ngHXIGvBR_2Sl-fA.3WKM"
      "taH-VJUa4R__qtgjPUy2497u9NWjureWGaSxxB-ES9NgT83jpIM2Erx6hiOg-M-sfxMrKcBL4z-DWXl4rA.eEwnBj13oretdyScV"
      "xJ45A";
static const char *JWE_A256GCMKW_A256CBC_HS512
    = "eyJhbGciOiJBMjU2R0NNS1ciLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiaXYiOiJLRGRTZFZINUtoN1Q0cG5jIiwidGFnIjoieXNy"
      "cm5uZVRmMkdRVDRMenZ4M2hHUSJ9.OuaUOMHkZl7oY9R1zVZVoGiaD6i9Mcpb6CeCsThzXZt7vgeCQWvsXxBE-eAYqTdvy6COKT8"
      "3dV4kFp38IFRjfg.Gvgfo5lY_nw0_jvFrzGLBQ.cY1VYnnymEeY3SAHgDlW_8aCsz15bHY0magfUxAs5BpC_tm3wO2uxYJhPNRmg"
      "PHuwJRCuxmbIfOAqC3R_R2tag.jXD4DClG41phS6M5F5rDht2FZ2QM11EOB-q6ymSLq9g";
static const char *JWE_JSON_A256GCMKW
    = "{\"ciphertext\":\"Famyc9uLPYVY1Wvc2_KlX8zJl7m0QzrJSYGIeVqAkm1IMdyN2m97i_vZl6KgGzKq2ZR0VzZX7_7rb8AD2pH6\""
      ",\"encrypted_key\":\"CWy4y1ebAzgFfqTbPMghLQ\",\"header\":{\"iv\":\"wPnqa0PDy2Uxy1pP\",\"tag\":\"2FbgAiF9nTBIadcDp"
      "pThRg\"},\"iv\":\"X2V4hXch6jcWGfbw\",\"protected\":\"eyJhbGciOiAiQTI1NkdDTUtXIiwgImVuYyI6ICJBMTI4R0NNIn0\",\"t"
      "ag\":\"Of1_hDbaoJadMjP7c0h4zg\"}";

START_TEST(test_cjose_jwe_rsa_oaep_256)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_RSA, strlen(JWK_RSA), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);

    // decrypt the compact serializations of another implementation
    const char *vectors[] = { JWE_RSA_OAEP_256_A256GCM, JWE_RSA_OAEP_256_A128CBC_HS256 };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++)
    {
        cjose_jwe_t *jwe = cjose_jwe_import(vectors[i], strlen(vectors[i]), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%zu): %s", i, err.message);
        ck_assert_str_eq(CJOSE_HDR_ALG_RSA_OAEP_256, cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, &err));
        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed (%zu): %s", i, err.message);
        ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
        ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
        cjose_get_dealloc()(plain);
        cjose_jwe_release(jwe);
    }

    // ... and the JSON serialization, through its RSA-OAEP-256 recipient
    ck_assert(cjose_jwk_set_kid(jwk, "oaep-256", strlen("oaep-256"), &err));
    cjose_jwe_recipient_t rec[] = { { jwk, NULL }, { NULL, NULL } };
    cjose_jwe_t *jwe = cjose_jwe_import_json(JWE_JSON_RSA_OAEP_256, strlen(JWE_JSON_RSA_OAEP_256), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, rec, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt_multi failed: %s", err.message);
    ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
    ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);

    // a tampered encrypted key is refused
    size_t len = strlen(JWE_RSA_OAEP_256_A256GCM);
    char *tampered = malloc(len + 1);
    ck_assert(NULL != tampered);
    memcpy(tampered, JWE_RSA_OAEP_256_A256GCM, len + 1);
    char *ek = strchr(tampered, '.') + 1;
    ek[0] = ('A' == ek[0]) ? 'B' : 'A';
    jwe = cjose_jwe_import(tampered, len, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed: %s", err.message);
    plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL == plain, "cjose_jwe_decrypt accepted a tampered encrypted key");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);
    cjose_jwe_release(jwe);
    free(tampered);

    // RSA-OAEP-256 takes an RSA key
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(NULL != hdr);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_RSA_OAEP_256, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
    cjose_jwk_t *oct = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != oct);
    ck_assert(NULL == cjose_jwe_encrypt(oct, hdr, (const uint8_t *)PLAINTEXT, sizeof(PLAINTEXT) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_jwk_release(oct);

    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwe_aes_gcm_kw_interop)
{
    cjose_err err;
    struct
    {
        const char *jwe;
        const char *key;
        const char *alg;
    } vectors[] = {
        { JWE_A128GCMKW_A256GCM, JWK_OCT_16, CJOSE_HDR_ALG_A128GCMKW },
        { JWE_A192GCMKW_A128CBC_HS256, JWK_OCT_24, CJOSE_HDR_ALG_A192GCMKW },
        { JWE_A256GCMKW_A256CBC_HS512, JWK_OCT_32, CJOSE_HDR_ALG_A256GCMKW },
    };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++)
    {
        cjose_jwk_t *jwk = cjose_jwk_import(vectors[i].key, strlen(vectors[i].key), &err);
        ck_assert(NULL != jwk);
        cjose_jwe_t *jwe = cjose_jwe_import(vectors[i].jwe, strlen(vectors[i].jwe), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%zu): %s", i, err.message);
        ck_assert_str_eq(vectors[i].alg, cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, &err));
        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed (%zu): %s", i, err.message);
        ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
        ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
        cjose_get_dealloc()(plain);
        cjose_jwe_release(jwe);
        cjose_jwk_release(jwk);
    }

    // the JSON serialization keeps "iv" and "tag" in the recipient's header
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != jwk);
    cjose_jwe_t *jwe = cjose_jwe_import_json(JWE_JSON_A256GCMKW, strlen(JWE_JSON_A256GCMKW), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    ck_assert(NULL == cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_IV, &err));
    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed: %s", err.message);
    ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
    ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);
    cjose_jwk_release(jwk);
}
END_TEST

// PBES2 JWEs produced by python-jwcrypto with the password below over
// PLAINTEXT_RSA_OAEP_256: three compact serializations with the default 8192
// iterations, one with 16384, one with 100, and a JSON serialization carrying
// "p2s" and "p2c" in the per-recipient header; and the RFC 7517 Appendix C example,
// PBES2-HS256+A128KW with 4096 iterations over the RSA private JWK of C.1
static const char *JWK_PBES2_PASSWORD
    = "{\"k\":\"VGh1cyBmcm9tIG15IGxpcHMsIGJ5IHlvdXJzLCBteSBzaW4gaXMgcHVyZ2VkLg\",\"kty\":\"oct\"}";
static const char *JWE_PBES2_HS256_A128KW_A256GCM
    = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMjU2R0NNIiwicDJjIjo4MTkyLCJwMnMiOiI3Mm8tYmpWUUV3bGdX"
      "TkJxc0ZobU9nIn0.SK1ApQYdfAtVJf7gFMlzmdZl4pHNLOK00mCWC6Fg2S8XAM5HKPlgMQ.MdKrC2kTOHneVK4z.3T--oXJv3aI3"
      "wikV5f78-CJoILdJHNhujN-rtzPpVsNCzg7JnVYx9GSAQat8OOKCn-TDmHkWDAUaiP7Gkaun.fGKt2Du5GGrTKrn-4Jh_qA";
static const char *JWE_PBES2_HS384_A192KW_A128CBC_HS256
    = "eyJhbGciOiJQQkVTMi1IUzM4NCtBMTkyS1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwicDJjIjo4MTkyLCJwMnMiOiJJOVREUzFy"
      "RXpqUU1WMnVZZFdvYnZnIn0.0741X0bte3gblhHo80l-6yV83FYFTPY5J7JJpT5W-azBIKnfTr3GGA.GtpjTvJVuz9TnPs6HS8iO"
      "g.QWtA5liUSgd1XhMNou-5mvJSksSmFbC9bZnR3aF28L2QneXuVXqqTzppY71zS_ItK9FzycHiH16MMBGLUWUy4A.b8ornHHUzDK"
      "_UxtrJ-ApMQ";
static const char *JWE_PBES2_HS512_A256KW_A256CBC_HS512
    = "eyJhbGciOiJQQkVTMi1IUzUxMitBMjU2S1ciLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwicDJjIjo4MTkyLCJwMnMiOiJuNkkySDVI"
      "cDJOeFpfeWVTVXBna3RnIn0.UNvZTubwC7KU2iH258Ns16R9r8YSavhX_MmjErNGdu_VYSq-fTFi1mA9QRWcuQyBIHf-_y58voGz"
      "UpnxyzKFWgwATjqk-zpz.sY2zbplVedfbzjxmhsQOJA.7ETr9EeGH7verx_xFyIekzekJvfzeSDpCRANMY1fooCjdowtYdS7wrWH"
      "cIyCtpQ3_YI2UtqVIsNXBy4QQOQqFQ.GVOen9xOlxyvQ3S22F69o2jNThV6oiPj89VcAab7il4";
// jwcrypto again, PBES2-HS256+A128KW over the same plaintext with 100
// iterations: below the count cjose will write, but a conformant JWE, since
// RFC 7518 section 4.8.1.2 asks a producer only for a positive count. A build
// that has raised the floor on what cjose reads is meant to refuse it instead,
// so the suite asserts one or the other according to that constant.
#if CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS <= 100
#define CJOSE_TEST_PBES2_LOW_P2C 1
#endif
static const char *JWE_PBES2_HS256_A128KW_P2C_100
    = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAsInAycyI6InRUYTVjcTEyQnBsRzJG"
      "Z0wtT1VlTGcifQ.plNA0dMSYAcDK1UnldjLDMnn7uSPKnbD.hEglsbLltjNM0Pa-.xnB04pU7R7l5vV5LHuvS2S2PgNkJOiLrE3E"
      "EZlx6dDHYs2je2jsH9ks6eK0dGFQvSr3JsrL4OLGiTok6-KOC.OIIOrJdGKO7zoE2Ekbofdw";
static const char *JWE_PBES2_HS256_A128KW_P2C_16384
    = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxNjM4NCwicDJzIjoiMlk1S2VFVkc4bndM"
      "N1JDdnNxOENLdyJ9.d1gAkMyEhWAseoRFa5lKx2O6DVqhjOZ5.NynPNuvHlB_eePH2.lKvhnY-JBl_LF8gvE_OkqPGcUDi68n2AF"
      "ukE1kp_oJiNioNLeRGxiWEyypCVLXG_VBhvPgaCzD-MaSgULlep.gPzMTshApPDC8oseFPeR7A";
static const char *JWE_JSON_PBES2_HS512_A256KW
    = "{\"ciphertext\":\"nUKfkeEeNYRPWnMFTTgqT8-rDNNNcnRx37D-_dre53CnLPrnmB8oj-Xd4YaThbUQgWlP5NP-LZLdYvMQlhsq\""
      ",\"encrypted_key\":\"ZTvrMvHh8ZwYbpof5wF-qRvCk-H6apMQ\",\"header\":{\"p2c\":8192,\"p2s\":\"pV5HLewuOpp8WRyh63qG"
      "xg\"},\"iv\":\"tkJhuD6INWmXXa2f\",\"protected\":\"eyJhbGciOiAiUEJFUzItSFM1MTIrQTI1NktXIiwgImVuYyI6ICJBMTI4R0"
      "NNIn0\",\"tag\":\"Wr573gm4ufM-lwhWGtA3yg\"}";
static const char *JWE_RFC7517_APPENDIX_C
    = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJwMnMiOiIyV0NUY0paMVJ2ZF9DSnVKcmlwUTF3IiwicDJjIjo0MDk2LCJlbmMi"
      "OiJBMTI4Q0JDLUhTMjU2IiwiY3R5IjoiandrK2pzb24ifQ.TrqXOwuNUfDV9VPTNbyGvEJ9JMjefAVn-TR1uIxR9p6hsRQh9Tk7B"
      "A.Ye9j1qs22DmRSAddIh-VnA.AwhB8lxrlKjFn02LGWEqg27H4Tg9fyZAbFv3p5ZicHpj64QyHC44qqlZ3JEmnZTgQowIqZJ13jb"
      "yHB8LgePiqUJ1hf6M2HPLgzw8L-mEeQ0jvDUTrE07NtOerBk8bwBQyZ6g0kQ3DEOIglfYxV8-FJvNBYwbqN1Bck6d_i7OtjSHV-8"
      "DIrp-3JcRIe05YKy3Oi34Z_GOiAc1EK21B11c_AE11PII_wvvtRiUiG8YofQXakWd1_O98Kap-UgmyWPfreUJ3lJPnbD4Ve95owE"
      "fMGLOPflo2MnjaTDCwQokoJ_xplQ2vNPz8iguLcHBoKllyQFJL2mOWBwqhBo9Oj-O800as5mmLsvQMTflIrIEbbTMzHMBZ8EFW9f"
      "WwwFu0DWQJGkMNhmBZQ-3lvqTc-M6-gWA6D8PDhONfP2Oib2HGizwG1iEaX8GRyUpfLuljCLIe1DkGOewhKuKkZh04DKNM5Nbugf"
      "2atmU9OP0Ldx5peCUtRG1gMVl7Qup5ZXHTjgPDr5b2N731UooCGAUqHdgGhg0JVJ_ObCTdjsH4CF1SJsdUhrXvYx3HJh2Xd7CwJR"
      "zU_3Y1GxYU6-s3GFPbirfqqEipJDBTHpcoCmyrwYjYHFgnlqBZRotRrS95g8F95bRXqsaDY7UgQGwBQBwy665d0zpvTasvfXf_c0"
      "MWAl-neFaKOW_Px6g4EUDjG1GWSXV9cLStLw_0ovdApDIFLHYHePyagyHjouQUuGiq7BsYwYrwaF06tgB8hV8omLNfMEmDPJaZUz"
      "MuHw6tBDwGkzD-tS_ub9hxrpJ4UsOWnt5rGUyoN2N_c1-TQlXxm5oto14MxnoAyBQBpwIEgSH3Y4ZhwKBhHPjSo0cdwuNdYbGPpb"
      "-YUvF-2NZzODiQ1OvWQBRHSbPWYz_xbGkgD504LRtqRwCO7CC_CyyURi1sEssPVsMJRX_U4LFEOc82TiDdqjKOjRUfKK5rqLi8nB"
      "E9soQ0DSaOoFQZiGrBrqxDsNYiAYAmxxkos-i3nX4qtByVx85sCE5U_0MqG7COxZWMOPEFrDaepUV-cOyrvoUIng8i8ljKBKxETY"
      "2BgPegKBYCxsAUcAkKamSCC9AiBxA0UOHyhTqtlvMksO7AEhNC2-YzPyx1FkhMoS4LLe6E_pFsMlmjA6P1NSge9C5G5tETYXGAn6"
      "b1xZbHtmwrPScro9LWhVmAaA7_bxYObnFUxgWtK4vzzQBjZJ36UTk4OTB-JvKWgfVWCFsaw5WCHj6Oo4jpO7d2yN7WMfAj2hTEab"
      "z9wumQ0TMhBduZ-QON3pYObSy7TSC1vVme0NJrwF_cJRehKTFmdlXGVldPxZCplr7ZQqRQhF8JP-l4mEQVnCaWGn9ONHlemczGOS"
      "-A-wwtnmwjIB1V_vgJRf4FdpV-4hUk4-QLpu3-1lWFxrtZKcggq3tWTduRo5_QebQbUUT_VSCgsFcOmyWKoj56lbxthN19hq1XGW"
      "bLGfrrR6MWh23vk01zn8FVwi7uFwEnRYSafsnWLa1Z5TpBj9GvAdl2H9NHwzpB5NqHpZNkQ3NMDj13Fn8fzO0JB83Etbm_tnFQfc"
      "b13X3bJ15Cz-Ww1MGhvIpGGnMBT_ADp9xSIyAM9dQ1yeVXk-AIgWBUlN5uyWSGyCxp0cJwx7HxM38z0UIeBu-MytL-eqndM7Lxyt"
      "sVzCbjOTSVRmhYEMIzUAnS1gs7uMQAGRdgRIElTJESGMjb_4bZq9s6Ve1LKkSi0_QDsrABaLe55UY0zF4ZSfOV5PMyPtocwV_dcN"
      "PlxLgNAD1BFX_Z9kAdMZQW6fAmsfFle0zAoMe4l9pMESH0JB4sJGdCKtQXj1cXNydDYozF7l8H00BV_Er7zd6VtIw0MxwkFCTats"
      "v_R-GsBCH218RgVPsfYhwVuT8R4HarpzsDBufC4r8_c8fc9Z278sQ081jFjOja6L2x0N_ImzFNXU6xwO-Ska-QeuvYZ3X_L31ZOX"
      "4Llp-7QSfgDoHnOxFv1Xws-D5mDHD3zxOup2b2TppdKTZb9eW2vxUVviM8OI9atBfPKMGAOv9omA-6vv5IxUH0-lWMiHLQ_g8vns"
      "wp-Jav0c4t6URVUzujNOoNd_CBGGVnHiJTCHl88LQxsqLHHIu4Fz-U2SGnlxGTj0-ihit2ELGRv4vO8E1BosTmf0cx3qgG0Pq0eO"
      "LBDIHsrdZ_CCAiTc0HVkMbyq1M6qEhM-q5P6y1QCIrwg.0HFmhOzsQ98nNWJjIHkR7A";
static const char *RFC7517_APPENDIX_C_SHA256 = "37d80dba14e11201a965032b111423db6e476ece95b6674b33e39994eff55bd0";

// a PBES2 round trip; p2c, when not 0, is set in the protected header and
// must come back as such, otherwise the default iteration count must
static void _pbes2_round_trip(const char *alg, const char *enc, json_int_t p2c)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_PBES2_PASSWORD, strlen(JWK_PBES2_PASSWORD), &err);
    ck_assert(NULL != jwk);
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err));
    if (0 != p2c)
    {
        ck_assert(0 == json_object_set_new((json_t *)hdr, CJOSE_HDR_P2C, json_integer(p2c)));
    }
    cjose_jwe_t *jwe1 = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe1, "cjose_jwe_encrypt failed for %s: %s", alg, err.message);
    // the caller's header is left alone, the JWE's protected header has the parameters
    ck_assert(NULL == cjose_header_get(hdr, CJOSE_HDR_P2S, &err));
    json_t *protected_header = (json_t *)cjose_jwe_get_protected(jwe1);
    ck_assert(json_is_string(json_object_get(protected_header, CJOSE_HDR_P2S)));
    ck_assert(json_is_integer(json_object_get(protected_header, CJOSE_HDR_P2C)));
    ck_assert_int_eq(0 != p2c ? p2c : CJOSE_JWE_PBES2_DEFAULT_ITERATIONS,
                     json_integer_value(json_object_get(protected_header, CJOSE_HDR_P2C)));
    char *compact = cjose_jwe_export(jwe1, &err);
    ck_assert(NULL != compact);
    cjose_jwe_t *jwe2 = cjose_jwe_import(compact, strlen(compact), &err);
    ck_assert_msg(NULL != jwe2, "cjose_jwe_import failed for %s: %s", alg, err.message);
    size_t plain2_len = 0;
    uint8_t *plain2 = cjose_jwe_decrypt(jwe2, jwk, &plain2_len, &err);
    ck_assert_msg(NULL != plain2, "cjose_jwe_decrypt failed for %s: %s", alg, err.message);
    ck_assert_int_eq(sizeof(plain) - 1, plain2_len);
    ck_assert(0 == memcmp(plain, plain2, plain2_len));
    cjose_get_dealloc()(plain2);
    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe2);
    cjose_jwe_release(jwe1);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
}

START_TEST(test_cjose_jwe_pbes2_self_encrypt_self_decrypt)
{
    // the lowest count cjose will write, so that the round trips stay cheap and
    // keep working wherever CJOSE_JWE_PBES2_MIN_ITERATIONS is built
    const json_int_t p2c = CJOSE_JWE_PBES2_MIN_ITERATIONS;
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS256_A128KW, CJOSE_HDR_ENC_A128GCM, p2c);
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS256_A128KW, CJOSE_HDR_ENC_A256CBC_HS512, p2c);
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS384_A192KW, CJOSE_HDR_ENC_A192GCM, p2c);
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS384_A192KW, CJOSE_HDR_ENC_A128CBC_HS256, p2c);
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS512_A256KW, CJOSE_HDR_ENC_A256GCM, p2c);
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS512_A256KW, CJOSE_HDR_ENC_A192CBC_HS384, p2c);
    // the default iteration count
    _pbes2_round_trip(CJOSE_HDR_ALG_PBES2_HS256_A128KW, CJOSE_HDR_ENC_A256GCM, 0);
}
END_TEST

START_TEST(test_cjose_jwe_pbes2_interop)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_PBES2_PASSWORD, strlen(JWK_PBES2_PASSWORD), &err);
    ck_assert(NULL != jwk);

    struct
    {
        const char *jwe;
        const char *alg;
    } vectors[] = {
        { JWE_PBES2_HS256_A128KW_A256GCM, CJOSE_HDR_ALG_PBES2_HS256_A128KW },
        { JWE_PBES2_HS384_A192KW_A128CBC_HS256, CJOSE_HDR_ALG_PBES2_HS384_A192KW },
        { JWE_PBES2_HS512_A256KW_A256CBC_HS512, CJOSE_HDR_ALG_PBES2_HS512_A256KW },
        { JWE_PBES2_HS256_A128KW_P2C_16384, CJOSE_HDR_ALG_PBES2_HS256_A128KW },
#ifdef CJOSE_TEST_PBES2_LOW_P2C
        { JWE_PBES2_HS256_A128KW_P2C_100, CJOSE_HDR_ALG_PBES2_HS256_A128KW },
#endif
    };
    size_t nvectors = sizeof(vectors) / sizeof(vectors[0]);
#ifdef CJOSE_TEST_PBES2_LOW_P2C
    // the last vector has 100 iterations, and OpenSSL 4.0 and newer hold
    // PKCS5_PBKDF2_HMAC to the lower bounds of a FIPS provider, which has
    // 1000 for them: it is left out with a FIPS provider alone
    if (cjose_test_fips())
    {
        nvectors--;
    }
#endif
    for (size_t i = 0; i < nvectors; i++)
    {
        cjose_jwe_t *jwe = cjose_jwe_import(vectors[i].jwe, strlen(vectors[i].jwe), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import failed (%zu): %s", i, err.message);
        ck_assert_str_eq(vectors[i].alg, cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ALG, &err));
        size_t plain_len = 0;
        uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
        ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed (%zu): %s", i, err.message);
        ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
        ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
        cjose_get_dealloc()(plain);
        cjose_jwe_release(jwe);
    }

#ifndef CJOSE_TEST_PBES2_LOW_P2C
    // the other side of the same knob: a build whose accepted floor is above
    // that vector's count refuses it instead of reading it
    _decrypt_expect(JWE_PBES2_HS256_A128KW_P2C_100, JWK_PBES2_PASSWORD, CJOSE_ERR_INVALID_ARG);
#endif

    // the JSON serialization keeps "p2s" and "p2c" in the recipient's header
    cjose_jwe_t *jwe = cjose_jwe_import_json(JWE_JSON_PBES2_HS512_A256KW, strlen(JWE_JSON_PBES2_HS512_A256KW), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
    ck_assert(NULL == cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_P2S, &err));
    size_t plain_len = 0;
    uint8_t *plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed: %s", err.message);
    ck_assert_int_eq(strlen(PLAINTEXT_RSA_OAEP_256), plain_len);
    ck_assert(0 == memcmp(PLAINTEXT_RSA_OAEP_256, plain, plain_len));
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);

    // RFC 7517 Appendix C: the plaintext is the UTF-8 of the RSA private JWK of C.1
    jwe = cjose_jwe_import(JWE_RFC7517_APPENDIX_C, strlen(JWE_RFC7517_APPENDIX_C), &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_import failed for the RFC 7517 example: %s", err.message);
    ck_assert_int_eq(4096, json_integer_value(json_object_get((json_t *)cjose_jwe_get_protected(jwe), CJOSE_HDR_P2C)));
    plain = cjose_jwe_decrypt(jwe, jwk, &plain_len, &err);
    ck_assert_msg(NULL != plain, "cjose_jwe_decrypt failed for the RFC 7517 example: %s", err.message);
    ck_assert_int_eq(1654, plain_len);
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    ck_assert(1 == EVP_Digest(plain, plain_len, digest, &digest_len, EVP_sha256(), NULL));
    char hex[2 * EVP_MAX_MD_SIZE + 1];
    for (unsigned int i = 0; i < digest_len; i++)
    {
        snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    }
    ck_assert_str_eq(RFC7517_APPENDIX_C_SHA256, hex);
    cjose_jwk_t *rsa = cjose_jwk_import((const char *)plain, plain_len, &err);
    ck_assert_msg(NULL != rsa, "the decrypted RFC 7517 example is not a JWK: %s", err.message);
    ck_assert_int_eq(CJOSE_JWK_KTY_RSA, cjose_jwk_get_kty(rsa, &err));
    ck_assert_str_eq("juliet@capulet.lit", cjose_jwk_get_kid(rsa, &err));
    cjose_jwk_release(rsa);
    cjose_get_dealloc()(plain);
    cjose_jwe_release(jwe);

    cjose_jwk_release(jwk);
}
END_TEST

static void _jwe_hdr_p2c_too_large(json_t *hdr)
{
    json_object_set_new(hdr, CJOSE_HDR_P2C, json_integer((json_int_t)CJOSE_JWE_PBES2_MAX_ITERATIONS + 1));
}
// below the count cjose will write, which is a producer policy, and below the
// count it will read, which RFC 7518 section 4.8.1.2 puts at "positive"
static void _jwe_hdr_p2c_below_produced(json_t *hdr)
{
    json_object_set_new(hdr, CJOSE_HDR_P2C, json_integer(CJOSE_JWE_PBES2_MIN_ITERATIONS - 1));
}
static void _jwe_hdr_p2c_below_accepted(json_t *hdr)
{
    json_object_set_new(hdr, CJOSE_HDR_P2C, json_integer(CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS - 1));
}
#if CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS < CJOSE_JWE_PBES2_MIN_ITERATIONS
static void _jwe_hdr_p2c_at_accepted(json_t *hdr)
{
    json_object_set_new(hdr, CJOSE_HDR_P2C, json_integer(CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS));
}
#endif
static void _jwe_hdr_p2c_string(json_t *hdr) { json_object_set_new(hdr, CJOSE_HDR_P2C, json_string("4096")); }
static void _jwe_hdr_drop_p2s(json_t *hdr) { json_object_del(hdr, CJOSE_HDR_P2S); }
// a salt input of a given size, base64url encoded: n octets take ceil(4n/3)
// characters, and a string of 'A' decodes to zeros of exactly that length
static void _jwe_hdr_p2s_of_size(json_t *hdr, size_t octets)
{
    const size_t chars = (4 * octets + 2) / 3;
    char *b64u = malloc(chars + 1);
    ck_assert(NULL != b64u);
    memset(b64u, 'A', chars);
    b64u[chars] = '\0';
    json_object_set_new(hdr, CJOSE_HDR_P2S, json_string(b64u));
    free(b64u);
}

// 5 octets, below the 8 that RFC 7518 section 4.8.1.1 requires
static void _jwe_hdr_short_p2s(json_t *hdr) { _jwe_hdr_p2s_of_size(hdr, 5); }

// a salt input that is well formed and of the size cjose itself generates
static void _jwe_hdr_good_p2s(json_t *hdr) { _jwe_hdr_p2s_of_size(hdr, CJOSE_JWE_PBES2_SALT_LEN); }

// the two sides of CJOSE_JWE_PBES2_MAX_SALT_LEN, which no producer's output
// depends on, so these follow the constant wherever it is built
static void _jwe_hdr_max_p2s(json_t *hdr) { _jwe_hdr_p2s_of_size(hdr, CJOSE_JWE_PBES2_MAX_SALT_LEN); }
static void _jwe_hdr_long_p2s(json_t *hdr) { _jwe_hdr_p2s_of_size(hdr, CJOSE_JWE_PBES2_MAX_SALT_LEN + 1); }

START_TEST(test_cjose_jwe_pbes2_bad_params)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *jwk = cjose_jwk_import(JWK_PBES2_PASSWORD, strlen(JWK_PBES2_PASSWORD), &err);
    ck_assert(NULL != jwk);
    cjose_header_t *hdr = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_PBES2_HS256_A128KW, &err));
    ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));

    // the password is an oct key
    cjose_jwk_t *ec = cjose_jwk_import(JWK_EC, strlen(JWK_EC), &err);
    ck_assert(NULL != ec);
    ck_assert(NULL == cjose_jwe_encrypt(ec, hdr, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // a caller-supplied iteration count must be within bounds, and a
    // caller-supplied salt input is refused however well formed it is
    void (*encrypt_cases[])(json_t *) = { _jwe_hdr_p2c_too_large, _jwe_hdr_p2c_below_produced, _jwe_hdr_p2c_string,
                                          _jwe_hdr_short_p2s,     _jwe_hdr_long_p2s,           _jwe_hdr_good_p2s };
    for (size_t i = 0; i < sizeof(encrypt_cases) / sizeof(encrypt_cases[0]); i++)
    {
        cjose_header_t *bad = (cjose_header_t *)json_deep_copy((json_t *)hdr);
        ck_assert(NULL != bad);
        encrypt_cases[i]((json_t *)bad);
        ck_assert_msg(NULL == cjose_jwe_encrypt(jwk, bad, plain, sizeof(plain) - 1, &err), "cjose_jwe_encrypt accepted case %zu",
                      i);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        cjose_header_release(bad);
    }

    // RFC 7518 section 4.8.1.1: a new salt input for every encryption
    // operation. Encrypting twice with the same header object, which is what a
    // caller reusing a header does, must publish two different salt inputs, and
    // must leave the caller's own header untouched.
    char salts[2][64];
    for (size_t i = 0; i < 2; i++)
    {
        cjose_jwe_t *fresh = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
        ck_assert_msg(NULL != fresh, "cjose_jwe_encrypt failed: %s", err.message);
        const char *p2s = cjose_header_get(cjose_jwe_get_protected(fresh), CJOSE_HDR_P2S, &err);
        ck_assert(NULL != p2s && strlen(p2s) < sizeof(salts[i]));
        strcpy(salts[i], p2s);
        cjose_jwe_release(fresh);
    }
    ck_assert_msg(0 != strcmp(salts[0], salts[1]), "two encryptions with one header reused the salt input");
    ck_assert(NULL == cjose_header_get(hdr, CJOSE_HDR_P2S, &err));

    // and the shape that requirement is really about: a caller that feeds the
    // header of a JWE it produced back into the next encryption is refused
    // rather than handed the salt input a second time
    cjose_jwe_t *first = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != first, "cjose_jwe_encrypt failed: %s", err.message);
    cjose_header_t *reused = (cjose_header_t *)json_deep_copy((json_t *)cjose_jwe_get_protected(first));
    ck_assert(NULL != reused);
    cjose_jwe_release(first);
    ck_assert(NULL == cjose_jwe_encrypt(jwk, reused, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(reused);

    // the salt input is refused in any of the three header locations, not only
    // in the protected one. The shared one would also be caught by the
    // disjointness rule, but only once every recipient's key derivation has
    // run; the point of refusing it here is that nothing is derived at all.
    cjose_header_t *shared = cjose_header_new(&err);
    ck_assert(NULL != shared);
    _jwe_hdr_good_p2s((json_t *)shared);
    cjose_jwe_recipient_t one[] = { { jwk, NULL } };
    ck_assert(NULL == cjose_jwe_encrypt_multi(one, 1, hdr, shared, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(shared);

    cjose_header_t *per_recipient = cjose_header_new(&err);
    ck_assert(NULL != per_recipient);
    ck_assert(cjose_header_set(per_recipient, CJOSE_HDR_ALG, CJOSE_HDR_ALG_PBES2_HS256_A128KW, &err));
    _jwe_hdr_good_p2s((json_t *)per_recipient);
    cjose_header_t *plain_recipient = cjose_header_new(&err);
    ck_assert(NULL != plain_recipient);
    ck_assert(cjose_header_set(plain_recipient, CJOSE_HDR_ALG, CJOSE_HDR_ALG_PBES2_HS256_A128KW, &err));
    cjose_header_t *enc_only = cjose_header_new(&err);
    ck_assert(NULL != enc_only);
    ck_assert(cjose_header_set(enc_only, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &err));
    cjose_jwe_recipient_t two[] = { { jwk, plain_recipient }, { jwk, per_recipient } };
    ck_assert(NULL == cjose_jwe_encrypt_multi(two, 2, enc_only, NULL, plain, sizeof(plain) - 1, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_header_release(enc_only);
    cjose_header_release(plain_recipient);
    cjose_header_release(per_recipient);

    // the same for the iteration count, where the value matters rather than the
    // constant: go-jose writes exactly 100000 by default, so a JWE with that
    // count has to keep working wherever the ceiling still admits it. Asserting
    // against the constant itself would pin nothing.
#if CJOSE_JWE_PBES2_MAX_ITERATIONS >= 100000
    cjose_header_t *at_max_p2c = (cjose_header_t *)json_deep_copy((json_t *)hdr);
    ck_assert(NULL != at_max_p2c);
    ck_assert(0 == json_object_set_new((json_t *)at_max_p2c, CJOSE_HDR_P2C, json_integer(100000)));
    cjose_jwe_t *max_p2c_jwe = cjose_jwe_encrypt(jwk, at_max_p2c, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != max_p2c_jwe, "an iteration count of 100000 was refused: %s", err.message);
    char *max_p2c_compact = cjose_jwe_export(max_p2c_jwe, &err);
    ck_assert(NULL != max_p2c_compact);
    cjose_jwe_release(max_p2c_jwe);
    _decrypt_plain_ok(max_p2c_compact, JWK_PBES2_PASSWORD, plain, sizeof(plain) - 1);
    cjose_get_dealloc()(max_p2c_compact);
    cjose_header_release(at_max_p2c);
#endif

    // a good JWE ...
    ck_assert(0 == json_object_set_new((json_t *)hdr, CJOSE_HDR_P2C, json_integer(CJOSE_JWE_PBES2_MIN_ITERATIONS)));
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt failed: %s", err.message);
    char *compact = cjose_jwe_export(jwe, &err);
    ck_assert(NULL != compact);
    cjose_jwe_release(jwe);

    // ... is refused with the wrong key type, the wrong password and an
    // out-of-bounds, missing or non-string parameter, all before the
    // key derivation runs
    _decrypt_expect(compact, JWK_EC, CJOSE_ERR_INVALID_ARG);
    _decrypt_expect(compact, JWK_OCT_32, CJOSE_ERR_CRYPTO);
    void (*decrypt_cases[])(json_t *) = { _jwe_hdr_p2c_too_large, _jwe_hdr_p2c_below_accepted, _jwe_hdr_p2c_string,
                                          _jwe_hdr_drop_p2s,      _jwe_hdr_short_p2s,          _jwe_hdr_long_p2s };
    for (size_t i = 0; i < sizeof(decrypt_cases) / sizeof(decrypt_cases[0]); i++)
    {
        char *modified = _jwe_with_modified_header(compact, decrypt_cases[i]);
        _decrypt_expect(modified, JWK_PBES2_PASSWORD, CJOSE_ERR_INVALID_ARG);
        free(modified);
    }

    // the bounds themselves: a salt input of CJOSE_JWE_PBES2_MAX_SALT_LEN and a
    // count of CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS are within the accepted
    // range, so where one step beyond either is refused as an invalid argument
    // these get as far as the cryptography and fail there
    char *at_max = _jwe_with_modified_header(compact, _jwe_hdr_max_p2s);
    _decrypt_expect(at_max, JWK_PBES2_PASSWORD, CJOSE_ERR_CRYPTO);
    free(at_max);
    // the count case needs the two to differ: where the accepted floor is the
    // count this JWE already carries, rewriting it changes nothing and there is
    // no derived key to fail on
#if CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS < CJOSE_JWE_PBES2_MIN_ITERATIONS
    char *at_min_p2c = _jwe_with_modified_header(compact, _jwe_hdr_p2c_at_accepted);
    _decrypt_expect(at_min_p2c, JWK_PBES2_PASSWORD, CJOSE_ERR_CRYPTO);
    free(at_min_p2c);
#endif

    // an encrypted key of any other length than the CEK plus 8 is refused up front
    size_t len = strlen(compact);
    char *longer = malloc(len + 9);
    ck_assert(NULL != longer);
    const char *ek_end = strchr(strchr(compact, '.') + 1, '.');
    size_t prefix = ek_end - compact;
    memcpy(longer, compact, prefix);
    memcpy(longer + prefix, "AAAAAAAA", 8);
    strcpy(longer + prefix + 8, ek_end);
    _decrypt_expect(longer, JWK_PBES2_PASSWORD, CJOSE_ERR_INVALID_ARG);
    free(longer);

    cjose_get_dealloc()(compact);
    cjose_header_release(hdr);
    cjose_jwk_release(ec);
    cjose_jwk_release(jwk);
}
END_TEST

// with several recipients each gets its own salt and iteration count in its
// own header
START_TEST(test_cjose_jwe_pbes2_multiple_recipients)
{
    cjose_err err;
    static const uint8_t plain[] = "Setec Astronomy";

    cjose_jwk_t *pw1 = cjose_jwk_import(JWK_PBES2_PASSWORD, strlen(JWK_PBES2_PASSWORD), &err);
    cjose_jwk_t *pw2 = cjose_jwk_import(JWK_OCT_32, strlen(JWK_OCT_32), &err);
    ck_assert(NULL != pw1 && NULL != pw2);
    ck_assert(cjose_jwk_set_kid(pw1, "pw1", 3, &err));
    ck_assert(cjose_jwk_set_kid(pw2, "pw2", 3, &err));

    cjose_header_t *protected_header = cjose_header_new(&err);
    ck_assert(cjose_header_set(protected_header, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128GCM, &err));
    cjose_header_t *hdr1 = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr1, CJOSE_HDR_ALG, CJOSE_HDR_ALG_PBES2_HS256_A128KW, &err));
    ck_assert(cjose_header_set(hdr1, CJOSE_HDR_KID, "pw1", &err));
    ck_assert(0 == json_object_set_new((json_t *)hdr1, CJOSE_HDR_P2C, json_integer(CJOSE_JWE_PBES2_MIN_ITERATIONS)));
    cjose_header_t *hdr2 = cjose_header_new(&err);
    ck_assert(cjose_header_set(hdr2, CJOSE_HDR_ALG, CJOSE_HDR_ALG_PBES2_HS512_A256KW, &err));
    ck_assert(cjose_header_set(hdr2, CJOSE_HDR_KID, "pw2", &err));
    ck_assert(0 == json_object_set_new((json_t *)hdr2, CJOSE_HDR_P2C, json_integer(CJOSE_JWE_PBES2_DEFAULT_ITERATIONS)));
    cjose_jwe_recipient_t recipients[] = { { pw1, hdr1 }, { pw2, hdr2 } };

    cjose_jwe_t *jwe = cjose_jwe_encrypt_multi(recipients, 2, protected_header, NULL, plain, sizeof(plain) - 1, &err);
    ck_assert_msg(NULL != jwe, "cjose_jwe_encrypt_multi failed: %s", err.message);
    ck_assert(NULL == cjose_header_get(hdr1, CJOSE_HDR_P2S, &err));
    ck_assert(NULL == cjose_header_get(protected_header, CJOSE_HDR_P2S, &err));
    char *json = cjose_jwe_export_json(jwe, &err);
    ck_assert_msg(NULL != json, "cjose_jwe_export_json failed: %s", err.message);
    cjose_jwe_release(jwe);

    json_t *form = json_loads(json, 0, NULL);
    ck_assert(NULL != form);
    json_t *recs = json_object_get(form, "recipients");
    ck_assert(json_is_array(recs) && 2 == json_array_size(recs));
    const json_int_t expected_p2c[] = { CJOSE_JWE_PBES2_MIN_ITERATIONS, CJOSE_JWE_PBES2_DEFAULT_ITERATIONS };
    const char *salts[2] = { NULL, NULL };
    for (size_t i = 0; i < 2; i++)
    {
        json_t *header = json_object_get(json_array_get(recs, i), "header");
        ck_assert(json_is_string(json_object_get(header, CJOSE_HDR_P2S)));
        salts[i] = json_string_value(json_object_get(header, CJOSE_HDR_P2S));
        ck_assert_int_eq(expected_p2c[i], json_integer_value(json_object_get(header, CJOSE_HDR_P2C)));
    }
    ck_assert_msg(0 != strcmp(salts[0], salts[1]), "the two recipients share a salt input");
    json_decref(form);

    cjose_jwe_recipient_t rec1[] = { { pw1, NULL }, { NULL, NULL } };
    cjose_jwe_recipient_t rec2[] = { { pw2, NULL }, { NULL, NULL } };
    cjose_jwe_recipient_t *locators[] = { rec1, rec2 };
    for (size_t i = 0; i < 2; i++)
    {
        jwe = cjose_jwe_import_json(json, strlen(json), &err);
        ck_assert_msg(NULL != jwe, "cjose_jwe_import_json failed: %s", err.message);
        size_t plain_len = 0;
        uint8_t *plain2 = cjose_jwe_decrypt_multi(jwe, cjose_multi_key_locator, locators[i], &plain_len, &err);
        ck_assert_msg(NULL != plain2, "cjose_jwe_decrypt_multi failed (%zu): %s", i, err.message);
        ck_assert_int_eq(sizeof(plain) - 1, plain_len);
        ck_assert(0 == memcmp(plain, plain2, plain_len));
        cjose_get_dealloc()(plain2);
        cjose_jwe_release(jwe);
    }

    cjose_get_dealloc()(json);
    cjose_header_release(hdr1);
    cjose_header_release(hdr2);
    cjose_header_release(protected_header);
    cjose_jwk_release(pw1);
    cjose_jwk_release(pw2);
}
END_TEST

Suite *cjose_jwe_suite(void)
{
    Suite *suite = suite_create("jwe");

    TCase *tc_jwe = tcase_create("core");
    tcase_set_timeout(tc_jwe, 120.0);
    tcase_add_test(tc_jwe, test_cjose_jwe_node_jose_encrypt_self_decrypt);
    tcase_add_test(tc_jwe, test_cjose_jwe_self_encrypt_self_decrypt);
    tcase_add_test(tc_jwe, test_cjose_jwe_self_encrypt_self_decrypt_iv);
    tcase_add_test(tc_jwe, test_cjose_jwe_encrypt_iv_bad_length);
    tcase_add_test(tc_jwe, test_cjose_jwe_self_encrypt_self_decrypt_short);
    tcase_add_test(tc_jwe, test_cjose_jwe_self_encrypt_self_decrypt_empty);
    tcase_add_test(tc_jwe, test_cjose_jwe_self_encrypt_self_decrypt_large);
    tcase_add_test(tc_jwe, test_cjose_jwe_self_encrypt_self_decrypt_many);
    tcase_add_test(tc_jwe, test_cjose_jwe_ecdh_es_kw_self_encrypt_self_decrypt);
    tcase_add_test(tc_jwe, test_cjose_jwe_aes_gcm_kw_self_encrypt_self_decrypt);
    tcase_add_test(tc_jwe, test_cjose_jwe_aes_gcm_kw_bad_params);
    tcase_add_test(tc_jwe, test_cjose_jwe_aes_gcm_kw_multiple_recipients);
    tcase_add_test(tc_jwe, test_cjose_jwe_crit_refused);
    tcase_add_test(tc_jwe, test_cjose_jwe_aes_gcm_kw_caller_supplied_params);
    tcase_add_test(tc_jwe, test_cjose_jwe_generated_params);
    tcase_add_test(tc_jwe, test_cjose_jwe_json_header_rules);
    tcase_add_test(tc_jwe, test_cjose_jwe_aes_gcm_kw_interop);
    tcase_add_test_no_fips(tc_jwe, test_cjose_jwe_ecdh_es_okp_self_encrypt_self_decrypt);
    tcase_add_test_no_fips(tc_jwe, test_cjose_jwe_ecdh_es_okp_interop);
    tcase_add_test_no_fips(tc_jwe, test_cjose_jwe_ecdh_es_okp_bad_params);
    tcase_add_test(tc_jwe, test_cjose_jwe_ecdh_es_private_epk);
    tcase_add_test(tc_jwe, test_cjose_jwe_aes_kw_key_size);
    tcase_add_test(tc_jwe, test_cjose_jwe_pbes2_self_encrypt_self_decrypt);
    tcase_add_test(tc_jwe, test_cjose_jwe_pbes2_interop);
    tcase_add_test(tc_jwe, test_cjose_jwe_pbes2_bad_params);
    tcase_add_test(tc_jwe, test_cjose_jwe_pbes2_multiple_recipients);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_aes);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_aes_gcm);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_aes_kw_oversized_ek);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_rsa);
    tcase_add_test(tc_jwe, test_cjose_jwe_encrypt_with_bad_header);
    tcase_add_test(tc_jwe, test_cjose_jwe_encrypt_with_bad_key);
    tcase_add_test(tc_jwe, test_cjose_jwe_encrypt_with_bad_content);
    tcase_add_test(tc_jwe, test_cjose_jwe_import_export_compare);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_after_export);
    tcase_add_test(tc_jwe, test_cjose_jwe_import_data_after_padding);
    tcase_add_test(tc_jwe, test_cjose_jwe_recipients_not_allocated);
#if OPENSSL_VERSION_NUMBER >= 0x30100000L
    tcase_add_test_no_fips(tc_jwe, test_cjose_jwe_encrypt_random_failure);
#endif
    tcase_add_test(tc_jwe, test_cjose_jwe_import_invalid_serialization);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_bad_params);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_dir_key_of_the_call);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_no_cek_after_failure);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_no_cek_after_success);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_no_cek_after_alloc_failure);
    tcase_add_test(tc_jwe, test_cjose_jwe_multiple_recipients);
    tcase_add_test(tc_jwe, test_cjose_jwe_encrypt_cbc_cek_random);
#ifndef HAVE_RSA_PKCS1_PADDING
    tcase_add_test(tc_jwe, test_cjose_jwe_rsa1_5_disabled);
#else
    // not with a FIPS provider alone: each of these encrypts with RSA1_5, and
    // a FIPS provider that was installed with -pedantic refuses to encrypt
    // with its padding. The third also needs the random number generator
    // that OpenSSL has for tests
    if (!cjose_test_fips())
    {
        tcase_add_test(tc_jwe, test_cjose_jwe_rsa1_5_encrypted_key_errors);
        tcase_add_test(tc_jwe, test_cjose_jwe_rsa1_5_encrypted_key_errors_multi);
#if OPENSSL_VERSION_NUMBER >= 0x30100000L
        tcase_add_test(tc_jwe, test_cjose_jwe_rsa1_5_random_failure);
#endif
        tcase_add_test(tc_jwe, test_cjose_jwe_rsa1_5_secret_wiped);
    }
    tcase_add_test(tc_jwe, test_cjose_jwe_rsa1_5_no_key_from_encrypted_key);
#endif
    tcase_add_test(tc_jwe, test_cjose_jwe_rsa_oaep_256);
    tcase_add_test(tc_jwe, test_cjose_jwe_decrypt_rsa_wrong_cek_length);
    tcase_add_test(tc_jwe, test_cjose_jwe_import_json_shared_unprotected);
    tcase_add_test(tc_jwe, test_cjose_jwe_import_json_ecdh_es_recipient_header);
    tcase_add_test(tc_jwe, test_cjose_jwe_ecdh_es_recipient_header_roundtrip);
    tcase_add_test(tc_jwe, test_cjose_jwe_import_json_rfc7520);
    tcase_add_test(tc_jwe, test_cjose_jwe_export_json_encrypted_key);
    tcase_add_test(tc_jwe, test_cjose_jwe_ecdh_es_null_err);
    tcase_add_test(tc_jwe, test_cjose_jwe_direct_rejects_encrypted_key);
    suite_add_tcase(suite, tc_jwe);

    return suite;
}

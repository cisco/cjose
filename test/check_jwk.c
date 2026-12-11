/*!
 *
 */

#include "check_cjose.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <jansson.h>
#include <check.h>
#include <cjose/jwk.h>
#include <cjose/base64.h>
#include <cjose/util.h>
#include "include/jwk_int.h"
#include "include/util_int.h"

/**
 * Convenience function for comparing multiple string attributes of two
 * json objects.
 *
 * \param left_json a json object to be compared.
 * \param right_json a json object to be compared.
 * \param null terminated array of attribute names.
 * \returns true if string values of all named attributes are identical in both
 *         json objects or are both missing from each, false otherwise.
 */
static bool _match_string_attrs(json_t *left_json, json_t *right_json, const char **attrs)
{
    for (int i = 0; NULL != attrs[i]; ++i)
    {
        const char *left_attr_str = NULL;
        json_t *left_attr_json = NULL;
        left_attr_json = json_object_get(left_json, attrs[i]);
        if (NULL != left_attr_json)
        {
            left_attr_str = json_string_value(left_attr_json);
        }

        const char *right_attr_str = NULL;
        json_t *right_attr_json = json_object_get(right_json, attrs[i]);
        if (NULL != right_attr_json)
        {
            right_attr_str = json_string_value(right_attr_json);
        }

        // return false if strings don't match (consider NULL==NULL a match)
        if ((left_attr_str != right_attr_str)
            && (left_attr_str == NULL || right_attr_str == NULL || strcmp(left_attr_str, right_attr_str) != 0))
        {
            return false;
        }
    }
    return true;
}

START_TEST(test_cjose_jwk_name_for_kty)
{
    cjose_err err;
    ck_assert_str_eq("RSA", cjose_jwk_name_for_kty(CJOSE_JWK_KTY_RSA, &err));
    ck_assert_str_eq("EC", cjose_jwk_name_for_kty(CJOSE_JWK_KTY_EC, &err));
    ck_assert_str_eq("oct", cjose_jwk_name_for_kty(CJOSE_JWK_KTY_OCT, &err));
    ck_assert_str_eq("OKP", cjose_jwk_name_for_kty(CJOSE_JWK_KTY_OKP, &err));
    ck_assert(NULL == cjose_jwk_name_for_kty(0, &err));
    ck_assert(NULL == cjose_jwk_name_for_kty(99, &err));
}
END_TEST

const char *RSA_e = "AQAB";
const char *RSA_n = "2Rgbvu_cGMpvVl8DE6aGGX7IE2lKn5c9ZtexriFrCLqBbKt2TBOZkoCn_AbcDjUVk23CxsIj9Z1VfsL_0UeVA_AeOLUWw0F5-"
                    "JhoK6NBeLpYZOz7HYieTOSJjSxYhoCYtVbLKI27e3NEvckxTs-90CdKl71P7YwrdSrY59hR-u2etyNCRGAPcoDH5xYJxrG2p5FH_Dh_"
                    "MQ0ugDnJY2_b_-w9NS2Y2atIkzXZDjtcSpjImKpL0eIFF69ptiF8vd4q2j-"
                    "ougipFBGP9U5bSVzeZ7FyGkJ5Qa2DYc0osYi1QFs3YZKzkKfcblx14u-yZYhUkZHlb_jbfulnUHxDdO_r8Q";
const char *RSA_d = "P9N6tNRIXXGG8lnUyb43xt8ja7GVIv6QKuBXeN6SXWqYCp8OlKdei1gQC2To5bRtt36ZuV3yvI-ZRz-"
                    "Ffr4Q7at29y0mmBl0BsaoOcwxv5Dp1CJoYfJ8uBao6jyTelfsjcQKzs18xXrKRxIT0Rv6rmwe3iXmjeycCkKiqudKkv8m9RtbvdWH8AFd2ZsCL"
                    "NblVRrOZ9ZPQQCMVJLf65pF_cBfux-Zz_CJCfq93gFcN3h1tPFLX8UPBMqvqkBZzDx8PGoYgrydz-T8tcqtkDriyEL3mGYe9b2uH_"
                    "8JnzMMNMFheVPDdNBhyQQVOmQqPj7idv7677eSle4LJZANUYZdwQ";
const char *RSA_p = "8Yhaq4UMiFptSuUMcLUqOJdZ9Jr0z2KG_ZrPaaHIX8gfbtp5DGjhXEE--SwoX9ukEzR6vCewSFcEl20wnT0uTwrVs-Bf2J1L-"
                    "5tKKeiiwLQxXtk1cG5-PI-ECkqX0AP2K2Xa0wpIjldBE5SBR0S7whANpKxhVFMtNgKog4xNvxU";
const char *RSA_q = "5hkENNaWQSJ5qWXVJYh0LAHddr1NXwkKIfKNjK8vCYfOHXDgKxW4UbAIu7wIU9iZcVjTdN2UcaJMe5fBQR9ZEP8bcuY9ZpeUCkv-"
                    "g9IGw69HUXE7ERBz1es_lZOuJzENwL85Al7jOtVJ2y26g4r30q4jqaL7CcgUZjBKAytjUG0";
const char *RSA_dp = "pAn1epQsRNcVb05Muqdv-2tfnu824TqLb-YahCVqjxK9tm4O1EzO8fcmK9i_uwrTTm_QA8X4xcjDx4xS_"
                     "he1Qd2b8kSrE9UQ69s17WygTLyU41QmJSwF9F-MT-kFXjOylxrgGYDccj_0ZLXxb1PRKSX5_iNNHxY2mH4JsP4zN1k";
const char *RSA_dq = "gTTxAL6y9vZl_PKa4w2htoiBlMiuJryLvQ5X3_ULY72nxy54Ipl6vBwue0UWJAcP-u8XJpu6XKj3a7uGoIv61ql5_2Y8elyJm9Kao-"
                     "kPNVk6oggEVAu6EBiext57v7Qy9dYrLCKeVI4qf_JIts8VZG-2xO4pK4_3rH5XQTpe9W0";
const char *RSA_qi = "xTJ_ON_6kc9g3ZbunSSt_oqJBguxH2x8HVl2KQXafW-F0_DOv09P1e0fbSdOLhR-V9lLjq8DxOcvCMxkpQr2G8lTaBRVTF_-szu9adi9bgb_-"
                     "egvc_NAvRkuGE9fUmB2_nAyU-j4VUh1MMSP5qqQhMYvFdAF5y36MpI-pV1SLFQ";
START_TEST(test_cjose_jwk_create_RSA_spec)
{
    cjose_err err;
    cjose_jwk_rsa_keyspec specPub;
    cjose_jwk_rsa_keyspec specPriv;

    memset(&specPriv, 0, sizeof(cjose_jwk_rsa_keyspec));
    cjose_base64url_decode(RSA_e, strlen(RSA_e), &specPriv.e, &specPriv.elen, &err);
    cjose_base64url_decode(RSA_n, strlen(RSA_n), &specPriv.n, &specPriv.nlen, &err);
    cjose_base64url_decode(RSA_d, strlen(RSA_d), &specPriv.d, &specPriv.dlen, &err);
    cjose_base64url_decode(RSA_p, strlen(RSA_p), &specPriv.p, &specPriv.plen, &err);
    cjose_base64url_decode(RSA_q, strlen(RSA_q), &specPriv.q, &specPriv.qlen, &err);
    cjose_base64url_decode(RSA_dp, strlen(RSA_dp), &specPriv.dp, &specPriv.dplen, &err);
    cjose_base64url_decode(RSA_dq, strlen(RSA_dq), &specPriv.dq, &specPriv.dqlen, &err);
    cjose_base64url_decode(RSA_qi, strlen(RSA_qi), &specPriv.qi, &specPriv.qilen, &err);

    // everything
    cjose_jwk_t *jwk = NULL;
    jwk = cjose_jwk_create_RSA_spec(&specPriv, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_RSA == jwk->kty);
    ck_assert(2048 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    cjose_jwk_release(jwk);

    // CRT parameters without the factors are accepted and preserved.
    cjose_get_dealloc()(specPriv.p);
    specPriv.p = NULL;
    cjose_get_dealloc()(specPriv.q);
    specPriv.q = NULL;
    jwk = cjose_jwk_create_RSA_spec(&specPriv, &err);
    ck_assert(NULL != jwk);
    char *json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert(NULL != strstr(json, RSA_dp));
    ck_assert(NULL != strstr(json, RSA_dq));
    ck_assert(NULL != strstr(json, RSA_qi));
    cjose_get_dealloc()(json);
    cjose_jwk_release(jwk);

    // RSA private keys still require the public n and e components.

    // minimal private
    cjose_get_dealloc()(specPriv.dp);
    specPriv.dp = NULL;
    cjose_get_dealloc()(specPriv.dq);
    specPriv.dq = NULL;
    cjose_get_dealloc()(specPriv.qi);
    specPriv.qi = NULL;
    jwk = cjose_jwk_create_RSA_spec(&specPriv, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_RSA == jwk->kty);
    ck_assert(2048 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    cjose_jwk_release(jwk);

    cjose_get_dealloc()(specPriv.n);
    specPriv.n = NULL;
    cjose_get_dealloc()(specPriv.d);
    specPriv.d = NULL;
    cjose_get_dealloc()(specPriv.e);
    specPriv.e = NULL;

    // public only
    memset(&specPub, 0, sizeof(cjose_jwk_rsa_keyspec));
    cjose_base64url_decode(RSA_e, strlen(RSA_e), &specPub.e, &specPub.elen, &err);
    cjose_base64url_decode(RSA_n, strlen(RSA_n), &specPub.n, &specPub.nlen, &err);

    jwk = cjose_jwk_create_RSA_spec(&specPub, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_RSA == jwk->kty);
    ck_assert(2048 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    cjose_jwk_release(jwk);

    cjose_get_dealloc()(specPub.n);
    specPub.n = NULL;
    cjose_get_dealloc()(specPub.e);
    specPub.e = NULL;
}
END_TEST

START_TEST(test_cjose_jwk_create_RSA_spec_byte_rounded_keysize)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    uint8_t n[257] = { 0 };
    uint8_t e[] = { 0x01, 0x00, 0x01 };
    cjose_jwk_rsa_keyspec spec = { 0 };

    // A 2049-bit modulus occupies 257 bytes. Preserve RSA_size() * 8
    // semantics, which report the byte-rounded size rather than BN_num_bits().
    n[0] = 0x01;
    n[sizeof(n) - 1] = 0x01;
    spec.n = n;
    spec.nlen = sizeof(n);
    spec.e = e;
    spec.elen = sizeof(e);

    jwk = cjose_jwk_create_RSA_spec(&spec, &err);
    ck_assert_msg(NULL != jwk, "failed to create 2049-bit RSA JWK: %s", err.message);
    ck_assert(2056 == cjose_jwk_get_keysize(jwk, &err));

    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_create_RSA_random)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    static const uint8_t e[] = "\x01\x00\x01";
    size_t elen = sizeof(e) - 1;

    jwk = cjose_jwk_create_RSA_random(2048, e, elen, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_RSA == jwk->kty);
    ck_assert(2048 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));

    cjose_jwk_release(jwk);

    jwk = cjose_jwk_create_RSA_random(2048, NULL, 0, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_RSA == jwk->kty);
    ck_assert(2048 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));

    cjose_jwk_release(jwk);
}
END_TEST

const char *EC_P256_d = "RSSjcBQW_EBxm1gzYhejCdWtj3Id_GuwldwEgSuKCEM";
const char *EC_P256_x = "ii8jCnvs4FLc0rteSWxanup22pNDhzizmlGN-bfTcFk";
const char *EC_P256_y = "KbkZ7r_DQ-t67pnxPnFDHObTLBqn44BSjcqn0STUkaM";
START_TEST(test_cjose_jwk_create_EC_P256_spec)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_ec_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_ec_keyspec));
    spec.crv = CJOSE_JWK_EC_P_256;
    cjose_base64url_decode(EC_P256_d, strlen(EC_P256_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(EC_P256_x, strlen(EC_P256_x), &spec.x, &spec.xlen, &err);
    cjose_base64url_decode(EC_P256_y, strlen(EC_P256_y), &spec.y, &spec.ylen, &err);

    jwk = cjose_jwk_create_EC_spec(&spec, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(256 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_P_256 == cjose_jwk_EC_get_curve(jwk, &err));
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.x);
    cjose_get_dealloc()(spec.y);

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_create_EC_rejects_out_of_range_private)
{
    // The P-256 group order plus one. Multiplication wraps this scalar to the
    // generator, but the private scalar itself is invalid and must be rejected.
    uint8_t invalid_d[] = { 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                            0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x52 };
    cjose_jwk_ec_keyspec spec = { 0 };
    spec.crv = CJOSE_JWK_EC_P_256;
    spec.d = invalid_d;
    spec.dlen = sizeof(invalid_d);

    cjose_err err;
    ck_assert(NULL == cjose_jwk_create_EC_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
}
END_TEST

START_TEST(test_cjose_jwk_create_EC_P256_random)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;

    jwk = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_256, &err);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(256 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_P_256 == cjose_jwk_EC_get_curve(jwk, &err));

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST

const char *EC_SECP_256K1_d = "rhYFsBPF9q3-uZThy7B3c4LDF_8wnozFUAEm5LLC4Zw";
const char *EC_SECP_256K1_x = "dWCvM4fTdeM0KmloF57zxtBPXTOythHPMm1HCLrdd3A";
const char *EC_SECP_256K1_y = "36uMVGM7hnw-N6GnjFcihWE3SkrhMLzzLCdPMXPEXlA";
START_TEST(test_cjose_jwk_create_EC_secp256k1_spec)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_ec_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_ec_keyspec));
    spec.crv = CJOSE_JWK_EC_SECP_256K1;
    cjose_base64url_decode(EC_SECP_256K1_d, strlen(EC_SECP_256K1_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(EC_SECP_256K1_x, strlen(EC_SECP_256K1_x), &spec.x, &spec.xlen, &err);
    cjose_base64url_decode(EC_SECP_256K1_y, strlen(EC_SECP_256K1_y), &spec.y, &spec.ylen, &err);

    jwk = cjose_jwk_create_EC_spec(&spec, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(256 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_SECP_256K1 == cjose_jwk_EC_get_curve(jwk, &err));

    char *json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert(NULL != strstr(json, "\"crv\":\"secp256k1\""));

    cjose_get_dealloc()(json);
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.x);
    cjose_get_dealloc()(spec.y);
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_create_EC_secp256k1_random)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_create_EC_random(CJOSE_JWK_EC_SECP_256K1, &err);

    ck_assert(NULL != jwk);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(256 == cjose_jwk_get_keysize(jwk, &err));
    ck_assert(CJOSE_JWK_EC_SECP_256K1 == cjose_jwk_EC_get_curve(jwk, &err));

    char *json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert(NULL != strstr(json, "\"crv\":\"secp256k1\""));

    cjose_get_dealloc()(json);
    cjose_jwk_release(jwk);
}
END_TEST

const char *EC_384_d = "vpwFfxYfV7Ftm3fuidQsK-l_tGxqqnUUG6R5QZStJAeZy7qQiHAo7rZumFslws38";
const char *EC_384_x = "ulIwcMpG6gbi9Bo_CeVFDIu7RT-AFxu5NRiH9Wm39lYQOAcZTlHJM8Tz4Fwbtu-0";
const char *EC_384_y = "WOZtl6a6x_ukWquJbd_sF18zivwVq26HhJbnmwEKuab7zvZ3sGzOX7LJCHl4zmXa";
START_TEST(test_cjose_jwk_create_EC_P384_spec)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_ec_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_ec_keyspec));
    spec.crv = CJOSE_JWK_EC_P_384;
    cjose_base64url_decode(EC_384_d, strlen(EC_384_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(EC_384_x, strlen(EC_384_x), &spec.x, &spec.xlen, &err);
    cjose_base64url_decode(EC_384_y, strlen(EC_384_y), &spec.y, &spec.ylen, &err);

    jwk = cjose_jwk_create_EC_spec(&spec, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(384 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_P_384 == cjose_jwk_EC_get_curve(jwk, &err));
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.x);
    cjose_get_dealloc()(spec.y);

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST
START_TEST(test_cjose_jwk_create_EC_P384_random)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;

    jwk = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_384, &err);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(384 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_P_384 == cjose_jwk_EC_get_curve(jwk, &err));

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST

const char *EC_521_d = "E-0dXEk-bh2Fb08ge8_kNCiSSLiWu7zAR-4SVxH_SfqX2vPimGlF8cU-RFxb64zjW599vsULwvE62MzFWtK63Y4";
const char *EC_521_x = "C3LEPuVWTeIQ7KGNibjAdUyHYyapCE6GAQ_oEs7P49yA8AWyJhxIVGWuc1punIsi5WjzHRoNhj0TqEBN4LsW0-g";
const char *EC_521_y = "AeMjLFBhdk-lBiaFc8QKYZYziRIS_8q-3ziwXm5zfREdzVv9GUm-l-APSv4gIq-0-G0oSyFf6j6oh7KTf4aYGTV6";
START_TEST(test_cjose_jwk_create_EC_P521_spec)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_ec_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_ec_keyspec));
    spec.crv = CJOSE_JWK_EC_P_521;
    cjose_base64url_decode(EC_521_d, strlen(EC_521_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(EC_521_x, strlen(EC_521_x), &spec.x, &spec.xlen, &err);
    cjose_base64url_decode(EC_521_y, strlen(EC_521_y), &spec.y, &spec.ylen, &err);

    jwk = cjose_jwk_create_EC_spec(&spec, &err);
    ck_assert(NULL != jwk);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(521 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_P_521 == cjose_jwk_EC_get_curve(jwk, &err));
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.x);
    cjose_get_dealloc()(spec.y);

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST
START_TEST(test_cjose_jwk_create_EC_P521_random)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;

    jwk = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_521, &err);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_EC == jwk->kty);
    ck_assert(521 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(CJOSE_JWK_EC_P_521 == cjose_jwk_EC_get_curve(jwk, &err));

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST

const char *OCT_KEY = "pKE-eSbyFqPdtA5WzazKFg";
START_TEST(test_cjose_jwk_create_oct_spec)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    uint8_t *k = NULL;
    size_t klen = 0;

    cjose_base64url_decode(OCT_KEY, strlen(OCT_KEY), &k, &klen, &err);

    jwk = cjose_jwk_create_oct_spec(k, klen, &err);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_OCT == jwk->kty);
    ck_assert(klen * 8 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    const uint8_t *keydata = cjose_jwk_get_keydata(jwk, &err);
    ck_assert(NULL != keydata);
    ck_assert_bin_eq(k, keydata, klen);
    cjose_get_dealloc()(k);

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST
START_TEST(test_cjose_jwk_create_oct_random)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;

    jwk = cjose_jwk_create_oct_random(128, &err);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_OCT == jwk->kty);
    ck_assert(128 == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));

    // cleanup
    cjose_jwk_release(jwk);
}
END_TEST
START_TEST(test_cjose_jwk_create_oct_random_inval)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;

    jwk = cjose_jwk_create_oct_random(0, &err);
    ck_assert(NULL == jwk);
    ck_assert(CJOSE_ERR_INVALID_ARG == err.code);

    // an octet sequence has a whole number of octets. A size that is not one
    // gave a key of the octets below it that reported the size it was asked
    // for, and below 8 bits a key of no octets at all
    static const size_t sizes[] = { 1, 7, 9, 127, 130, 255, 257 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
    {
        memset(&err, 0, sizeof(err));
        jwk = cjose_jwk_create_oct_random(sizes[i], &err);
        ck_assert_msg(NULL == jwk, "a key of %zu bits", sizes[i]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    }

    // the ones that are whole are as they were, the smallest included
    static const size_t whole[] = { 8, 136, 256 };
    for (size_t i = 0; i < sizeof(whole) / sizeof(whole[0]); i++)
    {
        jwk = cjose_jwk_create_oct_random(whole[i], &err);
        ck_assert_msg(NULL != jwk, "no key of %zu bits: %s", whole[i], err.message);
        ck_assert_uint_eq(whole[i], cjose_jwk_get_keysize(jwk, &err));
        char *json = cjose_jwk_to_json(jwk, true, &err);
        ck_assert(NULL != json);
        cjose_jwk_t *copy = cjose_jwk_import(json, strlen(json), &err);
        ck_assert_msg(NULL != copy, "cjose_jwk_import failed (%zu bits): %s", whole[i], err.message);
        ck_assert_uint_eq(whole[i], cjose_jwk_get_keysize(copy, &err));
        cjose_jwk_release(copy);
        _cjose_cleanse_dealloc(json, strlen(json));
        cjose_jwk_release(jwk);
    }
}
END_TEST

static void _test_cjose_jwk_create_OKP_spec(cjose_jwk_okp_curve crv, size_t keysize, const char *d, const char *x)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_okp_keyspec spec;
    uint8_t *d_raw = NULL, *x_raw = NULL;
    size_t d_len = 0, x_len = 0;
    char *json = NULL;

    ck_assert(cjose_base64url_decode(d, strlen(d), &d_raw, &d_len, &err));
    ck_assert(cjose_base64url_decode(x, strlen(x), &x_raw, &x_len, &err));

    // private and public key
    memset(&spec, 0, sizeof(cjose_jwk_okp_keyspec));
    spec.crv = crv;
    spec.d = d_raw;
    spec.dlen = d_len;
    spec.x = x_raw;
    spec.xlen = x_len;
    jwk = cjose_jwk_create_OKP_spec(&spec, &err);
    ck_assert_msg(NULL != jwk,
                  "cjose_jwk_create_OKP_spec failed: "
                  "%s, file: %s, function: %s, line: %ld",
                  err.message, err.file, err.function, err.line);
    ck_assert(1 == jwk->retained);
    ck_assert(CJOSE_JWK_KTY_OKP == jwk->kty);
    ck_assert(keysize == jwk->keysize);
    ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
    ck_assert(NULL != jwk->keydata);
    ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
    ck_assert(crv == cjose_jwk_OKP_get_curve(jwk, &err));
    // an OKP key is not an EC key
    ck_assert(CJOSE_JWK_EC_INVALID == cjose_jwk_EC_get_curve(jwk, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert(NULL != strstr(json, x));
    ck_assert(NULL != strstr(json, d));
    cjose_get_dealloc()(json);
    cjose_jwk_release(jwk);

    // private key only: the public key is derived from it
    spec.x = NULL;
    spec.xlen = 0;
    jwk = cjose_jwk_create_OKP_spec(&spec, &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_create_OKP_spec (private key only) failed: %s", err.message);
    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert(NULL != strstr(json, x));
    ck_assert(NULL != strstr(json, d));
    cjose_get_dealloc()(json);
    cjose_jwk_release(jwk);

    // public key only: there is no private key to export
    spec.d = NULL;
    spec.dlen = 0;
    spec.x = x_raw;
    spec.xlen = x_len;
    jwk = cjose_jwk_create_OKP_spec(&spec, &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_create_OKP_spec (public key only) failed: %s", err.message);
    ck_assert(keysize == cjose_jwk_get_keysize(jwk, &err));
    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert(NULL != strstr(json, x));
    ck_assert(NULL == strstr(json, "\"d\""));
    cjose_get_dealloc()(json);
    cjose_jwk_release(jwk);

    // a public key that does not belong to the private key is rejected
    spec.d = d_raw;
    spec.dlen = d_len;
    x_raw[0] ^= 0x01;
    ck_assert(NULL == cjose_jwk_create_OKP_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    x_raw[0] ^= 0x01;

    // the raw keys must have the fixed size of the curve
    spec.xlen = x_len - 1;
    ck_assert(NULL == cjose_jwk_create_OKP_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    spec.xlen = x_len;
    spec.dlen = d_len + 1;
    ck_assert(NULL == cjose_jwk_create_OKP_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    cjose_get_dealloc()(d_raw);
    cjose_get_dealloc()(x_raw);
}

// RFC 8037 appendix A.1
const char *OKP_ED25519_d = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const char *OKP_ED25519_x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
START_TEST(test_cjose_jwk_create_OKP_Ed25519_spec)
{
    _test_cjose_jwk_create_OKP_spec(CJOSE_JWK_OKP_ED25519, 256, OKP_ED25519_d, OKP_ED25519_x);
}
END_TEST

// 57 octets each
const char *OKP_ED448_d = "TN58WZuh-iWvRvIW-O6sXHjLBTL78bG030WeJZ2I2-ArR8exchehxoA5TXr-3Skuw1qagrV6mjdm";
const char *OKP_ED448_x = "EwEiD2H04mq1APe4WwLHGWFqURrhfJsXvHQdYAyuOUJQ0wV2DTzOswRxeZbpt-JDdZuTS-7XTaUA";
START_TEST(test_cjose_jwk_create_OKP_Ed448_spec)
{
    _test_cjose_jwk_create_OKP_spec(CJOSE_JWK_OKP_ED448, 456, OKP_ED448_d, OKP_ED448_x);
}
END_TEST

// RFC 7748 section 6.1, Alice's key pair
const char *OKP_X25519_d = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
const char *OKP_X25519_x = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";
START_TEST(test_cjose_jwk_create_OKP_X25519_spec)
{
    _test_cjose_jwk_create_OKP_spec(CJOSE_JWK_OKP_X25519, 256, OKP_X25519_d, OKP_X25519_x);
}
END_TEST

// 56 octets each
const char *OKP_X448_d = "NGzQX14aLsf-miiSLTWW4WmsrbmOY-HKsOeEqjz2vv8kXtVDfbhFP8EYQiNRMuOA8rS1POt5Zok";
const char *OKP_X448_x = "IMAYVtBqDw96wW7CvvFmpjixDv5MNiHmLSmjjcyf50sLZLuyWZ4OkJRqwqPL_7e06Ny-z7Gsr20";
START_TEST(test_cjose_jwk_create_OKP_X448_spec)
{
    _test_cjose_jwk_create_OKP_spec(CJOSE_JWK_OKP_X448, 448, OKP_X448_d, OKP_X448_x);
}
END_TEST

START_TEST(test_cjose_jwk_create_OKP_spec_invalid)
{
    cjose_err err;
    cjose_jwk_okp_keyspec spec;
    uint8_t *x_raw = NULL;
    size_t x_len = 0;

    ck_assert(NULL == cjose_jwk_create_OKP_spec(NULL, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // neither a private nor a public key
    memset(&spec, 0, sizeof(cjose_jwk_okp_keyspec));
    spec.crv = CJOSE_JWK_OKP_ED25519;
    ck_assert(NULL == cjose_jwk_create_OKP_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // an invalid curve
    ck_assert(cjose_base64url_decode(OKP_ED25519_x, strlen(OKP_ED25519_x), &x_raw, &x_len, &err));
    spec.crv = CJOSE_JWK_OKP_INVALID;
    spec.x = x_raw;
    spec.xlen = x_len;
    ck_assert(NULL == cjose_jwk_create_OKP_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_get_dealloc()(x_raw);
}
END_TEST

START_TEST(test_cjose_jwk_create_OKP_random)
{
    cjose_err err;
    static const struct
    {
        cjose_jwk_okp_curve crv;
        size_t keysize;
        const char *crv_json;
    } curves[] = { { CJOSE_JWK_OKP_ED25519, 256, "\"crv\":\"Ed25519\"" },
                   { CJOSE_JWK_OKP_ED448, 456, "\"crv\":\"Ed448\"" },
                   { CJOSE_JWK_OKP_X25519, 256, "\"crv\":\"X25519\"" },
                   { CJOSE_JWK_OKP_X448, 448, "\"crv\":\"X448\"" } };

    for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); i++)
    {
        cjose_jwk_t *jwk = cjose_jwk_create_OKP_random(curves[i].crv, &err);
        ck_assert_msg(NULL != jwk, "cjose_jwk_create_OKP_random failed: %s", err.message);
        ck_assert(1 == jwk->retained);
        ck_assert(CJOSE_JWK_KTY_OKP == jwk->kty);
        ck_assert(curves[i].keysize == jwk->keysize);
        ck_assert(cjose_jwk_get_keysize(jwk, &err) == jwk->keysize);
        ck_assert(NULL != jwk->keydata);
        ck_assert(NULL != cjose_jwk_get_keydata(jwk, &err));
        ck_assert(curves[i].crv == cjose_jwk_OKP_get_curve(jwk, &err));

        char *json = cjose_jwk_to_json(jwk, true, &err);
        ck_assert(NULL != json);
        ck_assert(NULL != strstr(json, "\"kty\":\"OKP\""));
        ck_assert(NULL != strstr(json, curves[i].crv_json));
        ck_assert(NULL != strstr(json, "\"x\":"));
        ck_assert(NULL != strstr(json, "\"d\":"));
        cjose_get_dealloc()(json);

        cjose_jwk_release(jwk);
    }

    // an invalid curve is rejected
    ck_assert(NULL == cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_INVALID, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
}
END_TEST

START_TEST(test_cjose_jwk_OKP_get_curve_invalid)
{
    cjose_err err;

    ck_assert(CJOSE_JWK_OKP_INVALID == cjose_jwk_OKP_get_curve(NULL, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // not an OKP key
    cjose_jwk_t *jwk = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_256, &err);
    ck_assert(NULL != jwk);
    ck_assert(CJOSE_JWK_OKP_INVALID == cjose_jwk_OKP_get_curve(jwk, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_retain_release)
{
    cjose_err err;
    // create some type of key
    cjose_jwk_t *jwk = cjose_jwk_create_oct_random(128, &err);
    ck_assert(1 == jwk->retained);

    cjose_jwk_t *retained = NULL;
    retained = cjose_jwk_retain(jwk, &err);
    ck_assert(jwk == retained);
    ck_assert(2 == jwk->retained);

    bool result = false;
    result = cjose_jwk_release(jwk);
    ck_assert(result);
    ck_assert(1 == jwk->retained);

    retained = cjose_jwk_retain(jwk, &err);
    ck_assert(jwk == retained);
    ck_assert(2 == jwk->retained);

    result = cjose_jwk_release(jwk);
    ck_assert(result);
    ck_assert(1 == jwk->retained);

    result = cjose_jwk_release(jwk);
    ck_assert(!result);

    result = cjose_jwk_release(NULL);
    ck_assert(!result);

    retained = cjose_jwk_retain(NULL, &err);
    ck_assert(retained == NULL);
}
END_TEST

START_TEST(test_cjose_jwk_get_kty)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    jwk = cjose_jwk_create_oct_random(128, &err);
    ck_assert(CJOSE_JWK_KTY_OCT == cjose_jwk_get_kty(jwk, &err));
    cjose_jwk_release(jwk);

    jwk = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_256, &err);
    ck_assert(CJOSE_JWK_KTY_EC == cjose_jwk_get_kty(jwk, &err));
    cjose_jwk_release(jwk);

    jwk = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_ED25519, &err);
    ck_assert(CJOSE_JWK_KTY_OKP == cjose_jwk_get_kty(jwk, &err));
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_to_json_oct)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    uint8_t *k = NULL;
    size_t klen = 0;

    cjose_base64url_decode(OCT_KEY, strlen(OCT_KEY), &k, &klen, &err);
    jwk = cjose_jwk_create_oct_spec(k, klen, &err);
    cjose_get_dealloc()(k);

    char *json;
    json = cjose_jwk_to_json(jwk, false, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"oct\"}", json);
    cjose_get_dealloc()(json);

    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"oct\",\"k\":\"pKE-eSbyFqPdtA5WzazKFg\"}", json);
    cjose_get_dealloc()(json);

    cjose_jwk_release(jwk);
}
END_TEST
START_TEST(test_cjose_jwk_to_json_ec)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_ec_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_ec_keyspec));
    spec.crv = CJOSE_JWK_EC_P_256;
    cjose_base64url_decode(EC_P256_d, strlen(EC_P256_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(EC_P256_x, strlen(EC_P256_x), &spec.x, &spec.xlen, &err);
    cjose_base64url_decode(EC_P256_y, strlen(EC_P256_y), &spec.y, &spec.ylen, &err);

    jwk = cjose_jwk_create_EC_spec(&spec, &err);
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.x);
    cjose_get_dealloc()(spec.y);

    char *json;
    json = cjose_jwk_to_json(jwk, false, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"EC\",\"crv\":\"P-256\""
                     ",\"x\":\"ii8jCnvs4FLc0rteSWxanup22pNDhzizmlGN-bfTcFk\""
                     ",\"y\":\"KbkZ7r_DQ-t67pnxPnFDHObTLBqn44BSjcqn0STUkaM\"}",
                     json);
    cjose_get_dealloc()(json);

    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"EC\",\"crv\":\"P-256\""
                     ",\"x\":\"ii8jCnvs4FLc0rteSWxanup22pNDhzizmlGN-bfTcFk\""
                     ",\"y\":\"KbkZ7r_DQ-t67pnxPnFDHObTLBqn44BSjcqn0STUkaM\""
                     ",\"d\":\"RSSjcBQW_EBxm1gzYhejCdWtj3Id_GuwldwEgSuKCEM\"}",
                     json);
    cjose_get_dealloc()(json);

    cjose_jwk_release(jwk);
}
END_TEST

const char *RSA_PUBLIC_JSON = "{\"kty\":\"RSA\","
                              "\"e\":\"AQAB\""
                              ",\"n\":\"2Rgbvu_cGMpvVl8DE6aGGX7IE2lKn5c9ZtexriFrCLqBbKt2TBOZkoCn_AbcDjUVk23CxsIj9Z1VfsL_0UeVA_"
                              "AeOLUWw0F5-JhoK6NBeLpYZOz7HYieTOSJjSxYhoCYtVbLKI27e3NEvckxTs-90CdKl71P7YwrdSrY59hR-"
                              "u2etyNCRGAPcoDH5xYJxrG2p5FH_Dh_MQ0ugDnJY2_b_-w9NS2Y2atIkzXZDjtcSpjImKpL0eIFF69ptiF8vd4q2j-"
                              "ougipFBGP9U5bSVzeZ7FyGkJ5Qa2DYc0osYi1QFs3YZKzkKfcblx14u-yZYhUkZHlb_jbfulnUHxDdO_r8Q\""
                              "}";
START_TEST(test_cjose_jwk_to_json_rsa)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_rsa_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_rsa_keyspec));
    cjose_base64url_decode(RSA_e, strlen(RSA_e), &spec.e, &spec.elen, &err);
    cjose_base64url_decode(RSA_n, strlen(RSA_n), &spec.n, &spec.nlen, &err);
    cjose_base64url_decode(RSA_d, strlen(RSA_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(RSA_p, strlen(RSA_p), &spec.p, &spec.plen, &err);
    cjose_base64url_decode(RSA_q, strlen(RSA_q), &spec.q, &spec.qlen, &err);
    cjose_base64url_decode(RSA_dp, strlen(RSA_dp), &spec.dp, &spec.dplen, &err);
    cjose_base64url_decode(RSA_dq, strlen(RSA_dq), &spec.dq, &spec.dqlen, &err);
    cjose_base64url_decode(RSA_qi, strlen(RSA_qi), &spec.qi, &spec.qilen, &err);

    jwk = cjose_jwk_create_RSA_spec(&spec, &err);
    cjose_get_dealloc()(spec.e);
    cjose_get_dealloc()(spec.n);
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.p);
    cjose_get_dealloc()(spec.q);
    cjose_get_dealloc()(spec.dp);
    cjose_get_dealloc()(spec.dq);
    cjose_get_dealloc()(spec.qi);

    char *json;
    json = cjose_jwk_to_json(jwk, false, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq(RSA_PUBLIC_JSON, json);
    cjose_get_dealloc()(json);

    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"RSA\",\"e\":\"AQAB\""
                     ",\"n\":\"2Rgbvu_cGMpvVl8DE6aGGX7IE2lKn5c9ZtexriFrCLqBbKt2TBOZkoCn_AbcDjUVk23CxsIj9Z1VfsL_0UeVA_AeOLUWw0F5-"
                     "JhoK6NBeLpYZOz7HYieTOSJjSxYhoCYtVbLKI27e3NEvckxTs-90CdKl71P7YwrdSrY59hR-u2etyNCRGAPcoDH5xYJxrG2p5FH_Dh_"
                     "MQ0ugDnJY2_b_-w9NS2Y2atIkzXZDjtcSpjImKpL0eIFF69ptiF8vd4q2j-"
                     "ougipFBGP9U5bSVzeZ7FyGkJ5Qa2DYc0osYi1QFs3YZKzkKfcblx14u-yZYhUkZHlb_jbfulnUHxDdO_r8Q\""
                     ",\"d\":\"P9N6tNRIXXGG8lnUyb43xt8ja7GVIv6QKuBXeN6SXWqYCp8OlKdei1gQC2To5bRtt36ZuV3yvI-ZRz-"
                     "Ffr4Q7at29y0mmBl0BsaoOcwxv5Dp1CJoYfJ8uBao6jyTelfsjcQKzs18xXrKRxIT0Rv6rmwe3iXmjeycCkKiqudKkv8m9RtbvdWH8AFd2ZsC"
                     "LNblVRrOZ9ZPQQCMVJLf65pF_cBfux-Zz_CJCfq93gFcN3h1tPFLX8UPBMqvqkBZzDx8PGoYgrydz-T8tcqtkDriyEL3mGYe9b2uH_"
                     "8JnzMMNMFheVPDdNBhyQQVOmQqPj7idv7677eSle4LJZANUYZdwQ\""
                     ",\"p\":\"8Yhaq4UMiFptSuUMcLUqOJdZ9Jr0z2KG_ZrPaaHIX8gfbtp5DGjhXEE--SwoX9ukEzR6vCewSFcEl20wnT0uTwrVs-Bf2J1L-"
                     "5tKKeiiwLQxXtk1cG5-PI-ECkqX0AP2K2Xa0wpIjldBE5SBR0S7whANpKxhVFMtNgKog4xNvxU\""
                     ",\"q\":\"5hkENNaWQSJ5qWXVJYh0LAHddr1NXwkKIfKNjK8vCYfOHXDgKxW4UbAIu7wIU9iZcVjTdN2UcaJMe5fBQR9ZEP8bcuY9ZpeUCkv-"
                     "g9IGw69HUXE7ERBz1es_lZOuJzENwL85Al7jOtVJ2y26g4r30q4jqaL7CcgUZjBKAytjUG0\""
                     ",\"dp\":\"pAn1epQsRNcVb05Muqdv-2tfnu824TqLb-YahCVqjxK9tm4O1EzO8fcmK9i_uwrTTm_QA8X4xcjDx4xS_"
                     "he1Qd2b8kSrE9UQ69s17WygTLyU41QmJSwF9F-MT-kFXjOylxrgGYDccj_0ZLXxb1PRKSX5_iNNHxY2mH4JsP4zN1k\""
                     ",\"dq\":\"gTTxAL6y9vZl_PKa4w2htoiBlMiuJryLvQ5X3_ULY72nxy54Ipl6vBwue0UWJAcP-u8XJpu6XKj3a7uGoIv61ql5_"
                     "2Y8elyJm9Kao-kPNVk6oggEVAu6EBiext57v7Qy9dYrLCKeVI4qf_JIts8VZG-2xO4pK4_3rH5XQTpe9W0\""
                     ",\"qi\":\"xTJ_ON_6kc9g3ZbunSSt_oqJBguxH2x8HVl2KQXafW-F0_DOv09P1e0fbSdOLhR-V9lLjq8DxOcvCMxkpQr2G8lTaBRVTF_-"
                     "szu9adi9bgb_-egvc_NAvRkuGE9fUmB2_nAyU-j4VUh1MMSP5qqQhMYvFdAF5y36MpI-pV1SLFQ\""
                     "}",
                     json);
    cjose_get_dealloc()(json);

    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_to_json_okp)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    cjose_jwk_okp_keyspec spec;

    memset(&spec, 0, sizeof(cjose_jwk_okp_keyspec));
    spec.crv = CJOSE_JWK_OKP_ED25519;
    cjose_base64url_decode(OKP_ED25519_d, strlen(OKP_ED25519_d), &spec.d, &spec.dlen, &err);
    cjose_base64url_decode(OKP_ED25519_x, strlen(OKP_ED25519_x), &spec.x, &spec.xlen, &err);

    jwk = cjose_jwk_create_OKP_spec(&spec, &err);
    cjose_get_dealloc()(spec.d);
    cjose_get_dealloc()(spec.x);
    ck_assert(NULL != jwk);

    char *json;
    json = cjose_jwk_to_json(jwk, false, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"OKP\",\"crv\":\"Ed25519\""
                     ",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}",
                     json);
    cjose_get_dealloc()(json);

    json = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != json);
    ck_assert_str_eq("{\"kty\":\"OKP\",\"crv\":\"Ed25519\""
                     ",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\""
                     ",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}",
                     json);
    cjose_get_dealloc()(json);

    cjose_jwk_release(jwk);
}
END_TEST

// Makes a private X25519 or X448 key that no provider holds: a legacy key,
// which is what OpenSSL makes of these key types when an ENGINE implements
// them. An engine takes the deprecated API, which the tests are built
// without. OpenSSL also makes a legacy key when it decodes a PKCS #8 private
// key in a library context that has no provider to decode it with, and that
// is what this does. RFC 8410 section 7 has the layout: the raw key is an
// OCTET STRING inside the privateKey OCTET STRING.
static EVP_PKEY *_okp_legacy_key(OSSL_LIB_CTX *libctx, int id, uint8_t oid, const uint8_t *d, size_t dlen)
{
    // SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.<oid> }, OCTET STRING { OCTET STRING { d } } }
    uint8_t der[16 + 56] = { 0x30, 0x00, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x00, 0x04, 0x00, 0x04, 0x00 };
    const unsigned char *in = der;
    EVP_PKEY *key = NULL;

    ck_assert(dlen <= sizeof(der) - 16);
    der[1] = (uint8_t)(14 + dlen);
    der[11] = oid;
    der[13] = (uint8_t)(2 + dlen);
    der[15] = (uint8_t)dlen;
    memcpy(der + 16, d, dlen);

    // the provider that was not there leaves an error behind, which is not
    // one of the test that follows
    ERR_set_mark();
    key = d2i_PrivateKey_ex(id, NULL, &in, (long)(16 + dlen), libctx, NULL);
    ERR_pop_to_mark();

    return key;
}

// An OKP key that no provider holds is exported like one that a provider
// holds. It has no parameters to read the raw key from, which is how the key
// of a provider is read.
START_TEST(test_cjose_jwk_to_json_okp_legacy_key)
{
    // the key pairs of the tests of cjose_jwk_create_OKP_spec above
    const struct
    {
        cjose_jwk_okp_curve crv;
        const char *name;
        int id;
        uint8_t oid;
        const char *d;
        const char *x;
    } keys[] = {
        { CJOSE_JWK_OKP_X25519, "X25519", EVP_PKEY_X25519, 0x6e, OKP_X25519_d, OKP_X25519_x },
        { CJOSE_JWK_OKP_X448, "X448", EVP_PKEY_X448, 0x6f, OKP_X448_d, OKP_X448_x },
    };
    cjose_err err;

    // a library context whose one provider has no keys and no decoders
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    ck_assert(NULL != libctx);
    OSSL_PROVIDER *none = OSSL_PROVIDER_load(libctx, "null");
    ck_assert(NULL != none);

    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
    {
        cjose_jwk_okp_keyspec spec;
        char expected[256];

        memset(&spec, 0, sizeof(cjose_jwk_okp_keyspec));
        spec.crv = keys[i].crv;
        ck_assert(cjose_base64url_decode(keys[i].d, strlen(keys[i].d), &spec.d, &spec.dlen, &err));

        // the JWK, and the same key again as one that no provider holds
        cjose_jwk_t *jwk = cjose_jwk_create_OKP_spec(&spec, &err);
        ck_assert_msg(NULL != jwk, "%s: cjose_jwk_create_OKP_spec failed: %s", keys[i].name, err.message);
        EVP_PKEY *legacy = _okp_legacy_key(libctx, keys[i].id, keys[i].oid, spec.d, spec.dlen);
        cjose_get_dealloc()(spec.d);
        ck_assert_msg(NULL != legacy, "%s: OpenSSL made no key in a library context without key providers", keys[i].name);
        ck_assert_msg(NULL == EVP_PKEY_get0_provider(legacy), "%s: a provider holds the key, so this would not test a legacy key",
                      keys[i].name);

        // which takes the place of the key in the JWK
        okp_keydata *keydata = (okp_keydata *)jwk->keydata;
        EVP_PKEY_free(keydata->key);
        keydata->key = legacy;

        // the public key is read from it
        snprintf(expected, sizeof(expected), "{\"kty\":\"OKP\",\"crv\":\"%s\",\"x\":\"%s\"}", keys[i].name, keys[i].x);
        char *json = cjose_jwk_to_json(jwk, false, &err);
        ck_assert_msg(NULL != json, "%s: the public key of a key that no provider holds was not exported: %s", keys[i].name,
                      err.message);
        ck_assert_str_eq(expected, json);
        cjose_get_dealloc()(json);

        // and so is the private key
        snprintf(expected, sizeof(expected), "{\"kty\":\"OKP\",\"crv\":\"%s\",\"x\":\"%s\",\"d\":\"%s\"}", keys[i].name, keys[i].x,
                 keys[i].d);
        json = cjose_jwk_to_json(jwk, true, &err);
        ck_assert_msg(NULL != json, "%s: a private key that no provider holds was not exported: %s", keys[i].name, err.message);
        ck_assert_str_eq(expected, json);
        cjose_get_dealloc()(json);

        cjose_jwk_release(jwk);
    }

    OSSL_PROVIDER_unload(none);
    OSSL_LIB_CTX_free(libctx);
}
END_TEST

START_TEST(test_cjose_jwk_OKP_import_export)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    char *jwk_str = NULL;
    json_t *left_json = NULL, *right_json = NULL;
    const char *attrs[] = { "kty", "crv", "x", "d", "kid", NULL };

    // RFC 8037 appendix A.1 (private key), with a kid
    static const char *JWK_PRIV = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"ed25519-1\","
                                  "\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\","
                                  "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";
    jwk = cjose_jwk_import(JWK_PRIV, strlen(JWK_PRIV), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    ck_assert(CJOSE_JWK_KTY_OKP == cjose_jwk_get_kty(jwk, &err));
    ck_assert(CJOSE_JWK_OKP_ED25519 == cjose_jwk_OKP_get_curve(jwk, &err));
    ck_assert(256 == cjose_jwk_get_keysize(jwk, &err));
    ck_assert_str_eq("ed25519-1", cjose_jwk_get_kid(jwk, &err));

    // the private export carries all attributes
    left_json = json_loads(JWK_PRIV, 0, NULL);
    ck_assert(NULL != left_json);
    jwk_str = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != jwk_str);
    right_json = json_loads(jwk_str, 0, NULL);
    ck_assert(NULL != right_json);
    ck_assert_msg(_match_string_attrs(left_json, right_json, attrs), "private export does not match: %s", jwk_str);
    json_decref(right_json);
    cjose_get_dealloc()(jwk_str);

    // the public export leaves out d
    jwk_str = cjose_jwk_to_json(jwk, false, &err);
    ck_assert(NULL != jwk_str);
    ck_assert(NULL == strstr(jwk_str, "\"d\""));
    right_json = json_loads(jwk_str, 0, NULL);
    ck_assert(NULL != right_json);
    json_object_del(left_json, "d");
    ck_assert_msg(_match_string_attrs(left_json, right_json, attrs), "public export does not match: %s", jwk_str);
    json_decref(right_json);
    json_decref(left_json);
    cjose_get_dealloc()(jwk_str);
    cjose_jwk_release(jwk);

    // RFC 8037 appendix A.2 (public key): the private export has no d either
    static const char *JWK_PUB = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";
    jwk = cjose_jwk_import(JWK_PUB, strlen(JWK_PUB), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    jwk_str = cjose_jwk_to_json(jwk, true, &err);
    ck_assert(NULL != jwk_str);
    ck_assert_str_eq(JWK_PUB, jwk_str);
    cjose_get_dealloc()(jwk_str);
    cjose_jwk_release(jwk);

    // RFC 8037 appendix A.6: an X25519 public key
    static const char *JWK_X25519 = "{\"kty\":\"OKP\",\"crv\":\"X25519\",\"kid\":\"Bob\","
                                    "\"x\":\"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08\"}";
    jwk = cjose_jwk_import(JWK_X25519, strlen(JWK_X25519), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    ck_assert(CJOSE_JWK_OKP_X25519 == cjose_jwk_OKP_get_curve(jwk, &err));
    ck_assert(256 == cjose_jwk_get_keysize(jwk, &err));
    ck_assert_str_eq("Bob", cjose_jwk_get_kid(jwk, &err));
    cjose_jwk_release(jwk);

    // the Ed448 and X448 curves
    static const char *JWK_ED448 = "{\"kty\":\"OKP\",\"crv\":\"Ed448\","
                                   "\"d\":\"TN58WZuh-iWvRvIW-O6sXHjLBTL78bG030WeJZ2I2-ArR8exchehxoA5TXr-3Skuw1qagrV6mjdm\","
                                   "\"x\":\"EwEiD2H04mq1APe4WwLHGWFqURrhfJsXvHQdYAyuOUJQ0wV2DTzOswRxeZbpt-JDdZuTS-7XTaUA\"}";
    jwk = cjose_jwk_import(JWK_ED448, strlen(JWK_ED448), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    ck_assert(CJOSE_JWK_OKP_ED448 == cjose_jwk_OKP_get_curve(jwk, &err));
    ck_assert(456 == cjose_jwk_get_keysize(jwk, &err));
    cjose_jwk_release(jwk);

    static const char *JWK_X448 = "{\"kty\":\"OKP\",\"crv\":\"X448\","
                                  "\"d\":\"NGzQX14aLsf-miiSLTWW4WmsrbmOY-HKsOeEqjz2vv8kXtVDfbhFP8EYQiNRMuOA8rS1POt5Zok\","
                                  "\"x\":\"IMAYVtBqDw96wW7CvvFmpjixDv5MNiHmLSmjjcyf50sLZLuyWZ4OkJRqwqPL_7e06Ny-z7Gsr20\"}";
    jwk = cjose_jwk_import(JWK_X448, strlen(JWK_X448), &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_import failed: %s", err.message);
    ck_assert(CJOSE_JWK_OKP_X448 == cjose_jwk_OKP_get_curve(jwk, &err));
    ck_assert(448 == cjose_jwk_get_keysize(jwk, &err));
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_OKP_import_invalid)
{
    cjose_err err;

    static const char *JWK_BAD[]
        = { // missing crv
            "{\"kty\":\"OKP\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}",
            // an EC curve is not an OKP curve
            "{\"kty\":\"OKP\",\"crv\":\"P-256\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}",
            // neither x nor d
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\"}",
            // x one octet short
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHUR\"}",
            // x of the Ed448 size for an Ed25519 key
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":"
            "\"EwEiD2H04mq1APe4WwLHGWFqURrhfJsXvHQdYAyuOUJQ0wV2DTzOswRxeZbpt-JDdZuTS-7XTaUA\"}",
            // d one octet long
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2AA\"}",
            // x is not base64url
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"!!!!\"}",
            // x is REQUIRED (RFC 8037 section 2): d alone, even though the public key could be derived from it
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}",
            // ... and an empty x is not a public key either
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}",
            // an empty d is not a private key: d MUST NOT be present for a public key (RFC 8037 section 2)
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"d\":\"\"}",
            // ... nor is a d that is not a string
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"d\":null}",
            // x does not belong to d (it is the public key of another key pair)
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\","
            "\"x\":\"I6xXpbmh5iLUVx0wy2XvVKVRQYLnx72lPpnEAdwT82I\"}",
            NULL
          };

    for (int i = 0; NULL != JWK_BAD[i]; ++i)
    {
        cjose_jwk_t *jwk = cjose_jwk_import(JWK_BAD[i], strlen(JWK_BAD[i]), &err);
        ck_assert_msg(NULL == jwk, "cjose_jwk_import accepted invalid OKP JWK %d: %s", i, JWK_BAD[i]);
        ck_assert_msg(err.code == CJOSE_ERR_INVALID_ARG, "cjose_jwk_import returned wrong err.code for JWK %d (%u:%s)", i, err.code,
                      err.message);
    }
}
END_TEST

START_TEST(test_cjose_jwk_import_json_valid)
{
    cjose_err err;
    static const char *JWK[] = {
        // EC P-256
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"4E34BAFD-E5D9-479C-964D-009C419C38DB\" }",

        // EC P-256, attributes rearranged
        "{ \"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"05A9BE36-CBBD-43F4-ACC2-8C7823B2DE23\", "
        "\"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\"}",

        // EC P-256, no 'kid'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\"}",

        // EC P-256, empty 'kid'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"\" }",

        // EC P-256, empty 'kid'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": null }",

        // EC P-256 with private key 'd'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"ccXrxIe0aS32y9kBkZFfAh6f7UvdcowtGH5uxCIo7eY\", "
        "\"y\": \"GGQACnDgoiQvdQTsv1KxNUzOjZgnNoO4wQe_F75-bb0\", "
        "\"kid\": \"F2BF329A-151B-4066-AB92-1CCA0C0F9DB5\", "
        "\"d\": \"hWdoUQvCWta1UQhC0nkTG0fHLFjWpDLv5wucVyq4-HY\" }",

        // EC P-384
        "{ \"kty\": \"EC\", \"crv\": \"P-384\", "
        "\"x\": \"pO1SWmH7uOJfrtU1ibqVVK7VHffbpZtGfPYMPP_5KLQO9Dtsy41UEkMlL3BWHJDH\", "
        "\"y\": \"RdBNoaV42bRE55V8PJR3Toeo8omQAIHPboOa7LlbQSGPYp6H6zW0tKroPquJYr3w\", "
        "\"kid\": \"55680752-989A-4C5C-BC6E-48602489865C\" }",

        // EC P-521
        "{ \"kty\": \"EC\", \"crv\": \"P-521\", "
        "\"x\": \"AC8xogZa6uKAPU8086yAlG_inL3BaRyTB0pQUIJMENsPV_4S32DxIEEellMzQ_ts1Egp6OyS3ewjCUKHv5CTF7IV\", "
        "\"y\": \"AIR1I2rUew5WyetOHYC-arEDDk2R30Yto6TTot92l4aY0DL8pSYxPVwv9beFUJEl95o_1Vv5y1453nFZW1Ca0uUj\", "
        "\"kid\": \"A3EAB438-EBF8-4FEC-B605-A67C3A0D2313\" }",

        // RSA 2048 public params only
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Imt4EkILfPfZPeUYV6lElCjoY_4GBtQOy_"
        "e4RvDSMC0pqt5X4e6mjQvLsaAClkBmhhCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_"
        "ekEBUsm0Xq4p6N5DjC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8VFR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0Xv"
        "WEMXj_zk0YnVTGAGdZeDPwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\", "
        "\"kid\": \"05F24DC3-59F4-4AC5-9849-F2F5EA8A6F3E\" }",

        // RSA 2048 public and private params with CRT params
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Imt4EkILfPfZPeUYV6lElCjoY_4GBtQOy_"
        "e4RvDSMC0pqt5X4e6mjQvLsaAClkBmhhCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_"
        "ekEBUsm0Xq4p6N5DjC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8VFR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0Xv"
        "WEMXj_zk0YnVTGAGdZeDPwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\", "
        "\"kid\": \"F7D90C71-6671-4064-A0AA-379AD1862D19\", "
        "\"d\": "
        "\"bixuZapp0PYFXp98gXWTT1CQlycR61lvmFf0RFyWYo9n8H7gE7KcG7AmIHVY3UVDT7jgikMIqQOCPn1SI7BXsNIPBBujEGnfHDywHSyKfdNVG-"
        "wkTGptP9OTo3kvpP5uSCwY6btBU-1JLyWggJC_RgmaKNNYIyUlny0Q-gOx0x0I-6ipWyLQVdKZBkw6erSODM244sPU9qEmyzVW7Nbmo5PKC1U4w-"
        "Dt4nBe19TIUHG-ggN_UDRauljbegIIcnEWWeXdJZDdPUHgmIRa2ODN0mfSKl1CB4LJ2eyKlmddGLFiHys44OVwA8LVzrodUixIQP6wQ02AUwlaYU_"
        "BWLEVoQ\", "
        "\"p\": "
        "\"9GRrzfmxrL_WgSKXexO6uc2hWh-lV9bPfBU735uHUFBS2_OOUjtQSYSqm-HK2ND1EIlPZBEEu9ccdshaEVYx79eP5fRnpF8EKEo1W-eeinmn7pQsfR-"
        "6kFzkKmdBVhUyfpZvWtNuIwNZLu-HEvF2eIVVauQtJCPnjeYFbDyveqk\", "
        "\"q\": "
        "\"1uGXUwk052ayLvpYx3-L272X5srOyme3PCS2W1AZBXnXK06jqFp_KqUDpPnL3MNYZlfoYW5HIQBNpGCcZaTwfdLnSZroSbkQk-"
        "9w3zfsOiJplDbZb77mG6xbw7m7AqcNQA6szoGlCrxluE74apKg4dUOg5rEx8-LOeK90rz-So8\", "
        "\"dp\": "
        "\"D36KYy2weQ5UkC1cQz5V-U-zKh6VggMpdml2OVAH_SyKhE1luYrvJSoXEvj2vlZJIzpBYUu-7BXQRSugoja_xb_57I9ZPs-"
        "TWOaTiXce0xKxdevJAknPrzVkddfECawgXmw1NSHweqHMtrAS9T1_0FZLuxIqVn88P__UWi9ixLk\", "
        "\"dq\": "
        "\"J733d-MXBslGoUuqCdO8MTsCkivmTScbi6Mamw7YYdvkAN19hVCffmqgnu2YV89FVUBi-UolG6Rrt8AqjN4RoKPWJRXiamgw-"
        "btqO86jASmGL2RpmLJM6sdY_X0nalktKTDNoy_1L2QiyBDK_yL5YGtAUPTZ-j6XeHBIPWa4_V8\", "
        "\"qi\": "
        "\"DJcZFEvdjynkwHEOrTSXLezReXT8bj73eo7Yoadtbln27nD_8q5yAobHVOO9ZzrwSoDCeepW_fVotgMuqxdGIBXZB_"
        "DboRvjWW0QuBZ7Lg2SwwQqi9Ve8w31Z36gvOr1fR-Bd12B5STepC4SYBn1u5uMG5AIgfgzoa-FXEEBgB8\" }",

        // RSA 4096 public and private params, without CRT params
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"vlbWUA9HUDHB5MDotmXObtE_Y4zKtGNtmPHUy_xkp_fSr0BxNdSOUzvzoAhK3sxTqpzVujKC245RHJ84Hhbl-KDj-"
        "n7Ee8EV3nKpnsqiBgHyc3rBpxpIi0J8kYmpiPGXu7k4xnCWCeiu_gfFGzvPdLHzlV7WOfYIHvymtbS7WOyTQLBgDjUKfHdJzH75vogy35h_mEcS-pde-"
        "EIi7u4OqD3bNW7iLbf2JVLtSNUYNCMMu23GsOEcBAsdf4QMq5gU-AEFK4Aib8mSPi_tXoohembr-"
        "JkzByRAkHbdzoGXssj0EHESt4reDfY8enVo5ACKmzbqlIJ1jmPVV6EKPBPzcQiN9dUA43xei2gmRAswdUKnexVPAPFPfKMpLqr24h1e7jHFBQL23-QqZX-"
        "gASbEDiYa9GusSY4kRn80hZRqCq4sgIRVEiu3ofjVdo4YzzESAkmfgFayUThhakqP82_wr9_Uc2vw3ZtlaTC_"
        "0LY70ne9yTy3SD3yEOa649nOTBfSh156YGtxvaHHidFojVHpPHBmjGAlak--mONHXHn00l_CVivUcuBqIGcZXRfiO6YwVDH_4ZTVzAkDov1C-"
        "4SNJK0XKeIwvGSspaSQrTmH_pT66L7tIhdZLTMVMh2ahnInVZP2G_-motugLq-x962JLQuLLeuh_r_Rk4VHZYhOgoc\", "
        "\"kid\": \"2940921e-3646-451c-8510-971552754e74\", "
        "\"d\": "
        "\"oMyvxXcC4icHDQBEGUOswEYabTmWTgrpnho_kg0p5BUjclbYzYdCreKqEPqwdcTcsfhJP0JI9r8mmy2PtSvXINKbhxXtXDdlCEaKMdIySyz97L06OLelrbB_"
        "mFxaU4z2iOsToeGff8OJgqaByF4hBw8HH5u9E75cYgFDvaJv29IRHMdkftwkfb4xJIfo6SQbBnbI5Ja22-"
        "lhnA4TgRKwY0XOmTeR8NnHIwUJ3UvZZMJvkTBOeUPT7T6OrxmZsqWKoXILMhLQBOyfldXbjNDZM5UbqSuTxmbD_"
        "MfO3xTwWWQXfIRqMZEpw1XRBguGj4g9kJ82Ujxcn-yLYbp08QhR0ijBY13HzFVMZ2jxqckrvp3uYgfJjcCN9QXZ6qlv40s_"
        "vJRRgv4wxdDc035eoymqGQby0UnDTmhijRV_-eAJQvdl3bv-R5dH9IzhxoJA8xAqZfVtlehPuGaXDAsa4pIWSg9hZkMdDEjW15g3zTQi3ba8_"
        "MfmnKuDe4GXYBjrH69z7epxbhnTmKQ-fZIxboA9sYuJHj6pEGT8D485QmrnmLjvqmQUzcxnpU6E3awksTp_"
        "HeBYLLbmrv4DPGNyVri2yPPTTRrNBtbWkuvEGVnMhvL2ed9uqLSnH8zOfgWqstqjxadxKADidYEZzmiYfEjYTDZGd9VDIUdKNGHWGFRB7UE\", "
        "\"p\": "
        "\"6VtjaNMD_VKTbs7sUQk-qjPTn6mCI8_3loqrOOy32b1G0HfIzCijuV-"
        "L7g7RxmMszEEfEILxRpJnOZRehN8etsIEuCdhU6VAdhBsBH5hIA9ZtX8GIs0sPrhc4kzPiwJ6JcLytUc6HCTICf2FIU7SI8I17-"
        "p53d35VItYiC1sGLZ2yN61VoKYNTncUSwboP2zXmGv4FPB5wQogryA_bEn-"
        "1U12FFSRd75Ku9GAEVxbTk3OaQqYgqfo9LnAWvunTDu31D4uyC6rze77NCo8UguqCpFjvF0ihOryQI6C3d0e8kxcM1vJbMvZNfrDN65btzqWi4m-"
        "CnqGYkl6BXQtS5UVw\", "
        "\"q\": "
        "\"0M7h_gtxoVoNPLRjYA5zBUD8qmyWiAzjloFOrDRLJwiD4OPHgImUx2WPTiSCjouvGqwfJh1jEEryJV_d0e4iVGyKYbFeXfzadwYXXR2jK4QwO1V_"
        "JDHI7HUYwNl6qzZqATi2zNKunPgIwY55gWBKjP2aUvPUBAcTeCsUPvrN_SajPVfc2wSlA2TvEnjmweNvgSTNqtBlMpmpwvEb9WXfv4pl3BfRvoTk3VR4icyvl-"
        "PLFedp2y0Fs0aQ4LRQ2ZMKWyGQEam_uAoa1tXrRJ_yQRvtWm1K8GpRZGKwN3TvtAg649PxQ7tJ8cvh3BwQROJyQBZDrlR04wqvDK4SNezlUQ\" }",

        // oct 256
        "{ \"kty\": \"oct\", "
        "\"kid\": \"b779034d-2e9b-44a8-8334-55d6b7a0ef59\", "
        "\"k\": \"wsL6R8uXG4RnsckLggj9Lg-kE5MMSJ8luzIBA8j7WXE\" }",

        // oct 512
        "{ \"kty\": \"oct\", "
        "\"kid\": \"0c17c6d8-307d-4e4a-a860-a14788ee1110\", "
        "\"k\": \"qKcFDl6VSS7CgMpdF9we9JFEenMQniO-8lQ0DvFI1jzfTb93H2Gc0YzO4iNEZ7VPN6p0l-PyA4vlOrn0hPS5qA\" }",

        // oct 1024
        "{ \"kty\": \"oct\", "
        "\"kid\": \"3dfc3c58-74fd-4b8a-88d6-5321b30b554c\", "
        "\"k\": "
        "\"dCDW6NH5DkKtH6dTsRm_yJchQtrVxD_ZjDob3UquMBoAwdtVIjKvMztbP4XQE7Gf_QjzEa58_UrI80QzBxG_UpFxzpjTOBfWz8Do1BHZak_"
        "W1KBWDyfnEqc8RtxZmc4yE1dko5B8GUyfplMrEFa2tO899hnGe7pqRVdiwFF5QkY\" }",

        NULL,
    };

    cjose_jwk_t *jwk = NULL;
    for (int i = 0; JWK[i] != NULL; ++i)
    {
        // get json representation of "before"
        json_t *left_json = json_loads(JWK[i], 0, NULL);
        ck_assert(NULL != left_json);

        // do import
        jwk = cjose_jwk_import_json((cjose_header_t *)left_json, &err);
        ck_assert_msg(NULL != jwk,
                      "expected a cjose_jwk_t, but got NULL (%s) : "
                      "%s, file: %s, function: %s, line: %ld",
                      JWK[i], err.message, err.file, err.function, err.line);

        // get json representation of "after"
        char *jwk_str = cjose_jwk_to_json(jwk, true, &err);
        json_t *right_json = json_loads(jwk_str, 0, NULL);
        ck_assert(NULL != right_json);

        // check that cooresponding attributes match up
        const char *attrs[] = { "kty", "crv", "x", "y", "d", "kid", "e", "n", "p", "q", "dp", "dq", "qi", NULL };
        if (!_match_string_attrs(left_json, right_json, attrs))
        {
            ck_assert_str_eq(JWK[i], jwk_str);
        }

        cjose_get_dealloc()(jwk_str);
        json_decref(left_json);
        json_decref(right_json);
        cjose_jwk_release(jwk);
    }
}
END_TEST

START_TEST(test_cjose_jwk_import_json_invalid)
{
    cjose_err err;
    static const char *JWK[] = {
        // EC P-256 invalid 'kty'
        "{ \"kty\": \"EMC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"0406E98B-CE84-4C78-965A-84C53BA73A1E\" }",

        // EC P-256 missing 'kty'
        "{ \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"EE05B07C-22ED-4059-A50B-4AD0A48E28D4\" }",

        // EC P-256 invalid 'crv'
        "{ \"kty\": \"EC\", \"crv\": \"P-257\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"BB70E4BD-9547-4566-9195-1C45777D368B\" }",

        // EC P-256 missing 'crv'
        "{ \"kty\": \"EC\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"928D103F-8DF2-41D5-A42B-7A72508FC70E\" }",

        // EC P-256 invalid 'x' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"685A7314-EBE1-4E1A-A81D-8AB4A1B56452\" }",

        // EC P-256 invalid 'x' (a number)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": 42, "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"5B3F3AB3-E716-4D85-8E4A-4BAC0D7D64E8\" }",

        // EC P-256 missing 'x'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"9354D170-5FA4-46B5-901D-38098716E28A\" }",

        // EC P-256 invalid 'y' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRg\", "
        "\"kid\": \"262DDF7E-1AB5-43D1-91EA-13B99779DF16\" }",

        // EC P-256 invalid 'y' (an object)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": {}, "
        "\"kid\": \"1BEFD34C-A86E-4512-B206-7A2B94D82D27\" }",

        // EC P-256 missing 'y'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"kid\": \"CBA61EED-3C61-45B3-9A35-9DE03F247720\" }",

        // EC P-384 invalid 'x' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-384\", "
        "\"x\": \"pO1SWmH7uOJfrtU1ibqVVK7VHffbpZtGfPYMPP_5KLQO9Dtsy41UEkMlL3BWHJD\", "
        "\"y\": \"RdBNoaV42bRE55V8PJR3Toeo8omQAIHPboOa7LlbQSGPYp6H6zW0tKroPquJYr3w\", "
        "\"kid\": \"FFC23684-88C8-4783-BBA3-ABF29971943B\" }",

        // EC P-521 invalid 'x' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-521\", "
        "\"x\": \"AVq9Y0jEvSINQJzcExSIUWYjo73cJcVTz_QHXCU7p9rbmC8chFdACiGLKDKlzdgW6lhZzA5qnp8mkpS2qJO_EVxU\", "
        "\"y\": \"AQHcQF8s_dhS_84CKLll0vkr0xCqWLp5XXdb79coYWI7Ev9SwZ4UZZVPxgu7ZGyp_2WdtaWw68uYeUVU4WiyKfP\", "
        "\"kid\": \"3930AC1C-C02F-46DA-9730-87785F405FE8\" }",

        // RSA 2048 missing 'n' (needed for both public and private)
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"kid\": \"05F24DC3-59F4-4AC5-9849-F2F5EA8A6F3E\" }",

        // empty object
        "{}",

        // empty string
        "\"\"",

        // a number
        "5",

        // null JWK
        "null",

        NULL,
    };

    cjose_jwk_t *jwk = NULL;
    for (int i = 0; JWK[i] != NULL; ++i)
    {
        json_t *left_json = json_loads(JWK[i], 0, NULL);
        jwk = cjose_jwk_import_json((cjose_header_t *)left_json, &err);
        ck_assert_msg(NULL == jwk, "expected NULL, received a cjose_jwk_t");
        ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);
        cjose_jwk_release(jwk);
        json_decref(left_json);
    }
}
END_TEST

START_TEST(test_cjose_jwk_import_valid)
{
    cjose_err err;
    static const char *JWK[] = {
        // EC P-256
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"4E34BAFD-E5D9-479C-964D-009C419C38DB\" }",

        // EC P-256, attributes rearranged
        "{ \"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"05A9BE36-CBBD-43F4-ACC2-8C7823B2DE23\", "
        "\"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\"}",

        // EC P-256, no 'kid'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\"}",

        // EC P-256, empty 'kid'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"\" }",

        // EC P-256, empty 'kid'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": null }",

        // EC P-256 with private key 'd'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"ccXrxIe0aS32y9kBkZFfAh6f7UvdcowtGH5uxCIo7eY\", "
        "\"y\": \"GGQACnDgoiQvdQTsv1KxNUzOjZgnNoO4wQe_F75-bb0\", "
        "\"kid\": \"F2BF329A-151B-4066-AB92-1CCA0C0F9DB5\", "
        "\"d\": \"hWdoUQvCWta1UQhC0nkTG0fHLFjWpDLv5wucVyq4-HY\" }",

        // EC P-384
        "{ \"kty\": \"EC\", \"crv\": \"P-384\", "
        "\"x\": \"pO1SWmH7uOJfrtU1ibqVVK7VHffbpZtGfPYMPP_5KLQO9Dtsy41UEkMlL3BWHJDH\", "
        "\"y\": \"RdBNoaV42bRE55V8PJR3Toeo8omQAIHPboOa7LlbQSGPYp6H6zW0tKroPquJYr3w\", "
        "\"kid\": \"55680752-989A-4C5C-BC6E-48602489865C\" }",

        // EC P-521
        "{ \"kty\": \"EC\", \"crv\": \"P-521\", "
        "\"x\": \"AC8xogZa6uKAPU8086yAlG_inL3BaRyTB0pQUIJMENsPV_4S32DxIEEellMzQ_ts1Egp6OyS3ewjCUKHv5CTF7IV\", "
        "\"y\": \"AIR1I2rUew5WyetOHYC-arEDDk2R30Yto6TTot92l4aY0DL8pSYxPVwv9beFUJEl95o_1Vv5y1453nFZW1Ca0uUj\", "
        "\"kid\": \"A3EAB438-EBF8-4FEC-B605-A67C3A0D2313\" }",

        // RSA 2048 public params only
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Imt4EkILfPfZPeUYV6lElCjoY_4GBtQOy_"
        "e4RvDSMC0pqt5X4e6mjQvLsaAClkBmhhCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_"
        "ekEBUsm0Xq4p6N5DjC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8VFR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0Xv"
        "WEMXj_zk0YnVTGAGdZeDPwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\", "
        "\"kid\": \"05F24DC3-59F4-4AC5-9849-F2F5EA8A6F3E\" }",

        // RSA 2048 public and private params with CRT params
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Imt4EkILfPfZPeUYV6lElCjoY_4GBtQOy_"
        "e4RvDSMC0pqt5X4e6mjQvLsaAClkBmhhCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_"
        "ekEBUsm0Xq4p6N5DjC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8VFR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0Xv"
        "WEMXj_zk0YnVTGAGdZeDPwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\", "
        "\"kid\": \"F7D90C71-6671-4064-A0AA-379AD1862D19\", "
        "\"d\": "
        "\"bixuZapp0PYFXp98gXWTT1CQlycR61lvmFf0RFyWYo9n8H7gE7KcG7AmIHVY3UVDT7jgikMIqQOCPn1SI7BXsNIPBBujEGnfHDywHSyKfdNVG-"
        "wkTGptP9OTo3kvpP5uSCwY6btBU-1JLyWggJC_RgmaKNNYIyUlny0Q-gOx0x0I-6ipWyLQVdKZBkw6erSODM244sPU9qEmyzVW7Nbmo5PKC1U4w-"
        "Dt4nBe19TIUHG-ggN_UDRauljbegIIcnEWWeXdJZDdPUHgmIRa2ODN0mfSKl1CB4LJ2eyKlmddGLFiHys44OVwA8LVzrodUixIQP6wQ02AUwlaYU_"
        "BWLEVoQ\", "
        "\"p\": "
        "\"9GRrzfmxrL_WgSKXexO6uc2hWh-lV9bPfBU735uHUFBS2_OOUjtQSYSqm-HK2ND1EIlPZBEEu9ccdshaEVYx79eP5fRnpF8EKEo1W-eeinmn7pQsfR-"
        "6kFzkKmdBVhUyfpZvWtNuIwNZLu-HEvF2eIVVauQtJCPnjeYFbDyveqk\", "
        "\"q\": "
        "\"1uGXUwk052ayLvpYx3-L272X5srOyme3PCS2W1AZBXnXK06jqFp_KqUDpPnL3MNYZlfoYW5HIQBNpGCcZaTwfdLnSZroSbkQk-"
        "9w3zfsOiJplDbZb77mG6xbw7m7AqcNQA6szoGlCrxluE74apKg4dUOg5rEx8-LOeK90rz-So8\", "
        "\"dp\": "
        "\"D36KYy2weQ5UkC1cQz5V-U-zKh6VggMpdml2OVAH_SyKhE1luYrvJSoXEvj2vlZJIzpBYUu-7BXQRSugoja_xb_57I9ZPs-"
        "TWOaTiXce0xKxdevJAknPrzVkddfECawgXmw1NSHweqHMtrAS9T1_0FZLuxIqVn88P__UWi9ixLk\", "
        "\"dq\": "
        "\"J733d-MXBslGoUuqCdO8MTsCkivmTScbi6Mamw7YYdvkAN19hVCffmqgnu2YV89FVUBi-UolG6Rrt8AqjN4RoKPWJRXiamgw-"
        "btqO86jASmGL2RpmLJM6sdY_X0nalktKTDNoy_1L2QiyBDK_yL5YGtAUPTZ-j6XeHBIPWa4_V8\", "
        "\"qi\": "
        "\"DJcZFEvdjynkwHEOrTSXLezReXT8bj73eo7Yoadtbln27nD_8q5yAobHVOO9ZzrwSoDCeepW_fVotgMuqxdGIBXZB_"
        "DboRvjWW0QuBZ7Lg2SwwQqi9Ve8w31Z36gvOr1fR-Bd12B5STepC4SYBn1u5uMG5AIgfgzoa-FXEEBgB8\" }",

        // RSA 4096 public and private params, without CRT params
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"vlbWUA9HUDHB5MDotmXObtE_Y4zKtGNtmPHUy_xkp_fSr0BxNdSOUzvzoAhK3sxTqpzVujKC245RHJ84Hhbl-KDj-"
        "n7Ee8EV3nKpnsqiBgHyc3rBpxpIi0J8kYmpiPGXu7k4xnCWCeiu_gfFGzvPdLHzlV7WOfYIHvymtbS7WOyTQLBgDjUKfHdJzH75vogy35h_mEcS-pde-"
        "EIi7u4OqD3bNW7iLbf2JVLtSNUYNCMMu23GsOEcBAsdf4QMq5gU-AEFK4Aib8mSPi_tXoohembr-"
        "JkzByRAkHbdzoGXssj0EHESt4reDfY8enVo5ACKmzbqlIJ1jmPVV6EKPBPzcQiN9dUA43xei2gmRAswdUKnexVPAPFPfKMpLqr24h1e7jHFBQL23-QqZX-"
        "gASbEDiYa9GusSY4kRn80hZRqCq4sgIRVEiu3ofjVdo4YzzESAkmfgFayUThhakqP82_wr9_Uc2vw3ZtlaTC_"
        "0LY70ne9yTy3SD3yEOa649nOTBfSh156YGtxvaHHidFojVHpPHBmjGAlak--mONHXHn00l_CVivUcuBqIGcZXRfiO6YwVDH_4ZTVzAkDov1C-"
        "4SNJK0XKeIwvGSspaSQrTmH_pT66L7tIhdZLTMVMh2ahnInVZP2G_-motugLq-x962JLQuLLeuh_r_Rk4VHZYhOgoc\", "
        "\"kid\": \"2940921e-3646-451c-8510-971552754e74\", "
        "\"d\": "
        "\"oMyvxXcC4icHDQBEGUOswEYabTmWTgrpnho_kg0p5BUjclbYzYdCreKqEPqwdcTcsfhJP0JI9r8mmy2PtSvXINKbhxXtXDdlCEaKMdIySyz97L06OLelrbB_"
        "mFxaU4z2iOsToeGff8OJgqaByF4hBw8HH5u9E75cYgFDvaJv29IRHMdkftwkfb4xJIfo6SQbBnbI5Ja22-"
        "lhnA4TgRKwY0XOmTeR8NnHIwUJ3UvZZMJvkTBOeUPT7T6OrxmZsqWKoXILMhLQBOyfldXbjNDZM5UbqSuTxmbD_"
        "MfO3xTwWWQXfIRqMZEpw1XRBguGj4g9kJ82Ujxcn-yLYbp08QhR0ijBY13HzFVMZ2jxqckrvp3uYgfJjcCN9QXZ6qlv40s_"
        "vJRRgv4wxdDc035eoymqGQby0UnDTmhijRV_-eAJQvdl3bv-R5dH9IzhxoJA8xAqZfVtlehPuGaXDAsa4pIWSg9hZkMdDEjW15g3zTQi3ba8_"
        "MfmnKuDe4GXYBjrH69z7epxbhnTmKQ-fZIxboA9sYuJHj6pEGT8D485QmrnmLjvqmQUzcxnpU6E3awksTp_"
        "HeBYLLbmrv4DPGNyVri2yPPTTRrNBtbWkuvEGVnMhvL2ed9uqLSnH8zOfgWqstqjxadxKADidYEZzmiYfEjYTDZGd9VDIUdKNGHWGFRB7UE\", "
        "\"p\": "
        "\"6VtjaNMD_VKTbs7sUQk-qjPTn6mCI8_3loqrOOy32b1G0HfIzCijuV-"
        "L7g7RxmMszEEfEILxRpJnOZRehN8etsIEuCdhU6VAdhBsBH5hIA9ZtX8GIs0sPrhc4kzPiwJ6JcLytUc6HCTICf2FIU7SI8I17-"
        "p53d35VItYiC1sGLZ2yN61VoKYNTncUSwboP2zXmGv4FPB5wQogryA_bEn-"
        "1U12FFSRd75Ku9GAEVxbTk3OaQqYgqfo9LnAWvunTDu31D4uyC6rze77NCo8UguqCpFjvF0ihOryQI6C3d0e8kxcM1vJbMvZNfrDN65btzqWi4m-"
        "CnqGYkl6BXQtS5UVw\", "
        "\"q\": "
        "\"0M7h_gtxoVoNPLRjYA5zBUD8qmyWiAzjloFOrDRLJwiD4OPHgImUx2WPTiSCjouvGqwfJh1jEEryJV_d0e4iVGyKYbFeXfzadwYXXR2jK4QwO1V_"
        "JDHI7HUYwNl6qzZqATi2zNKunPgIwY55gWBKjP2aUvPUBAcTeCsUPvrN_SajPVfc2wSlA2TvEnjmweNvgSTNqtBlMpmpwvEb9WXfv4pl3BfRvoTk3VR4icyvl-"
        "PLFedp2y0Fs0aQ4LRQ2ZMKWyGQEam_uAoa1tXrRJ_yQRvtWm1K8GpRZGKwN3TvtAg649PxQ7tJ8cvh3BwQROJyQBZDrlR04wqvDK4SNezlUQ\" }",

        // oct 256
        "{ \"kty\": \"oct\", "
        "\"kid\": \"b779034d-2e9b-44a8-8334-55d6b7a0ef59\", "
        "\"k\": \"wsL6R8uXG4RnsckLggj9Lg-kE5MMSJ8luzIBA8j7WXE\" }",

        // oct 512
        "{ \"kty\": \"oct\", "
        "\"kid\": \"0c17c6d8-307d-4e4a-a860-a14788ee1110\", "
        "\"k\": \"qKcFDl6VSS7CgMpdF9we9JFEenMQniO-8lQ0DvFI1jzfTb93H2Gc0YzO4iNEZ7VPN6p0l-PyA4vlOrn0hPS5qA\" }",

        // oct 1024
        "{ \"kty\": \"oct\", "
        "\"kid\": \"3dfc3c58-74fd-4b8a-88d6-5321b30b554c\", "
        "\"k\": "
        "\"dCDW6NH5DkKtH6dTsRm_yJchQtrVxD_ZjDob3UquMBoAwdtVIjKvMztbP4XQE7Gf_QjzEa58_UrI80QzBxG_UpFxzpjTOBfWz8Do1BHZak_"
        "W1KBWDyfnEqc8RtxZmc4yE1dko5B8GUyfplMrEFa2tO899hnGe7pqRVdiwFF5QkY\" }",

        NULL,
    };

    cjose_jwk_t *jwk = NULL;
    for (int i = 0; JWK[i] != NULL; ++i)
    {
        // do import
        jwk = cjose_jwk_import(JWK[i], strlen(JWK[i]), &err);
        ck_assert_msg(NULL != jwk,
                      "expected a cjose_jwk_t, but got NULL (%s) : "
                      "%s, file: %s, function: %s, line: %ld",
                      JWK[i], err.message, err.file, err.function, err.line);

        // get json representation of "before"
        json_t *left_json = json_loads(JWK[i], 0, NULL);
        ck_assert(NULL != left_json);

        // get json representation of "after"
        char *jwk_str = cjose_jwk_to_json(jwk, true, &err);
        json_t *right_json = json_loads(jwk_str, 0, NULL);
        ck_assert(NULL != right_json);

        // check that cooresponding attributes match up
        const char *attrs[] = { "kty", "crv", "x", "y", "d", "kid", "e", "n", "p", "q", "dp", "dq", "qi", NULL };
        if (!_match_string_attrs(left_json, right_json, attrs))
        {
            ck_assert_str_eq(JWK[i], jwk_str);
        }

        cjose_get_dealloc()(jwk_str);
        json_decref(left_json);
        json_decref(right_json);
        cjose_jwk_release(jwk);
    }
}
END_TEST

START_TEST(test_cjose_jwk_import_invalid)
{
    cjose_err err;
    static const char *JWK[] = {
        // EC P-256 invalid 'kty'
        "{ \"kty\": \"EMC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"0406E98B-CE84-4C78-965A-84C53BA73A1E\" }",

        // EC P-256 missing 'kty'
        "{ \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"EE05B07C-22ED-4059-A50B-4AD0A48E28D4\" }",

        // EC P-256 invalid 'crv'
        "{ \"kty\": \"EC\", \"crv\": \"P-257\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"BB70E4BD-9547-4566-9195-1C45777D368B\" }",

        // EC P-256 missing 'crv'
        "{ \"kty\": \"EC\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"928D103F-8DF2-41D5-A42B-7A72508FC70E\" }",

        // EC P-256 invalid 'x' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"685A7314-EBE1-4E1A-A81D-8AB4A1B56452\" }",

        // EC P-256 invalid 'x' (a number)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": 42, "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"5B3F3AB3-E716-4D85-8E4A-4BAC0D7D64E8\" }",

        // EC P-256 missing 'x'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
        "\"kid\": \"9354D170-5FA4-46B5-901D-38098716E28A\" }",

        // EC P-256 invalid 'y' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRg\", "
        "\"kid\": \"262DDF7E-1AB5-43D1-91EA-13B99779DF16\" }",

        // EC P-256 invalid 'y' (an object)
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"y\": {}, "
        "\"kid\": \"1BEFD34C-A86E-4512-B206-7A2B94D82D27\" }",

        // EC P-256 missing 'y'
        "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
        "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
        "\"kid\": \"CBA61EED-3C61-45B3-9A35-9DE03F247720\" }",

        // EC P-384 invalid 'x' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-384\", "
        "\"x\": \"pO1SWmH7uOJfrtU1ibqVVK7VHffbpZtGfPYMPP_5KLQO9Dtsy41UEkMlL3BWHJD\", "
        "\"y\": \"RdBNoaV42bRE55V8PJR3Toeo8omQAIHPboOa7LlbQSGPYp6H6zW0tKroPquJYr3w\", "
        "\"kid\": \"FFC23684-88C8-4783-BBA3-ABF29971943B\" }",

        // EC P-521 invalid 'x' (truncated)
        "{ \"kty\": \"EC\", \"crv\": \"P-521\", "
        "\"x\": \"AVq9Y0jEvSINQJzcExSIUWYjo73cJcVTz_QHXCU7p9rbmC8chFdACiGLKDKlzdgW6lhZzA5qnp8mkpS2qJO_EVxU\", "
        "\"y\": \"AQHcQF8s_dhS_84CKLll0vkr0xCqWLp5XXdb79coYWI7Ev9SwZ4UZZVPxgu7ZGyp_2WdtaWw68uYeUVU4WiyKfP\", "
        "\"kid\": \"3930AC1C-C02F-46DA-9730-87785F405FE8\" }",

        // RSA 2048 missing 'n' (needed for both public and private)
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"kid\": \"05F24DC3-59F4-4AC5-9849-F2F5EA8A6F3E\" }",

        // RSA 2048 private key with an incomplete factor set (only 'p',
        // missing 'q'/'dp'/'dq'/'qi'); must be rejected rather than silently
        // dropping and leaking the supplied factor
        "{ \"kty\": \"RSA\", "
        "\"e\": \"AQAB\", "
        "\"n\": "
        "\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Imt4EkILfPfZPeUYV6lElCjoY_4GBtQOy_"
        "e4RvDSMC0pqt5X4e6mjQvLsaAClkBmhhCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_"
        "ekEBUsm0Xq4p6N5DjC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8VFR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0Xv"
        "WEMXj_zk0YnVTGAGdZeDPwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\", "
        "\"d\": "
        "\"bixuZapp0PYFXp98gXWTT1CQlycR61lvmFf0RFyWYo9n8H7gE7KcG7AmIHVY3UVDT7jgikMIqQOCPn1SI7BXsNIPBBujEGnfHDywHSyKfdNVG-"
        "wkTGptP9OTo3kvpP5uSCwY6btBU-1JLyWggJC_RgmaKNNYIyUlny0Q-gOx0x0I-6ipWyLQVdKZBkw6erSODM244sPU9qEmyzVW7Nbmo5PKC1U4w-"
        "Dt4nBe19TIUHG-ggN_UDRauljbegIIcnEWWeXdJZDdPUHgmIRa2ODN0mfSKl1CB4LJ2eyKlmddGLFiHys44OVwA8LVzrodUixIQP6wQ02AUwlaYU_"
        "BWLEVoQ\", "
        "\"p\": "
        "\"9GRrzfmxrL_WgSKXexO6uc2hWh-lV9bPfBU735uHUFBS2_OOUjtQSYSqm-HK2ND1EIlPZBEEu9ccdshaEVYx79eP5fRnpF8EKEo1W-eeinmn7pQsfR-"
        "6kFzkKmdBVhUyfpZvWtNuIwNZLu-HEvF2eIVVauQtJCPnjeYFbDyveqk\" }",

        // empty object
        "{}",

        // empty string
        "\"\"",

        // null JWK
        "null",

        // a number
        "5",

        // nothing
        "",

        // junk
        "!@#$%^&*()",

        NULL,
    };

    cjose_jwk_t *jwk = NULL;
    for (int i = 0; JWK[i] != NULL; ++i)
    {
        jwk = cjose_jwk_import(JWK[i], strlen(JWK[i]), &err);
        ck_assert_msg(NULL == jwk, "expected NULL, received a cjose_jwk_t");
        ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);
        cjose_jwk_release(jwk);
    }

    // no input at all is reported like any other invalid input
    err.code = CJOSE_ERR_NONE;
    ck_assert(NULL == cjose_jwk_import(NULL, 0, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    err.code = CJOSE_ERR_NONE;
    ck_assert(NULL == cjose_jwk_import("{}", 0, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
}
END_TEST

// RFC 7518 section 6.3.2.7: cjose does not support multi-prime RSA keys, so
// an RSA JWK carrying the "oth" private-key parameter must not be used
START_TEST(test_cjose_jwk_import_unsupported_rsa_oth)
{
    cjose_err err;
    static const char *const oth_values[] = {
        "[{\"r\":\"AQ\",\"d\":\"AQ\",\"t\":\"AQ\"}]",
        "null",
    };

    cjose_jwk_t *rsa = cjose_jwk_create_RSA_random(2048, NULL, 0, &err);
    ck_assert_msg(NULL != rsa, "cjose_jwk_create_RSA_random failed: %s", err.message);
    char *priv = cjose_jwk_to_json(rsa, true, &err);
    ck_assert(NULL != priv);

    for (size_t i = 0; i < sizeof(oth_values) / sizeof(oth_values[0]); i++)
    {
        size_t len = strlen(priv) + strlen(oth_values[i]) + 16;
        char *with_oth = malloc(len);
        ck_assert(NULL != with_oth);
        snprintf(with_oth, len, "%.*s,\"oth\":%s}", (int)strlen(priv) - 1, priv, oth_values[i]);

        memset(&err, 0, sizeof(err));
        cjose_jwk_t *bad = cjose_jwk_import(with_oth, strlen(with_oth), &err);
        ck_assert_msg(NULL == bad, "RSA JWK with oth value %s was accepted", oth_values[i]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        cjose_jwk_release(bad);
        free(with_oth);
    }

    cjose_get_dealloc()(priv);
    cjose_jwk_release(rsa);
}
END_TEST

// RFC 7518 section 6.3.2 makes "d" REQUIRED for a private key, and "p", "q",
// "dp", "dq" and "qi" are members of a private key. A JWK that carried some of
// them without "d" had them dropped and was imported as a public key
START_TEST(test_cjose_jwk_import_private_member_without_d)
{
    cjose_err err;
    static const char *const members[] = { "p", "q", "dp", "dq", "qi" };
    const size_t nmembers = sizeof(members) / sizeof(members[0]);

    cjose_jwk_t *rsa = cjose_jwk_create_RSA_random(2048, NULL, 0, &err);
    ck_assert_msg(NULL != rsa, "cjose_jwk_create_RSA_random failed: %s", err.message);
    char *full = cjose_jwk_to_json(rsa, true, &err);
    ck_assert(NULL != full);

    // every non-empty choice of the five members, each time without "d"
    for (unsigned int mask = 1; mask < (1u << nmembers); mask++)
    {
        json_t *obj = json_loads(full, 0, NULL);
        ck_assert(NULL != obj);
        ck_assert(0 == json_object_del(obj, "d"));
        for (size_t m = 0; m < nmembers; m++)
        {
            if (0 == (mask & (1u << m)))
            {
                ck_assert(0 == json_object_del(obj, members[m]));
            }
        }
        char *partial = json_dumps(obj, JSON_COMPACT);
        ck_assert(NULL != partial);
        memset(&err, 0, sizeof(err));
        cjose_jwk_t *bad = cjose_jwk_import(partial, strlen(partial), &err);
        ck_assert_msg(NULL == bad, "private members without d were accepted (mask 0x%x): %s", mask, partial);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        free(partial);
        json_decref(obj);
    }

    // cjose_jwk_create_RSA_spec is not the JWK import: it takes the other
    // members only beside a "d", and makes a public key of n and e without one
    cjose_jwk_rsa_keyspec spec;
    memset(&spec, 0, sizeof(spec));
    ck_assert(cjose_base64url_decode(RSA_n, strlen(RSA_n), &spec.n, &spec.nlen, &err));
    ck_assert(cjose_base64url_decode(RSA_e, strlen(RSA_e), &spec.e, &spec.elen, &err));
    ck_assert(cjose_base64url_decode(RSA_p, strlen(RSA_p), &spec.p, &spec.plen, &err));
    ck_assert(cjose_base64url_decode(RSA_q, strlen(RSA_q), &spec.q, &spec.qlen, &err));
    cjose_jwk_t *pub = cjose_jwk_create_RSA_spec(&spec, &err);
    ck_assert_msg(NULL != pub, "a key specification without d was refused: %s", err.message);
    char *pub_json = cjose_jwk_to_json(pub, true, &err);
    ck_assert(NULL != pub_json);
    ck_assert(NULL == strstr(pub_json, "\"d\"") && NULL == strstr(pub_json, "\"p\"") && NULL == strstr(pub_json, "\"q\""));
    cjose_get_dealloc()(pub_json);
    cjose_jwk_release(pub);
    cjose_get_dealloc()(spec.n);
    cjose_get_dealloc()(spec.e);
    _cjose_cleanse_dealloc(spec.p, spec.plen);
    _cjose_cleanse_dealloc(spec.q, spec.qlen);

    // "d" on its own, and "d" with any complete group beside it, still import
    static const char *const kept[][5] = {
        { NULL },
        { "p", "q", NULL },
        { "dp", "dq", "qi", NULL },
        { "p", "q", "dp", "dq", "qi" },
    };
    for (size_t k = 0; k < sizeof(kept) / sizeof(kept[0]); k++)
    {
        json_t *obj = json_loads(full, 0, NULL);
        ck_assert(NULL != obj);
        for (size_t m = 0; m < nmembers; m++)
        {
            bool keep = false;
            for (size_t i = 0; i < 5 && NULL != kept[k][i]; i++)
            {
                keep = keep || 0 == strcmp(kept[k][i], members[m]);
            }
            if (!keep)
            {
                ck_assert(0 == json_object_del(obj, members[m]));
            }
        }
        char *partial = json_dumps(obj, JSON_COMPACT);
        ck_assert(NULL != partial);
        memset(&err, 0, sizeof(err));
        cjose_jwk_t *ok = cjose_jwk_import(partial, strlen(partial), &err);
        ck_assert_msg(NULL != ok, "a private key with d was refused: %s", partial);
        char *again = cjose_jwk_to_json(ok, true, &err);
        ck_assert(NULL != again && NULL != strstr(again, "\"d\""));
        cjose_get_dealloc()(again);
        cjose_jwk_release(ok);
        free(partial);
        json_decref(obj);
    }

    cjose_get_dealloc()(full);
    cjose_jwk_release(rsa);
}
END_TEST

// RFC 7518 section 6.3.2 gives every private member a base64url value: one that is present
// but carries no value is a malformed key, and reading it as an absent member
// turned the key into a public one
START_TEST(test_cjose_jwk_import_empty_private_member)
{
    cjose_err err;
    static const char *const members[] = { "d", "p", "q", "dp", "dq", "qi" };
    // an empty string, a JSON null, base64url padding that decodes to nothing
    // at all, and values that decode to octets that are all zero
    static const char *const values[] = { "\"\"", "null", "\"==\"", "\"====\"", "\"AA\"", "\"AAAA\"", "\"AAAAAAAA\"" };

    cjose_jwk_t *rsa = cjose_jwk_create_RSA_random(2048, NULL, 0, &err);
    ck_assert_msg(NULL != rsa, "cjose_jwk_create_RSA_random failed: %s", err.message);
    char *pub = cjose_jwk_to_json(rsa, false, &err);
    ck_assert(NULL != pub);
    ck_assert(NULL == strstr(pub, "\"d\""));

    for (size_t m = 0; m < sizeof(members) / sizeof(members[0]); m++)
    {
        for (size_t v = 0; v < sizeof(values) / sizeof(values[0]); v++)
        {
            char *buf = malloc(strlen(pub) + 32);
            ck_assert(NULL != buf);
            sprintf(buf, "%.*s,\"%s\":%s}", (int)strlen(pub) - 1, pub, members[m], values[v]);
            memset(&err, 0, sizeof(err));
            cjose_jwk_t *bad = cjose_jwk_import(buf, strlen(buf), &err);
            ck_assert_msg(NULL == bad, "a %s of %s was accepted", members[m], values[v]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            cjose_jwk_release(bad);
            free(buf);
        }
    }

    // a value that merely contains a zero octet is a number like any other and
    // must still import: "AQA" is 0x01 0x00, "AAE" is 0x00 0x01
    static const char *const usable[] = { "\"AQA\"", "\"AAE\"" };
    for (size_t v = 0; v < sizeof(usable) / sizeof(usable[0]); v++)
    {
        const size_t len = strlen(pub) + 32;
        char *buf = malloc(len);
        ck_assert(NULL != buf);
        snprintf(buf, len, "%.*s,\"d\":%s}", (int)strlen(pub) - 1, pub, usable[v]);
        memset(&err, 0, sizeof(err));
        cjose_jwk_t *fine = cjose_jwk_import(buf, strlen(buf), &err);
        ck_assert_msg(NULL != fine, "a d of %s was refused", usable[v]);
        cjose_jwk_release(fine);
        free(buf);
    }

    // the harm is clearest on a complete private key: zeroing one member used
    // to leave a key that imports and signs, but whose own export carries the
    // member back as "" and can no longer be read in
    char *full = cjose_jwk_to_json(rsa, true, &err);
    ck_assert(NULL != full);
    for (size_t m = 0; m < sizeof(members) / sizeof(members[0]); m++)
    {
        json_t *obj = json_loads(full, 0, NULL);
        ck_assert(NULL != obj);
        if (NULL == json_object_get(obj, members[m]))
        {
            json_decref(obj);
            continue;
        }
        json_object_set_new(obj, members[m], json_string("AA"));
        char *mangled = json_dumps(obj, JSON_COMPACT);
        ck_assert(NULL != mangled);
        memset(&err, 0, sizeof(err));
        cjose_jwk_t *bad = cjose_jwk_import(mangled, strlen(mangled), &err);
        ck_assert_msg(NULL == bad, "a private key with a zero %s was accepted", members[m]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        cjose_jwk_release(bad);
        free(mangled);
        json_decref(obj);
    }

    // whatever is accepted must survive the round trip its own export implies
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *again = cjose_jwk_import(full, strlen(full), &err);
    ck_assert_msg(NULL != again, "the private serialization must re-import: %s", err.message);
    char *again_json = cjose_jwk_to_json(again, true, &err);
    ck_assert(NULL != again_json && 0 == strcmp(full, again_json));
    cjose_get_dealloc()(again_json);
    cjose_jwk_release(again);
    cjose_get_dealloc()(full);

    // the key itself still imports, public and private alike
    memset(&err, 0, sizeof(err));
    cjose_jwk_t *ok = cjose_jwk_import(pub, strlen(pub), &err);
    ck_assert_msg(NULL != ok, "the public key must still import: %s", err.message);
    cjose_jwk_release(ok);
    char *priv = cjose_jwk_to_json(rsa, true, &err);
    ck_assert(NULL != priv);
    ok = cjose_jwk_import(priv, strlen(priv), &err);
    ck_assert_msg(NULL != ok, "the private key must still import: %s", err.message);
    cjose_jwk_release(ok);

    cjose_get_dealloc()(priv);
    cjose_get_dealloc()(pub);
    cjose_jwk_release(rsa);
}
END_TEST

START_TEST(test_cjose_jwk_import_underflow_length)
{
    cjose_err err;
    static const char *JWK = "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
                             "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
                             "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
                             "\"kid\": \"CF21823B-D7C3-4C7F-BBE9-F11745E6BD21\" }";

    cjose_jwk_t *jwk = NULL;

    // test zero json doc length
    jwk = cjose_jwk_import(JWK, 0, &err);
    ck_assert_msg(NULL == jwk, "expected NULL, received a cjose_jwk_t");
    cjose_jwk_release(jwk);

    // test truncated length
    jwk = cjose_jwk_import(JWK, 10, &err);
    ck_assert_msg(NULL == jwk, "expected NULL, received a cjose_jwk_t");
    cjose_jwk_release(jwk);
}
END_TEST

// the decoder stopped at the first '=' and did not look at what followed, so a
// member with one before its end was read as the octets in front of it: an oct
// key came out shorter than the one in the JWK, and an RSA private member with
// another value
START_TEST(test_cjose_jwk_import_data_after_padding)
{
    cjose_err err;

    cjose_jwk_t *keys[2];
    keys[0] = cjose_jwk_create_oct_random(256, &err);
    keys[1] = cjose_jwk_create_RSA_random(2048, NULL, 0, &err);
    ck_assert(NULL != keys[0] && NULL != keys[1]);

    // "n" is here for completeness: cut short it is below the 2048 bit minimum
    // and was refused for that
    static const char *const members[] = { "k", "n", "e", "d", "p", "q", "dp", "dq", "qi" };

    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++)
    {
        char *json = cjose_jwk_to_json(keys[k], true, &err);
        ck_assert(NULL != json);

        for (size_t m = 0; m < sizeof(members) / sizeof(members[0]); m++)
        {
            json_t *probe = json_loads(json, 0, NULL);
            ck_assert(NULL != probe);
            const char *value = json_string_value(json_object_get(probe, members[m]));
            if (NULL == value)
            {
                json_decref(probe);
                continue;
            }
            const size_t len = strlen(value);
            char *orig = (char *)malloc(len + 1);
            char *changed = (char *)malloc(len + 1);
            ck_assert(NULL != orig && NULL != changed);
            memcpy(orig, value, len + 1);
            json_decref(probe);

            // a '=' early in the value and in the middle of it, each time
            // with something behind it. The offsets leave zero, two or three
            // characters of a group in front of it: one character is not an
            // octet, and a value cut there was refused for that
            const size_t offsets[] = { 2, 3, 4, 4 * (len / 8) };
            for (size_t o = 0; o < sizeof(offsets) / sizeof(offsets[0]); o++)
            {
                // a value as short as the four characters of an "e" has room
                // for the first of these only
                if (0 == offsets[o] || offsets[o] + 1 >= len)
                {
                    continue;
                }
                memcpy(changed, orig, len + 1);
                changed[offsets[o]] = '=';
                json_t *obj = json_loads(json, 0, NULL);
                ck_assert(NULL != obj);
                ck_assert(0 == json_object_set_new(obj, members[m], json_string(changed)));
                char *str = json_dumps(obj, JSON_COMPACT);
                ck_assert(NULL != str);
                memset(&err, 0, sizeof(err));
                cjose_jwk_t *bad = cjose_jwk_import(str, strlen(str), &err);
                ck_assert_msg(NULL == bad, "key %d: a %s with a '=' at offset %d of %d was accepted", (int)k, members[m],
                              (int)offsets[o], (int)len);
                ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
                free(str);
                json_decref(obj);
            }
            free(orig);
            free(changed);
        }

        cjose_get_dealloc()(json);
        cjose_jwk_release(keys[k]);
    }
}
END_TEST

START_TEST(test_cjose_jwk_import_no_zero_termination)
{
    cjose_err err;
    static const char *JWK = "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
                             "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
                             "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
                             "\"kid\": \"7CD876ED-6404-443A-8BBD-D4C1C99B6F71\" }, "
                             "{ \"kty\": \"EC\", \"crv\": \"P-384\", "
                             "\"x\": \"pO1SWmH7uOJfrtU1ibqVVK7VHffbpZtGfPYMPP_5KLQO9Dtsy41UEkMlL3BWHJD\", "
                             "\"y\": \"RdBNoaV42bRE55V8PJR3Toeo8omQAIHPboOa7LlbQSGPYp6H6zW0tKroPquJYr3w\", "
                             "\"kid\": \"7CD876ED-6404-443A-8BBD-D4C1C99B6F71\" }";

    cjose_jwk_t *jwk = NULL;

    // do import providing length of just the first key (which is length 182)
    jwk = cjose_jwk_import(JWK, 182, &err);
    ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t, but got NULL");

    // get json representation of "before"
    json_t *left_json = json_loads(JWK, JSON_DISABLE_EOF_CHECK, NULL);
    ck_assert(NULL != left_json);

    // get json representation of "after"
    char *jwk_str = cjose_jwk_to_json(jwk, true, &err);
    json_t *right_json = json_loads(jwk_str, 0, NULL);
    ck_assert(NULL != right_json);

    // check that cooresponding attributes match up
    const char *attrs[] = { "kty", "crv", "x", "y", "d", "kid", NULL };
    if (!_match_string_attrs(left_json, right_json, attrs))
    {
        ck_assert_str_eq(JWK, jwk_str);
    }

    cjose_get_dealloc()(jwk_str);
    json_decref(left_json);
    json_decref(right_json);
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_import_with_base64url_padding)
{
    cjose_err err;
    static const char *JWK_IN = "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
                                "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M=\", "
                                "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ=\", "
                                "\"kid\": \"BEB14BFF-1D35-4AC0-9D0A-3FD44D1C834D\" }";

    static const char *JWK_OUT = "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
                                 "\"x\": \"VoFkf6Wk5kDQ1ob6csBmiMPHU8jALwdtaap35Fsj20M\", "
                                 "\"y\": \"XymwN6u2PmsKbIPy5iij6qZ-mIyej5dvZWB_75lnRgQ\", "
                                 "\"kid\": \"BEB14BFF-1D35-4AC0-9D0A-3FD44D1C834D\" }";

    cjose_jwk_t *jwk = NULL;

    // do import
    jwk = cjose_jwk_import(JWK_IN, strlen(JWK_IN), &err);
    ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t, but got NULL");

    // get json representation of "expected" (i.e. no padding)
    json_t *left_json = json_loads(JWK_OUT, 0, NULL);
    ck_assert(NULL != left_json);

    // get json representation of "actual" (i.e. reserialized original)
    char *jwk_str = cjose_jwk_to_json(jwk, true, &err);
    json_t *right_json = json_loads(jwk_str, 0, NULL);
    ck_assert(NULL != right_json);

    // check that cooresponding attributes match up
    const char *attrs[] = { "kty", "crv", "x", "y", "d", "kid", NULL };
    if (!_match_string_attrs(left_json, right_json, attrs))
    {
        ck_assert_str_eq(JWK_OUT, jwk_str);
    }

    cjose_get_dealloc()(jwk_str);
    json_decref(left_json);
    json_decref(right_json);
    cjose_jwk_release(jwk);
}
END_TEST

// a member of a fixed size has to decode to that size. Its length is checked
// in base64url characters and the decoder stops at the first '=' wherever it
// is, so a string of the right length with a '=' before its end used to leave
// fewer octets than the member holds, or none at all: an EC or OKP "d" that
// starts with one was read as absent and the key imported as a public one, an
// EC "d" cut short by one imported as a private key with another, shorter
// value, and an "x" or "y" could be emptied beside a "d" without a complaint
START_TEST(test_cjose_jwk_import_misplaced_padding)
{
    cjose_err err;
    static const char *const members[] = { "d", "x", "y", "priv", "pub" };
    // a '=' at these offsets leaves a prefix that the decoder takes: nothing,
    // then one, two and three octets
    static const size_t offsets[] = { 0, 2, 3, 4 };

    cjose_jwk_t *keys[9];
    size_t nkeys = 0;
    memset(&err, 0, sizeof(err));
    keys[nkeys++] = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_256, &err);
    keys[nkeys++] = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_384, &err);
    keys[nkeys++] = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_521, &err);
    keys[nkeys++] = cjose_jwk_create_EC_random(CJOSE_JWK_EC_SECP_256K1, &err);
    keys[nkeys++] = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_ED25519, &err);
    keys[nkeys++] = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_ED448, &err);
    keys[nkeys++] = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_X25519, &err);
    keys[nkeys++] = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_X448, &err);
#ifdef HAVE_ML_DSA
    keys[nkeys++] = cjose_jwk_create_AKP_random(CJOSE_JWK_AKP_ML_DSA_44, &err);
#endif

    for (size_t k = 0; k < nkeys; k++)
    {
        ck_assert_msg(NULL != keys[k], "key %zu was not generated: %s", k, err.message);

        // the private serialization has every member, and it is where the
        // check was missing; a public member without a "d" beside it was
        // refused before as well, and has to stay that way
        for (int priv = 1; priv >= 0; priv--)
        {
            char *json = cjose_jwk_to_json(keys[k], 0 != priv, &err);
            ck_assert(NULL != json);

            for (size_t m = 0; m < sizeof(members) / sizeof(members[0]); m++)
            {
                json_t *obj = json_loads(json, 0, NULL);
                ck_assert(NULL != obj);
                const char *value = json_string_value(json_object_get(obj, members[m]));
                if (NULL == value)
                {
                    json_decref(obj);
                    continue;
                }

                // room for the value and for the padding it may take
                const size_t len = strlen(value);
                ck_assert(len > 8);
                char *orig = malloc(len + 1);
                char *buf = malloc(len + 4);
                ck_assert(NULL != orig && NULL != buf);
                memcpy(orig, value, len + 1);

                for (size_t o = 0; o < sizeof(offsets) / sizeof(offsets[0]); o++)
                {
                    memcpy(buf, orig, len + 1);
                    buf[offsets[o]] = '=';
                    ck_assert(0 == json_object_set_new(obj, members[m], json_string(buf)));
                    char *mangled = json_dumps(obj, JSON_COMPACT);
                    ck_assert(NULL != mangled);

                    memset(&err, 0, sizeof(err));
                    cjose_jwk_t *bad = cjose_jwk_import(mangled, strlen(mangled), &err);
                    ck_assert_msg(NULL == bad, "key %zu: a %s with a '=' at offset %zu was accepted: %s", k, members[m], offsets[o],
                                  mangled);
                    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
                    free(mangled);
                }

                // padding where it belongs, at the end, is still taken, and
                // the key that comes out is the one that went in (a value
                // whose length is a multiple of four takes none)
                memcpy(buf, orig, len + 1);
                for (size_t n = len; 0 != n % 4; n++)
                {
                    buf[n] = '=';
                    buf[n + 1] = '\0';
                }
                ck_assert(0 == json_object_set_new(obj, members[m], json_string(buf)));
                char *padded = json_dumps(obj, JSON_COMPACT);
                ck_assert(NULL != padded);
                memset(&err, 0, sizeof(err));
                cjose_jwk_t *fine = cjose_jwk_import(padded, strlen(padded), &err);
                ck_assert_msg(NULL != fine, "key %zu: a padded %s was refused: %s", k, members[m], padded);
                char *again = cjose_jwk_to_json(fine, 0 != priv, &err);
                ck_assert(NULL != again);
                ck_assert_str_eq(json, again);
                cjose_get_dealloc()(again);
                cjose_jwk_release(fine);
                free(padded);

                free(buf);
                free(orig);
                json_decref(obj);
            }

            cjose_get_dealloc()(json);
        }

        cjose_jwk_release(keys[k]);
    }
}
END_TEST

START_TEST(test_cjose_jwk_EC_import_with_priv_export_with_pub)
{
    cjose_err err;
    static const char *JWK_IN = "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
                                "\"kid\": \"7302734F-A854-40BC-A44F-93F6F72B0D34\", "
                                "\"d\": \"hWdoUQvCWta1UQhC0nkTG0fHLFjWpDLv5wucVyq4-HY\" }";

    static const char *JWK_OUT = "{ \"kty\": \"EC\", \"crv\": \"P-256\", "
                                 "\"x\": \"ccXrxIe0aS32y9kBkZFfAh6f7UvdcowtGH5uxCIo7eY\", "
                                 "\"y\": \"GGQACnDgoiQvdQTsv1KxNUzOjZgnNoO4wQe_F75-bb0\", "
                                 "\"kid\": \"7302734F-A854-40BC-A44F-93F6F72B0D34\", "
                                 "\"d\": \"hWdoUQvCWta1UQhC0nkTG0fHLFjWpDLv5wucVyq4-HY\" }";

    cjose_jwk_t *jwk = NULL;

    // do import which includes just the private key 'd'
    jwk = cjose_jwk_import(JWK_IN, strlen(JWK_IN), &err);
    ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t, but got NULL");

    // get json representation of "expected" (i.e. includes 'x' and 'y')
    json_t *left_json = json_loads(JWK_OUT, 0, NULL);
    ck_assert(NULL != left_json);

    // get json representation of "actual" (i.e. reserialized original)
    char *jwk_str = cjose_jwk_to_json(jwk, true, &err);
    json_t *right_json = json_loads(jwk_str, 0, NULL);
    ck_assert(NULL != right_json);

    // check that cooresponding attributes match up
    const char *attrs[] = { "kty", "crv", "x", "y", "d", "kid", NULL };
    if (!_match_string_attrs(left_json, right_json, attrs))
    {
        ck_assert_str_eq(JWK_OUT, jwk_str);
    }

    cjose_get_dealloc()(jwk_str);
    json_decref(left_json);
    json_decref(right_json);
    cjose_jwk_release(jwk);
}
END_TEST

// sets or removes a member of a JWK and imports the result
static cjose_jwk_t *
_import_EC_with(const char *json, const char *name1, const char *value1, const char *name2, const char *value2, cjose_err *err)
{
    const char *names[] = { name1, name2 };
    const char *values[] = { value1, value2 };
    json_t *obj = json_loads(json, 0, NULL);
    ck_assert(NULL != obj);
    for (size_t i = 0; i < 2; i++)
    {
        if (NULL == names[i])
        {
            continue;
        }
        if (NULL == values[i])
        {
            ck_assert(0 == json_object_del(obj, names[i]));
        }
        else
        {
            ck_assert(0 == json_object_set_new(obj, names[i], json_string(values[i])));
        }
    }
    char *str = json_dumps(obj, JSON_COMPACT);
    ck_assert(NULL != str);
    memset(err, 0, sizeof(*err));
    cjose_jwk_t *jwk = cjose_jwk_import(str, strlen(str), err);
    free(str);
    json_decref(obj);
    return jwk;
}

// sets a member of a JWK to a JSON value of any type, or removes it, and
// imports the result
static cjose_jwk_t *
_import_EC_with_json(const char *json, const char *name1, json_t *value1, const char *name2, json_t *value2, cjose_err *err)
{
    const char *names[] = { name1, name2 };
    json_t *values[] = { value1, value2 };
    json_t *obj = json_loads(json, 0, NULL);
    ck_assert(NULL != obj);
    for (size_t i = 0; i < 2; i++)
    {
        if (NULL == names[i])
        {
            continue;
        }
        if (NULL == values[i])
        {
            ck_assert(0 == json_object_del(obj, names[i]));
        }
        else
        {
            ck_assert(0 == json_object_set(obj, names[i], values[i]));
        }
    }
    char *str = json_dumps(obj, JSON_COMPACT);
    ck_assert(NULL != str);
    memset(err, 0, sizeof(*err));
    cjose_jwk_t *jwk = cjose_jwk_import(str, strlen(str), err);
    free(str);
    json_decref(obj);
    return jwk;
}

// RFC 7518 section 6.2.2: an EC private key carries the members of the public
// key and "d". The public key is derived from "d", and an "x" and "y" that came
// with it were not looked at: a key whose public members belonged to another
// private key imported, and came back out with different ones
START_TEST(test_cjose_jwk_import_EC_public_private_mismatch)
{
    cjose_err err;
    static const cjose_jwk_ec_curve curves[]
        = { CJOSE_JWK_EC_P_256, CJOSE_JWK_EC_P_384, CJOSE_JWK_EC_P_521, CJOSE_JWK_EC_SECP_256K1 };

    for (size_t c = 0; c < sizeof(curves) / sizeof(curves[0]); c++)
    {
        cjose_jwk_t *a = cjose_jwk_create_EC_random(curves[c], &err);
        cjose_jwk_t *b = cjose_jwk_create_EC_random(curves[c], &err);
        ck_assert(NULL != a && NULL != b);
        char *a_json = cjose_jwk_to_json(a, true, &err);
        char *b_json = cjose_jwk_to_json(b, true, &err);
        ck_assert(NULL != a_json && NULL != b_json);

        json_t *a_obj = json_loads(a_json, 0, NULL);
        json_t *b_obj = json_loads(b_json, 0, NULL);
        ck_assert(NULL != a_obj && NULL != b_obj);
        const char *ad = json_string_value(json_object_get(a_obj, "d"));
        const char *bx = json_string_value(json_object_get(b_obj, "x"));
        const char *by = json_string_value(json_object_get(b_obj, "y"));
        ck_assert(NULL != ad && NULL != bx && NULL != by);

        // the public key of another private key, as a whole and one coordinate at a time
        cjose_jwk_t *bad = _import_EC_with(a_json, "x", bx, "y", by, &err);
        ck_assert_msg(NULL == bad, "curve %d: the x and y of another key were accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "x", bx, NULL, NULL, &err);
        ck_assert_msg(NULL == bad, "curve %d: the x of another key was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "y", by, NULL, NULL, &err);
        ck_assert_msg(NULL == bad, "curve %d: the y of another key was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

        // one coordinate without the other is not a public key
        bad = _import_EC_with(a_json, "x", NULL, NULL, NULL, &err);
        ck_assert_msg(NULL == bad, "curve %d: a y without an x was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "y", NULL, NULL, NULL, &err);
        ck_assert_msg(NULL == bad, "curve %d: an x without a y was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

        // and neither is one that is present but carries no value: an empty
        // string, or one that begins with padding, which 0.8.0 decoded to
        // nothing and which is refused where it is decoded now
        bad = _import_EC_with(a_json, "x", "", "y", "", &err);
        ck_assert_msg(NULL == bad, "curve %d: an empty x and y were accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        const char *ax = json_string_value(json_object_get(a_obj, "x"));
        const char *ay = json_string_value(json_object_get(a_obj, "y"));
        ck_assert(NULL != ax && NULL != ay);
        char *no_x = (char *)malloc(strlen(ax) + 1);
        char *no_y = (char *)malloc(strlen(ay) + 1);
        ck_assert(NULL != no_x && NULL != no_y);
        memcpy(no_x, ax, strlen(ax) + 1);
        memcpy(no_y, ay, strlen(ay) + 1);
        no_x[0] = '=';
        no_y[0] = '=';
        bad = _import_EC_with(a_json, "x", no_x, "y", no_y, &err);
        ck_assert_msg(NULL == bad, "curve %d: an x and y that begin with padding were accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "x", no_x, "y", NULL, &err);
        ck_assert_msg(NULL == bad, "curve %d: an x that begins with padding was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "x", NULL, "y", no_y, &err);
        ck_assert_msg(NULL == bad, "curve %d: a y that begins with padding was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "x", NULL, "y", "", &err);
        ck_assert_msg(NULL == bad, "curve %d: an empty y was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        bad = _import_EC_with(a_json, "x", "", "y", NULL, &err);
        ck_assert_msg(NULL == bad, "curve %d: an empty x was accepted beside d", (int)curves[c]);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
        free(no_x);
        free(no_y);

        // nor is one that is not a string: a JSON null, a number or a boolean
        // is present and is no coordinate, whether the other one is the same,
        // is the right one or is missing
        json_t *not_strings[] = { json_null(), json_integer(1), json_real(1.5), json_true() };
        static const char *const what[] = { "null", "an integer", "a real", "a boolean" };
        for (size_t n = 0; n < sizeof(not_strings) / sizeof(not_strings[0]); n++)
        {
            ck_assert(NULL != not_strings[n]);
            bad = _import_EC_with_json(a_json, "x", not_strings[n], "y", not_strings[n], &err);
            ck_assert_msg(NULL == bad, "curve %d: an x and y that are not strings (%s) were accepted beside d", (int)curves[c],
                          what[n]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            bad = _import_EC_with_json(a_json, "x", not_strings[n], NULL, NULL, &err);
            ck_assert_msg(NULL == bad, "curve %d: an x that is not a string (%s) was accepted beside d and y", (int)curves[c],
                          what[n]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            bad = _import_EC_with_json(a_json, "y", not_strings[n], NULL, NULL, &err);
            ck_assert_msg(NULL == bad, "curve %d: a y that is not a string (%s) was accepted beside d and x", (int)curves[c],
                          what[n]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            bad = _import_EC_with_json(a_json, "x", not_strings[n], "y", NULL, &err);
            ck_assert_msg(NULL == bad, "curve %d: an x that is not a string (%s) was accepted beside d, without a y",
                          (int)curves[c], what[n]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            bad = _import_EC_with_json(a_json, "x", NULL, "y", not_strings[n], &err);
            ck_assert_msg(NULL == bad, "curve %d: a y that is not a string (%s) was accepted beside d, without an x",
                          (int)curves[c], what[n]);
            ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
            json_decref(not_strings[n]);
        }

        // the key as it is, and the key with "d" alone, are the same key. RFC
        // 7518 section 6.2.2 has a private key carry "x" and "y" as well; a
        // "d" on its own is outside it, and is accepted as it always has been
        cjose_jwk_t *whole = _import_EC_with(a_json, NULL, NULL, NULL, NULL, &err);
        ck_assert_msg(NULL != whole, "curve %d: a matching key pair was refused: %s", (int)curves[c], err.message);
        cjose_jwk_t *d_only = _import_EC_with(a_json, "x", NULL, "y", NULL, &err);
        ck_assert_msg(NULL != d_only, "curve %d: a d on its own was refused: %s", (int)curves[c], err.message);
        char *whole_json = cjose_jwk_to_json(whole, true, &err);
        char *d_only_json = cjose_jwk_to_json(d_only, true, &err);
        ck_assert(NULL != whole_json && NULL != d_only_json);
        ck_assert_str_eq(a_json, whole_json);
        ck_assert_str_eq(a_json, d_only_json);
        cjose_get_dealloc()(whole_json);
        cjose_get_dealloc()(d_only_json);
        cjose_jwk_release(whole);
        cjose_jwk_release(d_only);

        // without a "d" there is nothing to hold the public key to
        cjose_jwk_t *pub = _import_EC_with(a_json, "d", NULL, NULL, NULL, &err);
        ck_assert_msg(NULL != pub, "curve %d: a public key was refused: %s", (int)curves[c], err.message);
        cjose_jwk_release(pub);

        // cjose_jwk_create_EC_spec is not the JWK import: with a "d" it does
        // not look at the "x" and "y" of the key specification, and makes the
        // key of that "d"
        cjose_jwk_ec_keyspec spec;
        memset(&spec, 0, sizeof(spec));
        spec.crv = curves[c];
        ck_assert(cjose_base64url_decode(ad, strlen(ad), &spec.d, &spec.dlen, &err));
        ck_assert(cjose_base64url_decode(bx, strlen(bx), &spec.x, &spec.xlen, &err));
        ck_assert(cjose_base64url_decode(by, strlen(by), &spec.y, &spec.ylen, &err));
        cjose_jwk_t *from_spec = cjose_jwk_create_EC_spec(&spec, &err);
        ck_assert_msg(NULL != from_spec, "curve %d: a key specification with a d was refused: %s", (int)curves[c], err.message);
        char *from_spec_json = cjose_jwk_to_json(from_spec, true, &err);
        ck_assert(NULL != from_spec_json);
        ck_assert_str_eq(a_json, from_spec_json);
        cjose_get_dealloc()(from_spec_json);
        cjose_jwk_release(from_spec);
        _cjose_cleanse_dealloc(spec.d, spec.dlen);
        cjose_get_dealloc()(spec.x);
        cjose_get_dealloc()(spec.y);

        json_decref(a_obj);
        json_decref(b_obj);
        cjose_get_dealloc()(a_json);
        cjose_get_dealloc()(b_json);
        cjose_jwk_release(a);
        cjose_jwk_release(b);
    }
}
END_TEST

START_TEST(test_cjose_jwk_hkdf)
{
    cjose_err err;

    static const uint8_t ikm[] = "source key material";
    static const uint8_t empty[] = "";
    size_t ikm_len = sizeof(ikm) - 1;

    size_t ephemeral_key_len = 32;
    uint8_t *ephemeral_key = malloc(ephemeral_key_len);
    bool ok = cjose_jwk_hkdf(EVP_sha256(), empty, 0, empty, 0, ikm, ikm_len, ephemeral_key, ephemeral_key_len, &err);
    ck_assert_msg(ok, "Failed to compute HKDF");

    // the following is the expected output of HKDF with the ikm given above,
    // SHA256, no salt, no info, and an extend length of 256 bits, as provided
    // by the Ruby impl. of HKDF found here: https://github.com/jtdowney/hkdf
    const uint8_t expected[] = { 0x0C, 0x23, 0xF4, 0x62, 0x98, 0x9B, 0x7F, 0x77, 0x3E, 0x7C, 0x2F, 0x7C, 0x6B, 0xF4, 0x6B, 0xB7,
                                 0xB9, 0x11, 0x65, 0xC5, 0x92, 0xD1, 0x0C, 0x48, 0xFD, 0x47, 0x94, 0x76, 0x74, 0xB4, 0x14, 0xCE };
    for (int i = 0; i < ephemeral_key_len; i++)
    {
        ck_assert_msg(ephemeral_key[i] == expected[i], "HKDF failed on byte: %d", i);
    }

    // a salt or input key material that has a length and is not there is
    // refused
    err.code = CJOSE_ERR_NONE;
    ck_assert(!cjose_jwk_hkdf(EVP_sha256(), NULL, 16, empty, 0, ikm, ikm_len, ephemeral_key, ephemeral_key_len, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    err.code = CJOSE_ERR_NONE;
    ck_assert(!cjose_jwk_hkdf(EVP_sha256(), empty, 0, empty, 0, NULL, 16, ephemeral_key, ephemeral_key_len, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    free(ephemeral_key);
}
END_TEST

// The keys of the two parties of RFC 7518 Appendix C, each with and without
// its private member: that appendix gives the shared secret Z of the two
static const char *JWK_EC_RFC7518_C_ALICE
    = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0\","
      "\"y\":\"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps\",\"d\":\"0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo\"}";
static const char *JWK_EC_RFC7518_C_ALICE_PUB
    = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0\","
      "\"y\":\"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps\"}";
static const char *JWK_EC_RFC7518_C_BOB
    = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ\","
      "\"y\":\"e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck\",\"d\":\"VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw\"}";
static const char *JWK_EC_RFC7518_C_BOB_PUB
    = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ\","
      "\"y\":\"e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck\"}";

// the key that one party derives with the public key of the other is an oct
// key of 256 bits with the octets that are expected
static void _derived_key_is(cjose_jwk_t *derived, const uint8_t *expected, const char *what, size_t salt_len, cjose_err *err)
{
    ck_assert_msg(NULL != derived, "%s failed for a salt of %zu octets: %s", what, salt_len, err->message);
    ck_assert(CJOSE_JWK_KTY_OCT == cjose_jwk_get_kty(derived, err));
    ck_assert_uint_eq(256, cjose_jwk_get_keysize(derived, err));
    ck_assert_msg(0 == memcmp(expected, cjose_jwk_get_keydata(derived, err), 32), "%s gave another key for a salt of %zu octets",
                  what, salt_len);
    cjose_jwk_release(derived);
}

START_TEST(test_cjose_jwk_derive_ecdh_ephemeral_key)
{
    cjose_err err;
    memset(&err, 0, sizeof(err));

    // HKDF with SHA-256 (RFC 5869) over the Z of RFC 7518 Appendix C, with no
    // info and 32 octets of output, for a salt of the octets 0x01, 0x02 and
    // so on. The values are from the two HMACs of RFC 5869 section 2, written
    // out in Python, which also gives the test case of its Appendix A.1. The
    // first two are the ones that a FIPS provider installed with -pedantic
    // refused as long as cjose made those HMACs itself: the salt was the key
    // of the first, and such a provider wants 112 bits of an HMAC key, which
    // is 14 octets
    static const struct
    {
        size_t salt_len;
        uint8_t key[32];
    } vectors[] = { { 0, { 0x57, 0xB2, 0x50, 0xDF, 0x88, 0x91, 0xF0, 0x17, 0xDF, 0x44, 0x98, 0xAB, 0xD2, 0xC6, 0x68, 0x1E,
                           0xE3, 0xE3, 0x16, 0x87, 0xA3, 0x8A, 0xA6, 0xF6, 0x53, 0xDF, 0xCC, 0xA1, 0x52, 0xCC, 0x56, 0x2A } },
                    { 13, { 0x25, 0xF0, 0x95, 0x49, 0x00, 0x03, 0x2E, 0xC0, 0x78, 0xCD, 0x62, 0xEE, 0xF8, 0xD4, 0x66, 0xE7,
                            0x18, 0xB1, 0x04, 0xF4, 0xDA, 0x82, 0xBD, 0x25, 0xEC, 0xA5, 0xD0, 0xEF, 0x14, 0x1D, 0x4E, 0xC8 } },
                    { 14, { 0x9B, 0x8B, 0x67, 0x58, 0x25, 0xD0, 0x6F, 0x5E, 0x24, 0xDB, 0x11, 0xE0, 0x03, 0x31, 0x0C, 0xB0,
                            0x7E, 0x42, 0xD2, 0xB2, 0xC8, 0x9F, 0x94, 0xDC, 0x54, 0x81, 0xAB, 0xBF, 0x20, 0x1A, 0xD9, 0x57 } },
                    { 32, { 0xCD, 0x0D, 0x9D, 0xD8, 0xA1, 0x5E, 0x44, 0xEA, 0xD5, 0x58, 0x21, 0x03, 0x62, 0x7B, 0x46, 0x0E,
                            0xE5, 0xD4, 0x0A, 0xBF, 0xBB, 0x6F, 0x00, 0xF0, 0x30, 0xDC, 0xB8, 0x56, 0xE5, 0xF4, 0x04, 0xE8 } },
                    { 65, { 0x49, 0xD1, 0xDD, 0xF4, 0x8E, 0x26, 0x76, 0x4C, 0xEB, 0xC0, 0xA9, 0x19, 0x8E, 0xAC, 0x54, 0x26,
                            0x59, 0x80, 0x5D, 0xB2, 0xA8, 0x86, 0x76, 0x62, 0x83, 0xFD, 0x07, 0x30, 0xB7, 0x30, 0xA8, 0x3B } } };
    uint8_t salt[65];
    for (size_t i = 0; i < sizeof(salt); i++)
    {
        salt[i] = (uint8_t)(i + 1);
    }

    cjose_jwk_t *alice = cjose_jwk_import(JWK_EC_RFC7518_C_ALICE, strlen(JWK_EC_RFC7518_C_ALICE), &err);
    cjose_jwk_t *alice_pub = cjose_jwk_import(JWK_EC_RFC7518_C_ALICE_PUB, strlen(JWK_EC_RFC7518_C_ALICE_PUB), &err);
    cjose_jwk_t *bob = cjose_jwk_import(JWK_EC_RFC7518_C_BOB, strlen(JWK_EC_RFC7518_C_BOB), &err);
    cjose_jwk_t *bob_pub = cjose_jwk_import(JWK_EC_RFC7518_C_BOB_PUB, strlen(JWK_EC_RFC7518_C_BOB_PUB), &err);
    ck_assert(NULL != alice && NULL != alice_pub && NULL != bob && NULL != bob_pub);

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++)
    {
        const size_t len = vectors[i].salt_len;
        const uint8_t *s = (0 == len) ? NULL : salt;

        // each party with the public key of the other, and the deprecated name
        _derived_key_is(cjose_jwk_derive_ecdh_ephemeral_key(alice, bob_pub, s, len, &err), vectors[i].key, "Alice", len, &err);
        _derived_key_is(cjose_jwk_derive_ecdh_ephemeral_key(bob, alice_pub, s, len, &err), vectors[i].key, "Bob", len, &err);
        _derived_key_is(cjose_jwk_derive_ecdh_secret(alice, bob_pub, s, len, &err), vectors[i].key, "the deprecated name", len,
                        &err);
    }

    // a salt of no octets is no salt, also where there is a pointer to one
    _derived_key_is(cjose_jwk_derive_ecdh_ephemeral_key(alice, bob_pub, salt, 0, &err), vectors[0].key, "a pointer and no length",
                    0, &err);

    // and one that has a length has to be there
    memset(&err, 0, sizeof(err));
    ck_assert(NULL == cjose_jwk_derive_ecdh_ephemeral_key(alice, bob_pub, NULL, 16, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    cjose_jwk_release(bob_pub);
    cjose_jwk_release(bob);
    cjose_jwk_release(alice_pub);
    cjose_jwk_release(alice);
}
END_TEST

// allocators that remember the blocks they hand out and look into each one as
// it is freed: the keys of the test below have private members made of one
// octet value, so a run of that value in a block on its way out is private key
// material that was not wiped. A block from before the allocators were
// installed is passed on as it is
#define WIPE_MARKER 0xA5
#define WIPE_RUN 16
#define WIPE_BLOCKS 4096

static struct
{
    void *ptr;
    size_t len;
} _wipe_blocks[WIPE_BLOCKS];
static bool _wipe_tracking = false;
static size_t _wipe_tracked = 0;
static size_t _wipe_untracked = 0;
static size_t _wipe_unwiped = 0;
static size_t _wipe_unwiped_len = 0;

static void *_wipe_alloc(size_t len)
{
    // zeroed, so that what an earlier owner left in the memory is not taken
    // for something the owner of this block put there
    void *ptr = calloc(1, len > 0 ? len : 1);
    if (NULL != ptr && _wipe_tracking)
    {
        size_t i = 0;
        while (i < WIPE_BLOCKS && NULL != _wipe_blocks[i].ptr)
        {
            i++;
        }
        if (i < WIPE_BLOCKS)
        {
            _wipe_blocks[i].ptr = ptr;
            _wipe_blocks[i].len = len;
            _wipe_tracked++;
        }
        else
        {
            _wipe_untracked++;
        }
    }
    return ptr;
}

static size_t _wipe_find(const void *ptr)
{
    size_t i = 0;
    while (i < WIPE_BLOCKS && _wipe_blocks[i].ptr != ptr)
    {
        i++;
    }
    return i;
}

static void _wipe_dealloc(void *ptr)
{
    const size_t found = (NULL != ptr) ? _wipe_find(ptr) : WIPE_BLOCKS;
    if (found < WIPE_BLOCKS)
    {
        const size_t len = _wipe_blocks[found].len;
        size_t run = 0;
        for (size_t i = 0; i < len; i++)
        {
            run = (WIPE_MARKER == ((const uint8_t *)ptr)[i]) ? run + 1 : 0;
            if (WIPE_RUN == run)
            {
                if (0 == _wipe_unwiped)
                {
                    _wipe_unwiped_len = len;
                }
                _wipe_unwiped++;
                break;
            }
        }
        _wipe_blocks[found].ptr = NULL;
        _wipe_blocks[found].len = 0;
    }
    free(ptr);
}

static void *_wipe_realloc(void *ptr, size_t len)
{
    if (NULL == ptr)
    {
        return _wipe_alloc(len);
    }
    const size_t found = _wipe_find(ptr);
    if (WIPE_BLOCKS == found)
    {
        return realloc(ptr, len);
    }
    // a block that moves leaves its contents behind: move it by hand, so that
    // the old block is looked into like any other
    void *moved = _wipe_alloc(len);
    if (NULL != moved)
    {
        memcpy(moved, ptr, _wipe_blocks[found].len < len ? _wipe_blocks[found].len : len);
        _wipe_dealloc(ptr);
    }
    return moved;
}

// imports the JWK, and exports and releases the key if there is one, with
// those allocators in place; returns the number of blocks that were freed with
// the marker in them, and reports whether the key was imported and exported
static size_t _wipe_import(const char *json, bool *imported)
{
    cjose_err err;

    memset(_wipe_blocks, 0, sizeof(_wipe_blocks));
    _wipe_tracked = 0;
    _wipe_untracked = 0;
    _wipe_unwiped = 0;
    _wipe_unwiped_len = 0;

    cjose_set_alloc_funcs(_wipe_alloc, _wipe_realloc, _wipe_dealloc);
    _wipe_tracking = true;
    cjose_jwk_t *jwk = cjose_jwk_import(json, strlen(json), &err);
    *imported = false;
    if (NULL != jwk)
    {
        // imported means all of it: a key that cannot be exported has not
        // been through the export either
        char *out = cjose_jwk_to_json(jwk, true, &err);
        if (NULL != out)
        {
            *imported = true;
            _cjose_cleanse_dealloc(out, strlen(out));
        }
        cjose_jwk_release(jwk);
    }
    _wipe_tracking = false;
    // back to the defaults before anything is asserted
    cjose_set_alloc_funcs(NULL, NULL, NULL);

    return _wipe_unwiped;
}

// base64url of len octets of the marker, behind lead octets of zero
static char *_wipe_member(size_t lead, size_t len)
{
    cjose_err err;
    uint8_t raw[2048];
    char *b64u = NULL;
    size_t b64u_len = 0;

    ck_assert(lead + len <= sizeof(raw));
    memset(raw, 0, lead);
    memset(raw + lead, WIPE_MARKER, len);
    ck_assert(cjose_base64url_encode(raw, lead + len, &b64u, &b64u_len, &err));
    return b64u;
}

// the octets of a private key are wiped before the memory that held them is
// released, and that goes for the copies that are made of them while a key is
// built or exported as much as for the key itself. This is about the octets:
// the base64url text of a member in the JSON is another matter, which Jansson
// holds and frees in its own way
START_TEST(test_cjose_jwk_private_key_wiped)
{
    cjose_err err;
    char json[8192];
    bool imported = false;
    size_t unwiped = 0;

    // what OpenSSL frees is seen only if it allocates through the allocators
    // of this test (see main() in check_cjose.c), and without that the part
    // of what follows that is about OpenSSL means nothing
    memset(_wipe_blocks, 0, sizeof(_wipe_blocks));
    _wipe_tracked = 0;
    cjose_set_alloc_funcs(_wipe_alloc, _wipe_realloc, _wipe_dealloc);
    _wipe_tracking = true;
    void *probe = OPENSSL_malloc(1);
    _wipe_tracking = false;
    const bool routed = (1 == _wipe_tracked);
    OPENSSL_free(probe);
    cjose_set_alloc_funcs(NULL, NULL, NULL);
#if defined(__s390__)
    // on s390x, OpenSSL 3.2 and a number of releases after it allocate while
    // the library is being loaded: OPENSSL_cpuid_setup registers an atexit
    // handler for the crypto card device. They take no allocators from anyone
    // after that, so there is nothing main() can do about it. What cjose
    // frees is still looked into there, what OpenSSL frees is not
    (void)routed;
#else
    ck_assert_msg(routed, "OpenSSL does not allocate through the allocators of the test");
#endif

    // EC: "d" on its own, the public key is derived from it
    static const struct
    {
        const char *crv;
        size_t lead;
        size_t len;
    } ec[] = { { "P-256", 0, 32 }, { "P-384", 0, 48 }, { "P-521", 1, 65 }, { "secp256k1", 0, 32 } };
    for (size_t i = 0; i < sizeof(ec) / sizeof(ec[0]); i++)
    {
        char *d = _wipe_member(ec[i].lead, ec[i].len);
        snprintf(json, sizeof(json), "{\"kty\":\"EC\",\"crv\":\"%s\",\"d\":\"%s\"}", ec[i].crv, d);
        cjose_get_dealloc()(d);
        unwiped = _wipe_import(json, &imported);
        ck_assert_msg(imported, "the %s key was refused", ec[i].crv);
        ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
        ck_assert_msg(0 == unwiped, "EC %s: %d freed block(s) held the private key, the first one %d octets long", ec[i].crv,
                      (int)unwiped, (int)_wipe_unwiped_len);
    }

    // OKP: the key is made from a specification, which gives it its "x"
    static const struct
    {
        const char *name;
        cjose_jwk_okp_curve crv;
        size_t len;
    } okp[] = { { "Ed25519", CJOSE_JWK_OKP_ED25519, 32 },
                { "Ed448", CJOSE_JWK_OKP_ED448, 57 },
                { "X25519", CJOSE_JWK_OKP_X25519, 32 },
                { "X448", CJOSE_JWK_OKP_X448, 56 } };
    for (size_t i = 0; i < sizeof(okp) / sizeof(okp[0]); i++)
    {
        uint8_t d[64];
        memset(d, WIPE_MARKER, sizeof(d));
        cjose_jwk_okp_keyspec spec;
        memset(&spec, 0, sizeof(spec));
        spec.crv = okp[i].crv;
        spec.d = d;
        spec.dlen = okp[i].len;
        cjose_jwk_t *jwk = cjose_jwk_create_OKP_spec(&spec, &err);
        ck_assert_msg(NULL != jwk, "cjose_jwk_create_OKP_spec failed for %s: %s", okp[i].name, err.message);
        char *str = cjose_jwk_to_json(jwk, true, &err);
        ck_assert(NULL != str && strlen(str) < sizeof(json));
        memcpy(json, str, strlen(str) + 1);
        _cjose_cleanse_dealloc(str, strlen(str));
        cjose_jwk_release(jwk);

        unwiped = _wipe_import(json, &imported);
        ck_assert_msg(imported, "the %s key was refused", okp[i].name);
        ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
        ck_assert_msg(0 == unwiped, "OKP %s: %d freed block(s) held the private key, the first one %d octets long", okp[i].name,
                      (int)unwiped, (int)_wipe_unwiped_len);
    }

    // RSA: the public members of a real key, and every private member the
    // marker. OpenSSL takes the members as they come
    {
        static const char *const members[] = { "d", "p", "q", "dp", "dq", "qi" };
        cjose_jwk_t *rsa = cjose_jwk_create_RSA_random(2048, NULL, 0, &err);
        ck_assert_msg(NULL != rsa, "cjose_jwk_create_RSA_random failed: %s", err.message);
        char *str = cjose_jwk_to_json(rsa, false, &err);
        ck_assert(NULL != str);
        json_t *obj = json_loads(str, 0, NULL);
        ck_assert(NULL != obj);
        cjose_get_dealloc()(str);
        cjose_jwk_release(rsa);

        // "d" alone, "d" with the factors, and the complete set
        static const size_t counts[] = { 1, 3, 6 };
        for (size_t c = 0; c < sizeof(counts) / sizeof(counts[0]); c++)
        {
            for (size_t m = 0; m < counts[c]; m++)
            {
                char *value = _wipe_member(0, 0 == m ? 255 : 127);
                ck_assert(0 == json_object_set_new(obj, members[m], json_string(value)));
                cjose_get_dealloc()(value);
            }
            str = json_dumps(obj, JSON_COMPACT);
            ck_assert(NULL != str && strlen(str) < sizeof(json));
            memcpy(json, str, strlen(str) + 1);
            cjose_get_dealloc()(str);

            unwiped = _wipe_import(json, &imported);
            ck_assert_msg(imported, "the RSA key with %d private member(s) was refused", (int)counts[c]);
            ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
            ck_assert_msg(0 == unwiped, "RSA with %d private member(s): %d freed block(s) held them, the first one %d octets long",
                          (int)counts[c], (int)unwiped, (int)_wipe_unwiped_len);
        }

        // and a key that is given up on after its members were handed over:
        // a "d" of a size OpenSSL does not make a key of. Whether a given
        // OpenSSL refuses it or not, nothing of it may be left behind
        {
            char *value = _wipe_member(0, 2048);
            ck_assert(0 == json_object_set_new(obj, "d", json_string(value)));
            cjose_get_dealloc()(value);
            str = json_dumps(obj, JSON_COMPACT);
            ck_assert(NULL != str && strlen(str) < sizeof(json));
            memcpy(json, str, strlen(str) + 1);
            cjose_get_dealloc()(str);

            unwiped = _wipe_import(json, &imported);
            ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
            ck_assert_msg(0 == unwiped, "RSA with a d of 2048 octets: %d freed block(s) held it, the first one %d octets long",
                          (int)unwiped, (int)_wipe_unwiped_len);
        }
        json_decref(obj);
    }

#ifdef HAVE_ML_DSA
    // AKP: the seed is the private key
    {
        uint8_t seed[32];
        memset(seed, WIPE_MARKER, sizeof(seed));
        cjose_jwk_akp_keyspec spec;
        memset(&spec, 0, sizeof(spec));
        spec.alg = CJOSE_JWK_AKP_ML_DSA_44;
        spec.priv = seed;
        spec.privlen = sizeof(seed);
        cjose_jwk_t *jwk = cjose_jwk_create_AKP_spec(&spec, &err);
        ck_assert_msg(NULL != jwk, "cjose_jwk_create_AKP_spec failed: %s", err.message);
        char *str = cjose_jwk_to_json(jwk, true, &err);
        ck_assert(NULL != str && strlen(str) < sizeof(json));
        memcpy(json, str, strlen(str) + 1);
        _cjose_cleanse_dealloc(str, strlen(str));
        cjose_jwk_release(jwk);

        unwiped = _wipe_import(json, &imported);
        ck_assert_msg(imported, "the ML-DSA-44 key was refused");
        ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
        ck_assert_msg(0 == unwiped, "ML-DSA-44: %d freed block(s) held the seed, the first one %d octets long", (int)unwiped,
                      (int)_wipe_unwiped_len);
    }
#endif

    // oct: the key is the octets
    {
        char *k = _wipe_member(0, 32);
        snprintf(json, sizeof(json), "{\"kty\":\"oct\",\"k\":\"%s\"}", k);
        cjose_get_dealloc()(k);
        unwiped = _wipe_import(json, &imported);
        ck_assert_msg(imported, "the oct key was refused");
        ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
        ck_assert_msg(0 == unwiped, "oct: %d freed block(s) held the key, the first one %d octets long", (int)unwiped,
                      (int)_wipe_unwiped_len);
    }

    // a private member the decoder gives up on, after it has decoded most of
    // it: on a character outside the alphabet, on one of the other alphabet,
    // and on a single character in front of the padding
    static const char *const tails[] = { "!A", "+A", "A=" };
    for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++)
    {
        char *k = _wipe_member(0, 30);
        snprintf(json, sizeof(json), "{\"kty\":\"oct\",\"k\":\"%s%s\"}", k, tails[i]);
        cjose_get_dealloc()(k);
        unwiped = _wipe_import(json, &imported);
        ck_assert_msg(!imported, "an oct key that ends in \"%s\" was accepted", tails[i]);
        ck_assert(0 < _wipe_tracked && 0 == _wipe_untracked);
        ck_assert_msg(0 == unwiped, "oct key that ends in \"%s\": %d freed block(s) held what was decoded of it", tails[i],
                      (int)unwiped);
    }
}
END_TEST

// allocators that can refuse a block, by its size or by its number, and that
// look at one block on its way out
static struct
{
    size_t refuse_len; // a block of this size is refused, 0 for none
    size_t refuse_nth; // the allocation of this number is refused, 0 for none
    size_t count;      // allocations asked for
    size_t refused;    // and refused
    size_t watch_len;  // the first block of this size is the one looked at, 0 for none
    void *watched;
    size_t watched_freed;   // times that block was freed
    size_t watched_nonzero; // and had something in it at the time
} _fault;

static void *_fault_alloc(size_t len)
{
    _fault.count++;
    if ((0 != _fault.refuse_len && len == _fault.refuse_len) || (0 != _fault.refuse_nth && _fault.count == _fault.refuse_nth))
    {
        _fault.refused++;
        return NULL;
    }
    void *ptr = malloc(len > 0 ? len : 1);
    if (0 != _fault.watch_len && len == _fault.watch_len && NULL == _fault.watched && 0 == _fault.watched_freed)
    {
        _fault.watched = ptr;
    }
    return ptr;
}

static void _fault_dealloc(void *ptr)
{
    if (NULL != ptr && ptr == _fault.watched)
    {
        _fault.watched_freed++;
        for (size_t i = 0; i < _fault.watch_len; i++)
        {
            if (0 != ((const uint8_t *)ptr)[i])
            {
                _fault.watched_nonzero++;
                break;
            }
        }
        _fault.watched = NULL;
    }
    free(ptr);
}

static void *_fault_realloc(void *ptr, size_t len) { return (NULL == ptr) ? _fault_alloc(len) : realloc(ptr, len); }

// a JWK is exported with every member or not at all. What put a member into
// the JSON was not looked at, so that a failure there left the member out and
// the rest came back as the key: a JWK without its "kty" or its "kid", a
// private key without its "d", an EC key without its "y". And what wrote the
// JSON out was Jansson's json_dumps, which can leave a member name, or a part
// of one, out
START_TEST(test_cjose_jwk_to_json_all_members)
{
    cjose_err err;
    static const uint8_t e[] = { 0x01, 0x00, 0x01 };
    static const char *const name[] = { "oct", "EC", "OKP", "RSA", "AKP" };
    cjose_jwk_t *keys[5] = { NULL, NULL, NULL, NULL, NULL };
    size_t nkeys = 0;

    keys[nkeys++] = cjose_jwk_create_oct_random(256, &err);
    keys[nkeys++] = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_256, &err);
    keys[nkeys++] = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_ED25519, &err);
    keys[nkeys++] = cjose_jwk_create_RSA_random(2048, e, sizeof(e), &err);
#ifdef HAVE_ML_DSA
    keys[nkeys++] = cjose_jwk_create_AKP_random(CJOSE_JWK_AKP_ML_DSA_44, &err);
#endif

    for (size_t k = 0; k < nkeys; k++)
    {
        ck_assert_msg(NULL != keys[k], "no %s key: %s", name[k], err.message);
        ck_assert(cjose_jwk_set_kid(keys[k], "the-key", strlen("the-key"), &err));

        for (int priv = 0; priv < 2; priv++)
        {
            char *expected = cjose_jwk_to_json(keys[k], 1 == priv, &err);
            ck_assert_msg(NULL != expected, "cjose_jwk_to_json failed (%s): %s", name[k], err.message);

            // the JSON is Jansson's, and so is the memory a member takes in
            // it: one allocation of Jansson after the other is refused, until
            // the export makes no more of them. Those of cjose and of OpenSSL
            // are let through
            size_t failures = 0;
            for (size_t nth = 1;; nth++)
            {
                memset(&_fault, 0, sizeof(_fault));
                _fault.refuse_nth = nth;
                memset(&err, 0, sizeof(err));
                json_set_alloc_funcs(_fault_alloc, _fault_dealloc);
                char *json = cjose_jwk_to_json(keys[k], 1 == priv, &err);
                // Jansson has the allocators of cjose again before anything
                // is asserted
                cjose_set_alloc_funcs(NULL, NULL, NULL);

                if (0 == _fault.refused)
                {
                    ck_assert_msg(NULL != json, "cjose_jwk_to_json failed (%s): %s", name[k], err.message);
                    ck_assert_str_eq(expected, json);
                    _cjose_cleanse_dealloc(json, strlen(json));
                    break;
                }
                if (NULL == json)
                {
                    ck_assert_msg(CJOSE_ERR_NO_MEMORY == err.code, "error %d for allocation %zu (%s)", (int)err.code, nth, name[k]);
                    failures++;
                }
                else
                {
                    // an allocation that Jansson gets by without
                    ck_assert_msg(0 == strcmp(expected, json),
                                  "allocation %zu failed and the %s key is exported as another text%s%s", nth, name[k],
                                  (1 == priv) ? "" : ": ", (1 == priv) ? "" : json);
                    _cjose_cleanse_dealloc(json, strlen(json));
                }
                ck_assert_msg(nth < 10000, "the export of the %s key never gets by", name[k]);
            }
            // every member is an allocation, and more than one
            ck_assert_msg(failures >= 3, "%zu allocations of the export of the %s key failed it", failures, name[k]);

            _cjose_cleanse_dealloc(expected, strlen(expected));
        }
        cjose_jwk_release(keys[k]);
    }
}
END_TEST

// the octets of a key that did not become a key are wiped like those of one
// that did: they were freed as they were when there was no memory for the JWK
// that was to hold them
START_TEST(test_cjose_jwk_create_oct_wiped_on_failure)
{
    cjose_err err;
    // a size to know the octets of the key by: the first block of it that is
    // asked for is theirs
    uint8_t data[43];
    memset(data, 0xA5, sizeof(data));

    // the random number generator of OpenSSL is set up by its first use, with
    // blocks of every size, and does not get over one of them being refused:
    // it is used here first, should nothing before this test have done so
    cjose_jwk_t *first = cjose_jwk_create_oct_random(8 * sizeof(data), &err);
    ck_assert_msg(NULL != first, "cjose_jwk_create_oct_random failed: %s", err.message);
    cjose_jwk_release(first);

    for (int drawn = 0; drawn < 2; drawn++)
    {
        memset(&_fault, 0, sizeof(_fault));
        _fault.refuse_len = sizeof(cjose_jwk_t);
        _fault.watch_len = sizeof(data);
        memset(&err, 0, sizeof(err));
        cjose_set_alloc_funcs(_fault_alloc, _fault_realloc, _fault_dealloc);
        cjose_jwk_t *jwk = (1 == drawn) ? cjose_jwk_create_oct_random(8 * sizeof(data), &err)
                                        : cjose_jwk_create_oct_spec(data, sizeof(data), &err);
        // back to the defaults before anything is asserted
        cjose_set_alloc_funcs(NULL, NULL, NULL);
        ERR_clear_error();

        const char *what = (1 == drawn) ? "cjose_jwk_create_oct_random" : "cjose_jwk_create_oct_spec";
        ck_assert_msg(NULL == jwk, "%s made a key without the memory for it", what);
        ck_assert_msg(CJOSE_ERR_NO_MEMORY == err.code, "%s: error %d", what, (int)err.code);
        ck_assert_msg(1 == _fault.refused, "%s: %zu allocations refused", what, _fault.refused);
        ck_assert_msg(1 == _fault.watched_freed, "%s: the octets of the key were freed %zu times", what, _fault.watched_freed);
        ck_assert_msg(0 == _fault.watched_nonzero, "%s: the octets of the key were freed as they were", what);
    }
}
END_TEST

// RAND_set0_public arrived with OpenSSL 3.1
#if OPENSSL_VERSION_NUMBER >= 0x30100000L
// a key that could not be drawn is an error like any other: it came back as
// NULL with nothing in the error, which is then whatever it was before
START_TEST(test_cjose_jwk_create_oct_random_failure)
{
    cjose_err err;

    // the test random number generator of OpenSSL generates nothing until it
    // is set up to
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    ck_assert(NULL != rand);
    EVP_RAND_CTX *ctx = EVP_RAND_CTX_new(rand, NULL);
    EVP_RAND_free(rand);
    ck_assert(NULL != ctx);

    // it is the public generator of this thread for this one call only:
    // OpenSSL owns it from here and makes its own again when it finds none
    memset(&err, 0, sizeof(err));
    ck_assert(1 == RAND_set0_public(NULL, ctx));
    cjose_jwk_t *jwk = cjose_jwk_create_oct_random(256, &err);
    ck_assert(1 == RAND_set0_public(NULL, NULL));
    ERR_clear_error();

    ck_assert_msg(NULL == jwk, "a key without a random number generator");
    ck_assert_int_eq(CJOSE_ERR_CRYPTO, err.code);

    // and with the generator back
    jwk = cjose_jwk_create_oct_random(256, &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_create_oct_random failed: %s", err.message);
    cjose_jwk_release(jwk);
}
END_TEST
#endif

START_TEST(test_cjose_jwk_get_and_set_kid)
{
    cjose_err err;

    const char *oldKid = "725cad72-23c6-4bf7-84c3-4583a6cf5fe9";
    const char *newKid = "aec1cebf-ddec-4d5f-8a61-f29e2f68dc41";

    static const char *JWK_BEFORE[] = { // OCT key
                                        "{\"kty\":\"oct\","
                                        "\"kid\":\"725cad72-23c6-4bf7-84c3-4583a6cf5fe9\","
                                        "\"k\":\"wsL6R8uXG4RnsckLggj9Lg-kE5MMSJ8luzIBA8j7WXE\"}",

                                        // EC key
                                        "{\"kty\":\"EC\","
                                        "\"kid\":\"725cad72-23c6-4bf7-84c3-4583a6cf5fe9\","
                                        "\"crv\":\"P-256\","
                                        "\"x\":\"ccXrxIe0aS32y9kBkZFfAh6f7UvdcowtGH5uxCIo7eY\","
                                        "\"y\":\"GGQACnDgoiQvdQTsv1KxNUzOjZgnNoO4wQe_F75-bb0\","
                                        "\"d\":\"hWdoUQvCWta1UQhC0nkTG0fHLFjWpDLv5wucVyq4-HY\"}",

                                        // RSA key
                                        "{\"kty\":\"RSA\","
                                        "\"kid\":\"725cad72-23c6-4bf7-84c3-4583a6cf5fe9\","
                                        "\"e\":\"AQAB\","
                                        "\"n\":\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Im"
                                        "t4EkILfPfZPeUYV6lElCjoY_4GBtQOy_e4RvDSMC0pqt5X4e6mjQvLsaAClkBmh"
                                        "hCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_ekEBUsm0Xq4p6N5D"
                                        "jC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8V"
                                        "FR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0XvWEMXj_zk0YnVTGAGdZeD"
                                        "PwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\"}",

                                        NULL

    };

    static const char *JWK_AFTER[] = { // OCT key
                                       "{\"kty\":\"oct\","
                                       "\"kid\":\"aec1cebf-ddec-4d5f-8a61-f29e2f68dc41\","
                                       "\"k\":\"wsL6R8uXG4RnsckLggj9Lg-kE5MMSJ8luzIBA8j7WXE\"}",

                                       // EC key
                                       "{\"kty\":\"EC\","
                                       "\"kid\":\"aec1cebf-ddec-4d5f-8a61-f29e2f68dc41\","
                                       "\"crv\":\"P-256\","
                                       "\"x\":\"ccXrxIe0aS32y9kBkZFfAh6f7UvdcowtGH5uxCIo7eY\","
                                       "\"y\":\"GGQACnDgoiQvdQTsv1KxNUzOjZgnNoO4wQe_F75-bb0\","
                                       "\"d\":\"hWdoUQvCWta1UQhC0nkTG0fHLFjWpDLv5wucVyq4-HY\"}",

                                       // RSA key
                                       "{\"kty\":\"RSA\","
                                       "\"kid\":\"aec1cebf-ddec-4d5f-8a61-f29e2f68dc41\","
                                       "\"e\":\"AQAB\","
                                       "\"n\":\"zSNO12-ydrm-bheszVm2ZvycKrSV2CN0xqQHPxB4yT8MFlWfopMA2Im"
                                       "t4EkILfPfZPeUYV6lElCjoY_4GBtQOy_e4RvDSMC0pqt5X4e6mjQvLsaAClkBmh"
                                       "hCYd-Vn9XIC3rSeAmBpSJDuwq_RTweXSG0hb_bn5FHf1Bl_ekEBUsm0Xq4p6N5D"
                                       "jC0ImNP74G0qxBVJzu07qsCJzYpifYYoEYkwIY7S4jqyHv55wiuMt89VTl37y8V"
                                       "FR3ll6RPiPFa4Raiminw5wKNJEmrGEukabibspiC0XvWEMXj_zk0YnVTGAGdZeD"
                                       "PwnjYY6JUOJ9KgcYkiQYb9SXetsjSbyheZw\"}",

                                       NULL
    };

    // because stuff happens
    ck_assert(sizeof(JWK_BEFORE) == sizeof(JWK_AFTER));

    const char *kid = NULL;
    char *json = NULL;
    for (int i = 0; JWK_BEFORE[i] != NULL; ++i)
    {
        // import the before state
        cjose_jwk_t *jwk = cjose_jwk_import(JWK_BEFORE[i], strlen(JWK_BEFORE[i]), &err);
        ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t, but got NULL");

        // check that kid was imported correctly
        kid = cjose_jwk_get_kid(jwk, &err);
        ck_assert_msg(!strcmp(kid, oldKid), "match on imported JWK kid failed: %d", i);

        // change the kid
        ck_assert(cjose_jwk_set_kid(jwk, newKid, strlen(newKid), &err));

        // check that the kid was changed
        kid = cjose_jwk_get_kid(jwk, &err);
        ck_assert_msg(!strcmp(kid, newKid), "match on modified JWK kid failed: %d", i);

        // check that the kid is exported correctly
        json = cjose_jwk_to_json(jwk, true, &err);
        ck_assert_msg(!strcmp(json, JWK_AFTER[i]), "match on modified JWK JSON failed: %d", i);

        // freedom!
        cjose_jwk_release(jwk);
        cjose_get_dealloc()(json);
    }
}
END_TEST

// 512-bit RSA test key (modulus and exponent in base64url format)
// Generated for testing weak RSA key rejection per RFC 7518 §3.3
const char *RSA_512_n = "kGiKm3yt90sKJPGUF0hBbHJPOPHG5V5CfDe-YZ0E3D7KvXjBT_IJZR6n8ZKnEwYSVXxKJ6rlx5Vvg5gvq1QQ2w";
const char *RSA_512_e = "AQAB";

START_TEST(test_cjose_jwk_create_RSA_random_weak_keysize)
{
    cjose_err err;
    cjose_jwk_t *jwk = NULL;
    static const uint8_t e[] = "\x01\x00\x01";
    size_t elen = sizeof(e) - 1;

    // Test that 512-bit keys are rejected (< 2048)
    jwk = cjose_jwk_create_RSA_random(512, e, elen, &err);
    ck_assert_msg(NULL == jwk, "expected NULL for 512-bit key, but got a cjose_jwk_t");
    ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);

    // Test that 1024-bit keys are rejected (< 2048)
    jwk = cjose_jwk_create_RSA_random(1024, e, elen, &err);
    ck_assert_msg(NULL == jwk, "expected NULL for 1024-bit key, but got a cjose_jwk_t");
    ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);

    // Test that 2047-bit keys are rejected (< 2048)
    jwk = cjose_jwk_create_RSA_random(2047, e, elen, &err);
    ck_assert_msg(NULL == jwk, "expected NULL for 2047-bit key, but got a cjose_jwk_t");
    ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);

    // Test that 2048-bit keys are accepted (>= 2048)
    jwk = cjose_jwk_create_RSA_random(2048, e, elen, &err);
    ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t for 2048-bit key, but got NULL");
    cjose_jwk_release(jwk);

    // Test that 4096-bit keys are accepted (> 2048)
    jwk = cjose_jwk_create_RSA_random(4096, e, elen, &err);
    ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t for 4096-bit key, but got NULL");
    cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_cjose_jwk_create_RSA_spec_weak_modulus)
{
    cjose_err err;
    cjose_jwk_rsa_keyspec spec;
    cjose_jwk_t *jwk = NULL;

    // Test that 512-bit RSA modulus is rejected
    memset(&spec, 0, sizeof(cjose_jwk_rsa_keyspec));
    ck_assert(cjose_base64url_decode(RSA_512_e, strlen(RSA_512_e), &spec.e, &spec.elen, &err));
    ck_assert(cjose_base64url_decode(RSA_512_n, strlen(RSA_512_n), &spec.n, &spec.nlen, &err));

    jwk = cjose_jwk_create_RSA_spec(&spec, &err);
    ck_assert_msg(NULL == jwk, "expected NULL for 512-bit RSA modulus, but got a cjose_jwk_t");
    ck_assert_int_eq(err.code, CJOSE_ERR_INVALID_ARG);

    // Cleanup
    cjose_get_dealloc()(spec.e);
    cjose_get_dealloc()(spec.n);

    // Test that 2048-bit RSA modulus (existing test data) is accepted
    memset(&spec, 0, sizeof(cjose_jwk_rsa_keyspec));
    ck_assert(cjose_base64url_decode(RSA_e, strlen(RSA_e), &spec.e, &spec.elen, &err));
    ck_assert(cjose_base64url_decode(RSA_n, strlen(RSA_n), &spec.n, &spec.nlen, &err));

    jwk = cjose_jwk_create_RSA_spec(&spec, &err);
    ck_assert_msg(NULL != jwk, "expected a cjose_jwk_t for 2048-bit RSA modulus, but got NULL");
    ck_assert(2048 == jwk->keysize);
    cjose_jwk_release(jwk);

    // Cleanup
    cjose_get_dealloc()(spec.e);
    cjose_get_dealloc()(spec.n);
}
END_TEST

// RFC 8037 Appendix A.6 and A.7: Bob's and the ephemeral X25519 and X448 key
// pairs and the shared secret Z; Bob's private keys are those of RFC 7748
// section 6, whose public keys the RFC 8037 examples use
static const char *RFC8037_X25519_BOB_D = "XasIfmJKikt54X-Lg4AO5m87sSkmGLb9HC-LJ_-I4Os";
static const char *RFC8037_X25519_BOB_X = "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08";
static const char *RFC8037_X25519_EPH_D = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
static const char *RFC8037_X25519_EPH_X = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";
static const char *RFC8037_X25519_Z = "Sl2dW6TOLeFyjjv0gDUPJeB-IclH0Z4zdvCbPB4WF0I";
static const char *RFC8037_X448_BOB_D = "HDBqesKg4uCZCylEcMujOeZFN3KwdYEdj60NHWknwSC7XuiXKw0-ITdMnJIbCdGwNm8QtlFzmS0";
static const char *RFC8037_X448_BOB_X = "PreoKbDNIPW8_AtZm2_sz22kYnEHvbDU80W0MCfYuXL8PjT7QjKhPKcG3LV67D2uB73BxnvzNgk";
static const char *RFC8037_X448_EPH_D = "mo9JJdFRn1d1z0awS1gA1O6e6LrovFVl1JjCjdnJuvV0qUGXRIlzkQBjgqbxJ6sdmsLYwKWYcms";
static const char *RFC8037_X448_EPH_X = "mwj3zDG34-Z9ItWuoSEHSic70rg94Jxj-qc9LCLF2bvINmRyQdlT1AxbEtqIEg1TF3-A5TLEH6A";
static const char *RFC8037_X448_Z = "B__0GBrGzJXsHBapSg900S2iMs5Ap3VSKB0oK7YMC1b9JGTDNVQ5NlIcJEAwhdWaRJpQN1FKh50";

static cjose_jwk_t *_okp_from_b64u(cjose_jwk_okp_curve crv, const char *d, const char *x)
{
    cjose_err err;
    cjose_jwk_okp_keyspec spec;
    memset(&spec, 0, sizeof(spec));
    spec.crv = crv;
    if (NULL != d)
    {
        ck_assert(cjose_base64url_decode(d, strlen(d), &spec.d, &spec.dlen, &err));
    }
    ck_assert(cjose_base64url_decode(x, strlen(x), &spec.x, &spec.xlen, &err));
    cjose_jwk_t *jwk = cjose_jwk_create_OKP_spec(&spec, &err);
    ck_assert_msg(NULL != jwk, "cjose_jwk_create_OKP_spec failed: %s", err.message);
    _cjose_cleanse_dealloc(spec.d, spec.dlen);
    cjose_get_dealloc()(spec.x);
    return jwk;
}

// the ECDH of RFC 8037 Appendix A.6 and A.7, in both directions
static void _ecdh_rfc8037(
    cjose_jwk_okp_curve crv, const char *bob_d, const char *bob_x, const char *eph_d, const char *eph_x, const char *z_b64u)
{
    cjose_err err;
    uint8_t *z = NULL;
    size_t z_len = 0;
    ck_assert(cjose_base64url_decode(z_b64u, strlen(z_b64u), &z, &z_len, &err));

    // the private keys are given together with their public keys, which
    // cjose checks belong together
    cjose_jwk_t *eph = _okp_from_b64u(crv, eph_d, eph_x);
    cjose_jwk_t *eph_pub = _okp_from_b64u(crv, NULL, eph_x);
    cjose_jwk_t *bob = _okp_from_b64u(crv, bob_d, bob_x);
    cjose_jwk_t *bob_pub = _okp_from_b64u(crv, NULL, bob_x);

    // the sender computes Z from the ephemeral private key and Bob's public
    // key, the receiver from Bob's private key and the ephemeral public key
    const cjose_jwk_t *sides[][2] = { { eph, bob_pub }, { bob, eph_pub } };
    for (size_t i = 0; i < 2; i++)
    {
        uint8_t *out = NULL;
        size_t out_len = 0;
        ck_assert_msg(cjose_jwk_derive_ecdh_bits(sides[i][0], sides[i][1], &out, &out_len, &err),
                      "cjose_jwk_derive_ecdh_bits failed (%zu): %s", i, err.message);
        ck_assert_int_eq(z_len, out_len);
        ck_assert(0 == memcmp(z, out, z_len));
        _cjose_cleanse_dealloc(out, out_len);
    }

    // a public-only key cannot be the private side
    uint8_t *out = NULL;
    size_t out_len = 0;
    ck_assert(!cjose_jwk_derive_ecdh_bits(bob_pub, eph_pub, &out, &out_len, &err));

    cjose_jwk_release(eph);
    cjose_jwk_release(eph_pub);
    cjose_jwk_release(bob);
    cjose_jwk_release(bob_pub);
    cjose_get_dealloc()(z);
}

START_TEST(test_cjose_jwk_derive_ecdh_bits_okp)
{
    cjose_err err;

    _ecdh_rfc8037(CJOSE_JWK_OKP_X25519, RFC8037_X25519_BOB_D, RFC8037_X25519_BOB_X, RFC8037_X25519_EPH_D, RFC8037_X25519_EPH_X,
                  RFC8037_X25519_Z);
    _ecdh_rfc8037(CJOSE_JWK_OKP_X448, RFC8037_X448_BOB_D, RFC8037_X448_BOB_X, RFC8037_X448_EPH_D, RFC8037_X448_EPH_X,
                  RFC8037_X448_Z);

    // keys of different types or curves, and the signature curves, do not agree
    cjose_jwk_t *ec = cjose_jwk_create_EC_random(CJOSE_JWK_EC_P_256, &err);
    cjose_jwk_t *x25519 = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_X25519, &err);
    cjose_jwk_t *x25519_peer = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_X25519, &err);
    cjose_jwk_t *x448 = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_X448, &err);
    cjose_jwk_t *ed = cjose_jwk_create_OKP_random(CJOSE_JWK_OKP_ED25519, &err);
    ck_assert(NULL != ec && NULL != x25519 && NULL != x25519_peer && NULL != x448 && NULL != ed);
    const cjose_jwk_t *pairs[][2] = { { ec, x25519 }, { x25519, ec }, { x25519, x448 }, { ed, ed }, { x25519, ed } };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++)
    {
        uint8_t *out = NULL;
        size_t out_len = 0;
        ck_assert_msg(!cjose_jwk_derive_ecdh_bits(pairs[i][0], pairs[i][1], &out, &out_len, &err),
                      "cjose_jwk_derive_ecdh_bits succeeded for mismatched keys (%zu)", i);
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    }
    uint8_t *out = NULL;
    size_t out_len = 0;
    ck_assert(cjose_jwk_derive_ecdh_bits(x25519, x25519_peer, &out, &out_len, &err));
    ck_assert_int_eq(32, out_len);
    _cjose_cleanse_dealloc(out, out_len);

    cjose_jwk_release(ec);
    cjose_jwk_release(x25519);
    cjose_jwk_release(x25519_peer);
    cjose_jwk_release(x448);
    cjose_jwk_release(ed);
}
END_TEST

#ifdef HAVE_ML_DSA

// The ML-DSA JWKs of RFC 9964 Appendix A.1, whose "priv" is the all-zeros seed
// and whose "pub" is therefore reproducible: importing one and exporting it
// again has to give back exactly the public key the RFC prints.

static const char *JWK_AKP_ML_DSA_44
    = "{\"kid\":\"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o\",\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"unH59k"
      "4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lh"
      "uk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls"
      "0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQz"
      "qPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z"
      "_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QG"
      "nDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu"
      "9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7"
      "GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJe"
      "riq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGc"
      "cSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWX"
      "DbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNB"
      "AZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrR"
      "uCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBY"
      "JWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5"
      "nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkL"
      "RJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu6"
      "75ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rx"
      "rid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7"
      "gEWzw4MFRrndjbDQ\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}";

static const char *JWK_AKP_ML_DSA_44_PUBLIC
    = "{\"kid\":\"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o\",\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"unH59k"
      "4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lh"
      "uk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls"
      "0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQz"
      "qPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z"
      "_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QG"
      "nDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu"
      "9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7"
      "GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJe"
      "riq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGc"
      "cSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWX"
      "DbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNB"
      "AZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrR"
      "uCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBY"
      "JWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5"
      "nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkL"
      "RJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu6"
      "75ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rx"
      "rid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7"
      "gEWzw4MFRrndjbDQ\"}";

static const char *JWK_AKP_ML_DSA_65
    = "{\"kid\":\"Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM\",\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"QksvJn"
      "5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8JQquL2619cIq7w1YHj22ZolInH-YsdAkeuUr7m5JkxQqIjg3-2AzV-yy9Nm"
      "fmDVOevkSTAhnNT67RXbs0VaJkgCufSbzkLudVD-_91GQqVa3mk4aKRgy-wD9PyZpOMLzP-opHXlOVOWZ067galJN1h4gPbb"
      "0nvxxPWp7kPN2LDlOzt_tJxzrfvC1PjFQwNSDCm_l-Ju5X2zQtlXyJOTZSLQlCtB2C7jdyoAVwrftUXBFDkisElvgmoKlwBk"
      "s23fU0tfjhwc0LVWXqhGtFQx8GGBQ-zol3e7P2EXmtIClf4KbgYq5u7Lwu848qwaItyTt7EmM2IjxVth64wHlVQruy3GXnIu"
      "rcaGb_qWg764qZmteoPl5uAWwuTDX292Sa071S7GfsHFxue5lydxIYvpVUu6dyfwuExEubCovYMfz_LJd5zNTKMMatdbBJg-"
      "Qd6JPuXznqc1UYC3CccEXCLTOgg_auB6EUdG0b_cy-5bkEOHm7Wi4SDipGNig_ShzUkkot5qSqPZnd2I9IqqToi_0ep2nYLB"
      "B3ny3teW21Qpccoom3aGPt5Zl7fpzhg7Q8zsJ4sQ2SuHRCzgQ1uxYlFx21VUtHAjnFDSoMOkGyo4gH2wcLR7-z59EPPNl51p"
      "ljyNefgCnMSkjrBPyz1wiET-uqi23f8Bq2TVk1jmUFxOwdfLsU7SIS30WOzvwD_gMDexUFpMlEQyL1-Y36kaTLjEWGCi2tx1"
      "FTULttQx5JpryPW6lW5oKw5RMyGpfRliYCiRyQePYqipZGoxOHpvCWhCZIN4meDY7H0RxWWQEpiyCzRQgWkOtMViwao6Jb7w"
      "ZWbLNMebwLJeQJXWunk-gTEeQaMykVJobwDUiX-E_E7fSybVRTZXherY1jrvZKh8C5Gi5VADg5Vs319uN8-dVILRyOOlvjjx"
      "clmsRcn6HEvTvxd9MS7lKm2gI8BXIqhzgnTdqNGwTpmDHPV8hygqJWxWXCltBSSgY6OkGkioMAmXjZjYq_Ya9o6AE7WU_hUd"
      "m-wZmQLExwtJWEIBdDxrUxA9L9JL3weNyQtaGItPjXcheZiNBBbJTUxXwIYLnXtT1M0mHzMqGFFWXVKsN_AIdHyv4yDzY9m-"
      "tuQRfbQ_2K7r5eDOL1Tj8DZ-s8yXG74MMBqOUvlglJNgNcbuPKLRPbSDoN0E3BYkfeDgiUrXy34a5-vU-PkAWCsgAh539wJU"
      "UBxqw90V1Du7eTHFKDJEMSFYwusbPhEX4ZTwoeTHg--8Ysn4HCFWLQ00pfBCteqvMvMflcWwVfTnogcPsJb1bEFVSc3nTzhk"
      "6Ln8J-MplyS0Y5mGBEtVko_WlyeFsoDCWj4hqrgU7L-ww8vsCRSQfskH8lodiLzj0xmugiKjWUXbYq98x1zSnB9dmPy5P3UN"
      "wwMQdpebtR38N9I-jup4Bzok0-JsaOe7EORZ8ld7kAgDWa4K7BAxjc2eD540Apwxs-VLGFVkXbQgYYeDNG2tW1Xt20-XezJq"
      "ZVUl6-IZXsqc7DijwNInO3fT5o8ZAcLKUUlzSlEXe8sIlHaxjLoJ-oubRtlKKUbzWOHeyxmYZSxYqQhSQj4sheedGXJEYWJ-"
      "Y5DRqB-xpy-cftxL10fdXIUhe1hWFBAoQU3b5xRY8KCytYnfLhsFF4O49xhnax3vuumLpJbCqTXpLureoKg5PvWfnpFPB0P-"
      "ZWQN35mBzqbb3ZV6U0rU55DvyXTuiZOK2Z1TxbaAd1OZMmg0cpuzewgueV-Nh_UubIqNto5RXCd7vqgqdXDUKAiWyYegYIkD"
      "4wbGMqIjxV8Oo2ggOcSj9UQPS1rD5u0rLckAzsxyty9Q5JsmKa0w8Eh7Jwe4Yob4xPVWWbJfm916avRgzDxXo5gmY7txdGFY"
      "HhlolJKdhBU9h6f0gtKEtbiUzhp4IWsqAR8riHQs7lLVEz6P537a4kL1r5FjfDf_yjJDBQmy_kdWMDqaNln-MlKK8eENjUO-"
      "qZGy0Ql4bMZtNbHXjfJUuSzapA-RqYfkqSLKgQUOW8NTDKhUk73yqCU3TQqDEKaGAoTsPscyMm7u_8QrvUK8kbc-XnxrWZ0B"
      "ZJBjdinzh2w-QvjbWQ5mqFp4OMgY94__tIU8vvCUNJiYA1RdyodlfPfH5-avpxOCvBD6C7ZIDyQ-6huGEQEAb6DP8ydWIZQ8"
      "xY603DoEKKXkJWcP6CJo3nHFEdj_vcEbDQ-WESDpcQFa1fRIiGuALj-sEWcjGdSHyE8QATOcuWl4TLVzRPKAf4tCXx1zyvhJ"
      "bXQu0jf0yfzVpOhPun4n-xqK4SxPBCeuJOkQ2VG9jDXWH4pnjbAcrqjveJqVti7huMXTLGuqU2uoihBw6mGqu_WSlOP2-XTE"
      "yRyvxbv2t-z9V6GPt1V9ceBukA0oGwtJqgD-q7NXFK8zhw7desI5PZMXf3nuVgbJ3xdvAlzkmm5f9RoqQS6_hqwPQEcclq1M"
      "EZ3yML5hc99TDtZWy9gGkhR0Hs3QJxxgP7bEqGFP-HjTPnJsrGaT6TjKP7qCxJlcFKLUr5AU_kxMULeUysWWtSGJ9mpxBvsy"
      "W1Juo\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}";

static const char *JWK_AKP_ML_DSA_65_PUBLIC
    = "{\"kid\":\"Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM\",\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"QksvJn"
      "5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8JQquL2619cIq7w1YHj22ZolInH-YsdAkeuUr7m5JkxQqIjg3-2AzV-yy9Nm"
      "fmDVOevkSTAhnNT67RXbs0VaJkgCufSbzkLudVD-_91GQqVa3mk4aKRgy-wD9PyZpOMLzP-opHXlOVOWZ067galJN1h4gPbb"
      "0nvxxPWp7kPN2LDlOzt_tJxzrfvC1PjFQwNSDCm_l-Ju5X2zQtlXyJOTZSLQlCtB2C7jdyoAVwrftUXBFDkisElvgmoKlwBk"
      "s23fU0tfjhwc0LVWXqhGtFQx8GGBQ-zol3e7P2EXmtIClf4KbgYq5u7Lwu848qwaItyTt7EmM2IjxVth64wHlVQruy3GXnIu"
      "rcaGb_qWg764qZmteoPl5uAWwuTDX292Sa071S7GfsHFxue5lydxIYvpVUu6dyfwuExEubCovYMfz_LJd5zNTKMMatdbBJg-"
      "Qd6JPuXznqc1UYC3CccEXCLTOgg_auB6EUdG0b_cy-5bkEOHm7Wi4SDipGNig_ShzUkkot5qSqPZnd2I9IqqToi_0ep2nYLB"
      "B3ny3teW21Qpccoom3aGPt5Zl7fpzhg7Q8zsJ4sQ2SuHRCzgQ1uxYlFx21VUtHAjnFDSoMOkGyo4gH2wcLR7-z59EPPNl51p"
      "ljyNefgCnMSkjrBPyz1wiET-uqi23f8Bq2TVk1jmUFxOwdfLsU7SIS30WOzvwD_gMDexUFpMlEQyL1-Y36kaTLjEWGCi2tx1"
      "FTULttQx5JpryPW6lW5oKw5RMyGpfRliYCiRyQePYqipZGoxOHpvCWhCZIN4meDY7H0RxWWQEpiyCzRQgWkOtMViwao6Jb7w"
      "ZWbLNMebwLJeQJXWunk-gTEeQaMykVJobwDUiX-E_E7fSybVRTZXherY1jrvZKh8C5Gi5VADg5Vs319uN8-dVILRyOOlvjjx"
      "clmsRcn6HEvTvxd9MS7lKm2gI8BXIqhzgnTdqNGwTpmDHPV8hygqJWxWXCltBSSgY6OkGkioMAmXjZjYq_Ya9o6AE7WU_hUd"
      "m-wZmQLExwtJWEIBdDxrUxA9L9JL3weNyQtaGItPjXcheZiNBBbJTUxXwIYLnXtT1M0mHzMqGFFWXVKsN_AIdHyv4yDzY9m-"
      "tuQRfbQ_2K7r5eDOL1Tj8DZ-s8yXG74MMBqOUvlglJNgNcbuPKLRPbSDoN0E3BYkfeDgiUrXy34a5-vU-PkAWCsgAh539wJU"
      "UBxqw90V1Du7eTHFKDJEMSFYwusbPhEX4ZTwoeTHg--8Ysn4HCFWLQ00pfBCteqvMvMflcWwVfTnogcPsJb1bEFVSc3nTzhk"
      "6Ln8J-MplyS0Y5mGBEtVko_WlyeFsoDCWj4hqrgU7L-ww8vsCRSQfskH8lodiLzj0xmugiKjWUXbYq98x1zSnB9dmPy5P3UN"
      "wwMQdpebtR38N9I-jup4Bzok0-JsaOe7EORZ8ld7kAgDWa4K7BAxjc2eD540Apwxs-VLGFVkXbQgYYeDNG2tW1Xt20-XezJq"
      "ZVUl6-IZXsqc7DijwNInO3fT5o8ZAcLKUUlzSlEXe8sIlHaxjLoJ-oubRtlKKUbzWOHeyxmYZSxYqQhSQj4sheedGXJEYWJ-"
      "Y5DRqB-xpy-cftxL10fdXIUhe1hWFBAoQU3b5xRY8KCytYnfLhsFF4O49xhnax3vuumLpJbCqTXpLureoKg5PvWfnpFPB0P-"
      "ZWQN35mBzqbb3ZV6U0rU55DvyXTuiZOK2Z1TxbaAd1OZMmg0cpuzewgueV-Nh_UubIqNto5RXCd7vqgqdXDUKAiWyYegYIkD"
      "4wbGMqIjxV8Oo2ggOcSj9UQPS1rD5u0rLckAzsxyty9Q5JsmKa0w8Eh7Jwe4Yob4xPVWWbJfm916avRgzDxXo5gmY7txdGFY"
      "HhlolJKdhBU9h6f0gtKEtbiUzhp4IWsqAR8riHQs7lLVEz6P537a4kL1r5FjfDf_yjJDBQmy_kdWMDqaNln-MlKK8eENjUO-"
      "qZGy0Ql4bMZtNbHXjfJUuSzapA-RqYfkqSLKgQUOW8NTDKhUk73yqCU3TQqDEKaGAoTsPscyMm7u_8QrvUK8kbc-XnxrWZ0B"
      "ZJBjdinzh2w-QvjbWQ5mqFp4OMgY94__tIU8vvCUNJiYA1RdyodlfPfH5-avpxOCvBD6C7ZIDyQ-6huGEQEAb6DP8ydWIZQ8"
      "xY603DoEKKXkJWcP6CJo3nHFEdj_vcEbDQ-WESDpcQFa1fRIiGuALj-sEWcjGdSHyE8QATOcuWl4TLVzRPKAf4tCXx1zyvhJ"
      "bXQu0jf0yfzVpOhPun4n-xqK4SxPBCeuJOkQ2VG9jDXWH4pnjbAcrqjveJqVti7huMXTLGuqU2uoihBw6mGqu_WSlOP2-XTE"
      "yRyvxbv2t-z9V6GPt1V9ceBukA0oGwtJqgD-q7NXFK8zhw7desI5PZMXf3nuVgbJ3xdvAlzkmm5f9RoqQS6_hqwPQEcclq1M"
      "EZ3yML5hc99TDtZWy9gGkhR0Hs3QJxxgP7bEqGFP-HjTPnJsrGaT6TjKP7qCxJlcFKLUr5AU_kxMULeUysWWtSGJ9mpxBvsy"
      "W1Juo\"}";

static const char *JWK_AKP_ML_DSA_87
    = "{\"kid\":\"tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU\",\"kty\":\"AKP\",\"alg\":\"ML-DSA-87\",\"pub\":\"5F_8jM"
      "c9uIXcZi5ioYzY44AylxF_pWWIFKmFtf8dt7Roz8gruSnx2Gt37RT1rhamU2h3LOUZEkEBBeBFaXWukf22Q7US8STV5gvWi4"
      "x-Mf4Bx7DcZa5HBQHMVlpuHfz8_RJWVDPEr-3VEYIeLpYQxFJ14oNt7jXO1p1--mcv0eQxi-9etuiX6LRRqiAt7QQrKq73en"
      "vj9pkUbaIpqL2z_6SWRFln51IXv7yQSPmVZEPYcx-DPrMN4Q2slv_-fPZeoERcPjHoYB4TO-ahAHZP4xluJncmRB8xdR-_mm"
      "9YgGRPTnJ15X3isPEF5NsFXVDdHJyTT931NbjeKLDHTARJ8iLNLtC7j7x3XM7oyUBmW0D3EvT34AdQ6eHkzZz_JdGUXD6byl"
      "PM1PEu7nWBhW69aPJoRZVuPnvrdh8P51vdMb_i-gGBEzl7OHvVnWKmi4r3-iRauTLmn3eOLO79ITBPu4CZ6hPY6lfBgTGXov"
      "da4lEHW1Ha04-FNmnp1fmKNlUJiUGZOhWUhg-6cf5TDuXCn1jyl4r2iMy3Wlg4o1nBEumOJahYOsjawfhh_Vjir7pd5aUuAg"
      "kE9bQrwIdONb788-YRloR2jzbgCPBHEhd86-YnYHOB5W6q7hYcFym43lHb3kdNSMxoJJ6icWK4eZPmDITtbMZCPLNnbZ61Cy"
      "yrWjoEnvExOB1iP6b7y8nbHnzAJeoEGLna0sxszU6V-izsJP7spwMYp1Fxa3IT9j7b9lpjM4NX-Dj5TsBxgiwkhRJIiFEHs9"
      "HE6SRnjHYU6hrwOBBGGfKuNylAvs-mninLtf9sPiCke-Sk90usNMEzwApqcGrMxv_T2OT71pqZcE4Sg8hQ2MWNHldTzZWHuD"
      "xMNGy5pYE3IT7BCDTGat_iu1xQGo7y7K3Rtnej3xpt64br8HIsT1Aw4g-QGN1bb8U-6iT9kre1tAJf6umW0-SP1MZQ2C261-"
      "r5NmOWmFEvJiU9LvaEfIUY6FZcyaVJXG__V83nMjiCxUp9tHCrLa-P_Sv3lPp8aS2ef71TLuzB14gOLKCzIWEovii0qfHRUf"
      "rJeAiwvZi3tDphKprIZYEr_qxvR0YCd4QLUqOwh_kWynztwPdo6ivRnqIRVfhLSgTEAArSrgWHFU1WC8Ckd6T5MpqJhN0x6x"
      "8qBePZGHAdYwz8qa9h7wiNLFWBrLRj5DmQLl1CVxnpVrjW33MFso4P8n060N4ghdKSSZsZozkNQ5b7O6yajYy-rSp6QpD8ms"
      "b8oEX5imFKRaOcviQ2D4TRT45HJxKs63Tb9FtT1JoORzfkdv_E1bL3zSR6oYbTt2Stnpz-7kVqc8KR2N45EkFKxDkRw3IXOt"
      "e0cq81xoU87S_ntf4KiVZaszuqb2XN2SgxnXBl4EDnpehPmqkD92SAlLrQcTaxaSe47G28K-8MwoVt4eeVkj4UEsSfJN7rbC"
      "H2yKl2XJx5huDaS0xn2ODQyNRmgk-5I9hXMUiZDNLvEzx4zuyrcu2d0oXFo3ZoUtVFNCB__TQCf2x27ej9GjLXLDAEi7qnl9"
      "Xfb94n0IfeVyGte3-j6NP3DWv8OrLiUjNTaLv6Fay1yzfUaU6LI86-Jd6ckloiGhg7kE0_hd-ZKakZxU1vh0Vzc6DW7MFAPk"
      "y75iCZlDXoBpZjTNGo5HR-mCW_ozblu60U9zZA8bn-voANuu_hYwxh-uY1sHTFZOqp2xicnnMChz_GTm1Je8XCkICYegeiHU"
      "ryEHA6T6B_L9gW8S_R4ptMD0Sv6b1KHqqKeubwKltCWPUsr2En9iYypnz06DEL5Wp8KMhrLid2AMPpLI0j1CWGJExXHpBWjf"
      "IC8vbYH4YKVl-euRo8eDcuKosb5hxUGM9Jvy1siVXUpIKpkZt2YLP5pEBP_EVOoHPh5LJomrLMpORr1wBKbEkfom7npX1g81"
      "7bK4IeYmZELI8zXUUtUkx3LgNTckwjx90Vt6oVXpFEICIUDF_LAVMUftzz6JUvbwOZo8iAZqcnVslAmRXeY_ZPp5eEHFfHls"
      "b8VQ73Rd_p8XlFf5R1WuWiUGp2TzJ-VQvj3BTdQfOwSxR9RUk4xjqNabLqTFcQ7As246bHJXH6XVnd4DbEIDPfNa8FaWb_DN"
      "EgQAiXGqa6n7l7aFq5_6Kp0XeBBM0sOzJt4fy8JC6U0DEcMnWxKFDtMM7q06LubQYFCEEdQ5b1Qh2LbQZ898tegmeF--EZ4F"
      "4hvYebZPV8sM0ZcsKBXyCr585qs00PRxr0S6rReekGRBIvXzMojmid3dxc6DPpdV3x5zxlxaIBxO3i_6axknSSdxnS04_bem"
      "WqQ3CLf6mpSqfTIQJT1407GB4QINAAC9Ch3AXUR_n1jr64TGWzbIr8uDcnoVCJlOgmlXpmOwubigAzJattbWRi7k4QYBnA3_"
      "4QMjt73n2Co4-F_Qh4boYLpmwWG2SwcIw2PeXGr2LY2zwkPR4bcSyx1Z6UK5trQpWlpQCxgsvV_RvGzpN22RtHoihPH74K0c"
      "BIzCz7tK-jqeuWl1A7af7KmQ66fpRBr5ykTLOsa17WblkcIB_jDvqKfEcdxhPWJUwmOo4TIQS-xH8arLOy_NQFG2m14_yxwU"
      "emXC-QxLUYi6_FIcqwPBKjCdpQtadRdyftQSKO0SP-GxUvamMZzWI780rXuOBkq5kyYLy9QF9bf_-bL6QLpe1WMCQlOeXZaC"
      "PoncgYoT0WZ17jB52Xb2lPWsyXYK54npszkbKJ4OIqfvF8xqRXcVe22VwJuqT9Uy4-4KKQgQ7TXla7Gdm2H7mKl8YXQlsGCT"
      "2Ypc8O4t0Sfw7qYAuaDGf752Hbm3fl1bupcB2huIPlIaDP6IRR9XvTYIW2flbwYfhKLmoVKnG85uUi2qtqCjPOIuU3-peT0o"
      "thfmwKQXaoOqO-V4r6wPL1VHxVFtIYmEdVt0RccUOvpOVR_OAHG9uHOzTmueK5557Qxp0ojtZCHyN-hgoMZJLrvdKkTCxPNo"
      "2-mZQbHoVh2FnThZ9JbO49dB8lKXP4_MU5xAnjXMgKXtbfI8w6ZWATE_XWgf2VQMUpGp4wpy44yWQTxHxh_4T9540BGwG0FU"
      "0bkgrwA_erseGZnepqdmz5_ScCs84O5Xr5MbYhJLCGGxY6O5GqS-ooB2w0Mt87KbbE4bpYje9CAHH8FX3pDrJyLsyasA3zxm"
      "k4OmGpG7Z70ofONJtHRe56R5287vFmuazEEutXn81kNzB-3aJT1ga3vnWZw4CSvFKoWYSA7auLgrHSHFZdITfOrgtmQmGbFh"
      "M9kSBdY1UCnpzf65oos3PZWRa2twfUxxLAnPNtrxpRGyvtsapw7ljUagZmuyh3hLCjhAxYmnoE1dbyIWvpCqSlEtVjL1yb_n"
      "uLEzgvmZuV02fHxGuWgHTOMVGXpf81Rce3eoBK3lapW1wkzezlk3tcA2bZOtA9qbxdsbVR37kemzQ9K1e3Y0OWhtSj\",\"pri"
      "v\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}";

static const char *JWK_AKP_ML_DSA_87_PUBLIC
    = "{\"kid\":\"tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU\",\"kty\":\"AKP\",\"alg\":\"ML-DSA-87\",\"pub\":\"5F_8jM"
      "c9uIXcZi5ioYzY44AylxF_pWWIFKmFtf8dt7Roz8gruSnx2Gt37RT1rhamU2h3LOUZEkEBBeBFaXWukf22Q7US8STV5gvWi4"
      "x-Mf4Bx7DcZa5HBQHMVlpuHfz8_RJWVDPEr-3VEYIeLpYQxFJ14oNt7jXO1p1--mcv0eQxi-9etuiX6LRRqiAt7QQrKq73en"
      "vj9pkUbaIpqL2z_6SWRFln51IXv7yQSPmVZEPYcx-DPrMN4Q2slv_-fPZeoERcPjHoYB4TO-ahAHZP4xluJncmRB8xdR-_mm"
      "9YgGRPTnJ15X3isPEF5NsFXVDdHJyTT931NbjeKLDHTARJ8iLNLtC7j7x3XM7oyUBmW0D3EvT34AdQ6eHkzZz_JdGUXD6byl"
      "PM1PEu7nWBhW69aPJoRZVuPnvrdh8P51vdMb_i-gGBEzl7OHvVnWKmi4r3-iRauTLmn3eOLO79ITBPu4CZ6hPY6lfBgTGXov"
      "da4lEHW1Ha04-FNmnp1fmKNlUJiUGZOhWUhg-6cf5TDuXCn1jyl4r2iMy3Wlg4o1nBEumOJahYOsjawfhh_Vjir7pd5aUuAg"
      "kE9bQrwIdONb788-YRloR2jzbgCPBHEhd86-YnYHOB5W6q7hYcFym43lHb3kdNSMxoJJ6icWK4eZPmDITtbMZCPLNnbZ61Cy"
      "yrWjoEnvExOB1iP6b7y8nbHnzAJeoEGLna0sxszU6V-izsJP7spwMYp1Fxa3IT9j7b9lpjM4NX-Dj5TsBxgiwkhRJIiFEHs9"
      "HE6SRnjHYU6hrwOBBGGfKuNylAvs-mninLtf9sPiCke-Sk90usNMEzwApqcGrMxv_T2OT71pqZcE4Sg8hQ2MWNHldTzZWHuD"
      "xMNGy5pYE3IT7BCDTGat_iu1xQGo7y7K3Rtnej3xpt64br8HIsT1Aw4g-QGN1bb8U-6iT9kre1tAJf6umW0-SP1MZQ2C261-"
      "r5NmOWmFEvJiU9LvaEfIUY6FZcyaVJXG__V83nMjiCxUp9tHCrLa-P_Sv3lPp8aS2ef71TLuzB14gOLKCzIWEovii0qfHRUf"
      "rJeAiwvZi3tDphKprIZYEr_qxvR0YCd4QLUqOwh_kWynztwPdo6ivRnqIRVfhLSgTEAArSrgWHFU1WC8Ckd6T5MpqJhN0x6x"
      "8qBePZGHAdYwz8qa9h7wiNLFWBrLRj5DmQLl1CVxnpVrjW33MFso4P8n060N4ghdKSSZsZozkNQ5b7O6yajYy-rSp6QpD8ms"
      "b8oEX5imFKRaOcviQ2D4TRT45HJxKs63Tb9FtT1JoORzfkdv_E1bL3zSR6oYbTt2Stnpz-7kVqc8KR2N45EkFKxDkRw3IXOt"
      "e0cq81xoU87S_ntf4KiVZaszuqb2XN2SgxnXBl4EDnpehPmqkD92SAlLrQcTaxaSe47G28K-8MwoVt4eeVkj4UEsSfJN7rbC"
      "H2yKl2XJx5huDaS0xn2ODQyNRmgk-5I9hXMUiZDNLvEzx4zuyrcu2d0oXFo3ZoUtVFNCB__TQCf2x27ej9GjLXLDAEi7qnl9"
      "Xfb94n0IfeVyGte3-j6NP3DWv8OrLiUjNTaLv6Fay1yzfUaU6LI86-Jd6ckloiGhg7kE0_hd-ZKakZxU1vh0Vzc6DW7MFAPk"
      "y75iCZlDXoBpZjTNGo5HR-mCW_ozblu60U9zZA8bn-voANuu_hYwxh-uY1sHTFZOqp2xicnnMChz_GTm1Je8XCkICYegeiHU"
      "ryEHA6T6B_L9gW8S_R4ptMD0Sv6b1KHqqKeubwKltCWPUsr2En9iYypnz06DEL5Wp8KMhrLid2AMPpLI0j1CWGJExXHpBWjf"
      "IC8vbYH4YKVl-euRo8eDcuKosb5hxUGM9Jvy1siVXUpIKpkZt2YLP5pEBP_EVOoHPh5LJomrLMpORr1wBKbEkfom7npX1g81"
      "7bK4IeYmZELI8zXUUtUkx3LgNTckwjx90Vt6oVXpFEICIUDF_LAVMUftzz6JUvbwOZo8iAZqcnVslAmRXeY_ZPp5eEHFfHls"
      "b8VQ73Rd_p8XlFf5R1WuWiUGp2TzJ-VQvj3BTdQfOwSxR9RUk4xjqNabLqTFcQ7As246bHJXH6XVnd4DbEIDPfNa8FaWb_DN"
      "EgQAiXGqa6n7l7aFq5_6Kp0XeBBM0sOzJt4fy8JC6U0DEcMnWxKFDtMM7q06LubQYFCEEdQ5b1Qh2LbQZ898tegmeF--EZ4F"
      "4hvYebZPV8sM0ZcsKBXyCr585qs00PRxr0S6rReekGRBIvXzMojmid3dxc6DPpdV3x5zxlxaIBxO3i_6axknSSdxnS04_bem"
      "WqQ3CLf6mpSqfTIQJT1407GB4QINAAC9Ch3AXUR_n1jr64TGWzbIr8uDcnoVCJlOgmlXpmOwubigAzJattbWRi7k4QYBnA3_"
      "4QMjt73n2Co4-F_Qh4boYLpmwWG2SwcIw2PeXGr2LY2zwkPR4bcSyx1Z6UK5trQpWlpQCxgsvV_RvGzpN22RtHoihPH74K0c"
      "BIzCz7tK-jqeuWl1A7af7KmQ66fpRBr5ykTLOsa17WblkcIB_jDvqKfEcdxhPWJUwmOo4TIQS-xH8arLOy_NQFG2m14_yxwU"
      "emXC-QxLUYi6_FIcqwPBKjCdpQtadRdyftQSKO0SP-GxUvamMZzWI780rXuOBkq5kyYLy9QF9bf_-bL6QLpe1WMCQlOeXZaC"
      "PoncgYoT0WZ17jB52Xb2lPWsyXYK54npszkbKJ4OIqfvF8xqRXcVe22VwJuqT9Uy4-4KKQgQ7TXla7Gdm2H7mKl8YXQlsGCT"
      "2Ypc8O4t0Sfw7qYAuaDGf752Hbm3fl1bupcB2huIPlIaDP6IRR9XvTYIW2flbwYfhKLmoVKnG85uUi2qtqCjPOIuU3-peT0o"
      "thfmwKQXaoOqO-V4r6wPL1VHxVFtIYmEdVt0RccUOvpOVR_OAHG9uHOzTmueK5557Qxp0ojtZCHyN-hgoMZJLrvdKkTCxPNo"
      "2-mZQbHoVh2FnThZ9JbO49dB8lKXP4_MU5xAnjXMgKXtbfI8w6ZWATE_XWgf2VQMUpGp4wpy44yWQTxHxh_4T9540BGwG0FU"
      "0bkgrwA_erseGZnepqdmz5_ScCs84O5Xr5MbYhJLCGGxY6O5GqS-ooB2w0Mt87KbbE4bpYje9CAHH8FX3pDrJyLsyasA3zxm"
      "k4OmGpG7Z70ofONJtHRe56R5287vFmuazEEutXn81kNzB-3aJT1ga3vnWZw4CSvFKoWYSA7auLgrHSHFZdITfOrgtmQmGbFh"
      "M9kSBdY1UCnpzf65oos3PZWRa2twfUxxLAnPNtrxpRGyvtsapw7ljUagZmuyh3hLCjhAxYmnoE1dbyIWvpCqSlEtVjL1yb_n"
      "uLEzgvmZuV02fHxGuWgHTOMVGXpf81Rce3eoBK3lapW1wkzezlk3tcA2bZOtA9qbxdsbVR37kemzQ9K1e3Y0OWhtSj\"}";

// the 32 zero octets of the RFC's seed, base64url encoded
static const char *AKP_ZERO_SEED_B64U = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#endif // HAVE_ML_DSA

#ifdef HAVE_ML_DSA

// the three RFC 9964 JWKs, their algorithm and the public key length FIPS 204
// fixes for it
static const struct
{
    const char **jwk;
    const char **jwk_public;
    cjose_jwk_akp_alg alg;
    size_t publen;
} AKP_VECTORS[] = {
    { &JWK_AKP_ML_DSA_44, &JWK_AKP_ML_DSA_44_PUBLIC, CJOSE_JWK_AKP_ML_DSA_44, 1312 },
    { &JWK_AKP_ML_DSA_65, &JWK_AKP_ML_DSA_65_PUBLIC, CJOSE_JWK_AKP_ML_DSA_65, 1952 },
    { &JWK_AKP_ML_DSA_87, &JWK_AKP_ML_DSA_87_PUBLIC, CJOSE_JWK_AKP_ML_DSA_87, 2592 },
};

// the value of a string member of a JWK's JSON, or NULL
static char *_akp_member(const char *jwk_json, const char *name)
{
    json_t *j = json_loads(jwk_json, 0, NULL);
    ck_assert(NULL != j);
    json_t *m = json_object_get(j, name);
    char *out = NULL;
    if (NULL != m)
    {
        // strdup is POSIX rather than C17, and the tests build with -pedantic
        const char *v = json_string_value(m);
        ck_assert(NULL != v);
        out = malloc(strlen(v) + 1);
        ck_assert(NULL != out);
        strcpy(out, v);
    }
    json_decref(j);
    return out;
}

START_TEST(test_cjose_jwk_akp_rfc9964_vectors)
{
    cjose_err err;

    for (size_t i = 0; i < sizeof(AKP_VECTORS) / sizeof(AKP_VECTORS[0]); i++)
    {
        const char *json = *AKP_VECTORS[i].jwk;

        cjose_jwk_t *jwk = cjose_jwk_import(json, strlen(json), &err);
        ck_assert_msg(NULL != jwk, "cjose_jwk_import failed (%zu): %s", i, err.message);
        ck_assert_int_eq(CJOSE_JWK_KTY_AKP, cjose_jwk_get_kty(jwk, &err));
        ck_assert_int_eq(AKP_VECTORS[i].alg, cjose_jwk_AKP_get_alg(jwk, &err));
        ck_assert_int_eq(AKP_VECTORS[i].publen * 8, cjose_jwk_get_keysize(jwk, &err));

        // the private export gives back the RFC's own "pub" and "priv"
        char *all = cjose_jwk_to_json(jwk, true, &err);
        ck_assert_msg(NULL != all, "cjose_jwk_to_json failed: %s", err.message);
        char *want_pub = _akp_member(json, "pub");
        char *got_pub = _akp_member(all, "pub");
        char *got_priv = _akp_member(all, "priv");
        char *got_alg = _akp_member(all, "alg");
        ck_assert(NULL != want_pub && NULL != got_pub && NULL != got_priv && NULL != got_alg);
        ck_assert_msg(0 == strcmp(want_pub, got_pub), "the exported pub is not the RFC's (%zu)", i);
        ck_assert_str_eq(AKP_ZERO_SEED_B64U, got_priv);
        // RFC 9964 section 3: "alg" is REQUIRED and names the algorithm
        char *want_alg = _akp_member(json, "alg");
        ck_assert(NULL != want_alg);
        ck_assert_str_eq(want_alg, got_alg);
        free(want_alg);

        // the public export carries no private material
        char *pub_only = cjose_jwk_to_json(jwk, false, &err);
        ck_assert(NULL != pub_only);
        char *no_priv = _akp_member(pub_only, "priv");
        ck_assert_msg(NULL == no_priv, "the public export leaked priv (%zu)", i);

        free(want_pub);
        free(got_pub);
        free(got_priv);
        free(got_alg);
        cjose_get_dealloc()(all);
        cjose_get_dealloc()(pub_only);
        cjose_jwk_release(jwk);

        // the public-only JWK of the same vector imports and stays public
        const char *pjson = *AKP_VECTORS[i].jwk_public;
        cjose_jwk_t *pjwk = cjose_jwk_import(pjson, strlen(pjson), &err);
        ck_assert_msg(NULL != pjwk, "the public-only JWK was refused (%zu): %s", i, err.message);
        char *pexport = cjose_jwk_to_json(pjwk, true, &err);
        ck_assert(NULL != pexport);
        char *leaked = _akp_member(pexport, "priv");
        ck_assert_msg(NULL == leaked, "a public-only key exported priv (%zu)", i);
        cjose_get_dealloc()(pexport);
        cjose_jwk_release(pjwk);
    }
}
END_TEST

START_TEST(test_cjose_jwk_akp_random_round_trip)
{
    cjose_err err;

    for (size_t i = 0; i < sizeof(AKP_VECTORS) / sizeof(AKP_VECTORS[0]); i++)
    {
        cjose_jwk_t *jwk = cjose_jwk_create_AKP_random(AKP_VECTORS[i].alg, &err);
        ck_assert_msg(NULL != jwk, "cjose_jwk_create_AKP_random failed (%zu): %s", i, err.message);
        ck_assert_int_eq(AKP_VECTORS[i].alg, cjose_jwk_AKP_get_alg(jwk, &err));

        char *exported = cjose_jwk_to_json(jwk, true, &err);
        ck_assert(NULL != exported);
        char *seed = _akp_member(exported, "priv");
        ck_assert(NULL != seed);
        // the seed is 32 octets, which is 43 base64url characters
        ck_assert_int_eq(43, (int)strlen(seed));

        cjose_jwk_t *again = cjose_jwk_import(exported, strlen(exported), &err);
        ck_assert_msg(NULL != again, "re-importing an exported AKP key failed: %s", err.message);
        char *exported2 = cjose_jwk_to_json(again, true, &err);
        ck_assert(NULL != exported2);
        ck_assert_msg(0 == strcmp(exported, exported2), "the AKP key did not survive its own export (%zu)", i);

        free(seed);
        cjose_get_dealloc()(exported);
        cjose_get_dealloc()(exported2);
        cjose_jwk_release(again);
        cjose_jwk_release(jwk);
    }
}
END_TEST

// rebuilds the ML-DSA-44 vector with one member replaced, or removed when the
// value is NULL
static char *_akp_44_with(const char *name, const char *value)
{
    json_t *j = json_loads(JWK_AKP_ML_DSA_44, 0, NULL);
    ck_assert(NULL != j);
    if (NULL == value)
    {
        json_object_del(j, name);
    }
    else
    {
        ck_assert(0 == json_object_set_new(j, name, json_string(value)));
    }
    char *out = json_dumps(j, JSON_COMPACT);
    json_decref(j);
    ck_assert(NULL != out);
    return out;
}

static void _akp_import_refused(char *json, const char *what)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(json, strlen(json), &err);
    ck_assert_msg(NULL == jwk, "cjose_jwk_import accepted %s", what);
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    cjose_get_dealloc()(json);
}

START_TEST(test_cjose_jwk_akp_bad_params)
{
    cjose_err err;

    // RFC 9964 section 3: "alg" is REQUIRED, and it has to name an algorithm
    // this library implements
    _akp_import_refused(_akp_44_with("alg", NULL), "an AKP key with no alg");
    _akp_import_refused(_akp_44_with("alg", "ML-DSA-99"), "an unknown alg");
    _akp_import_refused(_akp_44_with("alg", "Ed25519"), "an alg of another key type");

    // "pub" is REQUIRED and of the size FIPS 204 fixes for the algorithm
    _akp_import_refused(_akp_44_with("pub", NULL), "an AKP key with no pub");
    _akp_import_refused(_akp_44_with("pub", ""), "an empty pub");
    _akp_import_refused(_akp_44_with("pub", AKP_ZERO_SEED_B64U), "a pub of the wrong length");
    // the ML-DSA-65 public key under the ML-DSA-44 alg: well formed, wrong size
    {
        char *other = _akp_member(JWK_AKP_ML_DSA_65, "pub");
        ck_assert(NULL != other);
        _akp_import_refused(_akp_44_with("pub", other), "a pub of another algorithm");
        free(other);
    }

    // RFC 9964 section 7.3: where "priv" is present it is the 32 octet seed
    _akp_import_refused(_akp_44_with("priv", ""), "an empty priv");
    _akp_import_refused(_akp_44_with("priv", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), "a 31 octet seed");
    _akp_import_refused(_akp_44_with("priv", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), "a 33 octet seed");

    // RFC 9964 section 7.4: a "pub" that does not belong to the seed is a
    // mismatched key, not a usable one
    _akp_import_refused(_akp_44_with("priv", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), "a seed that does not match pub");

    // the spec constructor refuses the same shapes, on its own rather than by
    // way of the import layer: a caller reaches it directly
    uint8_t pub[1312];
    uint8_t seed[32];
    size_t publen = sizeof(pub), seedlen = sizeof(seed);
    {
        uint8_t *decoded = NULL;
        size_t len = 0;
        char *pub_b64u = _akp_member(JWK_AKP_ML_DSA_44, "pub");
        ck_assert(NULL != pub_b64u);
        ck_assert(cjose_base64url_decode(pub_b64u, strlen(pub_b64u), &decoded, &len, &err));
        ck_assert_int_eq(sizeof(pub), len);
        memcpy(pub, decoded, len);
        cjose_get_dealloc()(decoded);
        free(pub_b64u);
        memset(seed, 0, sizeof(seed));
    }

    cjose_jwk_akp_keyspec spec;
#define _AKP_SPEC_REFUSED(setup, what)                                                                                \
    do                                                                                                                \
    {                                                                                                                 \
        memset(&spec, 0, sizeof(spec));                                                                               \
        spec.alg = CJOSE_JWK_AKP_ML_DSA_44;                                                                           \
        spec.pub = pub;                                                                                               \
        spec.publen = publen;                                                                                         \
        spec.priv = seed;                                                                                             \
        spec.privlen = seedlen;                                                                                       \
        setup;                                                                                                        \
        ck_assert_msg(NULL == cjose_jwk_create_AKP_spec(&spec, &err), "cjose_jwk_create_AKP_spec accepted %s", what); \
        ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);                                                            \
    } while (0)

    _AKP_SPEC_REFUSED(spec.privlen = 31, "a 31 octet seed");
    _AKP_SPEC_REFUSED(spec.privlen = 33, "a 33 octet seed");
    // a wrong publen would have cjose read past the caller's buffer, so this
    // is refused here rather than left to OpenSSL to notice afterwards
    _AKP_SPEC_REFUSED(spec.publen = 1952, "a pub of another algorithm's length");
    _AKP_SPEC_REFUSED(spec.publen = 0, "a zero length pub");
    _AKP_SPEC_REFUSED(spec.alg = CJOSE_JWK_AKP_INVALID, "an invalid algorithm");
    // RFC 9964 section 7.4, at the constructor rather than through a JWK
    _AKP_SPEC_REFUSED(seed[0] ^= 1, "a seed that does not match pub");
    seed[0] ^= 1;
#undef _AKP_SPEC_REFUSED

    // the two checks that only bite on a spec carrying one half of the pair:
    // without "priv" there is no derived public key to compare against, so the
    // length is all that stops cjose reading past the caller's buffer, and
    // without "pub" an unknown algorithm would reach OpenSSL as a NULL name
    memset(&spec, 0, sizeof(spec));
    spec.alg = CJOSE_JWK_AKP_ML_DSA_44;
    spec.pub = pub;
    spec.publen = 1952;
    ck_assert_msg(NULL == cjose_jwk_create_AKP_spec(&spec, &err),
                  "a public-only spec with another algorithm's length was accepted");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    memset(&spec, 0, sizeof(spec));
    spec.alg = CJOSE_JWK_AKP_INVALID;
    spec.priv = seed;
    spec.privlen = seedlen;
    ck_assert_msg(NULL == cjose_jwk_create_AKP_spec(&spec, &err), "a seed-only spec with an invalid algorithm was accepted");
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // with only the seed the public key is derived, as the OKP constructor
    // derives "x" from "d"
    memset(&spec, 0, sizeof(spec));
    spec.alg = CJOSE_JWK_AKP_ML_DSA_44;
    spec.priv = seed;
    spec.privlen = seedlen;
    cjose_jwk_t *derived = cjose_jwk_create_AKP_spec(&spec, &err);
    ck_assert_msg(NULL != derived, "a seed-only AKP spec was refused: %s", err.message);
    char *derived_json = cjose_jwk_to_json(derived, true, &err);
    ck_assert(NULL != derived_json);
    char *derived_pub = _akp_member(derived_json, "pub");
    char *want_pub44 = _akp_member(JWK_AKP_ML_DSA_44, "pub");
    ck_assert(NULL != derived_pub && NULL != want_pub44);
    ck_assert_msg(0 == strcmp(derived_pub, want_pub44), "the derived public key is not the RFC's");
    free(derived_pub);
    free(want_pub44);
    cjose_get_dealloc()(derived_json);
    cjose_jwk_release(derived);

    memset(&spec, 0, sizeof(spec));
    ck_assert(NULL == cjose_jwk_create_AKP_spec(&spec, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    ck_assert(NULL == cjose_jwk_create_AKP_spec(NULL, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);
    ck_assert(NULL == cjose_jwk_create_AKP_random(CJOSE_JWK_AKP_INVALID, &err));
    ck_assert_int_eq(CJOSE_ERR_INVALID_ARG, err.code);

    // and a non-AKP key has no AKP algorithm
    static const char *OCT_JWK = "{\"kty\":\"oct\",\"k\":\"pKE-eSbyFqPdtA5WzazKFg\"}";
    cjose_jwk_t *oct = cjose_jwk_import(OCT_JWK, strlen(OCT_JWK), &err);
    ck_assert(NULL != oct);
    ck_assert_int_eq(CJOSE_JWK_AKP_INVALID, cjose_jwk_AKP_get_alg(oct, &err));
    cjose_jwk_release(oct);
}
END_TEST

#endif // HAVE_ML_DSA

Suite *cjose_jwk_suite(void)
{
    Suite *suite = suite_create("jwk");

    TCase *tc_jwk = tcase_create("core");
    tcase_set_timeout(tc_jwk, 120.0);
    tcase_add_test(tc_jwk, test_cjose_jwk_name_for_kty);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_RSA_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_RSA_spec_byte_rounded_keysize);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_RSA_random);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_RSA_random_weak_keysize);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_RSA_spec_weak_modulus);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_derive_ecdh_bits_okp);
    tcase_add_test(tc_jwk, test_cjose_jwk_derive_ecdh_ephemeral_key);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_P256_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_rejects_out_of_range_private);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_P256_random);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_create_EC_secp256k1_spec);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_create_EC_secp256k1_random);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_P384_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_P384_random);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_P521_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_EC_P521_random);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_oct_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_oct_random);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_oct_random_inval);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_OKP_Ed25519_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_OKP_Ed448_spec);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_create_OKP_X25519_spec);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_create_OKP_X448_spec);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_OKP_spec_invalid);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_create_OKP_random);
    tcase_add_test(tc_jwk, test_cjose_jwk_OKP_get_curve_invalid);
    tcase_add_test(tc_jwk, test_cjose_jwk_retain_release);
    tcase_add_test(tc_jwk, test_cjose_jwk_get_kty);
    tcase_add_test(tc_jwk, test_cjose_jwk_to_json_oct);
    tcase_add_test(tc_jwk, test_cjose_jwk_to_json_ec);
    tcase_add_test(tc_jwk, test_cjose_jwk_to_json_rsa);
    tcase_add_test(tc_jwk, test_cjose_jwk_to_json_okp);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_to_json_okp_legacy_key);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_OKP_import_export);
    tcase_add_test(tc_jwk, test_cjose_jwk_OKP_import_invalid);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_json_valid);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_json_invalid);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_valid);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_invalid);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_unsupported_rsa_oth);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_private_member_without_d);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_empty_private_member);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_underflow_length);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_data_after_padding);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_no_zero_termination);
    tcase_add_test(tc_jwk, test_cjose_jwk_import_with_base64url_padding);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_import_misplaced_padding);
    tcase_add_test(tc_jwk, test_cjose_jwk_EC_import_with_priv_export_with_pub);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_import_EC_public_private_mismatch);
    tcase_add_test(tc_jwk, test_cjose_jwk_hkdf);
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_private_key_wiped);
    tcase_add_test(tc_jwk, test_cjose_jwk_to_json_all_members);
    tcase_add_test(tc_jwk, test_cjose_jwk_create_oct_wiped_on_failure);
#if OPENSSL_VERSION_NUMBER >= 0x30100000L
    tcase_add_test_no_fips(tc_jwk, test_cjose_jwk_create_oct_random_failure);
#endif
    tcase_add_test(tc_jwk, test_cjose_jwk_get_and_set_kid);
#ifdef HAVE_ML_DSA
    tcase_add_test(tc_jwk, test_cjose_jwk_akp_rfc9964_vectors);
    tcase_add_test(tc_jwk, test_cjose_jwk_akp_random_round_trip);
    tcase_add_test(tc_jwk, test_cjose_jwk_akp_bad_params);
#endif
    suite_add_tcase(suite, tc_jwk);

    return suite;
}

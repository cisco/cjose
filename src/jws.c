/*!
 * Copyrights
 *
 * Portions created or assigned to Cisco Systems, Inc. are
 * Copyright (c) 2014-2016 Cisco Systems, Inc.  All Rights Reserved.
 */

#include <cjose/base64.h>
#include <cjose/header.h>
#include <cjose/jws.h>
#include <cjose/jwk.h>
#include <cjose/util.h>

#include <string.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>

#include "include/jwk_int.h"
#include "include/header_int.h"
#include "include/jws_int.h"
#include "include/util_int.h"

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_dig_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_sig_ps(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_dig_hmac_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_verify_sig_ps(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_sig_rs(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_verify_sig_rs(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_sig_hmac_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_verify_sig_hmac_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_sig_ec(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_verify_sig_ec(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_validate_ec_key(const char *alg, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_dig_signing_input(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_sig_eddsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_verify_sig_eddsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_validate_okp_key(const char *alg, const cjose_jwk_t *jwk, cjose_err *err);

#ifdef HAVE_ML_DSA
static bool _cjose_jws_validate_akp_key(const char *alg, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_build_sig_ml_dsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jws_verify_sig_ml_dsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);
#endif // HAVE_ML_DSA

static bool _cjose_jws_validate_verify_key(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err);

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_hdr(cjose_jws_t *jws, cjose_header_t *header, cjose_err *err)
{
    // save header object as part of the JWS (and incr. refcount)
    jws->hdr = (json_t *)header;
    json_incref(jws->hdr);

    // base64url encode the header
    char *hdr_str = json_dumps(jws->hdr, JSON_ENCODE_ANY | JSON_PRESERVE_ORDER | JSON_COMPACT);
    if (NULL == hdr_str)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }
    if (!cjose_base64url_encode((const uint8_t *)hdr_str, strlen(hdr_str), &jws->hdr_b64u, &jws->hdr_b64u_len, err))
    {
        cjose_get_dealloc()(hdr_str);
        return false;
    }
    cjose_get_dealloc()(hdr_str);

    return true;
}

////////////////////////////////////////////////////////////////////////////////
// RFC 7797 section 3: a "b64" of false means the payload is carried and signed
// unencoded, which is not implemented: the payload would be base64url-decoded
// as if it were encoded, and its signature, which is over the same signing
// input either way, would verify and hand out the wrong plaintext. Only the
// default, true, is accepted; the parameter is refused as any other value.
static bool _cjose_jws_validate_b64(const cjose_jws_t *jws, cjose_err *err)
{
    json_t *b64 = json_object_get(jws->hdr, CJOSE_HDR_B64);
    if (NULL != b64 && !json_is_true(b64))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    return true;
}

////////////////////////////////////////////////////////////////////////////////
// the rules a JWS header is held to whatever its "alg" is. They are apart
// from the selection of an algorithm below because a header whose "alg" is
// "none" selects none and is held to them all the same: a rule that is added
// belongs here
static bool _cjose_jws_validate_hdr_rules(const cjose_jws_t *jws, cjose_err *err)
{
    cjose_header_t *headers[] = { (cjose_header_t *)jws->hdr };

    return _cjose_header_validate_crit(headers, sizeof(headers) / sizeof(headers[0]), err) && _cjose_jws_validate_b64(jws, err);
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_validate_hdr(cjose_jws_t *jws, cjose_err *err)
{
    if (!_cjose_jws_validate_hdr_rules(jws, err))
    {
        return false;
    }

    // make sure we have an alg header
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    if ((NULL == alg_obj) || (!json_is_string(alg_obj)))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *alg = json_string_value(alg_obj);

    if ((strcmp(alg, CJOSE_HDR_ALG_PS256) == 0) || (strcmp(alg, CJOSE_HDR_ALG_PS384) == 0)
        || (strcmp(alg, CJOSE_HDR_ALG_PS512) == 0))
    {
        jws->fns.digest = _cjose_jws_build_dig_sha;
        jws->fns.sign = _cjose_jws_build_sig_ps;
        jws->fns.verify = _cjose_jws_verify_sig_ps;
    }
    else if ((strcmp(alg, CJOSE_HDR_ALG_RS256) == 0) || (strcmp(alg, CJOSE_HDR_ALG_RS384) == 0)
             || (strcmp(alg, CJOSE_HDR_ALG_RS512) == 0))
    {
        jws->fns.digest = _cjose_jws_build_dig_sha;
        jws->fns.sign = _cjose_jws_build_sig_rs;
        jws->fns.verify = _cjose_jws_verify_sig_rs;
    }
    else if ((strcmp(alg, CJOSE_HDR_ALG_HS256) == 0) || (strcmp(alg, CJOSE_HDR_ALG_HS384) == 0)
             || (strcmp(alg, CJOSE_HDR_ALG_HS512) == 0))
    {
        jws->fns.digest = _cjose_jws_build_dig_hmac_sha;
        jws->fns.sign = _cjose_jws_build_sig_hmac_sha;
        jws->fns.verify = _cjose_jws_verify_sig_hmac_sha;
    }
    else if ((strcmp(alg, CJOSE_HDR_ALG_ES256) == 0) || (strcmp(alg, CJOSE_HDR_ALG_ES256K) == 0)
             || (strcmp(alg, CJOSE_HDR_ALG_ES384) == 0) || (strcmp(alg, CJOSE_HDR_ALG_ES512) == 0))
    {
        jws->fns.digest = _cjose_jws_build_dig_sha;
        jws->fns.sign = _cjose_jws_build_sig_ec;
        jws->fns.verify = _cjose_jws_verify_sig_ec;
    }
    else if ((strcmp(alg, CJOSE_HDR_ALG_ED25519) == 0) || (strcmp(alg, CJOSE_HDR_ALG_ED448) == 0))
    {
        jws->fns.digest = _cjose_jws_build_dig_signing_input;
        jws->fns.sign = _cjose_jws_build_sig_eddsa;
        jws->fns.verify = _cjose_jws_verify_sig_eddsa;
    }
#ifdef HAVE_ML_DSA
    else if ((strcmp(alg, CJOSE_HDR_ALG_ML_DSA_44) == 0) || (strcmp(alg, CJOSE_HDR_ALG_ML_DSA_65) == 0)
             || (strcmp(alg, CJOSE_HDR_ALG_ML_DSA_87) == 0))
    {
        jws->fns.digest = _cjose_jws_build_dig_signing_input;
        jws->fns.sign = _cjose_jws_build_sig_ml_dsa;
        jws->fns.verify = _cjose_jws_verify_sig_ml_dsa;
    }
#endif // HAVE_ML_DSA
    else
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_dat(cjose_jws_t *jws, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err)
{
    // copy plaintext data
    jws->dat_len = plaintext_len;
    jws->dat = (uint8_t *)cjose_get_alloc()(jws->dat_len);
    if ((NULL == jws->dat) && (jws->dat_len > 0))
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }
    memcpy(jws->dat, plaintext, jws->dat_len);

    // base64url encode data
    if (!cjose_base64url_encode((const uint8_t *)plaintext, plaintext_len, &jws->dat_b64u, &jws->dat_b64u_len, err))
    {
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_dig_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_MD_CTX *ctx = NULL;

    // make sure we have an alg header
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    if (NULL == alg_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *alg = json_string_value(alg_obj);

    // build digest using SHA-256/384/512 digest algorithm
    const EVP_MD *digest_alg = NULL;
    if ((strcmp(alg, CJOSE_HDR_ALG_RS256) == 0) || (strcmp(alg, CJOSE_HDR_ALG_PS256) == 0)
        || (strcmp(alg, CJOSE_HDR_ALG_ES256) == 0) || (strcmp(alg, CJOSE_HDR_ALG_ES256K) == 0))
        digest_alg = EVP_sha256();
    else if ((strcmp(alg, CJOSE_HDR_ALG_RS384) == 0) || (strcmp(alg, CJOSE_HDR_ALG_PS384) == 0)
             || (strcmp(alg, CJOSE_HDR_ALG_ES384) == 0))
        digest_alg = EVP_sha384();
    else if ((strcmp(alg, CJOSE_HDR_ALG_RS512) == 0) || (strcmp(alg, CJOSE_HDR_ALG_PS512) == 0)
             || (strcmp(alg, CJOSE_HDR_ALG_ES512) == 0))
        digest_alg = EVP_sha512();

    if (NULL == digest_alg)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }

    if (NULL != jws->dig)
    {
        _cjose_cleanse_dealloc(jws->dig, jws->dig_len);
        jws->dig = NULL;
    }

    // allocate buffer for digest
    jws->dig_len = EVP_MD_size(digest_alg);
    jws->dig = (uint8_t *)cjose_get_alloc()(jws->dig_len);
    if (NULL == jws->dig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_build_dig_sha_cleanup;
    }

    // instantiate and initialize a new digest context
    ctx = EVP_MD_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }
    // create digest as DIGEST(B64U(HEADER).B64U(DATA))
    if (EVP_DigestInit_ex(ctx, digest_alg, NULL) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }
    if (EVP_DigestUpdate(ctx, jws->hdr_b64u, jws->hdr_b64u_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }
    if (EVP_DigestUpdate(ctx, ".", 1) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }
    if (EVP_DigestUpdate(ctx, jws->dat_b64u, jws->dat_b64u_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }
    if (EVP_DigestFinal_ex(ctx, jws->dig, NULL) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_sha_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_build_dig_sha_cleanup:
    if (NULL != ctx)
    {
        EVP_MD_CTX_free(ctx);
    }

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_dig_hmac_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *ctx = NULL;

    // ensure jwk is OCT: only then is keydata the raw key material
    if (jwk->kty != CJOSE_JWK_KTY_OCT)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // make sure we have an alg header
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    if (NULL == alg_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *alg = json_string_value(alg_obj);

    // build digest using SHA-256/384/512 digest algorithm
    const EVP_MD *digest_alg = NULL;
    if (strcmp(alg, CJOSE_HDR_ALG_HS256) == 0)
        digest_alg = EVP_sha256();
    else if (strcmp(alg, CJOSE_HDR_ALG_HS384) == 0)
        digest_alg = EVP_sha384();
    else if (strcmp(alg, CJOSE_HDR_ALG_HS512) == 0)
        digest_alg = EVP_sha512();

    if (NULL == digest_alg)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }

    // RFC 7518 section 3.2: an HMAC key MUST be at least as long as the hash output
    if ((jwk->keysize / 8) < (size_t)EVP_MD_size(digest_alg))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }

    if (NULL != jws->dig)
    {
        _cjose_cleanse_dealloc(jws->dig, jws->dig_len);
        jws->dig = NULL;
    }

    // allocate buffer for digest
    jws->dig_len = EVP_MD_size(digest_alg);
    jws->dig = (uint8_t *)cjose_get_alloc()(jws->dig_len);
    if (NULL == jws->dig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }

    mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (NULL == mac)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }
    ctx = EVP_MAC_CTX_new(mac);
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }

    OSSL_PARAM params[]
        = { OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(digest_alg), 0), OSSL_PARAM_END };
    size_t mac_len = 0;
    if (EVP_MAC_init(ctx, jwk->keydata, jwk->keysize / 8, params) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }
    if (EVP_MAC_update(ctx, (const unsigned char *)jws->hdr_b64u, jws->hdr_b64u_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }
    if (EVP_MAC_update(ctx, (const unsigned char *)".", 1) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }
    if (EVP_MAC_update(ctx, (const unsigned char *)jws->dat_b64u, jws->dat_b64u_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }
    if (EVP_MAC_final(ctx, jws->dig, &mac_len, jws->dig_len) != 1 || mac_len != jws->dig_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_dig_hmac_sha_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_build_dig_hmac_sha_cleanup:
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static const EVP_MD *_cjose_jws_rsa_digest(const char *alg)
{
    if (strcmp(alg, CJOSE_HDR_ALG_PS256) == 0 || strcmp(alg, CJOSE_HDR_ALG_RS256) == 0)
        return EVP_sha256();
    if (strcmp(alg, CJOSE_HDR_ALG_PS384) == 0 || strcmp(alg, CJOSE_HDR_ALG_RS384) == 0)
        return EVP_sha384();
    if (strcmp(alg, CJOSE_HDR_ALG_PS512) == 0 || strcmp(alg, CJOSE_HDR_ALG_RS512) == 0)
        return EVP_sha512();
    return NULL;
}

static bool _cjose_jws_rsa_sign(cjose_jws_t *jws, const cjose_jwk_t *jwk, const EVP_MD *digest_alg, int padding, cjose_err *err)
{
    EVP_PKEY_CTX *ctx = NULL;

    if (jwk->kty != CJOSE_JWK_KTY_RSA)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    EVP_PKEY *key = _cjose_jwk_rsa_key(jwk);
    if (!_cjose_jwk_rsa_has_private(jwk))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    ctx = EVP_PKEY_CTX_new(key, NULL);
    // the digest goes in before the padding: OpenSSL gives a context that is set to PSS padding and has no digest yet
    // SHA-1, which a FIPS provider that checks the digest of a signature refuses for signing
    if (ctx == NULL || EVP_PKEY_sign_init(ctx) != 1 || EVP_PKEY_CTX_set_signature_md(ctx, digest_alg) != 1
        || EVP_PKEY_CTX_set_rsa_padding(ctx, padding) != 1
        || (padding == RSA_PKCS1_PSS_PADDING
            && (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, digest_alg) != 1
                || EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_DIGEST) != 1))
        || EVP_PKEY_sign(ctx, NULL, &jws->sig_len, jws->dig, jws->dig_len) != 1)
    {
        EVP_PKEY_CTX_free(ctx);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    jws->sig = cjose_get_alloc()(jws->sig_len);
    if (jws->sig == NULL)
    {
        EVP_PKEY_CTX_free(ctx);
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }
    if (EVP_PKEY_sign(ctx, jws->sig, &jws->sig_len, jws->dig, jws->dig_len) != 1)
    {
        EVP_PKEY_CTX_free(ctx);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    EVP_PKEY_CTX_free(ctx);
    if (!cjose_base64url_encode(jws->sig, jws->sig_len, &jws->sig_b64u, &jws->sig_b64u_len, err))
        return false;
    return true;
}

static bool _cjose_jws_build_sig_ps(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    const EVP_MD *digest_alg = alg_obj == NULL ? NULL : _cjose_jws_rsa_digest(json_string_value(alg_obj));
    if (digest_alg == NULL)
    {
        CJOSE_ERROR(err, alg_obj == NULL ? CJOSE_ERR_INVALID_ARG : CJOSE_ERR_CRYPTO);
        return false;
    }
    return _cjose_jws_rsa_sign(jws, jwk, digest_alg, RSA_PKCS1_PSS_PADDING, err);
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_sig_rs(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    const EVP_MD *digest_alg = alg_obj == NULL ? NULL : _cjose_jws_rsa_digest(json_string_value(alg_obj));
    if (digest_alg == NULL)
    {
        CJOSE_ERROR(err, alg_obj == NULL ? CJOSE_ERR_INVALID_ARG : CJOSE_ERR_CRYPTO);
        return false;
    }
    return _cjose_jws_rsa_sign(jws, jwk, digest_alg, RSA_PKCS1_PADDING, err);
}

static bool _cjose_jws_build_sig_hmac_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    // ensure jwk is OCT
    if (jwk->kty != CJOSE_JWK_KTY_OCT)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // allocate buffer for signature
    jws->sig_len = jws->dig_len;
    jws->sig = (uint8_t *)cjose_get_alloc()(jws->sig_len);
    if (NULL == jws->sig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }

    memcpy(jws->sig, jws->dig, jws->sig_len);

    // base64url encode signed digest
    if (!cjose_base64url_encode((const uint8_t *)jws->sig, jws->sig_len, &jws->sig_b64u, &jws->sig_b64u_len, err))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_sig_ec(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;

    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    if (!_cjose_jws_validate_ec_key(alg, jwk, err))
    {
        return false;
    }

    ec_keydata *keydata = (ec_keydata *)jwk->keydata;
    EVP_PKEY_CTX *ctx = NULL;
    ECDSA_SIG *ecdsa_sig = NULL;
    uint8_t *der = NULL;
    size_t der_len = 0;
    const EVP_MD *digest_alg = NULL;
    if (strcmp(alg, CJOSE_HDR_ALG_ES256) == 0 || strcmp(alg, CJOSE_HDR_ALG_ES256K) == 0)
        digest_alg = EVP_sha256();
    else if (strcmp(alg, CJOSE_HDR_ALG_ES384) == 0)
        digest_alg = EVP_sha384();
    else if (strcmp(alg, CJOSE_HDR_ALG_ES512) == 0)
        digest_alg = EVP_sha512();
    if (!keydata->has_private)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    ctx = EVP_PKEY_CTX_new(keydata->key, NULL);
    if (digest_alg == NULL || ctx == NULL || EVP_PKEY_sign_init(ctx) != 1 || EVP_PKEY_CTX_set_signature_md(ctx, digest_alg) != 1
        || EVP_PKEY_sign(ctx, NULL, &der_len, jws->dig, jws->dig_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ec_cleanup;
    }
    der = cjose_get_alloc()(der_len);
    if (der == NULL || EVP_PKEY_sign(ctx, der, &der_len, jws->dig, jws->dig_len) != 1)
    {
        CJOSE_ERROR(err, der == NULL ? CJOSE_ERR_NO_MEMORY : CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ec_cleanup;
    }
    const unsigned char *der_pos = der;
    ecdsa_sig = d2i_ECDSA_SIG(NULL, &der_pos, der_len);
    if (NULL == ecdsa_sig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ec_cleanup;
    }

    // allocate buffer for signature
    switch (keydata->crv)
    {
    case CJOSE_JWK_EC_P_256:
        jws->sig_len = 32 * 2;
        break;
    case CJOSE_JWK_EC_SECP_256K1:
        jws->sig_len = 32 * 2;
        break;
    case CJOSE_JWK_EC_P_384:
        jws->sig_len = 48 * 2;
        break;
    case CJOSE_JWK_EC_P_521:
        jws->sig_len = 66 * 2;
        break;
    case CJOSE_JWK_EC_INVALID:
        jws->sig_len = 0;
        break;
    }

    jws->sig = (uint8_t *)cjose_get_alloc()(jws->sig_len);
    if (NULL == jws->sig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_build_sig_ec_cleanup;
    }

    memset(jws->sig, 0, jws->sig_len);

    const BIGNUM *pr, *ps;
    ECDSA_SIG_get0(ecdsa_sig, &pr, &ps);

    int rlen = BN_num_bytes(pr);
    int slen = BN_num_bytes(ps);
    BN_bn2bin(pr, jws->sig + jws->sig_len / 2 - rlen);
    BN_bn2bin(ps, jws->sig + jws->sig_len - slen);

    // base64url encode signed digest
    if (!cjose_base64url_encode((const uint8_t *)jws->sig, jws->sig_len, &jws->sig_b64u, &jws->sig_b64u_len, err))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ec_cleanup;
    }

    retval = true;

_cjose_jws_build_sig_ec_cleanup:
    EVP_PKEY_CTX_free(ctx);
    cjose_get_dealloc()(der);
    if (ecdsa_sig)
        ECDSA_SIG_free(ecdsa_sig);

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_cser(cjose_jws_t *jws, cjose_err *err)
{
    // both sign and import should be setting these - but check just in case
    if (NULL == jws->hdr_b64u || NULL == jws->dat_b64u || NULL == jws->sig_b64u)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_STATE);
        return false;
    }

    // compute length of compact serialization
    jws->cser_len = jws->hdr_b64u_len + jws->dat_b64u_len + jws->sig_b64u_len + 3;

    if (NULL != jws->cser)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_STATE);
        return false;
    }

    // allocate buffer for compact serialization
    jws->cser = (char *)cjose_get_alloc()(jws->cser_len);
    if (NULL == jws->cser)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }

    // build the compact serialization
    snprintf(jws->cser, jws->cser_len, "%s.%s.%s", jws->hdr_b64u, jws->dat_b64u, jws->sig_b64u);

    return true;
}

////////////////////////////////////////////////////////////////////////////////
cjose_jws_t *cjose_jws_sign(
    const cjose_jwk_t *jwk, cjose_header_t *protected_header, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err)
{
    cjose_jws_t *jws = NULL;

    if (NULL == jwk || NULL == protected_header || NULL == plaintext)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    // allocate and initialize JWS
    jws = (cjose_jws_t *)cjose_get_alloc()(sizeof(cjose_jws_t));
    if (NULL == jws)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return NULL;
    }
    memset(jws, 0, sizeof(cjose_jws_t));

    // build JWS header
    if (!_cjose_jws_build_hdr(jws, protected_header, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // validate JWS header
    if (!_cjose_jws_validate_hdr(jws, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // build the JWS data segment
    if (!_cjose_jws_build_dat(jws, plaintext, plaintext_len, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // build JWS digest (hashed signing input value)
    if (!jws->fns.digest(jws, jwk, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // sign the JWS digest
    if (!jws->fns.sign(jws, jwk, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // build JWS compact serialization
    if (!_cjose_jws_build_cser(jws, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    return jws;
}

////////////////////////////////////////////////////////////////////////////////
void cjose_jws_release(cjose_jws_t *jws)
{
    if (NULL == jws)
    {
        return;
    }

    if (NULL != jws->hdr)
    {
        json_decref(jws->hdr);
    }

    cjose_get_dealloc()(jws->hdr_b64u);
    // the payload may be sensitive: wipe it and the copies that embed it,
    // like the decrypted plaintext of a JWE
    _cjose_cleanse_dealloc(jws->dat, jws->dat_len);
    _cjose_cleanse_dealloc(jws->dat_b64u, jws->dat_b64u_len);
    _cjose_cleanse_dealloc(jws->dig, jws->dig_len);
    _cjose_cleanse_dealloc(jws->sig, jws->sig_len);
    cjose_get_dealloc()(jws->sig_b64u);
    _cjose_cleanse_dealloc(jws->cser, jws->cser_len);
    cjose_get_dealloc()(jws);
}

////////////////////////////////////////////////////////////////////////////////
bool cjose_jws_export(cjose_jws_t *jws, const char **compact, cjose_err *err)
{
    if (NULL == jws || NULL == compact)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (NULL == jws->cser)
    {
        if (!_cjose_jws_build_cser(jws, err))
        {
            return false;
        }
    }

    *compact = jws->cser;
    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_strcpy(char **dst, const char *src, size_t len, cjose_err *err)
{
    *dst = (char *)cjose_get_alloc()(len + 1);
    if (NULL == *dst)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }

    strncpy(*dst, src, len);
    (*dst)[len] = 0;

    return true;
}

////////////////////////////////////////////////////////////////////////////////
cjose_jws_t *cjose_jws_import(const char *cser, size_t cser_len, cjose_err *err)
{
    cjose_jws_t *jws = NULL;
    size_t len = 0;

    if (NULL == cser)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    // allocate and initialize a new JWS object
    jws = (cjose_jws_t *)cjose_get_alloc()(sizeof(cjose_jws_t));
    if (NULL == jws)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return NULL;
    }
    memset(jws, 0, sizeof(cjose_jws_t));

    // find the indexes of the dots; use size_t to match cser_len, an int
    // would truncate the offsets for an oversized serialization
    size_t idx = 0;
    size_t d[2] = { 0, 0 };
    for (size_t i = 0; i < cser_len && idx < 2; ++i)
    {
        if (cser[i] == '.')
        {
            d[idx++] = i;
        }
    }

    // fail if we didn't find both dots
    if (0 == d[1])
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        cjose_jws_release(jws);
        return NULL;
    }

    // copy and decode header b64u segment
    uint8_t *hdr_str = NULL;
    jws->hdr_b64u_len = d[0];
    if (!_cjose_jws_strcpy(&jws->hdr_b64u, cser, jws->hdr_b64u_len, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }
    if (!cjose_base64url_decode(jws->hdr_b64u, jws->hdr_b64u_len, &hdr_str, &len, err) || NULL == hdr_str)
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // deserialize JSON header
    jws->hdr = json_loadb((const char *)hdr_str, len, 0, NULL);
    cjose_get_dealloc()(hdr_str);
    if (NULL == jws->hdr)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        cjose_jws_release(jws);
        return NULL;
    }

    // validate the JSON header segment. A JWS whose "alg" is "none" is
    // imported to be read and is never signed or verified: there is no
    // algorithm to select for it, and the rules that hold for every header
    // hold for its header too. It is not validated first and excused after:
    // that excused a "crit" with it and left the error of the validation in
    // the cjose_err of an import that succeeded
    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    const bool alg_none = (NULL != alg && 0 == strcmp(alg, CJOSE_HDR_ALG_NONE));
    if (alg_none ? !_cjose_jws_validate_hdr_rules(jws, err) : !_cjose_jws_validate_hdr(jws, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // copy and b64u decode data segment
    jws->dat_b64u_len = d[1] - d[0] - 1;
    if (!_cjose_jws_strcpy(&jws->dat_b64u, cser + d[0] + 1, jws->dat_b64u_len, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }
    if (!cjose_base64url_decode(jws->dat_b64u, jws->dat_b64u_len, &jws->dat, &jws->dat_len, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    // copy and b64u decode signature segment
    jws->sig_b64u_len = cser_len - d[1] - 1;
    if (!_cjose_jws_strcpy(&jws->sig_b64u, cser + d[1] + 1, jws->sig_b64u_len, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }
    if (!cjose_base64url_decode(jws->sig_b64u, jws->sig_b64u_len, &jws->sig, &jws->sig_len, err))
    {
        cjose_jws_release(jws);
        return NULL;
    }

    return jws;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_verify_sig_ps(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_PKEY_CTX *ctx = NULL;

    // ensure jwk is RSA
    if (jwk->kty != CJOSE_JWK_KTY_RSA)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jws_verify_sig_ps_cleanup;
    }

    // make sure we have an alg header
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    if (NULL == alg_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *alg = json_string_value(alg_obj);

    // build digest using SHA-256/384/512 digest algorithm
    const EVP_MD *digest_alg = NULL;
    if (strcmp(alg, CJOSE_HDR_ALG_PS256) == 0)
        digest_alg = EVP_sha256();
    else if (strcmp(alg, CJOSE_HDR_ALG_PS384) == 0)
        digest_alg = EVP_sha384();
    else if (strcmp(alg, CJOSE_HDR_ALG_PS512) == 0)
        digest_alg = EVP_sha512();

    if (NULL == digest_alg)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ps_cleanup;
    }

    EVP_PKEY *key = _cjose_jwk_rsa_key(jwk);
    if (jws->sig_len != (size_t)EVP_PKEY_get_size(key))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jws_verify_sig_ps_cleanup;
    }
    ctx = EVP_PKEY_CTX_new(key, NULL);
    // the digest before the padding, as in _cjose_jws_rsa_sign, so that the context is never one of PSS with SHA-1
    if (ctx == NULL || EVP_PKEY_verify_init(ctx) != 1 || EVP_PKEY_CTX_set_signature_md(ctx, digest_alg) != 1
        || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) != 1 || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, digest_alg) != 1
        || EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_DIGEST) != 1
        || EVP_PKEY_verify(ctx, jws->sig, jws->sig_len, jws->dig, jws->dig_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ps_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_verify_sig_ps_cleanup:
    EVP_PKEY_CTX_free(ctx);

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_verify_sig_rs(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_PKEY_CTX *ctx = NULL;

    // ensure jwk is RSA
    if (jwk->kty != CJOSE_JWK_KTY_RSA)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jws_verify_sig_rs_cleanup;
    }

    // make sure we have an alg header
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    if (NULL == alg_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *alg = json_string_value(alg_obj);

    const EVP_MD *digest_alg = _cjose_jws_rsa_digest(alg);
    if (digest_alg == NULL)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_rs_cleanup;
    }

    EVP_PKEY *key = _cjose_jwk_rsa_key(jwk);
    ctx = EVP_PKEY_CTX_new(key, NULL);
    if (ctx == NULL || EVP_PKEY_verify_init(ctx) != 1 || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) != 1
        || EVP_PKEY_CTX_set_signature_md(ctx, digest_alg) != 1
        || EVP_PKEY_verify(ctx, jws->sig, jws->sig_len, jws->dig, jws->dig_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_rs_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_verify_sig_rs_cleanup:
    EVP_PKEY_CTX_free(ctx);
    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_verify_sig_hmac_sha(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    int diff = 0;

    // ensure jwk is OCT
    if (jwk->kty != CJOSE_JWK_KTY_OCT)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jws_verify_sig_hmac_sha_cleanup;
    }

    // verify decrypted digest matches computed digest
    diff |= (jws->sig_len != jws->dig_len);
    if (jws->sig_len == jws->dig_len)
    {
        diff |= cjose_const_memcmp(jws->dig, jws->sig, jws->dig_len);
    }
    if (diff != 0)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_hmac_sha_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_verify_sig_hmac_sha_cleanup:

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_verify_sig_ec(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;

    // ensure jwk is EC
    if (jwk->kty != CJOSE_JWK_KTY_EC)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ec_keydata *keydata = (ec_keydata *)jwk->keydata;
    EVP_PKEY_CTX *ctx = NULL;
    uint8_t *der = NULL;

    // the JWS ECDSA signature is the fixed-length concatenation R || S, each
    // the curve's coordinate size (RFC 7518 section 3.4); reject any other
    // length before splitting it so a non-canonical signature (e.g. a trailing
    // byte dropped by the sig_len/2 split) cannot verify
    size_t coordlen = 0;
    switch (keydata->crv)
    {
    case CJOSE_JWK_EC_P_256:
        coordlen = 32;
        break;
    case CJOSE_JWK_EC_SECP_256K1:
        coordlen = 32;
        break;
    case CJOSE_JWK_EC_P_384:
        coordlen = 48;
        break;
    case CJOSE_JWK_EC_P_521:
        coordlen = 66;
        break;
    case CJOSE_JWK_EC_INVALID:
        coordlen = 0;
        break;
    }
    if (0 == coordlen || jws->sig_len != coordlen * 2)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ECDSA_SIG *ecdsa_sig = ECDSA_SIG_new();
    if (ecdsa_sig == NULL)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ec_cleanup;
    }
    int key_len = jws->sig_len / 2;

    BIGNUM *pr = BN_new();
    BIGNUM *ps = BN_new();
    if (pr == NULL || ps == NULL)
    {
        BN_free(pr);
        BN_free(ps);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ec_cleanup;
    }
    BN_bin2bn(jws->sig, key_len, pr);
    BN_bin2bn(jws->sig + key_len, key_len, ps);
    ECDSA_SIG_set0(ecdsa_sig, pr, ps); // takes ownership of pr and ps

    int der_len = i2d_ECDSA_SIG(ecdsa_sig, NULL);
    if (der_len <= 0)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ec_cleanup;
    }
    der = cjose_get_alloc()((size_t)der_len);
    if (der == NULL)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_verify_sig_ec_cleanup;
    }
    unsigned char *der_pos = der;
    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    const EVP_MD *digest_alg = NULL;
    if (strcmp(alg, CJOSE_HDR_ALG_ES256) == 0 || strcmp(alg, CJOSE_HDR_ALG_ES256K) == 0)
        digest_alg = EVP_sha256();
    else if (strcmp(alg, CJOSE_HDR_ALG_ES384) == 0)
        digest_alg = EVP_sha384();
    else if (strcmp(alg, CJOSE_HDR_ALG_ES512) == 0)
        digest_alg = EVP_sha512();
    ctx = EVP_PKEY_CTX_new(keydata->key, NULL);
    if (digest_alg == NULL || i2d_ECDSA_SIG(ecdsa_sig, &der_pos) != der_len || ctx == NULL || EVP_PKEY_verify_init(ctx) != 1
        || EVP_PKEY_CTX_set_signature_md(ctx, digest_alg) != 1 || EVP_PKEY_verify(ctx, der, der_len, jws->dig, jws->dig_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ec_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_verify_sig_ec_cleanup:
    EVP_PKEY_CTX_free(ctx);
    cjose_get_dealloc()(der);
    if (ecdsa_sig)
        ECDSA_SIG_free(ecdsa_sig);

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_validate_ec_key(const char *alg, const cjose_jwk_t *jwk, cjose_err *err)
{
    if (jwk->kty != CJOSE_JWK_KTY_EC)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ec_keydata *keydata = (ec_keydata *)jwk->keydata;

    // an ECDSA "alg" is defined with its curve as well as its digest: ES256
    // with P-256, ES384 with P-384 and ES512 with P-521 (RFC 7518 section
    // 3.4), and ES256K with secp256k1, which no other "alg" takes (RFC 8812
    // sections 3.2 and 3.3)
    bool valid = false;
    if (strcmp(alg, CJOSE_HDR_ALG_ES256) == 0)
    {
        valid = (keydata->crv == CJOSE_JWK_EC_P_256);
    }
    else if (strcmp(alg, CJOSE_HDR_ALG_ES384) == 0)
    {
        valid = (keydata->crv == CJOSE_JWK_EC_P_384);
    }
    else if (strcmp(alg, CJOSE_HDR_ALG_ES512) == 0)
    {
        valid = (keydata->crv == CJOSE_JWK_EC_P_521);
    }
    else if (strcmp(alg, CJOSE_HDR_ALG_ES256K) == 0)
    {
        valid = (keydata->crv == CJOSE_JWK_EC_SECP_256K1);
    }

    if (!valid)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
// the fixed size of an EdDSA signature (RFC 8032 sections 5.1.6 and 5.2.6)
static size_t _cjose_jws_eddsa_sig_len(cjose_jwk_okp_curve crv)
{
    switch (crv)
    {
    case CJOSE_JWK_OKP_ED25519:
        return 64;
    case CJOSE_JWK_OKP_ED448:
        return 114;
    default:
        return 0;
    }
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_validate_okp_key(const char *alg, const cjose_jwk_t *jwk, cjose_err *err)
{
    if (jwk->kty != CJOSE_JWK_KTY_OKP)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    okp_keydata *keydata = (okp_keydata *)jwk->keydata;

    // RFC 9864 binds the fully-specified Ed25519 and Ed448 identifiers to a key
    // of that curve, and an X25519/X448 key agreement key never signs (RFC 8037
    // section 3.1); the polymorphic "EdDSA" identifier of RFC 8037, which RFC
    // 9864 deprecates, is not supported
    bool valid = false;
    if (strcmp(alg, CJOSE_HDR_ALG_ED25519) == 0)
    {
        valid = (keydata->crv == CJOSE_JWK_OKP_ED25519);
    }
    else if (strcmp(alg, CJOSE_HDR_ALG_ED448) == 0)
    {
        valid = (keydata->crv == CJOSE_JWK_OKP_ED448);
    }

    if (!valid)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_dig_signing_input(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    // PureEdDSA (RFC 8037 section 3.1) and pure ML-DSA (RFC 9964 section 5)
    // both sign the message itself without a pre-hash, and OpenSSL offers only
    // the one-shot EVP_DigestSign and EVP_DigestVerify for them: the "digest"
    // is the JWS signing input B64U(HEADER).B64U(DATA) (RFC 7515 section 5.1)
    if (NULL != jws->dig)
    {
        _cjose_cleanse_dealloc(jws->dig, jws->dig_len);
        jws->dig = NULL;
    }

    // guard the length of the signing input (+ '.' separator) against size_t overflow
    if (jws->dat_b64u_len > SIZE_MAX - 1 || jws->hdr_b64u_len > SIZE_MAX - 1 - jws->dat_b64u_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    jws->dig_len = jws->hdr_b64u_len + 1 + jws->dat_b64u_len;
    jws->dig = (uint8_t *)cjose_get_alloc()(jws->dig_len);
    if (NULL == jws->dig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }
    memcpy(jws->dig, jws->hdr_b64u, jws->hdr_b64u_len);
    jws->dig[jws->hdr_b64u_len] = '.';
    memcpy(jws->dig + jws->hdr_b64u_len + 1, jws->dat_b64u, jws->dat_b64u_len);

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_sig_eddsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_MD_CTX *ctx = NULL;
    size_t sig_len = 0;

    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    if (!_cjose_jws_validate_okp_key(alg, jwk, err))
    {
        return false;
    }

    okp_keydata *keydata = (okp_keydata *)jwk->keydata;

    // OpenSSL 3.0.0 through 3.0.7 may sign with a public-only key instead of
    // failing (3.0.8 added the guard), so enforce the JWK's key material here.
    if (!keydata->has_private)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ctx = EVP_MD_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_eddsa_cleanup;
    }

    // PureEdDSA takes no digest algorithm
    if (1 != EVP_DigestSignInit(ctx, NULL, NULL, NULL, keydata->key))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_eddsa_cleanup;
    }

    // allocate buffer for signature: the fixed size of the curve
    jws->sig_len = _cjose_jws_eddsa_sig_len(keydata->crv);
    jws->sig = (uint8_t *)cjose_get_alloc()(jws->sig_len);
    if (NULL == jws->sig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_build_sig_eddsa_cleanup;
    }

    // sign the signing input in one shot
    sig_len = jws->sig_len;
    if (1 != EVP_DigestSign(ctx, jws->sig, &sig_len, jws->dig, jws->dig_len) || sig_len != jws->sig_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_eddsa_cleanup;
    }

    // base64url encode the signature
    if (!cjose_base64url_encode((const uint8_t *)jws->sig, jws->sig_len, &jws->sig_b64u, &jws->sig_b64u_len, err))
    {
        goto _cjose_jws_build_sig_eddsa_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_build_sig_eddsa_cleanup:
    EVP_MD_CTX_free(ctx);

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_verify_sig_eddsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_MD_CTX *ctx = NULL;

    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    if (!_cjose_jws_validate_okp_key(alg, jwk, err))
    {
        return false;
    }

    okp_keydata *keydata = (okp_keydata *)jwk->keydata;

    // the signature has the fixed size of the curve; reject any other length
    // before handing it to OpenSSL
    if (jws->sig_len != _cjose_jws_eddsa_sig_len(keydata->crv))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ctx = EVP_MD_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_eddsa_cleanup;
    }

    // PureEdDSA takes no digest algorithm
    if (1 != EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, keydata->key))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_eddsa_cleanup;
    }

    // verify the signature over the signing input in one shot
    if (1 != EVP_DigestVerify(ctx, jws->sig, jws->sig_len, jws->dig, jws->dig_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_eddsa_cleanup;
    }

    // if we got this far - success
    retval = true;

_cjose_jws_verify_sig_eddsa_cleanup:
    EVP_MD_CTX_free(ctx);

    return retval;
}

#ifdef HAVE_ML_DSA
////////////////////////////////////////////////////////////////////////////////
// ML-DSA (RFC 9964): pure ML-DSA over the JWS signing input, Algorithm 2 of US
// NIST FIPS 204 with an empty context string, which is what OpenSSL does when
// no signature parameter is set. Like PureEdDSA there is no pre-hash, so the
// one-shot EVP_DigestSign and EVP_DigestVerify take the signing input itself
// and _cjose_jws_build_dig_signing_input builds it.

// binds the "alg" header to the key: an AKP key carries its own algorithm, and
// RFC 9964 section 7.4 is about what happens when key material and the
// algorithm it is used under do not agree
static bool _cjose_jws_validate_akp_key(const char *alg, const cjose_jwk_t *jwk, cjose_err *err)
{
    if (jwk->kty != CJOSE_JWK_KTY_AKP || NULL == jwk->keydata)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    akp_keydata *keydata = (akp_keydata *)jwk->keydata;
    const char *key_alg = _cjose_jwk_akp_name_for_alg(keydata->alg);
    if (NULL == alg || NULL == key_alg || 0 != strcmp(alg, key_alg))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_build_sig_ml_dsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_MD_CTX *ctx = NULL;
    size_t sig_len = 0;

    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    if (!_cjose_jws_validate_akp_key(alg, jwk, err))
    {
        return false;
    }

    akp_keydata *keydata = (akp_keydata *)jwk->keydata;

    // EVP_DigestSignInit succeeds on a public-only ML-DSA key and only the
    // signing fails, so the JWK's key material is what decides here
    if (!keydata->has_private)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ctx = EVP_MD_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ml_dsa_cleanup;
    }

    // pure ML-DSA takes no digest algorithm
    if (1 != EVP_DigestSignInit(ctx, NULL, NULL, NULL, keydata->key))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ml_dsa_cleanup;
    }

    // the signature has the fixed size of the algorithm, which is what
    // EVP_PKEY_get_size reports for ML-DSA rather than an upper bound
    const int size = EVP_PKEY_get_size(keydata->key);
    if (size <= 0)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ml_dsa_cleanup;
    }
    jws->sig_len = (size_t)size;
    jws->sig = (uint8_t *)cjose_get_alloc()(jws->sig_len);
    if (NULL == jws->sig)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto _cjose_jws_build_sig_ml_dsa_cleanup;
    }

    // sign the signing input in one shot
    sig_len = jws->sig_len;
    if (1 != EVP_DigestSign(ctx, jws->sig, &sig_len, jws->dig, jws->dig_len) || sig_len != jws->sig_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_build_sig_ml_dsa_cleanup;
    }

    if (!cjose_base64url_encode((const uint8_t *)jws->sig, jws->sig_len, &jws->sig_b64u, &jws->sig_b64u_len, err))
    {
        goto _cjose_jws_build_sig_ml_dsa_cleanup;
    }

    retval = true;

_cjose_jws_build_sig_ml_dsa_cleanup:
    EVP_MD_CTX_free(ctx);

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_verify_sig_ml_dsa(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    bool retval = false;
    EVP_MD_CTX *ctx = NULL;

    const char *alg = json_string_value(json_object_get(jws->hdr, CJOSE_HDR_ALG));
    if (!_cjose_jws_validate_akp_key(alg, jwk, err))
    {
        return false;
    }

    akp_keydata *keydata = (akp_keydata *)jwk->keydata;

    // the signature has the fixed size of the algorithm; reject any other
    // length before handing it to OpenSSL
    const int size = EVP_PKEY_get_size(keydata->key);
    if (size <= 0 || jws->sig_len != (size_t)size)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    ctx = EVP_MD_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ml_dsa_cleanup;
    }

    // pure ML-DSA takes no digest algorithm
    if (1 != EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, keydata->key))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ml_dsa_cleanup;
    }

    if (1 != EVP_DigestVerify(ctx, jws->sig, jws->sig_len, jws->dig, jws->dig_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jws_verify_sig_ml_dsa_cleanup;
    }

    retval = true;

_cjose_jws_verify_sig_ml_dsa_cleanup:
    EVP_MD_CTX_free(ctx);

    return retval;
}
#endif // HAVE_ML_DSA

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jws_validate_verify_key(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    json_t *alg_obj = json_object_get(jws->hdr, CJOSE_HDR_ALG);
    if (NULL == alg_obj || !json_is_string(alg_obj))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const char *alg = json_string_value(alg_obj);
    if (0 == strcmp(alg, CJOSE_HDR_ALG_NONE))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (((0 == strcmp(alg, CJOSE_HDR_ALG_PS256)) || (0 == strcmp(alg, CJOSE_HDR_ALG_PS384))
         || (0 == strcmp(alg, CJOSE_HDR_ALG_PS512)) || (0 == strcmp(alg, CJOSE_HDR_ALG_RS256))
         || (0 == strcmp(alg, CJOSE_HDR_ALG_RS384)) || (0 == strcmp(alg, CJOSE_HDR_ALG_RS512)))
        && jwk->kty != CJOSE_JWK_KTY_RSA)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (((0 == strcmp(alg, CJOSE_HDR_ALG_HS256)) || (0 == strcmp(alg, CJOSE_HDR_ALG_HS384))
         || (0 == strcmp(alg, CJOSE_HDR_ALG_HS512)))
        && jwk->kty != CJOSE_JWK_KTY_OCT)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if ((0 == strcmp(alg, CJOSE_HDR_ALG_ES256)) || (0 == strcmp(alg, CJOSE_HDR_ALG_ES256K))
        || (0 == strcmp(alg, CJOSE_HDR_ALG_ES384)) || (0 == strcmp(alg, CJOSE_HDR_ALG_ES512)))
    {
        if (!_cjose_jws_validate_ec_key(alg, jwk, err))
        {
            return false;
        }
    }

    if ((0 == strcmp(alg, CJOSE_HDR_ALG_ED25519)) || (0 == strcmp(alg, CJOSE_HDR_ALG_ED448)))
    {
        if (!_cjose_jws_validate_okp_key(alg, jwk, err))
        {
            return false;
        }
    }

#ifdef HAVE_ML_DSA
    if ((0 == strcmp(alg, CJOSE_HDR_ALG_ML_DSA_44)) || (0 == strcmp(alg, CJOSE_HDR_ALG_ML_DSA_65))
        || (0 == strcmp(alg, CJOSE_HDR_ALG_ML_DSA_87)))
    {
        if (!_cjose_jws_validate_akp_key(alg, jwk, err))
        {
            return false;
        }
    }
#endif // HAVE_ML_DSA

    return true;
}

////////////////////////////////////////////////////////////////////////////////
bool cjose_jws_verify(cjose_jws_t *jws, const cjose_jwk_t *jwk, cjose_err *err)
{
    if (NULL == jws || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // validate JWS header
    if (!_cjose_jws_validate_hdr(jws, err))
    {
        return false;
    }

    if (!_cjose_jws_validate_verify_key(jws, jwk, err))
    {
        return false;
    }

    // build JWS digest from header and payload (hashed signing input value)
    if (!jws->fns.digest(jws, jwk, err))
    {
        return false;
    }

    // verify JWS signature
    if (!jws->fns.verify(jws, jwk, err))
    {
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
bool cjose_jws_get_plaintext(const cjose_jws_t *jws, uint8_t **plaintext, size_t *plaintext_len, cjose_err *err)
{
    if (NULL == jws || NULL == plaintext || NULL == plaintext_len || NULL == jws->dat)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    *plaintext = jws->dat;
    *plaintext_len = jws->dat_len;

    return true;
}

////////////////////////////////////////////////////////////////////////////////
cjose_header_t *cjose_jws_get_protected(cjose_jws_t *jws)
{
    if (NULL == jws)
    {
        return NULL;
    }

    return (cjose_header_t *)jws->hdr;
}

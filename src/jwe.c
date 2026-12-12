/*!
 * Copyrights
 *
 * Portions created or assigned to Cisco Systems, Inc. are
 * Copyright (c) 2014-2016 Cisco Systems, Inc.  All Rights Reserved.
 */

#include <cjose/base64.h>
#include <cjose/header.h>
#include <cjose/jwe.h>
#include <cjose/util.h>

#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>

#include "include/concatkdf_int.h"
#include "include/header_int.h"
#include "include/jwk_int.h"
#include "include/jwe_int.h"
#include "include/util_int.h"

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_set_cek_aes_gcm(cjose_jwe_t *jwe, const cjose_jwk_t *jwk, bool random, cjose_err *err);

static bool _cjose_jwe_set_cek_aes_cbc(cjose_jwe_t *jwe, const cjose_jwk_t *jwk, bool random, cjose_err *err);

static bool _cjose_jwe_encrypt_ek_dir(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_decrypt_ek_dir(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_encrypt_ek_aes_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_decrypt_ek_aes_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_encrypt_ek_aes_gcm_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_decrypt_ek_aes_gcm_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_encrypt_ek_pbes2(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_decrypt_ek_pbes2(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_encrypt_ek_rsa_oaep(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_decrypt_ek_rsa_oaep(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);
static bool
_cjose_jwe_encrypt_ek_rsa_oaep_256(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);
static bool
_cjose_jwe_decrypt_ek_rsa_oaep_256(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

#ifdef HAVE_RSA_PKCS1_PADDING
static bool _cjose_jwe_encrypt_ek_rsa1_5(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_decrypt_ek_rsa1_5(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);
#endif // HAVE_RSA_PKCS1_PADDING

static bool
_cjose_jwe_encrypt_ek_ecdh_es(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_decrypt_ek_ecdh_es(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_encrypt_ek_ecdh_es_a128kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_decrypt_ek_ecdh_es_a128kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_encrypt_ek_ecdh_es_a192kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_decrypt_ek_ecdh_es_a192kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_encrypt_ek_ecdh_es_a256kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool
_cjose_jwe_decrypt_ek_ecdh_es_a256kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err);

static bool _cjose_jwe_set_iv_aes_gcm(cjose_jwe_t *jwe, cjose_err *err);

static bool _cjose_jwe_set_iv_aes_cbc(cjose_jwe_t *jwe, cjose_err *err);

static bool _cjose_jwe_encrypt_dat_aes_gcm(cjose_jwe_t *jwe, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err);

static bool _cjose_jwe_encrypt_dat_aes_cbc(cjose_jwe_t *jwe, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err);

static bool _cjose_jwe_decrypt_dat_aes_gcm(cjose_jwe_t *jwe, cjose_err *err);

static bool _cjose_jwe_decrypt_dat_aes_cbc(cjose_jwe_t *jwe, cjose_err *err);

static bool _cjose_jwe_validate_decrypt_key(_jwe_int_recipient_t *recipient,
                                            cjose_header_t *protected_header,
                                            cjose_header_t *shared_header,
                                            const cjose_jwk_t *jwk,
                                            cjose_err *err);

static void _cjose_release_cek(uint8_t **cek, size_t cek_len)
{

    if (NULL == *cek)
    {
        return;
    }

    _cjose_cleanse_dealloc(*cek, cek_len);
    *cek = 0;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_empty_json(json_t *arg)
{

    return (NULL == arg || json_is_null(arg) || (json_is_object(arg) && NULL == json_object_iter_key(arg)));
}

////////////////////////////////////////////////////////////////////////////////
static void _cjose_dealloc_part(struct _cjose_jwe_part_int *part)
{

    cjose_get_dealloc()(part->raw);
    cjose_get_dealloc()(part->b64u);
}

static json_t *_cjose_parse_json_object(const char *str, size_t len, cjose_err *err)
{

    // unfortunately, it's not possible to tell whether the error is due
    // to syntax, or memory shortage. See https://github.com/akheron/jansson/issues/352

    json_error_t j_err;
    json_t *json = json_loadb(str, len, 0, &j_err);
    if (NULL == json || !json_is_object(json))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        json_decref(json);
        return NULL;
    }

    return json;
}

static inline bool _cjose_convert_part(struct _cjose_jwe_part_int *part, cjose_err *err)
{

    if ((NULL == part->b64u)
        && (!cjose_base64url_encode((const uint8_t *)part->raw, part->raw_len, &part->b64u, &part->b64u_len, err)))
    {

        return false;
    }

    // the raw part stays with its length: it is what a decryption reads, and
    // a JWE can be decrypted after it was exported
    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_convert_to_base64(struct _cjose_jwe_int *jwe, cjose_err *err)
{

    if (!_cjose_convert_part(&jwe->enc_header, err) || !_cjose_convert_part(&jwe->enc_iv, err)
        || !_cjose_convert_part(&jwe->enc_ct, err) || !_cjose_convert_part(&jwe->enc_auth_tag, err))
    {

        return false;
    }

    for (size_t i = 0; i < jwe->to_count; i++)
    {
        if (!_cjose_convert_part(&jwe->to[i].enc_key, err))
        {
            return false;
        }
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static size_t _cjose_jwe_keylen_from_enc(const char *alg)
{
    size_t keylen = 0;

    if (0 == strcmp(alg, CJOSE_HDR_ENC_A128GCM))
    {
        keylen = 128;
    }
    else if (0 == strcmp(alg, CJOSE_HDR_ENC_A192GCM))
    {
        keylen = 192;
    }
    else if (0 == strcmp(alg, CJOSE_HDR_ENC_A256GCM))
    {
        keylen = 256;
    }
    else if (0 == strcmp(alg, CJOSE_HDR_ENC_A128CBC_HS256))
    {
        keylen = 256;
    }
    else if (0 == strcmp(alg, CJOSE_HDR_ENC_A192CBC_HS384))
    {
        keylen = 384;
    }
    else if (0 == strcmp(alg, CJOSE_HDR_ENC_A256CBC_HS512))
    {
        keylen = 512;
    }

    return keylen;
}

////////////////////////////////////////////////////////////////////////////////
static size_t _cjose_jwe_ivlen_from_enc(const char *enc)
{
    size_t ivlen = 0;

    if ((0 == strcmp(enc, CJOSE_HDR_ENC_A128GCM)) || (0 == strcmp(enc, CJOSE_HDR_ENC_A192GCM))
        || (0 == strcmp(enc, CJOSE_HDR_ENC_A256GCM)))
    {
        // AES GCM uses a 96-bit IV
        ivlen = 12;
    }
    else if ((0 == strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256)) || (0 == strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384))
             || (0 == strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512)))
    {
        // AES CBC uses a block-sized IV
        ivlen = AES_BLOCK_SIZE;
    }

    return ivlen;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_malloc(size_t bytes, bool random, uint8_t **buffer, cjose_err *err)
{
    *buffer = (uint8_t *)cjose_get_alloc()(bytes);
    if ((NULL == *buffer) && (bytes > 0))
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }
    if (random)
    {
        if (RAND_bytes_ex(NULL, *buffer, bytes, 0) != 1)
        {
            // the caller holds the pointer and releases what it points to
            // when it gives up, so it must not be left pointing at this
            cjose_get_dealloc()(*buffer);
            *buffer = NULL;
            CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
            return false;
        }
    }
    else if (bytes > 0)
    {
        // *buffer may be NULL for a zero-byte request (malloc(0)); passing NULL
        // to memset is undefined even with a zero length, so skip it
        memset(*buffer, 0, bytes);
    }
    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_build_hdr(cjose_jwe_t *jwe, cjose_err *err)
{
    // serialize the header
    char *hdr_str = json_dumps(jwe->hdr, JSON_ENCODE_ANY | JSON_PRESERVE_ORDER);
    if (NULL == hdr_str)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }

    // copy the serialized header to JWE (hdr_str is owned by header object)
    size_t len = strlen(hdr_str);
    uint8_t *data = (uint8_t *)_cjose_strndup(hdr_str, len, err);
    if (!data)
    {
        cjose_get_dealloc()(hdr_str);
        return false;
    }

    jwe->enc_header.raw = data;
    jwe->enc_header.raw_len = len;
    cjose_get_dealloc()(hdr_str);

    return true;
}

static const char *_cjose_jwe_get_from_headers(cjose_header_t *protected_header,
                                               cjose_header_t *unprotected_header,
                                               cjose_header_t *personal_header,
                                               const char *key)
{

    // TODO: https://github.com/cisco/cjose/issues/52
    cjose_header_t *headers[] = { personal_header, unprotected_header, protected_header };

    for (int i = 0; i < 3; i++)
    {
        if (NULL == headers[i])
        {
            continue;
        }
        json_t *obj = json_object_get((json_t *)headers[i], key);
        if (NULL == obj)
        {
            continue;
        }
        const char *value = json_string_value(obj);
        if (NULL == value)
        {
            continue;
        }
        return value;
    }

    return NULL;
}

// like _cjose_jwe_get_from_headers, but returns the JSON value so that a
// parameter can be checked for its expected type (borrowed reference)
static json_t *_cjose_jwe_get_json_from_headers(cjose_header_t *protected_header,
                                                cjose_header_t *unprotected_header,
                                                cjose_header_t *personal_header,
                                                const char *key)
{
    cjose_header_t *headers[] = { personal_header, unprotected_header, protected_header };
    for (int i = 0; i < 3; i++)
    {
        if (NULL == headers[i])
        {
            continue;
        }
        json_t *obj = json_object_get((json_t *)headers[i], key);
        if (NULL != obj)
        {
            return obj;
        }
    }
    return NULL;
}

// the header object a per-recipient parameter (like the "iv" and "tag" of the
// AES GCM key wrapping algorithms) is written to when encrypting: the protected
// header for a single recipient, so that the compact serialization carries it,
// and the recipient's own header otherwise. The caller's header objects are
// never modified: the JWE holds a deep copy of the protected header already and
// gets one of the recipient header here.
static json_t *_cjose_jwe_recipient_param_target(cjose_jwe_t *jwe, _jwe_int_recipient_t *recipient, cjose_err *err)
{
    if (jwe->to_count < 2)
    {
        return jwe->hdr;
    }
    json_t *copy = (NULL == recipient->unprotected) ? json_object() : json_deep_copy(recipient->unprotected);
    if (NULL == copy)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return NULL;
    }
    json_decref(recipient->unprotected);
    recipient->unprotected = copy;
    return copy;
}

// a header parameter that the key agreement or the key wrapping produces itself
// must not be supplied by the caller: it would either end up in two of the three
// header locations, which RFC 7516 section 7.2.1 does not allow, or silently
// replace what the caller set
static bool _cjose_jwe_reject_generated_param(cjose_jwe_t *jwe, _jwe_int_recipient_t *recipient, const char *name, cjose_err *err)
{
    if (NULL != _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, name))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    return true;
}

// RFC 7516 section 7.2.1: a header parameter may be in the protected header, in
// the shared unprotected header or in the recipient's own header, so the "epk"
// of the key agreement is looked up in all three
static char *_cjose_jwe_get_epk_raw(cjose_jwe_t *jwe, _jwe_int_recipient_t *recipient)
{
    json_t *epk
        = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_EPK);
    if (NULL == epk)
    {
        return NULL;
    }
    return json_dumps(epk, JSON_COMPACT | JSON_PRESERVE_ORDER | JSON_ENCODE_ANY);
}

// the header the Concat KDF reads "apu" and "apv" from: the same three locations
static cjose_header_t *_cjose_jwe_kdf_header(cjose_jwe_t *jwe, _jwe_int_recipient_t *recipient, cjose_err *err)
{
    json_t *merged = json_object();
    if (NULL == merged)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return NULL;
    }
    const char *names[] = { CJOSE_HDR_APU, CJOSE_HDR_APV };
    for (int i = 0; i < 2; i++)
    {
        json_t *value
            = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, names[i]);
        if (NULL != value && 0 != json_object_set(merged, names[i], value))
        {
            // a missing "apu" or "apv" would derive another key than the other side does
            json_decref(merged);
            CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
            return NULL;
        }
    }
    return (cjose_header_t *)merged;
}

// RFC 7518 section 4.6.1.1: the "epk" header holds the public key parameters of
// the ephemeral key and nothing else, so a private member is refused on sight,
// whatever the import would make of its value
static bool _cjose_jwe_epk_is_public(const char *epk_json, cjose_err *err)
{
    json_t *epk = json_loads(epk_json, 0, NULL);
    if (NULL == epk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const bool result = (NULL == json_object_get(epk, "d"));
    json_decref(epk);
    if (!result)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
    }
    return result;
}

static bool _cjose_jwe_alg_is_ecdh_es(const char *alg)
{
    return (NULL != alg)
           && ((0 == strcmp(alg, CJOSE_HDR_ALG_ECDH_ES)) || (0 == strcmp(alg, CJOSE_HDR_ALG_ECDH_ES_A128KW))
               || (0 == strcmp(alg, CJOSE_HDR_ALG_ECDH_ES_A192KW)) || (0 == strcmp(alg, CJOSE_HDR_ALG_ECDH_ES_A256KW)));
}

static bool _cjose_jwe_alg_is_aes_gcm_kw(const char *alg)
{
    return (NULL != alg)
           && ((0 == strcmp(alg, CJOSE_HDR_ALG_A128GCMKW)) || (0 == strcmp(alg, CJOSE_HDR_ALG_A192GCMKW))
               || (0 == strcmp(alg, CJOSE_HDR_ALG_A256GCMKW)));
}

static bool _cjose_jwe_validate_enc(cjose_jwe_t *jwe, cjose_header_t *protected_header, cjose_err *err)
{

    const char *enc = cjose_header_get(protected_header, CJOSE_HDR_ENC, err);
    if (NULL == enc)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if ((strcmp(enc, CJOSE_HDR_ENC_A128GCM) == 0) || (strcmp(enc, CJOSE_HDR_ENC_A192GCM) == 0)
        || (strcmp(enc, CJOSE_HDR_ENC_A256GCM) == 0))
    {
        jwe->fns.set_cek = _cjose_jwe_set_cek_aes_gcm;
        jwe->fns.set_iv = _cjose_jwe_set_iv_aes_gcm;
        jwe->fns.encrypt_dat = _cjose_jwe_encrypt_dat_aes_gcm;
        jwe->fns.decrypt_dat = _cjose_jwe_decrypt_dat_aes_gcm;
    }
    else if ((strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256) == 0) || (strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384) == 0)
             || (strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512) == 0))
    {
        jwe->fns.set_cek = _cjose_jwe_set_cek_aes_cbc;
        jwe->fns.set_iv = _cjose_jwe_set_iv_aes_cbc;
        jwe->fns.encrypt_dat = _cjose_jwe_encrypt_dat_aes_cbc;
        jwe->fns.decrypt_dat = _cjose_jwe_decrypt_dat_aes_cbc;
    }

    if (NULL == jwe->fns.set_cek || NULL == jwe->fns.set_iv || NULL == jwe->fns.encrypt_dat || NULL == jwe->fns.decrypt_dat)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_validate_alg(cjose_header_t *protected_header,
                                    cjose_header_t *unprotected_header,
                                    bool is_multiple,
                                    _jwe_int_recipient_t *recipient,
                                    cjose_err *err)
{
    cjose_header_t *headers[] = { protected_header, unprotected_header, (cjose_header_t *)recipient->unprotected };
    const size_t headers_len = sizeof(headers) / sizeof(headers[0]);

    // RFC 7516 section 7.2.1: the three header locations must be disjoint, and
    // RFC 7515 section 4.1.11: none of them may carry a "crit" list
    if (!_cjose_header_validate_disjoint(headers, headers_len, err) || !_cjose_header_validate_crit(headers, headers_len, err))
    {
        return false;
    }

    const char *alg = _cjose_jwe_get_from_headers(protected_header, unprotected_header, (cjose_header_t *)recipient->unprotected,
                                                  CJOSE_HDR_ALG);

    if (NULL == alg)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const bool is_aes_gcm_kw = _cjose_jwe_alg_is_aes_gcm_kw(alg);

    // set JWE build functions based on header contents
    if (strcmp(alg, CJOSE_HDR_ALG_RSA_OAEP) == 0)
    {
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_rsa_oaep;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_rsa_oaep;
    }
    if (strcmp(alg, CJOSE_HDR_ALG_RSA_OAEP_256) == 0)
    {
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_rsa_oaep_256;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_rsa_oaep_256;
    }
#ifdef HAVE_RSA_PKCS1_PADDING
    if (strcmp(alg, CJOSE_HDR_ALG_RSA1_5) == 0)
    {
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_rsa1_5;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_rsa1_5;
    }
#endif // HAVE_RSA_PKCS1_PADDING
    if (strcmp(alg, CJOSE_HDR_ALG_ECDH_ES) == 0)
    {
        if (is_multiple)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_ecdh_es;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_ecdh_es;
    }
    if (strcmp(alg, CJOSE_HDR_ALG_ECDH_ES_A128KW) == 0)
    {
        if (is_multiple)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_ecdh_es_a128kw;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_ecdh_es_a128kw;
    }
    if (strcmp(alg, CJOSE_HDR_ALG_ECDH_ES_A192KW) == 0)
    {
        if (is_multiple)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_ecdh_es_a192kw;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_ecdh_es_a192kw;
    }
    if (strcmp(alg, CJOSE_HDR_ALG_ECDH_ES_A256KW) == 0)
    {
        if (is_multiple)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_ecdh_es_a256kw;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_ecdh_es_a256kw;
    }
    if (strcmp(alg, CJOSE_HDR_ALG_DIR) == 0)
    {
        if (is_multiple)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_dir;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_dir;
    }
    if ((strcmp(alg, CJOSE_HDR_ALG_A128KW) == 0) || (strcmp(alg, CJOSE_HDR_ALG_A192KW) == 0)
        || (strcmp(alg, CJOSE_HDR_ALG_A256KW) == 0))
    {
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_aes_kw;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_aes_kw;
    }

    if (is_aes_gcm_kw)
    {
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_aes_gcm_kw;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_aes_gcm_kw;
    }
    if ((strcmp(alg, CJOSE_HDR_ALG_PBES2_HS256_A128KW) == 0) || (strcmp(alg, CJOSE_HDR_ALG_PBES2_HS384_A192KW) == 0)
        || (strcmp(alg, CJOSE_HDR_ALG_PBES2_HS512_A256KW) == 0))
    {
        recipient->fns.encrypt_ek = _cjose_jwe_encrypt_ek_pbes2;
        recipient->fns.decrypt_ek = _cjose_jwe_decrypt_ek_pbes2;
    }

    // ensure required builders have been assigned
    if (NULL == recipient->fns.encrypt_ek || NULL == recipient->fns.decrypt_ek)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_set_cek_aes_gcm(cjose_jwe_t *jwe, const cjose_jwk_t *jwk, bool random, cjose_err *err)
{
    if (NULL != jwe->cek)
    {
        return true;
    }

    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    // determine the CEK key size based on the encryption algorithm
    size_t keysize = 0;
    if (strcmp(enc, CJOSE_HDR_ENC_A128GCM) == 0)
        keysize = 16;
    else if (strcmp(enc, CJOSE_HDR_ENC_A192GCM) == 0)
        keysize = 24;
    else if (strcmp(enc, CJOSE_HDR_ENC_A256GCM) == 0)
        keysize = 32;

    // reject an unrecognized enc rather than proceeding with a zero-length CEK
    if (0 == keysize)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // if no JWK is provided, generate a random key
    if (NULL == jwk)
    {
        _cjose_release_cek(&jwe->cek, jwe->cek_len);
        if (!_cjose_jwe_malloc(keysize, random, &jwe->cek, err))
        {
            return false;
        }
        jwe->cek_len = keysize;
    }
    else
    {
        // if a JWK is provided, it must be a symmetric key of correct size
        if (CJOSE_JWK_KTY_OCT != cjose_jwk_get_kty(jwk, err) || jwk->keysize != keysize * 8 || NULL == jwk->keydata)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }

        // copy the key material directly from jwk to the jwe->cek
        _cjose_release_cek(&jwe->cek, jwe->cek_len);
        if (!_cjose_jwe_malloc(keysize, false, &jwe->cek, err))
        {
            return false;
        }
        memcpy(jwe->cek, jwk->keydata, keysize);
        jwe->cek_len = keysize;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_set_cek_aes_cbc(cjose_jwe_t *jwe, const cjose_jwk_t *jwk, bool random, cjose_err *err)
{

    if (NULL != jwe->cek)
    {
        return true;
    }

    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    // determine the CEK key size based on the encryption algorithm
    size_t keysize = 0;
    if (strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256) == 0)
        keysize = 32;
    else if (strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384) == 0)
        keysize = 48;
    else if (strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512) == 0)
        keysize = 64;

    // reject an unrecognized enc rather than proceeding with a zero-length CEK
    if (0 == keysize)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // if no JWK is provided, generate a random key
    if (NULL == jwk)
    {
        _cjose_release_cek(&jwe->cek, jwe->cek_len);
        if (!_cjose_jwe_malloc(keysize, random, &jwe->cek, err))
        {
            return false;
        }
        jwe->cek_len = keysize;
    }
    else
    {
        // if a JWK is provided, it must be a symmetric key of correct size
        if (CJOSE_JWK_KTY_OCT != cjose_jwk_get_kty(jwk, err) || jwk->keysize != keysize * 8 || NULL == jwk->keydata)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }

        // copy the key material directly from jwk to the jwe->cek
        _cjose_release_cek(&jwe->cek, jwe->cek_len);
        if (!_cjose_jwe_malloc(keysize, false, &jwe->cek, err))
        {
            return false;
        }
        memcpy(jwe->cek, jwk->keydata, keysize);
        jwe->cek_len = keysize;
    }
    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_ek_dir(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    // for direct encryption, JWE sec 5.1, step 6: let CEK be the symmetric key.
    if (!jwe->fns.set_cek(jwe, jwk, false, err))
    {
        return false;
    }

    // for direct encryption, JWE sec 5.1, step 5: let EK be empty octet seq.
    recipient->enc_key.raw = NULL;
    recipient->enc_key.raw_len = 0;

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_ek_dir(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    // do not try and decrypt the ek. that's impossible.
    // instead... only try to realize the truth.  there is no ek.
    // RFC 7516 section 5.2 step 12: with Direct Encryption the JWE Encrypted
    // Key must be empty (an empty string may have been allocated for it upon
    // import, so check the length rather than the pointer)
    if (0 != recipient->enc_key.raw_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return jwe->fns.set_cek(jwe, jwk, false, err);
}

////////////////////////////////////////////////////////////////////////////////
static const EVP_CIPHER *_cjose_jwe_aes_kw_cipher(size_t key_len)
{
    switch (key_len)
    {
    case 16:
        return EVP_aes_128_wrap();
    case 24:
        return EVP_aes_192_wrap();
    case 32:
        return EVP_aes_256_wrap();
    default:
        return NULL;
    }
}

static bool _cjose_jwe_aes_kw_wrap(
    const uint8_t *kek, size_t kek_len, const uint8_t *plain, size_t plain_len, uint8_t *wrapped, size_t *wrapped_len)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int update_len = 0;
    int final_len = 0;
    const EVP_CIPHER *cipher = _cjose_jwe_aes_kw_cipher(kek_len);
    bool result = ctx != NULL && cipher != NULL && EVP_EncryptInit_ex(ctx, cipher, NULL, kek, NULL) == 1
                  && EVP_EncryptUpdate(ctx, wrapped, &update_len, plain, plain_len) == 1
                  && EVP_EncryptFinal_ex(ctx, wrapped + update_len, &final_len) == 1;
    if (result)
        *wrapped_len = (size_t)update_len + final_len;
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

static bool _cjose_jwe_aes_kw_unwrap(
    const uint8_t *kek, size_t kek_len, const uint8_t *wrapped, size_t wrapped_len, uint8_t *plain, size_t *plain_len)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int update_len = 0;
    int final_len = 0;
    const EVP_CIPHER *cipher = _cjose_jwe_aes_kw_cipher(kek_len);
    bool result = ctx != NULL && cipher != NULL && EVP_DecryptInit_ex(ctx, cipher, NULL, kek, NULL) == 1
                  && EVP_DecryptUpdate(ctx, plain, &update_len, wrapped, wrapped_len) == 1
                  && EVP_DecryptFinal_ex(ctx, plain + update_len, &final_len) == 1;
    if (result)
        *plain_len = (size_t)update_len + final_len;
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

// the size in octets of the key encryption key that an AES Key Wrap "alg"
// names (RFC 7518 section 4.4), 0 for any other
static size_t _cjose_jwe_aes_kw_keylen(const char *alg)
{
    if (NULL == alg)
    {
        return 0;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_A128KW))
    {
        return 16;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_A192KW))
    {
        return 24;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_A256KW))
    {
        return 32;
    }
    return 0;
}

// the key encryption key of the AES Key Wrap algorithms is a symmetric key of
// exactly the size the "alg" names
static size_t _cjose_jwe_aes_kw_kek_len(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    const char *alg
        = _cjose_jwe_get_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_ALG);
    const size_t kek_len = _cjose_jwe_aes_kw_keylen(alg);
    if (0 == kek_len || CJOSE_JWK_KTY_OCT != jwk->kty || NULL == jwk->keydata || jwk->keysize != kek_len * 8)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return 0;
    }
    return kek_len;
}

static bool _cjose_jwe_encrypt_ek_aes_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // jwk must be an oct key of the size the alg names
    const size_t kek_len = _cjose_jwe_aes_kw_kek_len(recipient, jwe, jwk, err);
    if (0 == kek_len)
    {
        return false;
    }

    // generate random CEK
    if (!jwe->fns.set_cek(jwe, NULL, true, err))
    {
        return false;
    }

    // allocate buffer for encrypted CEK (=cek_len + 8)
    if (!_cjose_jwe_malloc(jwe->cek_len + 8, false, &recipient->enc_key.raw, err))
    {
        return false;
    }

    if (!_cjose_jwe_aes_kw_wrap(jwk->keydata, kek_len, jwe->cek, jwe->cek_len, recipient->enc_key.raw, &recipient->enc_key.raw_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_ek_aes_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // jwk must be an oct key of the size the alg names
    const size_t kek_len = _cjose_jwe_aes_kw_kek_len(recipient, jwe, jwk, err);
    if (0 == kek_len)
    {
        return false;
    }

    if (!jwe->fns.set_cek(jwe, NULL, false, err))
    {
        return false;
    }

    // The wrapped key (RFC 3394) is always the plaintext CEK length plus 8 bytes.
    // Enforce this before unwrapping so the attacker-controlled encrypted key
    // cannot be copied into the fixed-size jwe->cek buffer.
    if (recipient->enc_key.raw_len != jwe->cek_len + 8)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (!_cjose_jwe_aes_kw_unwrap(jwk->keydata, kek_len, recipient->enc_key.raw, recipient->enc_key.raw_len, jwe->cek,
                                  &jwe->cek_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    return true;
}

////////////////////////////////////////////////////////////////////////////////
// AES GCM key wrapping (RFC 7518 section 4.7): the CEK is encrypted with AES GCM
// under a key encryption key of the size the "alg" names, with a random 96-bit
// IV and no additional authenticated data; the IV and the 128-bit tag travel as
// the "iv" and "tag" header parameters of the recipient
#define CJOSE_JWE_AES_GCM_KW_IV_LEN 12
#define CJOSE_JWE_AES_GCM_KW_TAG_LEN 16

static size_t _cjose_jwe_aes_gcm_kw_keylen(const char *alg)
{
    if (NULL == alg)
    {
        return 0;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_A128GCMKW))
    {
        return 16;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_A192GCMKW))
    {
        return 24;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_A256GCMKW))
    {
        return 32;
    }
    return 0;
}

static const EVP_CIPHER *_cjose_jwe_aes_gcm_cipher(size_t key_len)
{
    switch (key_len)
    {
    case 16:
        return EVP_aes_128_gcm();
    case 24:
        return EVP_aes_192_gcm();
    case 32:
        return EVP_aes_256_gcm();
    default:
        return NULL;
    }
}

// the key encryption key of the AES GCM key wrapping algorithms is a symmetric
// key of exactly the size the "alg" names
static size_t
_cjose_jwe_aes_gcm_kw_kek_len(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    const char *alg
        = _cjose_jwe_get_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_ALG);
    const size_t kek_len = _cjose_jwe_aes_gcm_kw_keylen(alg);
    if (0 == kek_len || CJOSE_JWK_KTY_OCT != jwk->kty || NULL == jwk->keydata || jwk->keysize != kek_len * 8)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return 0;
    }
    return kek_len;
}

static bool
_cjose_jwe_encrypt_ek_aes_gcm_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    EVP_CIPHER_CTX *ctx = NULL;
    uint8_t iv[CJOSE_JWE_AES_GCM_KW_IV_LEN];
    uint8_t tag[CJOSE_JWE_AES_GCM_KW_TAG_LEN];
    char *iv_b64u = NULL;
    char *tag_b64u = NULL;
    size_t b64u_len = 0;
    int len = 0;
    int final_len = 0;
    bool result = false;

    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const size_t kek_len = _cjose_jwe_aes_gcm_kw_kek_len(recipient, jwe, jwk, err);
    if (0 == kek_len)
    {
        return false;
    }

    // the "iv" and "tag" parameters are produced here
    if (!_cjose_jwe_reject_generated_param(jwe, recipient, CJOSE_HDR_IV, err)
        || !_cjose_jwe_reject_generated_param(jwe, recipient, CJOSE_HDR_TAG, err))
    {
        return false;
    }

    // generate random CEK
    if (!jwe->fns.set_cek(jwe, NULL, true, err))
    {
        return false;
    }

    if (RAND_bytes_ex(NULL, iv, sizeof(iv), 0) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }

    // AES GCM does not expand its input: the encrypted key is as long as the CEK
    cjose_get_dealloc()(recipient->enc_key.raw);
    recipient->enc_key.raw = NULL;
    recipient->enc_key.raw_len = 0;
    if (!_cjose_jwe_malloc(jwe->cek_len, false, &recipient->enc_key.raw, err))
    {
        return false;
    }
    recipient->enc_key.raw_len = jwe->cek_len;

    ctx = EVP_CIPHER_CTX_new();
    if (NULL == ctx || EVP_EncryptInit_ex(ctx, _cjose_jwe_aes_gcm_cipher(kek_len), NULL, jwk->keydata, iv) != 1
        || EVP_EncryptUpdate(ctx, recipient->enc_key.raw, &len, jwe->cek, jwe->cek_len) != 1 || (size_t)len != jwe->cek_len
        || EVP_EncryptFinal_ex(ctx, NULL, &final_len) != 1 || 0 != final_len
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto cjose_encrypt_ek_aes_gcm_kw_finish;
    }

    // publish the IV and the tag with the recipient
    json_t *target = _cjose_jwe_recipient_param_target(jwe, recipient, err);
    if (NULL == target || !cjose_base64url_encode(iv, sizeof(iv), &iv_b64u, &b64u_len, err)
        || !cjose_header_set((cjose_header_t *)target, CJOSE_HDR_IV, iv_b64u, err)
        || !cjose_base64url_encode(tag, sizeof(tag), &tag_b64u, &b64u_len, err)
        || !cjose_header_set((cjose_header_t *)target, CJOSE_HDR_TAG, tag_b64u, err))
    {
        goto cjose_encrypt_ek_aes_gcm_kw_finish;
    }

    result = true;

cjose_encrypt_ek_aes_gcm_kw_finish:

    EVP_CIPHER_CTX_free(ctx);
    cjose_get_dealloc()(iv_b64u);
    cjose_get_dealloc()(tag_b64u);

    return result;
}

static bool
_cjose_jwe_decrypt_ek_aes_gcm_kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    EVP_CIPHER_CTX *ctx = NULL;
    uint8_t *iv = NULL;
    size_t iv_len = 0;
    uint8_t *tag = NULL;
    size_t tag_len = 0;
    int len = 0;
    int final_len = 0;
    bool result = false;

    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const size_t kek_len = _cjose_jwe_aes_gcm_kw_kek_len(recipient, jwe, jwk, err);
    if (0 == kek_len)
    {
        return false;
    }

    // the "iv" and "tag" parameters must be present with the recipient and
    // have their fixed sizes: check that before touching the encrypted key
    json_t *iv_obj
        = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_IV);
    json_t *tag_obj
        = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_TAG);
    if (!json_is_string(iv_obj) || !json_is_string(tag_obj))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    if (!cjose_base64url_decode(json_string_value(iv_obj), strlen(json_string_value(iv_obj)), &iv, &iv_len, err)
        || !cjose_base64url_decode(json_string_value(tag_obj), strlen(json_string_value(tag_obj)), &tag, &tag_len, err))
    {
        goto cjose_decrypt_ek_aes_gcm_kw_finish;
    }
    if (CJOSE_JWE_AES_GCM_KW_IV_LEN != iv_len || CJOSE_JWE_AES_GCM_KW_TAG_LEN != tag_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_aes_gcm_kw_finish;
    }

    // the CEK buffer has the size the enc header dictates and the encrypted
    // key must be exactly that long, so an attacker-controlled encrypted key
    // can never be written past it
    if (!jwe->fns.set_cek(jwe, NULL, false, err))
    {
        goto cjose_decrypt_ek_aes_gcm_kw_finish;
    }
    if (recipient->enc_key.raw_len != jwe->cek_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_aes_gcm_kw_finish;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (NULL == ctx || EVP_DecryptInit_ex(ctx, _cjose_jwe_aes_gcm_cipher(kek_len), NULL, jwk->keydata, iv) != 1
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag_len, tag) != 1
        || EVP_DecryptUpdate(ctx, jwe->cek, &len, recipient->enc_key.raw, recipient->enc_key.raw_len) != 1
        || (size_t)len != jwe->cek_len || EVP_DecryptFinal_ex(ctx, NULL, &final_len) != 1)
    {
        // the tag did not verify: do not leave the unauthenticated output behind
        _cjose_release_cek(&jwe->cek, jwe->cek_len);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto cjose_decrypt_ek_aes_gcm_kw_finish;
    }

    result = true;

cjose_decrypt_ek_aes_gcm_kw_finish:

    EVP_CIPHER_CTX_free(ctx);
    cjose_get_dealloc()(iv);
    cjose_get_dealloc()(tag);

    return result;
}

////////////////////////////////////////////////////////////////////////////////
// PBES2 (RFC 7518 section 4.8): a key encryption key of the size the "alg"
// names is derived from the password, the octets of the oct key, with PBKDF2
// over HMAC SHA-256, SHA-384 or SHA-512; the salt is the alg name, a zero
// octet and the "p2s" header parameter, the iteration count the "p2c" header
// parameter. The CEK is then wrapped with AES Key Wrap. The bounds on both
// parameters live in jwe_int.h, so that the tests can assert against them.

// the digest and key encryption key size of a PBES2 alg
static const EVP_MD *_cjose_jwe_pbes2_digest(const char *alg, size_t *kek_len)
{
    if (NULL == alg)
    {
        return NULL;
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_PBES2_HS256_A128KW))
    {
        *kek_len = 16;
        return EVP_sha256();
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_PBES2_HS384_A192KW))
    {
        *kek_len = 24;
        return EVP_sha384();
    }
    if (0 == strcmp(alg, CJOSE_HDR_ALG_PBES2_HS512_A256KW))
    {
        *kek_len = 32;
        return EVP_sha512();
    }
    return NULL;
}

// the PBES2 alg of the recipient and the password: an oct key
static const EVP_MD *_cjose_jwe_pbes2_params(
    _jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, const char **alg, size_t *kek_len, cjose_err *err)
{
    *alg = _cjose_jwe_get_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_ALG);
    const EVP_MD *md = _cjose_jwe_pbes2_digest(*alg, kek_len);
    if (NULL == md || CJOSE_JWK_KTY_OCT != jwk->kty || NULL == jwk->keydata)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }
    return md;
}

// derives the key encryption key into kek, which holds kek_len octets
static bool _cjose_jwe_pbes2_derive_kek(const char *alg,
                                        const EVP_MD *md,
                                        const cjose_jwk_t *jwk,
                                        const uint8_t *p2s,
                                        size_t p2s_len,
                                        json_int_t p2c,
                                        uint8_t *kek,
                                        size_t kek_len,
                                        cjose_err *err)
{
    const size_t alg_len = strlen(alg);
    const size_t salt_len = alg_len + 1 + p2s_len;
    uint8_t *salt = NULL;

    // the PBKDF2 call below takes the salt, the password, the iteration count
    // and the key length as int: the first two are checked here, the iteration
    // count is bounded by the callers, which since the floor differs between
    // them no longer implies a bound here, and again here so that this holds
    // whatever the constants are built as; the key length comes from the
    // algorithm table and is 16, 24 or 32
    if (p2s_len < CJOSE_JWE_PBES2_MIN_SALT_LEN || p2s_len > CJOSE_JWE_PBES2_MAX_SALT_LEN || salt_len > INT_MAX
        || jwk->keysize / 8 > INT_MAX || p2c < 1 || p2c > INT_MAX)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (!_cjose_jwe_malloc(salt_len, false, &salt, err))
    {
        return false;
    }
    memcpy(salt, alg, alg_len);
    salt[alg_len] = 0;
    memcpy(salt + alg_len + 1, p2s, p2s_len);

    int rc = PKCS5_PBKDF2_HMAC((const char *)jwk->keydata, (int)(jwk->keysize / 8), salt, (int)salt_len, (int)p2c, md, (int)kek_len,
                               kek);
    cjose_get_dealloc()(salt);
    if (1 != rc)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    return true;
}

static bool _cjose_jwe_encrypt_ek_pbes2(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    const char *alg = NULL;
    size_t kek_len = 0;
    uint8_t kek[32];
    uint8_t *p2s = NULL;
    char *p2s_b64u = NULL;
    size_t p2s_b64u_len = 0;
    json_int_t p2c = CJOSE_JWE_PBES2_DEFAULT_ITERATIONS;
    bool result = false;

    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const EVP_MD *md = _cjose_jwe_pbes2_params(recipient, jwe, jwk, &alg, &kek_len, err);
    if (NULL == md)
    {
        return false;
    }

    // RFC 7518 section 4.8.1.1: a new salt input MUST be generated randomly for
    // every encryption operation, so the salt is always generated below. What
    // this refusal adds is that a caller-supplied "p2s" is not quietly dropped,
    // and that it is refused before any key derivation runs. The iteration
    // count is a policy choice rather than a value that has to be fresh, so a
    // caller-supplied "p2c" is used as it is.
    if (!_cjose_jwe_reject_generated_param(jwe, recipient, CJOSE_HDR_P2S, err))
    {
        return false;
    }

    // the header the parameters are published in; taken first, so that the
    // lookup below sees the recipient header the JWE will keep
    json_t *target = _cjose_jwe_recipient_param_target(jwe, recipient, err);
    if (NULL == target)
    {
        return false;
    }

    json_t *p2c_obj
        = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_P2C);
    if (NULL != p2c_obj)
    {
        if (!json_is_integer(p2c_obj))
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            return false;
        }
        p2c = json_integer_value(p2c_obj);
    }
    if (p2c < CJOSE_JWE_PBES2_MIN_ITERATIONS || p2c > CJOSE_JWE_PBES2_MAX_ITERATIONS)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (!_cjose_jwe_malloc(CJOSE_JWE_PBES2_SALT_LEN, true, &p2s, err))
    {
        return false;
    }
    if (!cjose_base64url_encode(p2s, CJOSE_JWE_PBES2_SALT_LEN, &p2s_b64u, &p2s_b64u_len, err)
        || !cjose_header_set((cjose_header_t *)target, CJOSE_HDR_P2S, p2s_b64u, err))
    {
        goto cjose_encrypt_ek_pbes2_finish;
    }
    if (NULL == p2c_obj && 0 != json_object_set_new(target, CJOSE_HDR_P2C, json_integer(p2c)))
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        goto cjose_encrypt_ek_pbes2_finish;
    }

    if (!_cjose_jwe_pbes2_derive_kek(alg, md, jwk, p2s, CJOSE_JWE_PBES2_SALT_LEN, p2c, kek, kek_len, err))
    {
        goto cjose_encrypt_ek_pbes2_finish;
    }

    // generate random CEK and wrap it with the derived key
    if (!jwe->fns.set_cek(jwe, NULL, true, err))
    {
        goto cjose_encrypt_ek_pbes2_finish;
    }
    cjose_get_dealloc()(recipient->enc_key.raw);
    recipient->enc_key.raw = NULL;
    recipient->enc_key.raw_len = 0;
    if (!_cjose_jwe_malloc(jwe->cek_len + 8, false, &recipient->enc_key.raw, err))
    {
        goto cjose_encrypt_ek_pbes2_finish;
    }
    if (!_cjose_jwe_aes_kw_wrap(kek, kek_len, jwe->cek, jwe->cek_len, recipient->enc_key.raw, &recipient->enc_key.raw_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto cjose_encrypt_ek_pbes2_finish;
    }

    result = true;

cjose_encrypt_ek_pbes2_finish:

    _cjose_cleanse(kek, sizeof(kek));
    cjose_get_dealloc()(p2s);
    cjose_get_dealloc()(p2s_b64u);

    return result;
}

static bool _cjose_jwe_decrypt_ek_pbes2(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    const char *alg = NULL;
    size_t kek_len = 0;
    uint8_t kek[32];
    uint8_t *p2s = NULL;
    size_t p2s_len = 0;
    bool result = false;

    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const EVP_MD *md = _cjose_jwe_pbes2_params(recipient, jwe, jwk, &alg, &kek_len, err);
    if (NULL == md)
    {
        return false;
    }

    // "p2s" and "p2c" must be present with the recipient and within bounds;
    // that, and the encrypted key length, is checked before any PBKDF2 work
    json_t *p2s_obj
        = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_P2S);
    json_t *p2c_obj
        = _cjose_jwe_get_json_from_headers(jwe->hdr, jwe->shared_hdr, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_P2C);
    if (!json_is_string(p2s_obj) || !json_is_integer(p2c_obj))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    // RFC 7518 section 4.8.1.2 asks a producer for a positive count and
    // RECOMMENDS 1000; cjose writes no less than
    // CJOSE_JWE_PBES2_MIN_ITERATIONS but reads whatever a conformant producer
    // chose, down to CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS and up to the
    // ceiling that bounds the work this call can be made to do
    const json_int_t p2c = json_integer_value(p2c_obj);
    if (p2c < CJOSE_JWE_PBES2_MIN_ACCEPTED_ITERATIONS || p2c > CJOSE_JWE_PBES2_MAX_ITERATIONS)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // the encoded length is checked before decoding, so that an attacker
    // cannot have an oversized "p2s" allocated only to be refused after the
    // fact. n octets take 4 * ceil(n / 3) base64url characters at most, which
    // is the padded length: the decoder tolerates padding, and refusing it
    // here rather than there would single the parameter out among all the
    // base64url cjose reads. The decoded length is what is checked below.
    const char *p2s_b64u = json_string_value(p2s_obj);
    const size_t p2s_b64u_len = strlen(p2s_b64u);
    if (p2s_b64u_len > ((size_t)CJOSE_JWE_PBES2_MAX_SALT_LEN + 2) / 3 * 4)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    if (!cjose_base64url_decode(p2s_b64u, p2s_b64u_len, &p2s, &p2s_len, err))
    {
        return false;
    }
    if (p2s_len < CJOSE_JWE_PBES2_MIN_SALT_LEN || p2s_len > CJOSE_JWE_PBES2_MAX_SALT_LEN)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_pbes2_finish;
    }

    // the wrapped key (RFC 3394) is always the plaintext CEK length plus 8
    // bytes; enforce this before unwrapping so the attacker-controlled
    // encrypted key cannot be copied into the fixed-size jwe->cek buffer
    if (!jwe->fns.set_cek(jwe, NULL, false, err))
    {
        goto cjose_decrypt_ek_pbes2_finish;
    }
    if (recipient->enc_key.raw_len != jwe->cek_len + 8)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_pbes2_finish;
    }

    if (!_cjose_jwe_pbes2_derive_kek(alg, md, jwk, p2s, p2s_len, p2c, kek, kek_len, err))
    {
        goto cjose_decrypt_ek_pbes2_finish;
    }
    if (!_cjose_jwe_aes_kw_unwrap(kek, kek_len, recipient->enc_key.raw, recipient->enc_key.raw_len, jwe->cek, &jwe->cek_len))
    {
        _cjose_release_cek(&jwe->cek, jwe->cek_len);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto cjose_decrypt_ek_pbes2_finish;
    }

    result = true;

cjose_decrypt_ek_pbes2_finish:

    _cjose_cleanse(kek, sizeof(kek));
    cjose_get_dealloc()(p2s);

    return result;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_ek_rsa_padding(
    _jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, int padding, const EVP_MD *oaep_md, cjose_err *err)
{
    // jwk must be RSA
    if (jwk->kty != CJOSE_JWK_KTY_RSA || NULL == jwk->keydata)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    EVP_PKEY *key = _cjose_jwk_rsa_key(jwk);

    // generate random cek
    if (!jwe->fns.set_cek(jwe, NULL, true, err))
    {
        return false;
    }

    // the size of the ek will match the size of the RSA key
    recipient->enc_key.raw_len = EVP_PKEY_get_size(key);

    // the CEK must leave room for the padding: 2 * hLen + 2 octets for OAEP
    // with the given digest (RFC 8017 section 7.1.1); the SHA-1 OAEP and the
    // PKCS1 v1.5 modes keep the historical RSA size - 41 bound
    if ((NULL == oaep_md && jwe->cek_len >= recipient->enc_key.raw_len - 41)
        || (NULL != oaep_md && jwe->cek_len + 2 * (size_t)EVP_MD_size(oaep_md) + 2 > recipient->enc_key.raw_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // allocate memory for RSA encryption
    cjose_get_dealloc()(recipient->enc_key.raw);
    if (!_cjose_jwe_malloc(recipient->enc_key.raw_len, false, &recipient->enc_key.raw, err))
    {
        return false;
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    size_t encrypted_len = recipient->enc_key.raw_len;
    if (ctx == NULL || EVP_PKEY_encrypt_init(ctx) != 1 || EVP_PKEY_CTX_set_rsa_padding(ctx, padding) != 1
        || (oaep_md != NULL && (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, oaep_md) != 1 || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, oaep_md) != 1))
        || EVP_PKEY_encrypt(ctx, recipient->enc_key.raw, &encrypted_len, jwe->cek, jwe->cek_len) != 1
        || encrypted_len != recipient->enc_key.raw_len)
    {
        EVP_PKEY_CTX_free(ctx);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    EVP_PKEY_CTX_free(ctx);

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_ek_rsa_padding(
    _jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, int padding, const EVP_MD *oaep_md, cjose_err *err)
{
    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // jwk must be RSA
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

    // pin the expected CEK length from the enc header; like the other
    // decrypt_ek paths the RSA-decrypted key must match it exactly
    _cjose_release_cek(&jwe->cek, jwe->cek_len);
    if (!jwe->fns.set_cek(jwe, NULL, false, err))
    {
        return false;
    }

    size_t buflen = EVP_PKEY_get_size(key);
    if (recipient->enc_key.raw_len != buflen)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // Decrypt into a scratch buffer; the recovered plaintext can be up to the
    // RSA modulus size, larger than the pinned CEK buffer.
    uint8_t *buf = NULL;
    if (!_cjose_jwe_malloc(buflen, false, &buf, err))
    {
        return false;
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    size_t plain_len = buflen;
    if (ctx == NULL || EVP_PKEY_decrypt_init(ctx) != 1 || EVP_PKEY_CTX_set_rsa_padding(ctx, padding) != 1
        || (oaep_md != NULL && (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, oaep_md) != 1 || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, oaep_md) != 1))
        || EVP_PKEY_decrypt(ctx, buf, &plain_len, recipient->enc_key.raw, recipient->enc_key.raw_len) != 1
        || plain_len != jwe->cek_len)
    {
        EVP_PKEY_CTX_free(ctx);
        _cjose_cleanse_dealloc(buf, buflen);
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }
    EVP_PKEY_CTX_free(ctx);

    memcpy(jwe->cek, buf, jwe->cek_len);
    _cjose_cleanse_dealloc(buf, buflen);

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool
_cjose_jwe_encrypt_ek_rsa_oaep(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_encrypt_ek_rsa_padding(recipient, jwe, jwk, RSA_PKCS1_OAEP_PADDING, NULL, err);
}

////////////////////////////////////////////////////////////////////////////////
static bool
_cjose_jwe_decrypt_ek_rsa_oaep(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_decrypt_ek_rsa_padding(recipient, jwe, jwk, RSA_PKCS1_OAEP_PADDING, NULL, err);
}

////////////////////////////////////////////////////////////////////////////////
static bool
_cjose_jwe_encrypt_ek_rsa_oaep_256(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_encrypt_ek_rsa_padding(recipient, jwe, jwk, RSA_PKCS1_OAEP_PADDING, EVP_sha256(), err);
}

////////////////////////////////////////////////////////////////////////////////
static bool
_cjose_jwe_decrypt_ek_rsa_oaep_256(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_decrypt_ek_rsa_padding(recipient, jwe, jwk, RSA_PKCS1_OAEP_PADDING, EVP_sha256(), err);
}

#ifdef HAVE_RSA_PKCS1_PADDING
////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_ek_rsa1_5(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_encrypt_ek_rsa_padding(recipient, jwe, jwk, RSA_PKCS1_PADDING, NULL, err);
}

////////////////////////////////////////////////////////////////////////////////
// The key that stands in for an RSA1_5 encrypted key that gives none: HMAC
// SHA-512 of the encrypted key, under a key that is derived, with HMAC SHA-512
// again, from the modulus and the public exponent of the RSA key and a secret
// that is drawn once for the JWE. It is not a new random key every time: it
// is the same one for the same encrypted key and the same public key, and
// another one for another encrypted key, another modulus or another
// exponent. Recipients that carry the same encrypted key for the same public
// key then agree in cjose_jwe_decrypt_multi whether it gives a key or not,
// and one whose encrypted key gives no key agrees with none that carries
// another encrypted key or has another public key. One case is out of reach:
// a private key can go with more than one public exponent, and those are
// different public keys here, which cannot be seen without the factors. The
// modulus and the exponent are written to the scratch buffer in turn, which
// is of the size of the modulus: an exponent of more octets than that, which
// no RSA key has, is an error. The result is EVP_MAX_MD_SIZE octets
static bool _cjose_jwe_rsa1_5_substitute(cjose_jwe_t *jwe,
                                         const _jwe_int_recipient_t *recipient,
                                         EVP_PKEY *key,
                                         uint8_t *scratch,
                                         size_t scratch_len,
                                         uint8_t *substitute,
                                         cjose_err *err)
{
    uint8_t n_key[EVP_MAX_MD_SIZE];
    size_t n_key_len = 0;
    uint8_t mac_key[EVP_MAX_MD_SIZE];
    size_t mac_key_len = 0;
    size_t substitute_len = 0;
    BIGNUM *n = NULL;
    BIGNUM *e = NULL;
    bool retval = false;

    if (!jwe->has_ek_secret)
    {
        if (1 != RAND_priv_bytes_ex(NULL, jwe->ek_secret, sizeof(jwe->ek_secret), 0))
        {
            CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
            return false;
        }
        jwe->has_ek_secret = true;
    }

    if (scratch_len > INT_MAX || 1 != EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n)
        || (int)scratch_len != BN_bn2binpad(n, scratch, (int)scratch_len)
        || NULL
               == EVP_Q_mac(NULL, "HMAC", NULL, "SHA512", NULL, jwe->ek_secret, sizeof(jwe->ek_secret), scratch, scratch_len, n_key,
                            sizeof(n_key), &n_key_len)
        || 1 != EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e)
        || (int)scratch_len != BN_bn2binpad(e, scratch, (int)scratch_len)
        || NULL
               == EVP_Q_mac(NULL, "HMAC", NULL, "SHA512", NULL, n_key, n_key_len, scratch, scratch_len, mac_key, sizeof(mac_key),
                            &mac_key_len)
        || NULL
               == EVP_Q_mac(NULL, "HMAC", NULL, "SHA512", NULL, mac_key, mac_key_len, recipient->enc_key.raw,
                            recipient->enc_key.raw_len, substitute, EVP_MAX_MD_SIZE, &substitute_len)
        || EVP_MAX_MD_SIZE != substitute_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto rsa1_5_substitute_cleanup;
    }
    retval = true;

rsa1_5_substitute_cleanup:
    BN_free(e);
    BN_free(n);
    _cjose_cleanse(n_key, sizeof(n_key));
    _cjose_cleanse(mac_key, sizeof(mac_key));

    return retval;
}

////////////////////////////////////////////////////////////////////////////////
// RFC 7516 section 11.5, against the attacks of RFC 3218 on this algorithm:
// "the recipient MUST NOT distinguish between format, padding, and length
// errors of encrypted keys. It is strongly recommended, in the event of
// receiving an improperly formatted key, that the recipient substitute a
// randomly generated CEK and proceed to the next step". An encrypted key that
// does not give a key is therefore not reported here: the content is
// decrypted with a key that stands in for it, and that fails the way it does
// for a wrong key, which is the single error section 11.4 asks for. Nothing
// that this function reports depends on the encrypted key
static bool _cjose_jwe_decrypt_ek_rsa1_5(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    uint8_t substitute[EVP_MAX_MD_SIZE];
    uint8_t *buf = NULL;
    size_t buflen = 0;
    EVP_PKEY_CTX *ctx = NULL;
    bool retval = false;

    if (NULL == jwe || NULL == jwk)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // jwk must be RSA, and hold the private key
    if (jwk->kty != CJOSE_JWK_KTY_RSA || !_cjose_jwk_rsa_has_private(jwk))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    EVP_PKEY *key = _cjose_jwk_rsa_key(jwk);

    // pin the expected CEK length from the enc header
    _cjose_release_cek(&jwe->cek, jwe->cek_len);
    if (!jwe->fns.set_cek(jwe, NULL, false, err))
    {
        return false;
    }

    // the scratch buffer takes whatever the encrypted key decrypts to, which
    // is up to the size of the modulus; a content encryption key is read from
    // it in full below. No RSA key that cjose makes is small enough for this
    buflen = EVP_PKEY_get_size(key);
    if (buflen < jwe->cek_len || sizeof(substitute) < jwe->cek_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto decrypt_ek_rsa1_5_cleanup;
    }
    if (!_cjose_jwe_malloc(buflen, false, &buf, err)
        || !_cjose_jwe_rsa1_5_substitute(jwe, recipient, key, buf, buflen, substitute, err))
    {
        goto decrypt_ek_rsa1_5_cleanup;
    }

    // an encrypted key that is not of the size of the modulus is not
    // decrypted, and that is all that its length, which anyone can see, has
    // a part in
    size_t plain_len = buflen;
    int rc = 0;
    if (recipient->enc_key.raw_len == buflen)
    {
        ctx = EVP_PKEY_CTX_new(key, NULL);
        if (NULL == ctx || EVP_PKEY_decrypt_init(ctx) != 1 || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) != 1)
        {
            CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
            goto decrypt_ek_rsa1_5_cleanup;
        }

        // what OpenSSL has to say about the encrypted key does not stay on
        // its error queue, from where it would get into the message of the
        // error that follows
        ERR_set_mark();
        rc = EVP_PKEY_decrypt(ctx, buf, &plain_len, recipient->enc_key.raw, recipient->enc_key.raw_len);
        ERR_pop_to_mark();
    }

    // the decrypted key if there is one of the right size, the key that
    // stands in for it if not, through a mask and without a branch on which
    // of the two it is. OpenSSL does not say what it leaves in the length
    // when it fails, so both are asked. The mask is read from a volatile:
    // a compiler that knows it to be all ones or all zeros may read from
    // one of the two buffers only, and which one is then a matter of what
    // the encrypted key gave
    const unsigned int good = (unsigned int)(1 == rc) & (unsigned int)(plain_len == jwe->cek_len);
    volatile unsigned int barrier = good;
    const uint8_t mask = (uint8_t)(0U - barrier);
    for (size_t i = 0; i < jwe->cek_len; i++)
    {
        jwe->cek[i] = (uint8_t)((buf[i] & mask) | (substitute[i] & (uint8_t)~mask));
    }
    retval = true;

decrypt_ek_rsa1_5_cleanup:
    EVP_PKEY_CTX_free(ctx);
    _cjose_cleanse_dealloc(buf, buflen);
    _cjose_cleanse(substitute, sizeof(substitute));

    return retval;
}
#endif // HAVE_RSA_PKCS1_PADDING

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_ek_ecdh_es(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    cjose_jwk_t *epk_jwk = NULL;
    char *epk_json = NULL;
    uint8_t *secret = NULL;
    size_t secret_len = 0;
    uint8_t *otherinfo = NULL;
    size_t otherinfo_len = 0;
    uint8_t *derived = NULL;
    bool result = false;

    // the "epk" parameter is produced here
    if (!_cjose_jwe_reject_generated_param(jwe, recipient, CJOSE_HDR_EPK, err))
    {
        return false;
    }

    // generate and export random EPK
    epk_jwk = _cjose_jwk_ecdh_ephemeral_key(jwk, err);
    if (NULL == epk_jwk)
    {
        // error details already set
        goto cjose_encrypt_ek_ecdh_es_finish;
    }
    epk_json = cjose_jwk_to_json(epk_jwk, false, err);
    if (NULL == epk_json)
    {
        goto cjose_encrypt_ek_ecdh_es_finish;
    }
    if (!cjose_header_set_raw(jwe->hdr, CJOSE_HDR_EPK, epk_json, err))
    {
        goto cjose_encrypt_ek_ecdh_es_finish;
    }

    // perform ECDH (private=epk_jwk, public=jwk)
    if (!cjose_jwk_derive_ecdh_bits(epk_jwk, jwk, &secret, &secret_len, err))
    {
        goto cjose_encrypt_ek_ecdh_es_finish;
    }

    // perform label, ConcatKDF
    // - assemble otherInfo from:
    //   * alg (== {enc})
    //   * apu (default = "")
    //   * apv (default = "")
    //   * keylen (determined from {enc})
    cjose_header_t *hdr = jwe->hdr;
    const char *algId = cjose_header_get(hdr, CJOSE_HDR_ENC, err);
    const size_t keylen = _cjose_jwe_keylen_from_enc(algId) / 8;

    cjose_header_t *kdf_hdr = _cjose_jwe_kdf_header(jwe, recipient, err);
    if (NULL == kdf_hdr)
    {
        goto cjose_encrypt_ek_ecdh_es_finish;
    }
    const bool otherinfo_ok = cjose_concatkdf_create_otherinfo(algId, keylen * 8, kdf_hdr, &otherinfo, &otherinfo_len, err);
    json_decref((json_t *)kdf_hdr);
    if (!otherinfo_ok)
    {
        goto cjose_encrypt_ek_ecdh_es_finish;
    }

    derived = cjose_concatkdf_derive(keylen, secret, secret_len, otherinfo, otherinfo_len, err);
    if (NULL == derived)
    {
        goto cjose_encrypt_ek_ecdh_es_finish;
    }

    jwe->cek = derived;
    jwe->cek_len = keylen;

    // empty string may have been allocated upon import
    if (recipient->enc_key.raw != NULL)
    {
        cjose_get_dealloc()(recipient->enc_key.raw);
    }

    recipient->enc_key.raw = NULL;
    recipient->enc_key.raw_len = 0;
    result = true;

cjose_encrypt_ek_ecdh_es_finish:

    cjose_jwk_release(epk_jwk);
    cjose_get_dealloc()(epk_json);
    _cjose_cleanse_dealloc(secret, secret_len);
    cjose_get_dealloc()(otherinfo);

    return result;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_ek_ecdh_es(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    cjose_jwk_t *epk_jwk = NULL;
    uint8_t *secret = NULL;
    size_t secret_len = 0;
    uint8_t *otherinfo = NULL;
    size_t otherinfo_len = 0;
    uint8_t *derived = NULL;
    bool result = false;

    // RFC 7516 section 5.2 step 12: with Direct Key Agreement the JWE
    // Encrypted Key must be empty (an empty string may have been allocated
    // for it upon import, so check the length rather than the pointer)
    if (0 != recipient->enc_key.raw_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // err is optional in the public API, but the logic below inspects
    // err->code to distinguish an absent EPK header from a real failure;
    // fall back to a local error object when the caller did not supply one
    cjose_err local_err;
    if (NULL == err)
    {
        err = &local_err;
    }
    memset(err, 0, sizeof(cjose_err));
    char *epk_json = _cjose_jwe_get_epk_raw(jwe, recipient);
    if (NULL != epk_json)
    {
        if (_cjose_jwe_epk_is_public(epk_json, err))
        {
            epk_jwk = cjose_jwk_import(epk_json, strlen(epk_json), err);
        }
    }
    else if (CJOSE_ERR_NONE == err->code)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_ecdh_es_finish;
    }

    if (NULL == epk_jwk)
    {
        // error details already set
        goto cjose_decrypt_ek_ecdh_es_finish;
    }

    // the ephemeral key must be of the recipient key's type and on its curve,
    // and RFC 7518 section 4.6.1.1 allows it to carry public parameters only
    if (!_cjose_jwk_ecdh_curve_match(jwk, epk_jwk) || _cjose_jwk_ecdh_has_private(epk_jwk))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_ecdh_es_finish;
    }

    // perform ECDH (private=jwk, public=epk_jwk)
    if (!cjose_jwk_derive_ecdh_bits(jwk, epk_jwk, &secret, &secret_len, err))
    {
        goto cjose_decrypt_ek_ecdh_es_finish;
    }

    // perform label, ConcatKDF
    // - assemble otherInfo from:
    //   * alg (== {enc})
    //   * apu (default = "")
    //   * apv (default = "")
    //   * keylen (determined from {enc})
    cjose_header_t *hdr = jwe->hdr;
    const char *algId = cjose_header_get(hdr, CJOSE_HDR_ENC, err);
    const size_t keylen = _cjose_jwe_keylen_from_enc(algId) / 8;

    cjose_header_t *kdf_hdr = _cjose_jwe_kdf_header(jwe, recipient, err);
    if (NULL == kdf_hdr)
    {
        goto cjose_decrypt_ek_ecdh_es_finish;
    }
    const bool otherinfo_ok = cjose_concatkdf_create_otherinfo(algId, keylen * 8, kdf_hdr, &otherinfo, &otherinfo_len, err);
    json_decref((json_t *)kdf_hdr);
    if (!otherinfo_ok)
    {
        goto cjose_decrypt_ek_ecdh_es_finish;
    }

    derived = cjose_concatkdf_derive(keylen, secret, secret_len, otherinfo, otherinfo_len, err);
    if (NULL == derived)
    {
        goto cjose_decrypt_ek_ecdh_es_finish;
    }

    jwe->cek = derived;
    jwe->cek_len = keylen;

    // empty string may have been allocated upon import
    if (recipient->enc_key.raw != NULL)
    {
        cjose_get_dealloc()(recipient->enc_key.raw);
    }

    recipient->enc_key.raw = NULL;
    recipient->enc_key.raw_len = 0;
    result = true;

cjose_decrypt_ek_ecdh_es_finish:

    cjose_jwk_release(epk_jwk);
    cjose_get_dealloc()(epk_json);
    _cjose_cleanse_dealloc(secret, secret_len);
    cjose_get_dealloc()(otherinfo);

    return result;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_ek_ecdh_es_kw(
    _jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, const char *alg, size_t kek_keysize, cjose_err *err)
{
    cjose_jwk_t *epk_jwk = NULL;
    char *epk_json = NULL;
    uint8_t *secret = NULL;
    size_t secret_len = 0;
    uint8_t *otherinfo = NULL;
    size_t otherinfo_len = 0;
    uint8_t *kek = NULL;
    bool result = false;

    // the "epk" parameter is produced here
    if (!_cjose_jwe_reject_generated_param(jwe, recipient, CJOSE_HDR_EPK, err))
    {
        return false;
    }

    // generate and export random EPK
    epk_jwk = _cjose_jwk_ecdh_ephemeral_key(jwk, err);
    if (NULL == epk_jwk)
    {
        // error details already set
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }
    epk_json = cjose_jwk_to_json(epk_jwk, false, err);
    if (NULL == epk_json)
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }
    if (!cjose_header_set_raw(jwe->hdr, CJOSE_HDR_EPK, epk_json, err))
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }

    // perform ECDH (private=epk_jwk, public=jwk)
    if (!cjose_jwk_derive_ecdh_bits(epk_jwk, jwk, &secret, &secret_len, err))
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }

    // perform label, ConcatKDF -- for Key Agreement with Key Wrapping, AlgorithmID is the
    // "alg" header value (RFC 7518 4.6.2), and the derived key is a KEK sized for the key-wrap
    // algorithm rather than the CEK
    cjose_header_t *kdf_hdr = _cjose_jwe_kdf_header(jwe, recipient, err);
    if (NULL == kdf_hdr)
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }
    const bool otherinfo_ok = cjose_concatkdf_create_otherinfo(alg, kek_keysize * 8, kdf_hdr, &otherinfo, &otherinfo_len, err);
    json_decref((json_t *)kdf_hdr);
    if (!otherinfo_ok)
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }

    kek = cjose_concatkdf_derive(kek_keysize, secret, secret_len, otherinfo, otherinfo_len, err);
    if (NULL == kek)
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }

    // generate random CEK
    if (!jwe->fns.set_cek(jwe, NULL, true, err))
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }

    if (!_cjose_jwe_malloc(jwe->cek_len + 8, false, &recipient->enc_key.raw, err))
    {
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }

    if (!_cjose_jwe_aes_kw_wrap(kek, kek_keysize, jwe->cek, jwe->cek_len, recipient->enc_key.raw, &recipient->enc_key.raw_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto cjose_encrypt_ek_ecdh_es_kw_finish;
    }
    result = true;

cjose_encrypt_ek_ecdh_es_kw_finish:

    cjose_jwk_release(epk_jwk);
    cjose_get_dealloc()(epk_json);
    _cjose_cleanse_dealloc(secret, secret_len);
    cjose_get_dealloc()(otherinfo);
    _cjose_cleanse_dealloc(kek, kek_keysize);

    return result;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_ek_ecdh_es_kw(
    _jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, const char *alg, size_t kek_keysize, cjose_err *err)
{
    cjose_jwk_t *epk_jwk = NULL;
    char *epk_json = NULL;
    uint8_t *secret = NULL;
    size_t secret_len = 0;
    uint8_t *otherinfo = NULL;
    size_t otherinfo_len = 0;
    uint8_t *kek = NULL;
    bool result = false;

    // err is optional in the public API, but the logic below inspects
    // err->code to distinguish an absent EPK header from a real failure;
    // fall back to a local error object when the caller did not supply one
    cjose_err local_err;
    if (NULL == err)
    {
        err = &local_err;
    }
    memset(err, 0, sizeof(cjose_err));
    epk_json = _cjose_jwe_get_epk_raw(jwe, recipient);
    if (NULL != epk_json)
    {
        if (_cjose_jwe_epk_is_public(epk_json, err))
        {
            epk_jwk = cjose_jwk_import(epk_json, strlen(epk_json), err);
        }
    }
    else if (CJOSE_ERR_NONE == err->code)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    if (NULL == epk_jwk)
    {
        // error details already set
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    // the ephemeral key must be of the recipient key's type and on its curve,
    // and RFC 7518 section 4.6.1.1 allows it to carry public parameters only
    if (!_cjose_jwk_ecdh_curve_match(jwk, epk_jwk) || _cjose_jwk_ecdh_has_private(epk_jwk))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    // perform ECDH (private=jwk, public=epk_jwk)
    if (!cjose_jwk_derive_ecdh_bits(jwk, epk_jwk, &secret, &secret_len, err))
    {
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    // perform label, ConcatKDF -- same AlgorithmID/keylen choice as the encrypt side
    cjose_header_t *kdf_hdr = _cjose_jwe_kdf_header(jwe, recipient, err);
    if (NULL == kdf_hdr)
    {
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }
    const bool otherinfo_ok = cjose_concatkdf_create_otherinfo(alg, kek_keysize * 8, kdf_hdr, &otherinfo, &otherinfo_len, err);
    json_decref((json_t *)kdf_hdr);
    if (!otherinfo_ok)
    {
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    kek = cjose_concatkdf_derive(kek_keysize, secret, secret_len, otherinfo, otherinfo_len, err);
    if (NULL == kek)
    {
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    if (!jwe->fns.set_cek(jwe, NULL, false, err))
    {
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    // The wrapped key (RFC 3394) is always the plaintext CEK length plus 8 bytes.
    // Enforce this before unwrapping so the attacker-controlled encrypted key
    // cannot be copied into the fixed-size jwe->cek buffer.
    if (recipient->enc_key.raw_len != jwe->cek_len + 8)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }

    if (!_cjose_jwe_aes_kw_unwrap(kek, kek_keysize, recipient->enc_key.raw, recipient->enc_key.raw_len, jwe->cek, &jwe->cek_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto cjose_decrypt_ek_ecdh_es_kw_finish;
    }
    result = true;

cjose_decrypt_ek_ecdh_es_kw_finish:

    cjose_jwk_release(epk_jwk);
    cjose_get_dealloc()(epk_json);
    _cjose_cleanse_dealloc(secret, secret_len);
    cjose_get_dealloc()(otherinfo);
    _cjose_cleanse_dealloc(kek, kek_keysize);

    return result;
}

////////////////////////////////////////////////////////////////////////////////
static bool
_cjose_jwe_encrypt_ek_ecdh_es_a128kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_encrypt_ek_ecdh_es_kw(recipient, jwe, jwk, CJOSE_HDR_ALG_ECDH_ES_A128KW, 16, err);
}

static bool
_cjose_jwe_decrypt_ek_ecdh_es_a128kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_decrypt_ek_ecdh_es_kw(recipient, jwe, jwk, CJOSE_HDR_ALG_ECDH_ES_A128KW, 16, err);
}

static bool
_cjose_jwe_encrypt_ek_ecdh_es_a192kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_encrypt_ek_ecdh_es_kw(recipient, jwe, jwk, CJOSE_HDR_ALG_ECDH_ES_A192KW, 24, err);
}

static bool
_cjose_jwe_decrypt_ek_ecdh_es_a192kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_decrypt_ek_ecdh_es_kw(recipient, jwe, jwk, CJOSE_HDR_ALG_ECDH_ES_A192KW, 24, err);
}

static bool
_cjose_jwe_encrypt_ek_ecdh_es_a256kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_encrypt_ek_ecdh_es_kw(recipient, jwe, jwk, CJOSE_HDR_ALG_ECDH_ES_A256KW, 32, err);
}

static bool
_cjose_jwe_decrypt_ek_ecdh_es_a256kw(_jwe_int_recipient_t *recipient, cjose_jwe_t *jwe, const cjose_jwk_t *jwk, cjose_err *err)
{
    return _cjose_jwe_decrypt_ek_ecdh_es_kw(recipient, jwe, jwk, CJOSE_HDR_ALG_ECDH_ES_A256KW, 32, err);
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_set_iv_aes_gcm(cjose_jwe_t *jwe, cjose_err *err)
{
    // generate IV as random 96 bit value
    cjose_get_dealloc()(jwe->enc_iv.raw);
    jwe->enc_iv.raw_len = 12;
    if (!_cjose_jwe_malloc(jwe->enc_iv.raw_len, true, &jwe->enc_iv.raw, err))
    {
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_set_iv_aes_cbc(cjose_jwe_t *jwe, cjose_err *err)
{
    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    cjose_get_dealloc()(jwe->enc_iv.raw);
    jwe->enc_iv.raw_len = 0;

    if (strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256) == 0 || strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384) == 0
        || strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512) == 0)
        jwe->enc_iv.raw_len = 16;

    if (jwe->enc_iv.raw_len == 0)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // generate IV as random iv_size * 8 bit value
    if (!_cjose_jwe_malloc(jwe->enc_iv.raw_len, true, &jwe->enc_iv.raw, err))
    {
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_dat_aes_gcm(cjose_jwe_t *jwe, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err)
{
    EVP_CIPHER_CTX *ctx = NULL;

    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    if (NULL == plaintext)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // get the AES GCM cipher matching the enc header
    const EVP_CIPHER *cipher = NULL;
    if (strcmp(enc, CJOSE_HDR_ENC_A128GCM) == 0)
        cipher = EVP_aes_128_gcm();
    else if (strcmp(enc, CJOSE_HDR_ENC_A192GCM) == 0)
        cipher = EVP_aes_192_gcm();
    else if (strcmp(enc, CJOSE_HDR_ENC_A256GCM) == 0)
        cipher = EVP_aes_256_gcm();
    if (NULL == cipher)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // instantiate and initialize a new openssl cipher context
    ctx = EVP_CIPHER_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // initialize context for encryption using the AES GCM cipher and CEK and IV
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, jwe->cek, jwe->enc_iv.raw) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // we need the header in base64url encoding as input for encryption
    if ((NULL == jwe->enc_header.b64u)
        && (!cjose_base64url_encode((const uint8_t *)jwe->enc_header.raw, jwe->enc_header.raw_len, &jwe->enc_header.b64u,
                                    &jwe->enc_header.b64u_len, err)))
    {
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // set GCM mode AAD data (hdr_b64u) by setting "out" to NULL
    int bytes_encrypted = 0;
    if (EVP_EncryptUpdate(ctx, NULL, &bytes_encrypted, (unsigned char *)jwe->enc_header.b64u, jwe->enc_header.b64u_len) != 1
        || bytes_encrypted != jwe->enc_header.b64u_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // allocate buffer for the ciphertext
    cjose_get_dealloc()(jwe->enc_ct.raw);
    jwe->enc_ct.raw_len = plaintext_len;
    if (!_cjose_jwe_malloc(jwe->enc_ct.raw_len, false, &jwe->enc_ct.raw, err))
    {
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // encrypt entire plaintext to ciphertext buffer
    if (EVP_EncryptUpdate(ctx, jwe->enc_ct.raw, &bytes_encrypted, plaintext, plaintext_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }
    jwe->enc_ct.raw_len = bytes_encrypted;

    // finalize the encryption and set the ciphertext length to correct value
    if (EVP_EncryptFinal_ex(ctx, NULL, &bytes_encrypted) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // allocate buffer for the authentication tag
    cjose_get_dealloc()(jwe->enc_auth_tag.raw);
    jwe->enc_auth_tag.raw_len = 16;
    if (!_cjose_jwe_malloc(jwe->enc_auth_tag.raw_len, false, &jwe->enc_auth_tag.raw, err))
    {
        goto _cjose_jwe_encrypt_dat_fail;
    }

    // get the GCM-mode authentication tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, jwe->enc_auth_tag.raw_len, jwe->enc_auth_tag.raw) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_fail;
    }

    EVP_CIPHER_CTX_free(ctx);
    return true;

_cjose_jwe_encrypt_dat_fail:
    if (NULL != ctx)
    {
        EVP_CIPHER_CTX_free(ctx);
    }
    return false;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_calc_auth_tag(const char *enc, cjose_jwe_t *jwe, uint8_t *md, size_t *md_len, cjose_err *err)
{
    bool retval = false;
    const EVP_MD *hash = NULL;

    if (strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256) == 0)
    {
        hash = EVP_sha256();
    }
    else if (strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384) == 0)
    {
        hash = EVP_sha384();
    }
    else if (strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512) == 0)
    {
        hash = EVP_sha512();
    }

    if (NULL == hash)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const char *digest_name = EVP_MD_get0_name(hash);
    uint8_t *msg = NULL;

    // calculate the Authentication Tag value over AAD + IV + ciphertext + AAD length

    // 0 = header
    // 1 = cek
    // 2 = iv
    // 3 = ciphertext
    // 4 = authentication tag

    // Additional Authentication Data length (base64encoded header) in # of bits in 64 bit length field
    uint64_t al = jwe->enc_header.b64u_len * 8;

    // concatenate AAD + IV + ciphertext + AAD length field
    size_t msg_len = jwe->enc_header.b64u_len;
    if (msg_len > SIZE_MAX - jwe->enc_iv.raw_len || msg_len + jwe->enc_iv.raw_len > SIZE_MAX - jwe->enc_ct.raw_len
        || msg_len + jwe->enc_iv.raw_len + jwe->enc_ct.raw_len > SIZE_MAX - sizeof(uint64_t))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jwe_calc_auth_tag_end;
    }
    msg_len += jwe->enc_iv.raw_len;
    msg_len += jwe->enc_ct.raw_len;
    msg_len += sizeof(uint64_t);
    if (!_cjose_jwe_malloc(msg_len, false, &msg, err))
    {
        goto _cjose_jwe_calc_auth_tag_end;
    }

    // construct AAD + IV + ciphertext + AAD input
    uint8_t *p = msg;
    memcpy(p, jwe->enc_header.b64u, jwe->enc_header.b64u_len);
    p += jwe->enc_header.b64u_len;
    memcpy(p, jwe->enc_iv.raw, jwe->enc_iv.raw_len);
    p += jwe->enc_iv.raw_len;
    memcpy(p, jwe->enc_ct.raw, jwe->enc_ct.raw_len);
    p += jwe->enc_ct.raw_len;

    // check if we are on a big endian or little endian machine
    int c = 1;
    if (*(char *)&c == 1)
    {
        // little endian machine: reverse AAD length for big endian representation
        al = (al & 0x00000000FFFFFFFF) << 32 | (al & 0xFFFFFFFF00000000) >> 32;
        al = (al & 0x0000FFFF0000FFFF) << 16 | (al & 0xFFFF0000FFFF0000) >> 16;
        al = (al & 0x00FF00FF00FF00FF) << 8 | (al & 0xFF00FF00FF00FF00) >> 8;
    }
    memcpy(p, &al, sizeof(uint64_t));

    // HMAC the input
    if (NULL
        == EVP_Q_mac(NULL, "HMAC", NULL, digest_name, NULL, jwe->cek, jwe->cek_len / 2, msg, msg_len, md, EVP_MAX_MD_SIZE, md_len))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_calc_auth_tag_end;
    }

    // use only the first half of the bits
    *md_len = *md_len / 2;
    retval = true;

_cjose_jwe_calc_auth_tag_end:
    if (msg)
    {
        cjose_get_dealloc()(msg);
    }
    return retval;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_encrypt_dat_aes_cbc(cjose_jwe_t *jwe, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err)
{
    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    // there is no plaintext of any length behind a null pointer
    if (NULL == plaintext && plaintext_len > 0)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // get the AES cipher
    EVP_CIPHER_CTX *ctx = NULL;
    const EVP_CIPHER *cipher = NULL;

    if (strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256) == 0)
        cipher = EVP_aes_128_cbc();
    if (strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384) == 0)
        cipher = EVP_aes_192_cbc();
    if (strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512) == 0)
        cipher = EVP_aes_256_cbc();

    if (NULL == cipher)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }

    // instantiate and initialize a new openssl cipher context
    ctx = EVP_CIPHER_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }

    // initialize context for decryption using the cipher, the 2nd half of the CEK and the IV
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, jwe->cek + jwe->cek_len / 2, jwe->enc_iv.raw) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }

    // we need the header in base64url encoding as input for encryption
    if ((NULL == jwe->enc_header.b64u)
        && (!cjose_base64url_encode((const uint8_t *)jwe->enc_header.raw, jwe->enc_header.raw_len, &jwe->enc_header.b64u,
                                    &jwe->enc_header.b64u_len, err)))
    {
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }
    // allocate buffer for the ciphertext (plaintext + block size)
    cjose_get_dealloc()(jwe->enc_ct.raw);
    jwe->enc_ct.raw_len = plaintext_len + EVP_CIPHER_block_size(cipher);
    if (!_cjose_jwe_malloc(jwe->enc_ct.raw_len, false, &jwe->enc_ct.raw, err))
    {
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }

    // encrypt entire plaintext to ciphertext buffer
    int bytes_encrypted = 0;
    if (EVP_EncryptUpdate(ctx, jwe->enc_ct.raw, &bytes_encrypted, plaintext, plaintext_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }
    jwe->enc_ct.raw_len = bytes_encrypted;

    // finalize the encryption and set the ciphertext length to correct value
    if (EVP_EncryptFinal_ex(ctx, jwe->enc_ct.raw + bytes_encrypted, &bytes_encrypted) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }
    jwe->enc_ct.raw_len += bytes_encrypted;

    // calculate Authentication Tag
    size_t tag_len = 0;
    uint8_t tag[EVP_MAX_MD_SIZE];
    if (_cjose_jwe_calc_auth_tag(enc, jwe, tag, &tag_len, err) == false)
    {
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }

    // allocate buffer for the authentication tag
    cjose_get_dealloc()(jwe->enc_auth_tag.raw);
    jwe->enc_auth_tag.raw_len = tag_len;
    if (!_cjose_jwe_malloc(jwe->enc_auth_tag.raw_len, false, &jwe->enc_auth_tag.raw, err))
    {
        goto _cjose_jwe_encrypt_dat_aes_cbc_fail;
    }

    memcpy(jwe->enc_auth_tag.raw, tag, tag_len);

    EVP_CIPHER_CTX_free(ctx);

    return true;

_cjose_jwe_encrypt_dat_aes_cbc_fail:
    if (NULL != ctx)
    {
        EVP_CIPHER_CTX_free(ctx);
    }
    return false;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_dat_aes_gcm(cjose_jwe_t *jwe, cjose_err *err)
{
    EVP_CIPHER_CTX *ctx = NULL;

    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    // get the AES GCM cipher matching the enc header
    const EVP_CIPHER *cipher = NULL;
    if (strcmp(enc, CJOSE_HDR_ENC_A128GCM) == 0)
        cipher = EVP_aes_128_gcm();
    else if (strcmp(enc, CJOSE_HDR_ENC_A192GCM) == 0)
        cipher = EVP_aes_192_gcm();
    else if (strcmp(enc, CJOSE_HDR_ENC_A256GCM) == 0)
        cipher = EVP_aes_256_gcm();
    if (NULL == cipher)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    // instantiate and initialize a new openssl cipher context
    ctx = EVP_CIPHER_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    if (jwe->enc_iv.raw_len != 12)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    // initialize context for decryption using the AES GCM cipher and CEK and IV
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, jwe->cek, jwe->enc_iv.raw) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    if (jwe->enc_auth_tag.raw_len != 16)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    // set the expected GCM-mode authentication tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, jwe->enc_auth_tag.raw_len, jwe->enc_auth_tag.raw) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    // set GCM mode AAD data (hdr_b64u) by setting "out" to NULL
    int bytes_decrypted = 0;
    if (EVP_DecryptUpdate(ctx, NULL, &bytes_decrypted, (unsigned char *)jwe->enc_header.b64u, jwe->enc_header.b64u_len) != 1
        || bytes_decrypted != jwe->enc_header.b64u_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    // allocate buffer for the plaintext, wiping any previously decrypted data
    _cjose_cleanse_dealloc(jwe->dat, jwe->dat_len);
    jwe->dat_len = jwe->enc_ct.raw_len;
    if (!_cjose_jwe_malloc(jwe->dat_len, false, &jwe->dat, err))
    {
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    // decrypt ciphertext to plaintext buffer
    if (EVP_DecryptUpdate(ctx, jwe->dat, &bytes_decrypted, jwe->enc_ct.raw, jwe->enc_ct.raw_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }
    jwe->dat_len = bytes_decrypted;

    // finalize the decryption
    if (EVP_DecryptFinal_ex(ctx, NULL, &bytes_decrypted) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_gcm_fail;
    }

    EVP_CIPHER_CTX_free(ctx);
    return true;

_cjose_jwe_decrypt_dat_aes_gcm_fail:
    if (NULL != ctx)
    {
        EVP_CIPHER_CTX_free(ctx);
    }
    return false;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_decrypt_dat_aes_cbc(cjose_jwe_t *jwe, cjose_err *err)
{
    // make sure we have an enc header
    json_t *enc_obj = json_object_get(jwe->hdr, CJOSE_HDR_ENC);
    if (NULL == enc_obj)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }
    const char *enc = json_string_value(enc_obj);

    if (jwe->enc_iv.raw_len != AES_BLOCK_SIZE)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // calculate Authentication Tag
    size_t tag_len = 0;
    uint8_t tag[EVP_MAX_MD_SIZE];
    if (_cjose_jwe_calc_auth_tag(enc, jwe, tag, &tag_len, err) == false)
    {
        return false;
    }

    // compare the provided Authentication Tag against our calculation
    if ((tag_len != jwe->enc_auth_tag.raw_len) || (cjose_const_memcmp(tag, jwe->enc_auth_tag.raw, tag_len) != 0))
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        return false;
    }

    // get the AES cipher
    EVP_CIPHER_CTX *ctx = NULL;
    const EVP_CIPHER *cipher = NULL;

    if (strcmp(enc, CJOSE_HDR_ENC_A128CBC_HS256) == 0)
    {
        cipher = EVP_aes_128_cbc();
    }
    else if (strcmp(enc, CJOSE_HDR_ENC_A192CBC_HS384) == 0)
    {
        cipher = EVP_aes_192_cbc();
    }
    else if (strcmp(enc, CJOSE_HDR_ENC_A256CBC_HS512) == 0)
    {
        cipher = EVP_aes_256_cbc();
    }

    if (NULL == cipher)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }

    // instantiate and initialize a new openssl cipher context
    ctx = EVP_CIPHER_CTX_new();
    if (NULL == ctx)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }

    // initialize context for decryption using the cipher, the 2nd half of the CEK and the IV
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, jwe->cek + jwe->cek_len / 2, jwe->enc_iv.raw) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }

    // allocate buffer for the plaintext + one block padding
    if (jwe->enc_ct.raw_len > INT_MAX || jwe->enc_ct.raw_len > SIZE_MAX - AES_BLOCK_SIZE)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }

    int p_len = (int)jwe->enc_ct.raw_len, f_len = 0;
    _cjose_cleanse_dealloc(jwe->dat, jwe->dat_len);
    // size the buffer in size_t; p_len + AES_BLOCK_SIZE would overflow int when
    // raw_len is near INT_MAX (raw_len is already bounded above)
    jwe->dat_len = jwe->enc_ct.raw_len + AES_BLOCK_SIZE;
    if (!_cjose_jwe_malloc(jwe->dat_len, false, &jwe->dat, err))
    {
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }

    // decrypt ciphertext to plaintext buffer
    if (EVP_DecryptUpdate(ctx, jwe->dat, &p_len, jwe->enc_ct.raw, jwe->enc_ct.raw_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }

    // finalize the decryption
    if (EVP_DecryptFinal_ex(ctx, jwe->dat + p_len, &f_len) != 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_dat_aes_cbc_fail;
    }
    jwe->dat_len = p_len + f_len;

    EVP_CIPHER_CTX_free(ctx);

    return true;

_cjose_jwe_decrypt_dat_aes_cbc_fail:
    if (NULL != ctx)
    {
        EVP_CIPHER_CTX_free(ctx);
    }
    return false;
}

////////////////////////////////////////////////////////////////////////////////
static bool _cjose_jwe_validate_decrypt_key(_jwe_int_recipient_t *recipient,
                                            cjose_header_t *protected_header,
                                            cjose_header_t *shared_header,
                                            const cjose_jwk_t *jwk,
                                            cjose_err *err)
{
    const char *alg
        = _cjose_jwe_get_from_headers(protected_header, shared_header, (cjose_header_t *)recipient->unprotected, CJOSE_HDR_ALG);
    if (NULL == alg)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (((0 == strcmp(alg, CJOSE_HDR_ALG_RSA_OAEP)) || (0 == strcmp(alg, CJOSE_HDR_ALG_RSA_OAEP_256))
         || (0 == strcmp(alg, CJOSE_HDR_ALG_RSA1_5)))
        && jwk->kty != CJOSE_JWK_KTY_RSA)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (((0 == strcmp(alg, CJOSE_HDR_ALG_A128KW)) || (0 == strcmp(alg, CJOSE_HDR_ALG_A192KW))
         || (0 == strcmp(alg, CJOSE_HDR_ALG_A256KW)) || _cjose_jwe_alg_is_aes_gcm_kw(alg)
         || (0 == strcmp(alg, CJOSE_HDR_ALG_PBES2_HS256_A128KW)) || (0 == strcmp(alg, CJOSE_HDR_ALG_PBES2_HS384_A192KW))
         || (0 == strcmp(alg, CJOSE_HDR_ALG_PBES2_HS512_A256KW)) || (0 == strcmp(alg, CJOSE_HDR_ALG_DIR)))
        && jwk->kty != CJOSE_JWK_KTY_OCT)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    if (_cjose_jwe_alg_is_ecdh_es(alg) && !_cjose_jwk_is_ecdh_key(jwk))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return true;
}

////////////////////////////////////////////////////////////////////////////////
cjose_jwe_t *cjose_jwe_encrypt_iv(const cjose_jwk_t *jwk,
                                  cjose_header_t *protected_header,
                                  const uint8_t *iv,
                                  size_t iv_len,
                                  const uint8_t *plaintext,
                                  size_t plaintext_len,
                                  cjose_err *err)
{

    cjose_jwe_recipient_t rec = { .jwk = jwk, .unprotected_header = NULL };

    return cjose_jwe_encrypt_multi_iv(&rec, 1, protected_header, NULL, iv, iv_len, plaintext, plaintext_len, err);
}

////////////////////////////////////////////////////////////////////////////////
cjose_jwe_t *cjose_jwe_encrypt(
    const cjose_jwk_t *jwk, cjose_header_t *protected_header, const uint8_t *plaintext, size_t plaintext_len, cjose_err *err)
{
    return cjose_jwe_encrypt_iv(jwk, protected_header, NULL, 0, plaintext, plaintext_len, err);
}

////////////////////////////////////////////////////////////////////////////////
cjose_jwe_t *cjose_jwe_encrypt_multi_iv(const cjose_jwe_recipient_t *recipients,
                                        size_t recipient_count,
                                        cjose_header_t *protected_header,
                                        cjose_header_t *shared_unprotected_header,
                                        const uint8_t *iv,
                                        size_t iv_len,
                                        const uint8_t *plaintext,
                                        size_t plaintext_len,
                                        cjose_err *err)
{
    cjose_jwe_t *jwe = NULL;

    if (NULL == recipients || NULL == protected_header || recipient_count < 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    // allocate and initialize a new JWE object
    if (!_cjose_jwe_malloc(sizeof(cjose_jwe_t), false, (uint8_t **)&jwe, err))
    {
        return NULL;
    }

    jwe->to_count = recipient_count;
    if (!_cjose_jwe_malloc(sizeof(_jwe_int_recipient_t) * recipient_count, false, (uint8_t **)&jwe->to, err))
    {
        cjose_jwe_release(jwe);
        return NULL;
    }

    if (!_cjose_jwe_validate_enc(jwe, protected_header, err))
    {
        cjose_jwe_release(jwe);
        return NULL;
    }

    // validate JWE header
    for (size_t i = 0; i < recipient_count; i++)
    {

        if (NULL == recipients[i].jwk)
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            cjose_jwe_release(jwe);
            return NULL;
        }

        jwe->to[i].unprotected = json_incref(recipients[i].unprotected_header);

        // make sure we have an alg header
        if (!_cjose_jwe_validate_alg(protected_header, shared_unprotected_header, recipient_count > 1, jwe->to + i, err))
        {
            cjose_jwe_release(jwe);
            return NULL;
        }
    }

    // prepare JWE headers
    jwe->hdr = json_deep_copy(protected_header);
    if (jwe->hdr == NULL)
    {
        cjose_jwe_release(jwe);
        return NULL;
    }
    jwe->shared_hdr = json_incref(shared_unprotected_header);

    for (size_t i = 0; i < recipient_count; i++)
    {

        // build JWE content-encryption key and encrypted key
        if (!jwe->to[i].fns.encrypt_ek(jwe->to + i, jwe, recipients[i].jwk, err))
        {
            cjose_jwe_release(jwe);
            return NULL;
        }
    }

    // the algorithms have written the parameters they produce by now, so the
    // names of the assembled headers are checked once more: what leaves here
    // has to be a JWE that can be imported again (RFC 7516 section 7.2.1)
    for (size_t i = 0; i < recipient_count; i++)
    {
        cjose_header_t *headers[]
            = { (cjose_header_t *)jwe->hdr, (cjose_header_t *)jwe->shared_hdr, (cjose_header_t *)jwe->to[i].unprotected };

        if (!_cjose_header_validate_disjoint(headers, sizeof(headers) / sizeof(headers[0]), err))
        {
            cjose_jwe_release(jwe);
            return NULL;
        }
    }

    // build JWE header
    if (!_cjose_jwe_build_hdr(jwe, err))
    {
        cjose_jwe_release(jwe);
        return NULL;
    }

    // build JWE initialization vector
    if (iv == NULL)
    {
        if (!jwe->fns.set_iv(jwe, err))
        {
            cjose_jwe_release(jwe);
            return NULL;
        }
    }
    else
    {
        // the caller-supplied IV must have the length the content encryption
        // algorithm requires; a short buffer would otherwise be over-read by
        // EVP_EncryptInit_ex, which reads a fixed number of IV bytes
        const char *enc = cjose_header_get(protected_header, CJOSE_HDR_ENC, err);
        if (NULL == enc || iv_len != _cjose_jwe_ivlen_from_enc(enc))
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            cjose_jwe_release(jwe);
            return NULL;
        }

        cjose_get_dealloc()(jwe->enc_iv.raw);
        jwe->enc_iv.raw_len = iv_len;
        if (!_cjose_jwe_malloc(jwe->enc_iv.raw_len, false, &jwe->enc_iv.raw, err))
        {
            cjose_jwe_release(jwe);
            return NULL;
        }
        memcpy(jwe->enc_iv.raw, iv, iv_len);
    }

    // build JWE encrypted data and authentication tag
    if (!jwe->fns.encrypt_dat(jwe, plaintext, plaintext_len, err))
    {
        cjose_jwe_release(jwe);
        return NULL;
    }

    _cjose_release_cek(&jwe->cek, jwe->cek_len);

    return jwe;
}

////////////////////////////////////////////////////////////////////////////////
cjose_jwe_t *cjose_jwe_encrypt_multi(const cjose_jwe_recipient_t *recipients,
                                     size_t recipient_count,
                                     cjose_header_t *protected_header,
                                     cjose_header_t *shared_unprotected_header,
                                     const uint8_t *plaintext,
                                     size_t plaintext_len,
                                     cjose_err *err)
{
    return cjose_jwe_encrypt_multi_iv(recipients, recipient_count, protected_header, shared_unprotected_header, NULL, 0, plaintext,
                                      plaintext_len, err);
}

////////////////////////////////////////////////////////////////////////////////
void cjose_jwe_release(cjose_jwe_t *jwe)
{
    if (NULL == jwe)
    {
        return;
    }

    json_decref(jwe->hdr);
    json_decref(jwe->shared_hdr);

    _cjose_dealloc_part(&jwe->enc_header);
    _cjose_dealloc_part(&jwe->enc_iv);
    _cjose_dealloc_part(&jwe->enc_ct);
    _cjose_dealloc_part(&jwe->enc_auth_tag);

    // the number of recipients is set before they are allocated, and a JWE
    // whose recipients could not be allocated is released as well
    for (size_t i = 0; NULL != jwe->to && i < jwe->to_count; ++i)
    {
        json_decref(jwe->to[i].unprotected);
        _cjose_dealloc_part(&jwe->to[i].enc_key);
    }

    cjose_get_dealloc()(jwe->to);

    _cjose_release_cek(&jwe->cek, jwe->cek_len);

    // jwe->dat holds decrypted plaintext when the caller has not taken
    // ownership of it (e.g. after a failed decrypt); wipe it before release
    _cjose_cleanse_dealloc(jwe->dat, jwe->dat_len);
#ifdef HAVE_RSA_PKCS1_PADDING
    _cjose_cleanse(jwe->ek_secret, sizeof(jwe->ek_secret));
#endif
    cjose_get_dealloc()(jwe);
}

////////////////////////////////////////////////////////////////////////////////
char *cjose_jwe_export(cjose_jwe_t *jwe, cjose_err *err)
{
    char *cser = NULL;
    size_t cser_len = 0;

    if (NULL == jwe || jwe->to_count > 1 || !_cjose_empty_json(jwe->shared_hdr) || !_cjose_empty_json(jwe->to[0].unprotected))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    if (!_cjose_convert_to_base64(jwe, err))
    {
        return NULL;
    }

    // make sure all parts are b64u encoded
    cser_len = jwe->enc_header.b64u_len + jwe->to[0].enc_key.b64u_len + jwe->enc_iv.b64u_len + jwe->enc_ct.b64u_len
               + jwe->enc_auth_tag.b64u_len + 5;

    // allocate buffer for compact serialization
    if (!_cjose_jwe_malloc(cser_len, false, (uint8_t **)&cser, err))
    {
        return NULL;
    }

    // build the compact serialization
    snprintf(cser, cser_len, "%s.%s.%s.%s.%s", jwe->enc_header.b64u, jwe->to[0].enc_key.b64u, jwe->enc_iv.b64u, jwe->enc_ct.b64u,
             jwe->enc_auth_tag.b64u);

    return cser;
}

////////////////////////////////////////////////////////////////////////////////
static inline bool _cjose_add_json_part(json_t *obj, const char *key, struct _cjose_jwe_part_int *part, cjose_err *err)
{
    json_t *str = json_stringn(part->b64u, part->b64u_len);
    if (NULL == str)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return false;
    }
    json_object_set_new(obj, key, str);
    return true;
}

////////////////////////////////////////////////////////////////////////////////
// RFC 7516 section 7.2.1: the "encrypted_key" member is present when the
// encrypted key is not empty and absent when it is, as it is for Direct
// Encryption and ECDH-ES
static inline bool _cjose_add_json_encrypted_key(json_t *obj, struct _cjose_jwe_part_int *part, cjose_err *err)
{
    return 0 == part->raw_len || _cjose_add_json_part(obj, "encrypted_key", part, err);
}

////////////////////////////////////////////////////////////////////////////////
char *cjose_jwe_export_json(cjose_jwe_t *jwe, cjose_err *err)
{

    if (NULL == jwe)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    if (!_cjose_convert_to_base64(jwe, err))
    {
        return NULL;
    }

    json_t *form = json_object();
    if (NULL == form)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        return NULL;
    }

    if (!_cjose_add_json_part(form, "protected", &jwe->enc_header, err) || !_cjose_add_json_part(form, "iv", &jwe->enc_iv, err)
        || !_cjose_add_json_part(form, "ciphertext", &jwe->enc_ct, err)
        || !_cjose_add_json_part(form, "tag", &jwe->enc_auth_tag, err))
    {
        json_delete(form);
        return NULL;
    }

    json_object_set(form, "unprotected", jwe->shared_hdr);

    if (jwe->to_count == 1)
    {
        json_object_set(form, "header", jwe->to[0].unprotected);
        if (!_cjose_add_json_encrypted_key(form, &jwe->to[0].enc_key, err))
        {
            json_delete(form);
            return NULL;
        }
    }
    else
    {

        json_t *recipients = json_array();
        if (NULL == recipients)
        {
            CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
            json_delete(form);
            return NULL;
        }

        json_object_set_new(form, "recipients", recipients);

        for (size_t i = 0; i < jwe->to_count; i++)
        {

            json_t *recipient = json_object();
            if (NULL == recipient)
            {
                CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
                json_delete(form);
                return NULL;
            }

            json_array_append_new(recipients, recipient);

            json_object_set(recipient, "header", jwe->to[i].unprotected);
            if (!_cjose_add_json_encrypted_key(recipient, &jwe->to[i].enc_key, err))
            {
                json_delete(form);
                return NULL;
            }
        }
    }

    char *json_str = json_dumps(form, JSON_PRESERVE_ORDER);
    if (NULL == json_str)
    {
        CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
        json_delete(form);
        return NULL;
    }

    json_delete(form);
    return json_str;
}

////////////////////////////////////////////////////////////////////////////////
static bool
_cjose_jwe_import_part(struct _cjose_jwe_part_int *part, bool empty_ok, const char *b64u, size_t b64u_len, cjose_err *err)
{
    // only the ek and the data parts may be of zero length
    if (b64u_len == 0 && !empty_ok)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // copy the b64u part to the jwe
    part->b64u = _cjose_strndup(b64u, b64u_len, err);
    part->b64u_len = b64u_len;

    // b64u decode the part
    if (!cjose_base64url_decode(part->b64u, part->b64u_len, (uint8_t **)&part->raw, &part->raw_len, err) || NULL == part->raw)
    {
        return false;
    }

    return true;
}

static bool _cjose_jwe_import_json_part(struct _cjose_jwe_part_int *part, bool empty_ok, json_t *json, cjose_err *err)
{

    if (NULL == json || !json_is_string(json))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    const char *str = json_string_value(json);
    // TODO: if json_is_string() was true, are we guaranteed that str is !NULL?

    return _cjose_jwe_import_part(part, empty_ok, str, strlen(str), err);
}

////////////////////////////////////////////////////////////////////////////////
cjose_jwe_t *cjose_jwe_import(const char *cser, size_t cser_len, cjose_err *err)
{
    cjose_jwe_t *jwe = NULL;

    if (NULL == cser)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    // allocate and initialize a new JWE object
    if (!_cjose_jwe_malloc(sizeof(cjose_jwe_t), false, (uint8_t **)&jwe, err))
    {
        return NULL;
    }

    jwe->to_count = 1;
    if (!_cjose_jwe_malloc(sizeof(_jwe_int_recipient_t), false, (uint8_t **)&jwe->to, err))
    {
        cjose_jwe_release(jwe);
        return NULL;
    }

    struct _cjose_jwe_part_int *parts[] = {
        &jwe->enc_header, &jwe->to[0].enc_key, &jwe->enc_iv, &jwe->enc_ct, &jwe->enc_auth_tag,
    };

    // import each part of the compact serialization
    int part = 0;
    size_t idx = 0;
    size_t start_idx = 0;
    while (idx <= cser_len && part < 5)
    {
        if ((idx == cser_len) || (cser[idx] == '.'))
        {
            if (!_cjose_jwe_import_part(parts[part], 1 == part || 3 == part, cser + start_idx, idx - start_idx, err))
            {
                cjose_jwe_release(jwe);
                return NULL;
            }
            part++;
            start_idx = idx + 1;
        }
        if (part < 5)
            ++idx;
    }

    // fail if we didn't find enough parts
    if (part != 5)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        cjose_jwe_release(jwe);
        return NULL;
    }

    // fail if we finished early (e.g. more than 5 parts)
    if (idx != cser_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        cjose_jwe_release(jwe);
        return NULL;
    }

    // deserialize JSON header
    jwe->hdr = _cjose_parse_json_object((const char *)jwe->enc_header.raw, jwe->enc_header.raw_len, err);
    if (NULL == jwe->hdr)
    {
        cjose_jwe_release(jwe);
        return NULL;
    }

    // validate the JSON header. No unprotected headers can exist.
    if (!_cjose_jwe_validate_alg((cjose_header_t *)jwe->hdr, NULL, false, jwe->to, err)
        || !_cjose_jwe_validate_enc(jwe, (cjose_header_t *)jwe->hdr, err))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        cjose_jwe_release(jwe);
        return NULL;
    }

    return jwe;
}

static inline bool _cjose_read_json_recipient(cjose_jwe_t *jwe,
                                              cjose_header_t *protected_header,
                                              bool is_multiple,
                                              _jwe_int_recipient_t *recipient,
                                              json_t *obj,
                                              cjose_err *err)
{

    if (!json_is_object(obj))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    // RFC 7516 section 7.2.1 has the "encrypted_key" member absent when the
    // encrypted key is empty; cjose wrote it empty before, which is taken too
    json_t *encrypted_key = json_object_get(obj, "encrypted_key");
    if (NULL == encrypted_key ? !_cjose_jwe_import_part(&recipient->enc_key, true, "", 0, err)
                              : !_cjose_jwe_import_json_part(&recipient->enc_key, true, encrypted_key, err))
    {
        return false;
    }

    recipient->unprotected = json_incref(json_object_get(obj, "header"));

    // it's OK to have empty/null unprotected header
    if (recipient->unprotected && !json_is_object(recipient->unprotected))
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return false;
    }

    return _cjose_jwe_validate_alg(protected_header, jwe->shared_hdr, is_multiple, recipient, err);
}

////////////////////////////////////////////////////////////////////////////////
cjose_jwe_t *cjose_jwe_import_json(const char *cser, size_t cser_len, cjose_err *err)
{
    cjose_jwe_t *jwe = NULL;
    json_t *form = NULL;
    json_t *protected_header = NULL;

    if (NULL == cser)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    // allocate and initialize a new JWE object
    if (!_cjose_jwe_malloc(sizeof(cjose_jwe_t), false, (uint8_t **)&jwe, err))
    {
        return NULL;
    }

    form = _cjose_parse_json_object(cser, cser_len, err);
    if (NULL == form)
    {
        goto _cjose_jwe_import_json_fail;
    }

    json_t *recipients = json_object_get(form, "recipients");
    if (NULL != recipients)
    {
        if (!json_is_array(recipients))
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            goto _cjose_jwe_import_json_fail;
        }
        jwe->to_count = json_array_size(recipients);
        if (jwe->to_count < 1)
        {
            // TODO: is empty recipients array allowed?
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            goto _cjose_jwe_import_json_fail;
        }
    }
    else
    {
        jwe->to_count = 1;
    }

    if (!_cjose_jwe_malloc(sizeof(_jwe_int_recipient_t) * jwe->to_count, false, (uint8_t **)&jwe->to, err))
    {
        goto _cjose_jwe_import_json_fail;
    }

    if (!_cjose_jwe_import_json_part(&jwe->enc_header, false, json_object_get(form, "protected"), err))
    {
        goto _cjose_jwe_import_json_fail;
    }

    protected_header = _cjose_parse_json_object((const char *)jwe->enc_header.raw, jwe->enc_header.raw_len, err);
    if (NULL == protected_header)
    {
        goto _cjose_jwe_import_json_fail;
    }

    // the shared unprotected header, if present, must be a JSON object; retain
    // it so the per-recipient effective-header lookups (and cjose_jwe_export_json)
    // see it, mirroring the "unprotected" member written on export
    json_t *shared_unprotected = json_object_get(form, "unprotected");
    if (NULL != shared_unprotected)
    {
        if (!json_is_object(shared_unprotected))
        {
            CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
            goto _cjose_jwe_import_json_fail;
        }
        jwe->shared_hdr = json_incref(shared_unprotected);
    }

    if (NULL == recipients)
    {

        if (!_cjose_read_json_recipient(jwe, protected_header, false, jwe->to, form, err))
        {
            goto _cjose_jwe_import_json_fail;
        }
    }
    else
    {

        for (size_t i = 0; i < jwe->to_count; i++)
        {

            if (!_cjose_read_json_recipient(jwe, protected_header, jwe->to_count > 1, jwe->to + i, json_array_get(recipients, i),
                                            err))
            {
                goto _cjose_jwe_import_json_fail;
            }
        }
    }

    if (!_cjose_jwe_validate_enc(jwe, protected_header, err))
    {
        goto _cjose_jwe_import_json_fail;
    }

    if (!_cjose_jwe_import_json_part(&jwe->enc_iv, false, json_object_get(form, "iv"), err)
        || !_cjose_jwe_import_json_part(&jwe->enc_ct, false, json_object_get(form, "ciphertext"), err)
        || !_cjose_jwe_import_json_part(&jwe->enc_auth_tag, false, json_object_get(form, "tag"), err))
    {

        goto _cjose_jwe_import_json_fail;
    }

    jwe->hdr = json_incref(protected_header);

    json_decref(form);
    json_decref(protected_header);

    return jwe;

_cjose_jwe_import_json_fail:
    json_decref(form);
    json_decref(protected_header);
    cjose_jwe_release(jwe);
    return NULL;
}

uint8_t *cjose_jwe_decrypt_multi(cjose_jwe_t *jwe, cjose_key_locator key_locator, void *data, size_t *content_len, cjose_err *err)
{

    uint8_t *cek = 0;
    size_t cek_len = 0;
    uint8_t *content = NULL;

    if (NULL == jwe || NULL == key_locator || NULL == content_len)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    for (size_t i = 0; i < jwe->to_count; i++)
    {

        const cjose_jwk_t *key = key_locator(jwe, (cjose_header_t *)jwe->to[i].unprotected, data);
        if (NULL == key)
        {
            continue;
        }

        if (!_cjose_jwe_validate_decrypt_key(jwe->to + i, (cjose_header_t *)jwe->hdr, (cjose_header_t *)jwe->shared_hdr, key, err))
        {
            goto _cjose_jwe_decrypt_multi_fail;
        }

        // decrypt JWE content-encryption key from encrypted key
        if (!jwe->to[i].fns.decrypt_ek(jwe->to + i, jwe, key, err))
        {
            // if one key failed to decrypt, fail everything.
            goto _cjose_jwe_decrypt_multi_fail;
        }

        if (NULL == cek)
        {
            cek_len = jwe->cek_len;
            cek = cjose_get_alloc()(cek_len);
            if (!cek)
            {
                CJOSE_ERROR(err, CJOSE_ERR_NO_MEMORY);
                goto _cjose_jwe_decrypt_multi_fail;
            }
            memcpy(cek, jwe->cek, cek_len);
        }
        else
        {
            // constant-time compare: both operands are secret CEKs
            if (cek_len != jwe->cek_len || cjose_const_memcmp(jwe->cek, cek, cek_len) != 0)
            {
                CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
                goto _cjose_jwe_decrypt_multi_fail;
            }
        }
    }

    if (NULL == jwe->cek)
    {
        CJOSE_ERROR(err, CJOSE_ERR_CRYPTO);
        goto _cjose_jwe_decrypt_multi_fail;
    }

    // decrypt JWE encrypted data
    if (!jwe->fns.decrypt_dat(jwe, err))
    {
        goto _cjose_jwe_decrypt_multi_fail;
    }

    // take the plaintext data from the jwe object
    content = jwe->dat;
    *content_len = jwe->dat_len;

    jwe->dat = NULL;
    jwe->dat_len = 0;

_cjose_jwe_decrypt_multi_fail:

    _cjose_release_cek(&cek, cek_len);

    // the content encryption key does not outlive the call, whichever way it
    // ends: one that was left on the JWE made a later call on the same JWE
    // decrypt with it, without any key
    _cjose_release_cek(&jwe->cek, jwe->cek_len);

    return content;
}

////////////////////////////////////////////////////////////////////////////////
uint8_t *cjose_jwe_decrypt(cjose_jwe_t *jwe, const cjose_jwk_t *jwk, size_t *content_len, cjose_err *err)
{
    uint8_t *content = NULL;

    if (NULL == jwe || NULL == jwk || NULL == content_len || jwe->to_count > 1)
    {
        CJOSE_ERROR(err, CJOSE_ERR_INVALID_ARG);
        return NULL;
    }

    if (!_cjose_jwe_validate_decrypt_key(jwe->to, (cjose_header_t *)jwe->hdr, (cjose_header_t *)jwe->shared_hdr, jwk, err))
    {
        goto _cjose_jwe_decrypt_finish;
    }

    // decrypt JWE content-encryption key from encrypted key
    if (!jwe->to[0].fns.decrypt_ek(jwe->to, jwe, jwk, err))
    {
        goto _cjose_jwe_decrypt_finish;
    }

    // decrypt JWE encrypted data
    if (!jwe->fns.decrypt_dat(jwe, err))
    {
        goto _cjose_jwe_decrypt_finish;
    }

    // take the plaintext data from the jwe object
    content = jwe->dat;
    *content_len = jwe->dat_len;
    jwe->dat = NULL;
    jwe->dat_len = 0;

_cjose_jwe_decrypt_finish:

    // the content encryption key does not outlive the call, whichever way it
    // ends: with one left on the JWE, Direct Encryption took it for the key
    // of the next call and never looked at the key that call was given
    _cjose_release_cek(&jwe->cek, jwe->cek_len);

    return content;
}

////////////////////////////////////////////////////////////////////////////////
cjose_header_t *cjose_jwe_get_protected(cjose_jwe_t *jwe)
{
    if (NULL == jwe)
    {
        return NULL;
    }
    return (cjose_header_t *)jwe->hdr;
}

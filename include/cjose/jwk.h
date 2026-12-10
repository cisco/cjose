/*
 * Copyrights
 *
 * Portions created or assigned to Cisco Systems, Inc. are
 * Copyright (c) 2014-2016 Cisco Systems, Inc.  All Rights Reserved.
 */
/**
 * \file
 * \brief
 * Functions and data structures for interacting with JSON Web Key (JWK) objects.
 *
 */

#ifndef CJOSE_JWK_H
#define CJOSE_JWK_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "cjose/error.h"
#include "cjose/header.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Enumeration of supported JSON Web Key (JWK) types */
typedef enum
{
    /** RSA Public (or Private) Key */
    CJOSE_JWK_KTY_RSA = 1,
    /** Elliptic Curve Public (or Private) Key */
    CJOSE_JWK_KTY_EC,
    /** Octet String (Symmetric) Key */
    CJOSE_JWK_KTY_OCT,
    /** Octet Key Pair (RFC 8037) Public (or Private) Key */
    CJOSE_JWK_KTY_OKP,
    /** Algorithm Key Pair (RFC 9964) Public (or Private) Key */
    CJOSE_JWK_KTY_AKP
} cjose_jwk_kty_t;

/**
 * Retrieves the string name for the given KTY enumeration.
 *
 * \param kty The JWK key type
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The string name for <tt>kty</tt>
 */
const char *cjose_jwk_name_for_kty(cjose_jwk_kty_t kty, cjose_err *err);

/** An instance of a JWK object. */
typedef struct _cjose_jwk_int cjose_jwk_t;

/**
 * Retains a JWK object.  The caller MUST call cjose_jwk_release() once the
 * JWK object is no longer in use, or the program will leak memory.
 *
 * \param jwk The JWK object to retain
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The retained JWK object
 */
cjose_jwk_t *cjose_jwk_retain(cjose_jwk_t *jwk, cjose_err *err);

/**
 * Releases a JWK object. For a newly-created key where cjose_jwk_retain() has
 * not been called, the object is destroyed and its resources are released.
 *
 * If cjose_jwk_retain() has been called on the given JWK object, an internal
 * count is decremented but no other resources are released.
 *
 * \param jwk The JWK object to release
 * \returns <tt>true</tt> if the released JWK is still valid, or <tt>false</tt>
 * if the JWK object's resources and memory have been freed.
 */
bool cjose_jwk_release(cjose_jwk_t *jwk);

/**
 * Retrieves the key type for the given JWK object.
 *
 * \param jwk The JWK object
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns the known key type
 */
cjose_jwk_kty_t cjose_jwk_get_kty(const cjose_jwk_t *jwk, cjose_err *err);

/**
 * Retrieves the keysize of this JWK (in bits).
 *
 * \param jwk The JWK to retrieve the keysize of
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The keysize for this JWK, in bits
 */
size_t cjose_jwk_get_keysize(const cjose_jwk_t *jwk, cjose_err *err);

/**
 * Retrieves the key data owned by this JWK.
 *
 * For octet keys, the returned pointer addresses the raw key bytes. For all
 * other key types, it refers to an implementation-specific representation and
 * must be treated as opaque.
 *
 * \b WARNING: The returned data may contain private key material.
 * \b NOTE: The data is borrowed and must not be modified or freed. It will be
 * released when the key is released.
 *
 * \param jwk The JWK to retrieve key data from
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The key data specific to the type of key
 */
void *cjose_jwk_get_keydata(const cjose_jwk_t *jwk, cjose_err *err);

/**
 * Retrieves the key id for the given JWK object.  The string returned by
 * this call belongs to the JWK, caller should not attempt to free it.
 *
 * \param jwk The JWK object
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns the current kid, or NULL if not set.
 */
const char *cjose_jwk_get_kid(const cjose_jwk_t *jwk, cjose_err *err);

/**
 * Sets a new value for the kid attribute of the JWK.  The string will be
 * copied to an internal buffer of the JWK and released when the JWK object
 * is released.
 *
 * \param jwk The JWK object
 * \param kid The new kid value
 * \param len The length of the kid string in bytes
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns True if successful, false otherwise.
 */
bool cjose_jwk_set_kid(cjose_jwk_t *jwk, const char *kid, size_t len, cjose_err *err);

/**
 * Serializes the given JWK to a JSON string.
 *
 * \b NOTE: The returned needs to be freed by the caller.
 *
 * \param jwk The JWK to serialize.
 * \param priv <tt>true</tt> to include private/secret fields
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The JSON string representation of <tt>jwk</tt>
 */
char *cjose_jwk_to_json(const cjose_jwk_t *jwk, bool priv, cjose_err *err);

/** Key specification for RSA JWK objects. */
typedef struct
{
    /** Public exponent */
    uint8_t *e;
    /** Length of <tt>e</tt> */
    size_t elen;
    /** Modulus */
    uint8_t *n;
    /** Length of <tt>n</tt> */
    size_t nlen;
    /** Private exponent */
    uint8_t *d;
    /** Length of <tt>d</tt> */
    size_t dlen;
    /** First prime */
    uint8_t *p;
    /** Length of <tt>p</tt> */
    size_t plen;
    /** Second prime */
    uint8_t *q;
    /** Length of <tt>q</tt> */
    size_t qlen;
    /** d (mod p - 1) */
    uint8_t *dp;
    /** Length of <tt>dp</tt> */
    size_t dplen;
    /** d (mod q - 1) */
    uint8_t *dq;
    /** Length of <tt>dq</tt> */
    size_t dqlen;
    /** coefficient */
    uint8_t *qi;
    /** Length of <tt>qi</tt> */
    size_t qilen;
} cjose_jwk_rsa_keyspec;

/**
 * Creates a new RSA JWK, using a secure random number generator.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \param keysize The keysize, in bits
 * \param e The public exponent
 * \param elen The length of <tt>e</tt>
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated symmetric JWK object.
 */
cjose_jwk_t *cjose_jwk_create_RSA_random(size_t keysize, const uint8_t *e, size_t elen, cjose_err *err);

/**
 * Creates a new RSA JWK, using the given raw value for the private
 * and/or public keys.
 *
 * Without the private exponent <tt>d</tt> the result is a public key, and
 * <tt>p</tt>, <tt>q</tt>, <tt>dp</tt>, <tt>dq</tt> and <tt>qi</tt> are not
 * looked at.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \b NOTE: This function makes a copy of all provided data; the caller
 * MUST free the memory for <tt>spec</tt> after calling this function.
 *
 * \param spec The specified RSA key properties
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated RSA JWK object
 */
cjose_jwk_t *cjose_jwk_create_RSA_spec(const cjose_jwk_rsa_keyspec *spec, cjose_err *err);

/** Enumeration of supported Elliptic-Curve types */
typedef enum
{
    /** NIST P-256 Prime Curve (secp256r1).
     *
     * The explicit value preserves the ABI of earlier cjose releases without
     * requiring OpenSSL's obj_mac.h in this public header.
     * TODO: Remove this binary compatibility when moved to 1.0.x series.
     */
    CJOSE_JWK_EC_P_256 = 415,
    /** SECG secp256k1 curve. */
    CJOSE_JWK_EC_SECP_256K1 = 714,
    /** NIST P-384 Prime Curve (secp384r1). */
    CJOSE_JWK_EC_P_384 = 715,
    /** NIST P-521 Prime Curve (secp521r1). */
    CJOSE_JWK_EC_P_521 = 716,
    /** Invalid Curve */
    CJOSE_JWK_EC_INVALID = -1
} cjose_jwk_ec_curve;

/** Key specification for Elliptic Curve JWK objects. */
typedef struct
{
    /** The elliptic curve */
    cjose_jwk_ec_curve crv;
    /** The private key */
    uint8_t *d;
    /** Length of <tt>d</tt> */
    size_t dlen;
    /** The public key's X coordinate */
    uint8_t *x;
    /** Length of <tt>x</tt> */
    size_t xlen;
    /** The public key's Y coordiate */
    uint8_t *y;
    /** Length of <tt>y</tt> */
    size_t ylen;
} cjose_jwk_ec_keyspec;

/**
 * Creates a new Elliptic-Curve JWK, using a secure random number generator.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \param crv The EC Curve to generate against
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated Elliptic Curve JWK object
 */
cjose_jwk_t *cjose_jwk_create_EC_random(cjose_jwk_ec_curve crv, cjose_err *err);

/**
 * Creates a new Elliptic-Curve JWK, using the given the raw values for
 * the private and/or public keys.
 *
 * When the private key <tt>d</tt> is given, the public key is derived from
 * it, and <tt>x</tt> and <tt>y</tt> are not looked at.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \b NOTE: This function makes a copy of all provided data; the caller
 * MUST free the memory for <tt>spec</tt> after calling this function.
 *
 * \param spec The specified Elliptic Curve key properties
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated Elliptic Curve JWK object
 */
cjose_jwk_t *cjose_jwk_create_EC_spec(const cjose_jwk_ec_keyspec *spec, cjose_err *err);

/**
 * Obtains the curve for the given (EC) JWK.
 *
 * \param jwk [in] The EC JWK to inspect
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The curve type
 */
cjose_jwk_ec_curve cjose_jwk_EC_get_curve(const cjose_jwk_t *jwk, cjose_err *err);

/**
 * Creates a new symmetric octet JWK, using a secure random number generator.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \param size The keysize, in bits: a multiple of 8, the key being a sequence
 *        of octets
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated symmetric JWK object.
 */
cjose_jwk_t *cjose_jwk_create_oct_random(size_t size, cjose_err *err);

/**
 * Creates a new symmetric oct JWK, using the given raw key data.
 *
 * \b NOTE: <tt>data</tt> is copied, so the caller MUST free its memory
 * after calling this function.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \param data The key value.
 * \param len The length of <tt>data</tt>
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The symmetric JWK object for the given raw key data.
 */
cjose_jwk_t *cjose_jwk_create_oct_spec(const uint8_t *data, size_t len, cjose_err *err);

/** Enumeration of supported curves for Octet Key Pair (OKP) JWK objects (RFC 8037).
 *
 * The explicit values match OpenSSL's NIDs for the curves, like the Elliptic
 * Curve enumeration above, without requiring OpenSSL's obj_mac.h in this
 * public header.
 */
typedef enum
{
    /** Ed25519 signature curve (edwards25519, RFC 8032). */
    CJOSE_JWK_OKP_ED25519 = 1087,
    /** Ed448 signature curve (edwards448, RFC 8032). */
    CJOSE_JWK_OKP_ED448 = 1088,
    /** X25519 key agreement curve (curve25519, RFC 7748). */
    CJOSE_JWK_OKP_X25519 = 1034,
    /** X448 key agreement curve (curve448, RFC 7748). */
    CJOSE_JWK_OKP_X448 = 1035,
    /** Invalid Curve */
    CJOSE_JWK_OKP_INVALID = -1
} cjose_jwk_okp_curve;

/** Key specification for Octet Key Pair (OKP) JWK objects. */
typedef struct
{
    /** The curve */
    cjose_jwk_okp_curve crv;
    /** The raw private key (RFC 8037 "d"), or NULL for a public key */
    uint8_t *d;
    /** Length of <tt>d</tt>: the fixed key size of the curve, or 0 */
    size_t dlen;
    /** The raw public key (RFC 8037 "x") */
    uint8_t *x;
    /** Length of <tt>x</tt>: the fixed key size of the curve, or 0 */
    size_t xlen;
} cjose_jwk_okp_keyspec;

/**
 * Creates a new Octet Key Pair (OKP) JWK, using a secure random number
 * generator.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \param crv The curve to generate the key pair for
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated Octet Key Pair JWK object
 */
cjose_jwk_t *cjose_jwk_create_OKP_random(cjose_jwk_okp_curve crv, cjose_err *err);

/**
 * Creates a new Octet Key Pair (OKP) JWK, using the given raw values for the
 * private and/or public key. When only the private key is given the public
 * key is derived from it; when both are given they must belong together.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \b NOTE: This function makes a copy of all provided data; the caller
 * MUST free the memory for <tt>spec</tt> after calling this function.
 *
 * \param spec The specified Octet Key Pair properties
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated Octet Key Pair JWK object
 */
cjose_jwk_t *cjose_jwk_create_OKP_spec(const cjose_jwk_okp_keyspec *spec, cjose_err *err);

/**
 * Obtains the curve for the given (OKP) JWK.
 *
 * \param jwk [in] The OKP JWK to inspect
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The curve type, or CJOSE_JWK_OKP_INVALID if <tt>jwk</tt> is not an
 *        OKP key
 */
cjose_jwk_okp_curve cjose_jwk_OKP_get_curve(const cjose_jwk_t *jwk, cjose_err *err);

/** Enumeration of supported algorithms for Algorithm Key Pair (AKP) JWK
 * objects (RFC 9964).
 *
 * An AKP key names its algorithm rather than a curve: RFC 9964 section 3 makes
 * the "alg" JWK parameter REQUIRED for every AKP key, because the same key
 * type serves algorithms whose keys are not interchangeable.
 */
typedef enum
{
    /** ML-DSA-44 (US NIST FIPS 204). */
    CJOSE_JWK_AKP_ML_DSA_44 = 1,
    /** ML-DSA-65 (US NIST FIPS 204). */
    CJOSE_JWK_AKP_ML_DSA_65,
    /** ML-DSA-87 (US NIST FIPS 204). */
    CJOSE_JWK_AKP_ML_DSA_87,
    /** Invalid Algorithm */
    CJOSE_JWK_AKP_INVALID = -1
} cjose_jwk_akp_alg;

/** Key specification for Algorithm Key Pair (AKP) JWK objects (RFC 9964).
 *
 * Note that cjose_jwk_get_keysize() reports the size of the public key in bits
 * for an AKP key, as it does for OKP and RSA, which for the ML-DSA algorithms
 * is 10496, 15616 or 20736. That is the size of the key material, not a
 * measure of the strength of the algorithm.
 */
typedef struct
{
    /** The algorithm the key belongs to */
    cjose_jwk_akp_alg alg;
    /** The private key (RFC 9964 "priv"), or NULL for a public key. For the
        ML-DSA algorithms this is the 32 octet seed, never the expanded
        private key (RFC 9964 section 4) */
    uint8_t *priv;
    /** Length of <tt>priv</tt>: 32 for the ML-DSA algorithms, or 0 */
    size_t privlen;
    /** The public key (RFC 9964 "pub") */
    uint8_t *pub;
    /** Length of <tt>pub</tt>: the fixed size of the algorithm, or 0 */
    size_t publen;
} cjose_jwk_akp_keyspec;

/**
 * Creates a new Algorithm Key Pair (AKP) JWK, using a secure random number
 * generator.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \b NOTE: Fails with CJOSE_ERR_INVALID_ARG unless the library was built with
 * the CJOSE_ENABLE_ML_DSA option, which needs OpenSSL 3.5 or newer.
 *
 * \param alg The algorithm to generate the key pair for
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated Algorithm Key Pair JWK object
 */
cjose_jwk_t *cjose_jwk_create_AKP_random(cjose_jwk_akp_alg alg, cjose_err *err);

/**
 * Creates a new Algorithm Key Pair (AKP) JWK, using the given raw values for
 * the private and/or public key. When only the private key is given the public
 * key is derived from it; when both are given they must belong together.
 *
 * \b NOTE: The caller MUST call cjose_jwk_release() to release the JWK's
 * resources.
 *
 * \b NOTE: This function makes a copy of all provided data; the caller
 * MUST free the memory for <tt>spec</tt> after calling this function.
 *
 * \b NOTE: Fails with CJOSE_ERR_INVALID_ARG unless the library was built with
 * the CJOSE_ENABLE_ML_DSA option, which needs OpenSSL 3.5 or newer.
 *
 * \param spec The specified Algorithm Key Pair properties
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The generated Algorithm Key Pair JWK object
 */
cjose_jwk_t *cjose_jwk_create_AKP_spec(const cjose_jwk_akp_keyspec *spec, cjose_err *err);

/**
 * Obtains the algorithm for the given (AKP) JWK.
 *
 * \param jwk [in] The AKP JWK to inspect
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns The algorithm, or CJOSE_JWK_AKP_INVALID if <tt>jwk</tt> is not an
 *        AKP key
 */
cjose_jwk_akp_alg cjose_jwk_AKP_get_alg(const cjose_jwk_t *jwk, cjose_err *err);

/**
 * Instantiates a new JWK given a JSON document representation conforming
 * to JSON Web Key (JWK) IETF ID draft-ietf-jose-json-web-key.
 *
 * An Elliptic Curve private key is accepted without its public key. RFC 7518
 * section 6.2.2 has such a key carry <tt>x</tt> and <tt>y</tt> beside
 * <tt>d</tt>; a JWK with <tt>crv</tt> and <tt>d</tt> alone is imported all the
 * same, as it always has been, and the public key is derived from
 * <tt>d</tt>. This is an extension to the RFC, kept for compatibility, and it
 * holds for EC keys only: every other key type has to come with its public
 * members. When <tt>x</tt> or <tt>y</tt> is there beside <tt>d</tt>, both have
 * to be, and they have to be the public key of that <tt>d</tt>.
 *
 * \b NOTE: A successful call returns a new cjose_jwk_t object. It is the
 * caller's responsibility to call cjose_jwk_release() to release the JWK when
 * it is no longer needed.  Failure to do so will result in a memory leak.
 *
 * \param json A JSON document conforming to the Jose JWK specification.
 * \param len The length of the given JSON document.
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns A JWK object corresponding to the given JSON document.  In
 *        the event the given JSON document cannot be parsed, or is
 *        otherwise an invalid JWK representation, this will return NULL.
 */
cjose_jwk_t *cjose_jwk_import(const char *json, size_t len, cjose_err *err);

/**
 * Instantiates a new JWK given a JSON object conforming to JSON Web Key (JWK)
 * IETF RFC 7518.
 *
 * As with cjose_jwk_import(), an Elliptic Curve private key is accepted
 * without <tt>x</tt> and <tt>y</tt>, which is an extension to RFC 7518 section
 * 6.2.2, and an <tt>x</tt> or <tt>y</tt> that is there beside <tt>d</tt> is
 * held to the same rule: both have to be there, and be the public key of that
 * <tt>d</tt>.
 *
 * \b NOTE: A successful call returns a new cjose_jwk_t object. It is the
 * caller's responsibility to call cjose_jwk_release() to release the JWK when
 * it is no longer needed.  Failure to do so will result in a memory leak.
 *
 * \param json A JSON document conforming to the Jose JWK specification.
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns A JWK object corresponding to the given JSON document.  In
 *        the event the given JSON object is an invalid JWK representation, this
 *        will return NULL.
 */
cjose_jwk_t *cjose_jwk_import_json(cjose_header_t *json, cjose_err *err);

/**
 * Computes an ECDH ephemeral key as an HKDF hash of the derived shared
 * secret from a local EC key-pair and a peer's EC public key.  The result is
 * returned in the form of a new JWK of type oct.
 *
 * Note: on successful return of a jwk_ecdh_ephemeral_key, the caller becomes
 * responsible for releasing that JWK wuth the cjose_jwk_release() command.
 *
 * \param jwk_self [in] The caller's own key pair: an EC key, or an OKP key on X25519 or X448.
 * \param jwk_peer [in] The peer's public key, of the same type and on the same curve.
 * \param salt [in] An optional salt to apply to the HMAC calculation. Unless FIPS mode is required this can be empty.
 * \param salt_len [in] The length of the optional salt.
 * \param err [out] An optional error object which can be used to get additional
 *        information in the event of an error.
 * \returns A new JWK representing the ephemeral key, or NULL in the event of
 *        and error.
 */
cjose_jwk_t *cjose_jwk_derive_ecdh_ephemeral_key(
    const cjose_jwk_t *jwk_self, const cjose_jwk_t *jwk_peer, const uint8_t *salt, size_t salt_len, cjose_err *err);

/**
 Deprecated.  Alias for cjose_jwk_derive_ecdh_ephemeral_key.
*/
cjose_jwk_t *cjose_jwk_derive_ecdh_secret(
    const cjose_jwk_t *jwk_self, const cjose_jwk_t *jwk_peer, const uint8_t *salt, size_t salt_len, cjose_err *err);

#ifdef __cplusplus
}
#endif

#endif // CJOSE_JWK_H

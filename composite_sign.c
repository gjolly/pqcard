/* SPDX-License-Identifier: AGPL-3.0-only */
#include "compat/esp_compat.h"
#include "openpgp.h"
#include "composite_sign.h"
#include "key_container.h"
#include "usb.h"

#include "esp_random.h"
#include "mbedtls/eddsa.h"
#include "mbedtls/platform_util.h"
#define MLD_CONFIG_API_NO_SUPERCOP 1
#define MLD_CONFIG_API_PARAMETER_SET 65
#define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_API_PARAMETER_SET
#undef MLD_CONFIG_API_NAMESPACE_PREFIX
#define MLD_CONFIG_API_PARAMETER_SET 87
#define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa87
#include "mldsa_native.h"

#define COMPOSITE_DIGEST_SIZE 64u
#define PUBLIC_KEY_HEADER_SIZE 10u
#define MAX_ED_SEED_SIZE 57u
#define MAX_SIGNATURE_SIZE (114u + MLDSA_BYTES(87))

_Static_assert(USB_BUFFER_SIZE >= MAX_SIGNATURE_SIZE + 76u, "CCID response and fast reply overlap");

typedef struct {
    uint16_t fid;
    uint8_t algorithm;
    mbedtls_ecp_group_id curve;
    size_t ed_seed, ed_sig;
    size_t ml_public, ml_secret, ml_sig;
    int (*ml_keypair)(uint8_t *, uint8_t *, const uint8_t *);
    int (*ml_sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} composite_suite_t;

static const composite_suite_t suites[] = {
    { EF_PK_COMPOSITE_65, 30, MBEDTLS_ECP_DP_ED25519, 32, 64,
      MLDSA_PUBLICKEYBYTES(65), MLDSA_SECRETKEYBYTES(65), MLDSA_BYTES(65),
      mldsa65_keypair_internal, mldsa65_signature },
    { EF_PK_COMPOSITE_87, 31, MBEDTLS_ECP_DP_ED448, 57, 114,
      MLDSA_PUBLICKEYBYTES(87), MLDSA_SECRETKEYBYTES(87), MLDSA_BYTES(87),
      mldsa87_keypair_internal, mldsa87_signature }
};

/* The SDK enables the hardware entropy source before processing APDUs. */
static int composite_random(void *ctx, unsigned char *out, size_t size) {
    (void)ctx;
    esp_fill_random(out, size);
    return 0;
}

/* Callback used by the native ML-DSA randomized signing API. */
int randombytes(uint8_t *out, size_t size);
int randombytes(uint8_t *out, size_t size) {
    return composite_random(NULL, out, size);
}

static const composite_suite_t *get_suite(void) {
    for (size_t i = 0; i < sizeof(suites) / sizeof(*suites); i++) {
        if (suites[i].algorithm == P2(apdu)) {
            return &suites[i];
        }
    }
    return NULL;
}

static int generate_key(const composite_suite_t *suite, size_t body_size) {
    /* The protected record holds independent seeds in EdDSA, ML-DSA order. */
    uint8_t seeds[MAX_ED_SEED_SIZE + MLDSA_SEEDBYTES];
    const size_t seed_size = suite->ed_seed + MLDSA_SEEDBYTES;
    uint8_t *ml_secret = malloc(suite->ml_secret);
    if (!ml_secret) {
        return PICOKEYS_EXEC_ERROR;
    }
    mbedtls_ecp_keypair ed;
    mbedtls_ecp_keypair_init(&ed);
    esp_fill_random(seeds, seed_size);
    int rc = mbedtls_ecp_read_key(suite->curve, &ed, seeds, suite->ed_seed);

    size_t ed_public_size = 0;
    uint8_t *ed_public = res_APDU + PUBLIC_KEY_HEADER_SIZE;
    if (rc == 0) {
        rc = mbedtls_ecp_keypair_calc_public(&ed, composite_random, NULL);
    }
    if (rc == 0) {
        rc = mbedtls_ecp_point_write_binary(&ed.MBEDTLS_PRIVATE(grp), &ed.MBEDTLS_PRIVATE(Q),
                                            MBEDTLS_ECP_PF_COMPRESSED, &ed_public_size, ed_public, suite->ed_seed);
    }
    if (rc == 0 && ed_public_size != suite->ed_seed) {
        rc = PICOKEYS_WRONG_DATA;
    }
    if (rc == 0) {
        rc = suite->ml_keypair(ed_public + suite->ed_seed, ml_secret, seeds + suite->ed_seed);
    }
    mbedtls_ecp_keypair_free(&ed);
    mbedtls_platform_zeroize(ml_secret, suite->ml_secret);
    free(ml_secret);
    if (rc == 0) {
        res_APDU[0] = 6;
        memcpy(res_APDU + 1, apdu.data + 2, 4);
        res_APDU[5] = suite->algorithm;
        put_uint16_be(0, res_APDU + 6);
        put_uint16_be((uint16_t)(body_size - PUBLIC_KEY_HEADER_SIZE), res_APDU + 8);
        rc = openpgp_key_container_store(suite->fid, seeds, (uint32_t)seed_size,
                                         res_APDU, (uint32_t)body_size, true);
    }
    mbedtls_platform_zeroize(seeds, sizeof(seeds));
    return rc;
}

int cmd_composite_keypair(void) {
    const composite_suite_t *suite = get_suite();
    const bool generate = P1(apdu) == 0x80;
    if (!suite || (!generate && P1(apdu) != 0x81)) {
        return SW_INCORRECT_P1P2();
    }
    if (apdu.nc != (generate ? 6 : 2) || apdu.data[0] != 0xB6 || apdu.data[1] != 0) {
        return SW_WRONG_DATA();
    }
    if (generate && !has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    const size_t body_size = PUBLIC_KEY_HEADER_SIZE + suite->ed_seed + suite->ml_public;
    uint32_t stored_size = 0;
    int rc = openpgp_key_container_public_size(suite->fid, &stored_size);
    if (generate) {
        if (rc != PICOKEYS_ERR_FILE_NOT_FOUND ||
                file_has_data(file_search_by_fid(suite->fid, NULL, SPECIFY_EF))) {
            return SW_CONDITIONS_NOT_SATISFIED();
        }
        rc = generate_key(suite, body_size);
    }
    else {
        if (rc == PICOKEYS_ERR_FILE_NOT_FOUND) {
            return SW_REFERENCE_NOT_FOUND();
        }
        byte_buffer_t body = BYTE_BUFFER(res_APDU, body_size);
        if (rc != PICOKEYS_OK || stored_size != body_size) {
            return SW_EXEC_ERROR();
        }
        rc = openpgp_key_container_read_public(suite->fid, &body);
        if (rc == PICOKEYS_OK && body.len != body_size) {
            rc = PICOKEYS_WRONG_DATA;
        }
    }
    if (rc != PICOKEYS_OK) {
        return SW_EXEC_ERROR();
    }
    res_APDU_size = (uint16_t)body_size;
    return SW_OK();
}

int cmd_composite_sign(void) {
    const composite_suite_t *suite = get_suite();
    if (!suite) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw1) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (apdu.nc != COMPOSITE_DIGEST_SIZE) {
        return SW_WRONG_LENGTH();
    }
    if (!openpgp_key_container_is_marker(file_search_by_fid(suite->fid, NULL, SPECIFY_EF))) {
        return SW_REFERENCE_NOT_FOUND();
    }
    if (wait_button_pressed_fid(EF_UIF_SIG)) {
        return SW_SECURE_MESSAGE_EXEC_ERROR();
    }

    uint8_t seeds[MAX_ED_SEED_SIZE + MLDSA_SEEDBYTES];
    const size_t seed_size = suite->ed_seed + MLDSA_SEEDBYTES;
    byte_buffer_t secret = BYTE_BUFFER(seeds, seed_size);
    uint8_t *ml_secret = malloc(suite->ml_secret);
    uint8_t *ml_public = malloc(suite->ml_public);
    int rc = PICOKEYS_EXEC_ERROR;
    if (ml_secret && ml_public) {
        rc = openpgp_key_container_read_private(suite->fid, FILE_OBJECT_OPERATION_SIGN, true, &secret);
        if (rc == PICOKEYS_OK && secret.len != seed_size) {
            rc = PICOKEYS_WRONG_DATA;
        }
    }

    mbedtls_ecp_keypair ed;
    mbedtls_ecp_keypair_init(&ed);
    if (rc == 0) {
        rc = mbedtls_ecp_read_key(suite->curve, &ed, seeds, suite->ed_seed);
    }
    if (rc == 0) {
        rc = suite->ml_keypair(ml_public, ml_secret, seeds + suite->ed_seed);
    }
    mbedtls_platform_zeroize(seeds, sizeof(seeds));
    size_t ed_written = 0, ml_written = 0;
    if (rc == 0) {
        rc = mbedtls_eddsa_write_signature(&ed, apdu.data, apdu.nc, res_APDU, suite->ed_sig,
                                           &ed_written, MBEDTLS_EDDSA_PURE, NULL, 0,
                                           composite_random, NULL);
    }
    if (rc == 0) {
        rc = suite->ml_sign(res_APDU + suite->ed_sig, &ml_written, apdu.data,
                             apdu.nc, NULL, 0, ml_secret);
    }
    mbedtls_ecp_keypair_free(&ed);
    if (ml_secret) {
        mbedtls_platform_zeroize(ml_secret, suite->ml_secret);
    }
    free(ml_secret);
    free(ml_public);
    if (rc != 0 || ed_written != suite->ed_sig || ml_written != suite->ml_sig ||
            inc_sig_count() != PICOKEYS_OK) {
        mbedtls_platform_zeroize(res_APDU, suite->ed_sig + suite->ml_sig);
        return SW_EXEC_ERROR();
    }
    res_APDU_size = (uint16_t)(ed_written + ml_written);
    signal_private_key_use(EF_UIF_SIG);
    return SW_OK();
}

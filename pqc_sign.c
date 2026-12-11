/* SPDX-License-Identifier: AGPL-3.0-only */
#include "compat/esp_compat.h"
#include "openpgp.h"
#include "pqc_sign.h"
#include "key_container.h"
#include "usb.h"

#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_random.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/eddsa.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "sdkconfig.h"

/* Refuse to build with SPI PSRAM enabled. Plaintext private keys (private_record,
 * ml_secret) and mbedTLS ECDSA/EdDSA signing temporaries are allocated via standard
 * malloc()/calloc(), which ESP-IDF can route to external/in-package SPI PSRAM
 * (e.g. on ESP32-S2FN4R2) when CONFIG_SPIRAM is enabled. Keep all secrets in
 * internal SRAM. */
#ifdef CONFIG_SPIRAM
#error "CONFIG_SPIRAM must remain disabled so plaintext keys and signing temporaries stay in internal SRAM"
#endif

#define MLD_CONFIG_API_NO_SUPERCOP 1
#define MLD_CONFIG_API_PARAMETER_SET 44
#define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa44
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_API_PARAMETER_SET
#undef MLD_CONFIG_API_NAMESPACE_PREFIX
#define MLD_CONFIG_API_PARAMETER_SET 65
#define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_API_PARAMETER_SET
#undef MLD_CONFIG_API_NAMESPACE_PREFIX
#define MLD_CONFIG_API_PARAMETER_SET 87
#define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa87
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_API_PARAMETER_SET
#undef MLD_CONFIG_API_NAMESPACE_PREFIX

#define PQC_PREFIX "CompositeAlgorithmSignatures2025"
#define PQC_PREFIX_SIZE 32u
#define PQC_MPRIME_SIZE (PQC_PREFIX_SIZE + PQC_LABEL_MAX + 1u + PQC_DIGEST_SIZE)

// The host checks this descriptor in the app image before burning eFuses.
static const struct {
    char name[sizeof("PQCARD DIS_DOWNLOAD_MODE status")];
    volatile uint8_t flags;
} pqcard_download_status_desc __attribute__((section(".rodata_custom_desc"))) = {
    .name = "PQCARD DIS_DOWNLOAD_MODE status",
    .flags = 0x20u,
};

#define PQC_PRIVATE_VERSION_OFFSET 0u
#define PQC_PRIVATE_MODE_OFFSET 1u
#define PQC_PRIVATE_LEVEL_OFFSET 2u
#define PQC_PRIVATE_ALG_OFFSET 3u
#define PQC_PRIVATE_FLAGS_OFFSET 4u
#define PQC_PRIVATE_LABEL_LEN_OFFSET 5u
#define PQC_PRIVATE_LABEL_OFFSET 6u
#define PQC_PRIVATE_SEED_OFFSET 70u
#define PQC_PRIVATE_CLASSICAL_LEN_OFFSET 102u
#define PQC_PRIVATE_CLASSICAL_OFFSET 103u

#define PQC_PUBLIC_VERSION_OFFSET 0u
#define PQC_PUBLIC_MODE_OFFSET 1u
#define PQC_PUBLIC_LEVEL_OFFSET 2u
#define PQC_PUBLIC_ALG_OFFSET 3u
#define PQC_PUBLIC_FLAGS_OFFSET 4u
#define PQC_PUBLIC_LABEL_LEN_OFFSET 5u
#define PQC_PUBLIC_LABEL_OFFSET 6u
#define PQC_PUBLIC_COMMENT_LEN_OFFSET 70u
#define PQC_PUBLIC_COMMENT_OFFSET 71u
#define PQC_PUBLIC_ML_LEN_OFFSET 199u
#define PQC_PUBLIC_ML_OFFSET 201u
#define PQC_PUBLIC_CLASSICAL_LEN_OFFSET 2793u
#define PQC_PUBLIC_CLASSICAL_OFFSET 2795u

_Static_assert(MLDSA_PUBLICKEYBYTES(87) == PQC_MLDSA_PUBLIC_MAX, "PQC public bound matches ML-DSA-87");
_Static_assert(USB_BUFFER_SIZE >= PQC_MAX_SIGNATURE_SIZE + 76u, "PQC signature does not fit the CCID buffer");
_Static_assert(USB_BUFFER_SIZE >= PQC_MAX_PUBLIC_REPLY_SIZE + 76u, "PQC public key does not fit the CCID buffer");
_Static_assert(PQC_PRIVATE_CLASSICAL_OFFSET + PQC_CLASSICAL_PRIVATE_MAX == PQC_PRIVATE_RECORD_SIZE,
               "private record layout");
_Static_assert(PQC_PUBLIC_CLASSICAL_OFFSET + PQC_CLASSICAL_PUBLIC_MAX == PQC_PUBLIC_RECORD_SIZE,
               "public record layout");

typedef struct {
    uint8_t level;
    mbedtls_ecp_group_id curve;
    size_t seed, public_key, secret_key, signature;
    int (*keypair)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} pqc_ml_t;

typedef struct {
    uint8_t id;
    mbedtls_ecp_group_id curve;
    bool eddsa;
    mbedtls_md_type_t hash;
    size_t private_key, public_key, signature;
} pqc_classical_t;

typedef struct {
    uint8_t level;
    uint8_t classical;
    uint8_t flags;
    uint8_t label_len;
    uint8_t label[PQC_LABEL_MAX];
    uint8_t comment_len;
    uint8_t comment[PQC_COMMENT_MAX];
} pqc_descriptor_t;

typedef struct {
    uint8_t version;
    uint8_t mode;
    uint8_t level;
    uint8_t classical;
    uint8_t flags;
    uint8_t label_len;
    const uint8_t *label;
    uint8_t comment_len;
    const uint8_t *comment;
    uint16_t ml_public_len;
    const uint8_t *ml_public;
    uint16_t classical_public_len;
    const uint8_t *classical_public;
} pqc_public_view_t;

typedef struct {
    uint8_t mode;
    uint8_t level;
    uint8_t classical;
    uint8_t flags;
    uint8_t label_len;
    const uint8_t *label;
    const uint8_t *seed;
    uint8_t classical_private_len;
    const uint8_t *classical_private;
} pqc_private_view_t;

static const pqc_ml_t pqc_ml[] = {
    {44, MBEDTLS_ECP_DP_NONE, MLDSA_SEEDBYTES, MLDSA_PUBLICKEYBYTES(44), MLDSA_SECRETKEYBYTES(44), MLDSA_BYTES(44),
     mldsa44_keypair_internal, mldsa44_signature},
    {65, MBEDTLS_ECP_DP_NONE, MLDSA_SEEDBYTES, MLDSA_PUBLICKEYBYTES(65), MLDSA_SECRETKEYBYTES(65), MLDSA_BYTES(65),
     mldsa65_keypair_internal, mldsa65_signature},
    {87, MBEDTLS_ECP_DP_NONE, MLDSA_SEEDBYTES, MLDSA_PUBLICKEYBYTES(87), MLDSA_SECRETKEYBYTES(87), MLDSA_BYTES(87),
     mldsa87_keypair_internal, mldsa87_signature}};

static const pqc_classical_t pqc_classical[] = {
    {PQC_CLASSICAL_ED25519, MBEDTLS_ECP_DP_ED25519, true, MBEDTLS_MD_NONE, 32, 32, 64},
    {PQC_CLASSICAL_ED448, MBEDTLS_ECP_DP_ED448, true, MBEDTLS_MD_NONE, 57, 57, 114},
    {PQC_CLASSICAL_ECDSA_P256, MBEDTLS_ECP_DP_SECP256R1, false, MBEDTLS_MD_SHA256, 32, 65, 64},
    {PQC_CLASSICAL_ECDSA_P384, MBEDTLS_ECP_DP_SECP384R1, false, MBEDTLS_MD_SHA384, 48, 97, 96},
    {PQC_CLASSICAL_ECDSA_P521, MBEDTLS_ECP_DP_SECP521R1, false, MBEDTLS_MD_SHA512, 66, 133, 132}};

static const pqc_ml_t *pqc_ml_from_level(uint8_t level) {
    for (size_t i = 0; i < sizeof(pqc_ml) / sizeof(pqc_ml[0]); i++) {
        if (pqc_ml[i].level == level) {
            return &pqc_ml[i];
        }
    }
    return NULL;
}

static const pqc_classical_t *pqc_classical_from_id(uint8_t id) {
    for (size_t i = 0; i < sizeof(pqc_classical) / sizeof(pqc_classical[0]); i++) {
        if (pqc_classical[i].id == id) {
            return &pqc_classical[i];
        }
    }
    return NULL;
}

/* Standalone mode currently exposes only ECDSA P-521, the strongest classical
 * curve available for the GitHub-compatible ecdsa-sha2-nistp521 key type. */
static bool pqc_classical_is_standalone(const pqc_classical_t *classical) {
    return classical && !classical->eddsa && classical->curve == MBEDTLS_ECP_DP_SECP521R1;
}

static bool pqc_standalone_label(const pqc_classical_t *classical, const uint8_t *label, size_t label_len) {
    const char *expected = PQC_STANDALONE_P521_LABEL;
    size_t expected_len = sizeof(PQC_STANDALONE_P521_LABEL) - 1u;
    return pqc_classical_is_standalone(classical) && label_len == expected_len &&
           memcmp(label, expected, expected_len) == 0;
}

static uint8_t pqc_record_mode(uint8_t level) {
    return level == PQC_LEVEL_STANDALONE ? PQC_MODE_SSH_ECDSA : PQC_MODE_SSH_COMPOSITE;
}

static int pqc_random(void *ctx, unsigned char *out, size_t size) {
    (void)ctx;
    esp_fill_random(out, size);
    return 0;
}

/* Callback used by the native ML-DSA randomized signing API. */
int randombytes(uint8_t *out, size_t size);
int randombytes(uint8_t *out, size_t size) {
    return pqc_random(NULL, out, size);
}

bool pqc_fid_supported(uint16_t fid) {
    return fid >= PQC_FID_FIRST && fid <= PQC_FID_LAST;
}

static bool pqc_slot_empty(uint16_t fid) {
    file_t *file = file_search_by_fid(fid, NULL, SPECIFY_EF);
    return file && !file_has_data(file) && !openpgp_key_container_is_marker(file);
}

static bool pqc_slot_present(uint16_t fid) {
    return openpgp_key_container_is_marker(file_search_by_fid(fid, NULL, SPECIFY_EF));
}

static bool pqc_label_valid(const uint8_t *label, size_t label_len) {
    if (label_len == 0 || label_len > PQC_LABEL_MAX) {
        return false;
    }
    for (size_t i = 0; i < label_len; i++) {
        if (label[i] < 0x20 || label[i] > 0x7e) {
            return false;
        }
    }
    return true;
}

static int pqc_parse_descriptor(const uint8_t *data, size_t len, size_t *offset, pqc_descriptor_t *descriptor) {
    size_t pos = *offset;

    if (len - pos < 4) {
        return PICOKEYS_WRONG_DATA;
    }
    descriptor->level = data[pos++];
    descriptor->classical = data[pos++];
    descriptor->flags = data[pos++];
    descriptor->label_len = data[pos++];
    if (descriptor->label_len > PQC_LABEL_MAX || len - pos < descriptor->label_len) {
        return PICOKEYS_WRONG_DATA;
    }
    memcpy(descriptor->label, data + pos, descriptor->label_len);
    pos += descriptor->label_len;
    if (len - pos < 1) {
        return PICOKEYS_WRONG_DATA;
    }
    descriptor->comment_len = data[pos++];
    if (descriptor->comment_len > PQC_COMMENT_MAX || len - pos < descriptor->comment_len) {
        return PICOKEYS_WRONG_DATA;
    }
    memcpy(descriptor->comment, data + pos, descriptor->comment_len);
    pos += descriptor->comment_len;

    const pqc_classical_t *classical = pqc_classical_from_id(descriptor->classical);
    if (!pqc_label_valid(descriptor->label, descriptor->label_len) || (descriptor->flags & ~PQC_FLAG_REQUIRE_BUTTON) ||
        !classical) {
        return PICOKEYS_WRONG_DATA;
    }
    if (descriptor->level == PQC_LEVEL_STANDALONE) {
        if (!pqc_standalone_label(classical, descriptor->label, descriptor->label_len)) {
            return PICOKEYS_WRONG_DATA;
        }
    }
    else if (!pqc_ml_from_level(descriptor->level)) {
        return PICOKEYS_WRONG_DATA;
    }
    *offset = pos;
    return PICOKEYS_OK;
}

static void pqc_private_record_build(const pqc_descriptor_t *descriptor, const uint8_t *seed,
                                     const uint8_t *classical_private, size_t classical_private_len,
                                     uint8_t record[PQC_PRIVATE_RECORD_SIZE]) {
    memset(record, 0, PQC_PRIVATE_RECORD_SIZE);
    record[PQC_PRIVATE_VERSION_OFFSET] = PQC_RECORD_VERSION;
    record[PQC_PRIVATE_MODE_OFFSET] = pqc_record_mode(descriptor->level);
    record[PQC_PRIVATE_LEVEL_OFFSET] = descriptor->level;
    record[PQC_PRIVATE_ALG_OFFSET] = descriptor->classical;
    record[PQC_PRIVATE_FLAGS_OFFSET] = descriptor->flags;
    record[PQC_PRIVATE_LABEL_LEN_OFFSET] = descriptor->label_len;
    memcpy(record + PQC_PRIVATE_LABEL_OFFSET, descriptor->label, descriptor->label_len);
    memcpy(record + PQC_PRIVATE_SEED_OFFSET, seed, PQC_MLDSA_SEED_SIZE);
    record[PQC_PRIVATE_CLASSICAL_LEN_OFFSET] = (uint8_t)classical_private_len;
    memcpy(record + PQC_PRIVATE_CLASSICAL_OFFSET, classical_private, classical_private_len);
}

static void pqc_public_record_build(const pqc_descriptor_t *descriptor, const uint8_t *ml_public, size_t ml_public_len,
                                    const uint8_t *classical_public, size_t classical_public_len,
                                    uint8_t record[PQC_PUBLIC_RECORD_SIZE]) {
    memset(record, 0, PQC_PUBLIC_RECORD_SIZE);
    record[PQC_PUBLIC_VERSION_OFFSET] = PQC_RECORD_VERSION;
    record[PQC_PUBLIC_MODE_OFFSET] = pqc_record_mode(descriptor->level);
    record[PQC_PUBLIC_LEVEL_OFFSET] = descriptor->level;
    record[PQC_PUBLIC_ALG_OFFSET] = descriptor->classical;
    record[PQC_PUBLIC_FLAGS_OFFSET] = descriptor->flags;
    record[PQC_PUBLIC_LABEL_LEN_OFFSET] = descriptor->label_len;
    memcpy(record + PQC_PUBLIC_LABEL_OFFSET, descriptor->label, descriptor->label_len);
    record[PQC_PUBLIC_COMMENT_LEN_OFFSET] = descriptor->comment_len;
    memcpy(record + PQC_PUBLIC_COMMENT_OFFSET, descriptor->comment, descriptor->comment_len);
    put_uint16_be((uint16_t)ml_public_len, record + PQC_PUBLIC_ML_LEN_OFFSET);
    memcpy(record + PQC_PUBLIC_ML_OFFSET, ml_public, ml_public_len);
    put_uint16_be((uint16_t)classical_public_len, record + PQC_PUBLIC_CLASSICAL_LEN_OFFSET);
    memcpy(record + PQC_PUBLIC_CLASSICAL_OFFSET, classical_public, classical_public_len);
}

static int pqc_public_record_parse(const uint8_t *record, size_t record_len, pqc_public_view_t *view) {
    if (record_len != PQC_PUBLIC_RECORD_SIZE) {
        return PICOKEYS_WRONG_DATA;
    }
    view->version = record[PQC_PUBLIC_VERSION_OFFSET];
    view->mode = record[PQC_PUBLIC_MODE_OFFSET];
    view->level = record[PQC_PUBLIC_LEVEL_OFFSET];
    view->classical = record[PQC_PUBLIC_ALG_OFFSET];
    view->flags = record[PQC_PUBLIC_FLAGS_OFFSET];
    view->label_len = record[PQC_PUBLIC_LABEL_LEN_OFFSET];
    view->label = record + PQC_PUBLIC_LABEL_OFFSET;
    view->comment_len = record[PQC_PUBLIC_COMMENT_LEN_OFFSET];
    view->comment = record + PQC_PUBLIC_COMMENT_OFFSET;
    view->ml_public_len = get_uint16_be(record + PQC_PUBLIC_ML_LEN_OFFSET);
    view->ml_public = record + PQC_PUBLIC_ML_OFFSET;
    view->classical_public_len = get_uint16_be(record + PQC_PUBLIC_CLASSICAL_LEN_OFFSET);
    view->classical_public = record + PQC_PUBLIC_CLASSICAL_OFFSET;

    if (view->version != PQC_RECORD_VERSION ||
        (view->mode != PQC_MODE_SSH_COMPOSITE && view->mode != PQC_MODE_SSH_ECDSA) || view->label_len == 0 ||
        view->label_len > PQC_LABEL_MAX || view->comment_len > PQC_COMMENT_MAX ||
        view->ml_public_len > MLDSA_PUBLICKEYBYTES(87) || view->classical_public_len == 0 ||
        view->classical_public_len > PQC_CLASSICAL_PUBLIC_MAX || !pqc_label_valid(view->label, view->label_len) ||
        (view->flags & ~PQC_FLAG_REQUIRE_BUTTON)) {
        return PICOKEYS_WRONG_DATA;
    }
    const pqc_classical_t *classical = pqc_classical_from_id(view->classical);
    if (!classical || view->classical_public_len != classical->public_key ||
        PQC_PUBLIC_CLASSICAL_OFFSET + view->classical_public_len > record_len) {
        return PICOKEYS_WRONG_DATA;
    }
    if (view->mode == PQC_MODE_SSH_ECDSA) {
        if (view->level != PQC_LEVEL_STANDALONE || view->ml_public_len != 0 ||
            !pqc_standalone_label(classical, view->label, view->label_len)) {
            return PICOKEYS_WRONG_DATA;
        }
    }
    else {
        const pqc_ml_t *ml = pqc_ml_from_level(view->level);
        if (!ml || view->ml_public_len != ml->public_key) {
            return PICOKEYS_WRONG_DATA;
        }
    }
    return PICOKEYS_OK;
}

static int pqc_private_record_parse(const uint8_t *record, size_t record_len, pqc_private_view_t *view) {
    if (record_len != PQC_PRIVATE_RECORD_SIZE || record[PQC_PRIVATE_VERSION_OFFSET] != PQC_RECORD_VERSION ||
        (record[PQC_PRIVATE_MODE_OFFSET] != PQC_MODE_SSH_COMPOSITE &&
         record[PQC_PRIVATE_MODE_OFFSET] != PQC_MODE_SSH_ECDSA)) {
        return PICOKEYS_WRONG_DATA;
    }
    view->mode = record[PQC_PRIVATE_MODE_OFFSET];
    view->level = record[PQC_PRIVATE_LEVEL_OFFSET];
    view->classical = record[PQC_PRIVATE_ALG_OFFSET];
    view->flags = record[PQC_PRIVATE_FLAGS_OFFSET];
    view->label_len = record[PQC_PRIVATE_LABEL_LEN_OFFSET];
    view->label = record + PQC_PRIVATE_LABEL_OFFSET;
    view->seed = record + PQC_PRIVATE_SEED_OFFSET;
    view->classical_private_len = record[PQC_PRIVATE_CLASSICAL_LEN_OFFSET];
    view->classical_private = record + PQC_PRIVATE_CLASSICAL_OFFSET;
    const pqc_classical_t *classical = pqc_classical_from_id(view->classical);
    if (!pqc_label_valid(view->label, view->label_len) || (view->flags & ~PQC_FLAG_REQUIRE_BUTTON) ||
        view->classical_private_len == 0 || view->classical_private_len > PQC_CLASSICAL_PRIVATE_MAX || !classical) {
        return PICOKEYS_WRONG_DATA;
    }
    if (view->mode == PQC_MODE_SSH_ECDSA) {
        if (view->level != PQC_LEVEL_STANDALONE || view->classical_private_len != classical->private_key ||
            !pqc_standalone_label(classical, view->label, view->label_len)) {
            return PICOKEYS_WRONG_DATA;
        }
    }
    else if (!pqc_ml_from_level(view->level)) {
        return PICOKEYS_WRONG_DATA;
    }
    return PICOKEYS_OK;
}

static int pqc_normalize_classical_private(const pqc_classical_t *classical, const uint8_t *input, size_t input_len,
                                           uint8_t *output, size_t *output_len) {
    if (classical->eddsa) {
        if (input_len != classical->private_key) {
            return PICOKEYS_WRONG_DATA;
        }
        memcpy(output, input, input_len);
        *output_len = input_len;
        return PICOKEYS_OK;
    }
    if (input_len == 0 || input_len > PQC_CLASSICAL_PRIVATE_MAX) {
        return PICOKEYS_WRONG_DATA;
    }
    size_t leading = 0;
    while (leading < input_len && input[leading] == 0) {
        leading++;
    }
    if (input_len - leading > classical->private_key) {
        return PICOKEYS_WRONG_DATA;
    }
    memset(output, 0, classical->private_key);
    size_t value_len = input_len - leading;
    memcpy(output + classical->private_key - value_len, input + leading, value_len);
    *output_len = classical->private_key;
    return PICOKEYS_OK;
}

static int pqc_classical_generate(const pqc_classical_t *classical, uint8_t *private_key, size_t *private_len) {
    if (classical->eddsa) {
        esp_fill_random(private_key, classical->private_key);
        *private_len = classical->private_key;
        return PICOKEYS_OK;
    }

    for (unsigned int attempt = 0; attempt < 64; attempt++) {
        esp_fill_random(private_key, classical->private_key);
        mbedtls_ecp_keypair key;
        mbedtls_ecp_keypair_init(&key);
        int rc = mbedtls_ecp_read_key(classical->curve, &key, private_key, classical->private_key);
        mbedtls_ecp_keypair_free(&key);
        if (rc == 0) {
            *private_len = classical->private_key;
            return PICOKEYS_OK;
        }
    }
    return PICOKEYS_EXEC_ERROR;
}

static int pqc_classical_public(const pqc_classical_t *classical, const uint8_t *private_key, size_t private_len,
                                uint8_t *public_key, size_t *public_len) {
    if (private_len != classical->private_key) {
        return PICOKEYS_WRONG_DATA;
    }
    mbedtls_ecp_keypair key;
    mbedtls_ecp_keypair_init(&key);
    int rc = mbedtls_ecp_read_key(classical->curve, &key, private_key, private_len);
    if (rc == 0) {
        rc = mbedtls_ecp_keypair_calc_public(&key, pqc_random, NULL);
    }
    if (rc == 0) {
        *public_len = classical->public_key;
        rc = mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q),
                                            classical->eddsa ? MBEDTLS_ECP_PF_COMPRESSED : MBEDTLS_ECP_PF_UNCOMPRESSED,
                                            public_len, public_key, *public_len);
    }
    mbedtls_ecp_keypair_free(&key);
    if (rc != 0 || *public_len != classical->public_key) {
        return PICOKEYS_EXEC_ERROR;
    }
    return PICOKEYS_OK;
}

static int pqc_classical_sign(const pqc_classical_t *classical, const uint8_t *private_key, size_t private_len,
                              const uint8_t *message, size_t message_len, uint8_t *signature, size_t *signature_len) {
    if (private_len != classical->private_key) {
        return PICOKEYS_WRONG_DATA;
    }
    mbedtls_ecp_keypair key;
    mbedtls_ecp_keypair_init(&key);
    int rc = mbedtls_ecp_read_key(classical->curve, &key, private_key, private_len);

    if (rc == 0 && classical->eddsa) {
        rc = mbedtls_eddsa_write_signature(&key, message, message_len, signature, classical->signature, signature_len,
                                           MBEDTLS_EDDSA_PURE, NULL, 0, pqc_random, NULL);
    }
    else if (rc == 0) {
        uint8_t digest[64];
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type(classical->hash);
        if (!md) {
            rc = PICOKEYS_EXEC_ERROR;
        }
        else {
            rc = mbedtls_md(md, message, message_len, digest);
        }
        mbedtls_mpi r, s;
        mbedtls_mpi_init(&r);
        mbedtls_mpi_init(&s);
        if (rc == 0) {
            rc = mbedtls_ecdsa_sign(&key.MBEDTLS_PRIVATE(grp), &r, &s, &key.MBEDTLS_PRIVATE(d), digest,
                                    mbedtls_md_get_size(md), pqc_random, NULL);
        }
        if (rc == 0) {
            size_t part = (key.MBEDTLS_PRIVATE(grp).nbits + 7u) / 8u;
            if (2u * part != classical->signature) {
                rc = PICOKEYS_EXEC_ERROR;
            }
            else {
                mbedtls_mpi_write_binary(&r, signature, part);
                mbedtls_mpi_write_binary(&s, signature + part, part);
                *signature_len = 2u * part;
            }
        }
        mbedtls_mpi_free(&r);
        mbedtls_mpi_free(&s);
        mbedtls_platform_zeroize(digest, sizeof(digest));
    }
    mbedtls_ecp_keypair_free(&key);
    return rc == 0 ? PICOKEYS_OK : PICOKEYS_EXEC_ERROR;
}

/* Standalone SSH ECDSA signs the already-computed SHA-512(data) digest. */
static int pqc_classical_sign_digest(const pqc_classical_t *classical, const uint8_t *private_key, size_t private_len,
                                     const uint8_t *digest, size_t digest_len, uint8_t *signature,
                                     size_t *signature_len) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(classical->hash);
    if (classical->eddsa || private_len != classical->private_key || !md || digest_len != mbedtls_md_get_size(md)) {
        return PICOKEYS_WRONG_DATA;
    }

    mbedtls_ecp_keypair key;
    mbedtls_ecp_keypair_init(&key);
    int rc = mbedtls_ecp_read_key(classical->curve, &key, private_key, private_len);
    mbedtls_mpi r, s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    if (rc == 0) {
        rc = mbedtls_ecdsa_sign(&key.MBEDTLS_PRIVATE(grp), &r, &s, &key.MBEDTLS_PRIVATE(d), digest, digest_len,
                                pqc_random, NULL);
    }
    if (rc == 0) {
        size_t part = (key.MBEDTLS_PRIVATE(grp).nbits + 7u) / 8u;
        if (2u * part != classical->signature) {
            rc = PICOKEYS_EXEC_ERROR;
        }
        else {
            mbedtls_mpi_write_binary(&r, signature, part);
            mbedtls_mpi_write_binary(&s, signature + part, part);
            *signature_len = 2u * part;
        }
    }
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_keypair_free(&key);
    return rc == 0 ? PICOKEYS_OK : PICOKEYS_EXEC_ERROR;
}

static int pqc_public_response(const uint8_t *ml_public, size_t ml_public_len, const uint8_t *classical_public,
                               size_t classical_public_len) {
    size_t size = 0;
    if (!pqc_public_response_size(ml_public_len, classical_public_len, USB_BUFFER_SIZE, &size)) {
        return SW_EXEC_ERROR();
    }
    put_uint16_be((uint16_t)ml_public_len, res_APDU);
    memcpy(res_APDU + 2, ml_public, ml_public_len);
    put_uint16_be((uint16_t)classical_public_len, res_APDU + 2 + ml_public_len);
    memcpy(res_APDU + 4 + ml_public_len, classical_public, classical_public_len);
    res_APDU_size = (uint16_t)size;
    return SW_OK();
}

static int pqc_generate(uint8_t slot, const uint8_t *data, size_t len) {
    size_t offset = 0;
    pqc_descriptor_t descriptor;
    int r = pqc_parse_descriptor(data, len, &offset, &descriptor);
    if (r != PICOKEYS_OK || offset != len) {
        return SW_WRONG_DATA();
    }

    uint16_t fid = (uint16_t)(PQC_FID_FIRST + slot);
    if (!file_search_by_fid(fid, NULL, SPECIFY_EF)) {
        return SW_REFERENCE_NOT_FOUND();
    }
    if (!pqc_slot_empty(fid)) {
        return SW_CONDITIONS_NOT_SATISFIED();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }

    const bool standalone = descriptor.level == PQC_LEVEL_STANDALONE;
    const pqc_ml_t *ml = standalone ? NULL : pqc_ml_from_level(descriptor.level);
    const pqc_classical_t *classical = pqc_classical_from_id(descriptor.classical);
    if (!classical || (!standalone && !ml)) {
        return SW_WRONG_DATA();
    }
    const size_t ml_public_len = standalone ? 0u : ml->public_key;
    uint8_t seed[PQC_MLDSA_SEED_SIZE];
    uint8_t classical_private[PQC_CLASSICAL_PRIVATE_MAX];
    size_t classical_private_len = 0;
    uint8_t classical_public[PQC_CLASSICAL_PUBLIC_MAX];
    size_t classical_public_len = 0;
    uint8_t ml_public[MLDSA_PUBLICKEYBYTES(87)] = {0};
    uint8_t *ml_secret = standalone ? NULL : malloc(ml->secret_key);
    uint8_t *private_record = malloc(PQC_PRIVATE_RECORD_SIZE);
    uint8_t *public_record = malloc(PQC_PUBLIC_RECORD_SIZE);
    int rc = PICOKEYS_EXEC_ERROR;

    if (standalone) {
        memset(seed, 0, sizeof(seed));
    }
    else {
        esp_fill_random(seed, sizeof(seed));
    }
    if ((standalone || ml_secret) && private_record && public_record) {
        rc = pqc_classical_generate(classical, classical_private, &classical_private_len);
        if (rc == PICOKEYS_OK && !standalone) {
            rc = ml->keypair(ml_public, ml_secret, seed);
        }
        if (rc == PICOKEYS_OK) {
            rc = pqc_classical_public(classical, classical_private, classical_private_len, classical_public,
                                      &classical_public_len);
        }
        if (rc == PICOKEYS_OK) {
            pqc_private_record_build(&descriptor, seed, classical_private, classical_private_len, private_record);
            pqc_public_record_build(&descriptor, ml_public, ml_public_len, classical_public, classical_public_len,
                                    public_record);
            rc = openpgp_key_container_store(fid, private_record, PQC_PRIVATE_RECORD_SIZE, public_record,
                                             PQC_PUBLIC_RECORD_SIZE, true);
        }
    }
    if (rc == PICOKEYS_OK) {
        rc = pqc_public_response(ml_public, ml_public_len, classical_public, classical_public_len);
        flash_commit();
    }
    else {
        rc = SW_EXEC_ERROR();
    }

    mbedtls_platform_zeroize(seed, sizeof(seed));
    mbedtls_platform_zeroize(classical_private, sizeof(classical_private));
    if (ml_secret) {
        mbedtls_platform_zeroize(ml_secret, ml->secret_key);
        free(ml_secret);
    }
    if (private_record) {
        mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
        free(private_record);
    }
    free(public_record);
    return rc;
}

static int pqc_import(uint8_t slot, const uint8_t *data, size_t len) {
    size_t offset = 0;
    pqc_descriptor_t descriptor;
    int r = pqc_parse_descriptor(data, len, &offset, &descriptor);
    if (r != PICOKEYS_OK) {
        return SW_WRONG_DATA();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }

    uint16_t fid = (uint16_t)(PQC_FID_FIRST + slot);
    if (!file_search_by_fid(fid, NULL, SPECIFY_EF)) {
        return SW_REFERENCE_NOT_FOUND();
    }
    const bool standalone = descriptor.level == PQC_LEVEL_STANDALONE;
    const uint8_t *seed_ptr = NULL;
    if (!standalone) {
        if (len - offset < PQC_MLDSA_SEED_SIZE + 1u) {
            return SW_WRONG_DATA();
        }
        seed_ptr = data + offset;
        offset += PQC_MLDSA_SEED_SIZE;
    }
    else if (len - offset < 1u) {
        return SW_WRONG_DATA();
    }
    uint8_t supplied_private_len = data[offset++];
    if (supplied_private_len == 0 || supplied_private_len > PQC_CLASSICAL_PRIVATE_MAX ||
        len - offset < supplied_private_len) {
        return SW_WRONG_DATA();
    }
    const uint8_t *supplied_private = data + offset;
    offset += supplied_private_len;
    if (offset != len) {
        return SW_WRONG_DATA();
    }

    const pqc_ml_t *ml = standalone ? NULL : pqc_ml_from_level(descriptor.level);
    const pqc_classical_t *classical = pqc_classical_from_id(descriptor.classical);
    if (!classical || (!standalone && !ml)) {
        return SW_WRONG_DATA();
    }
    const size_t ml_public_len = standalone ? 0u : ml->public_key;

    uint8_t seed[PQC_MLDSA_SEED_SIZE];
    memset(seed, 0, sizeof(seed));
    if (seed_ptr) {
        memcpy(seed, seed_ptr, sizeof(seed));
    }

    uint8_t classical_private[PQC_CLASSICAL_PRIVATE_MAX];
    size_t classical_private_len = 0;
    uint8_t classical_public[PQC_CLASSICAL_PUBLIC_MAX];
    size_t classical_public_len = 0;
    uint8_t ml_public[MLDSA_PUBLICKEYBYTES(87)] = {0};
    uint8_t *ml_secret = standalone ? NULL : malloc(ml->secret_key);
    uint8_t *private_record = malloc(PQC_PRIVATE_RECORD_SIZE);
    uint8_t *public_record = malloc(PQC_PUBLIC_RECORD_SIZE);
    int rc;

    if ((!standalone && !ml_secret) || !private_record || !public_record) {
        rc = SW_EXEC_ERROR();
        goto done;
    }

    rc = pqc_normalize_classical_private(classical, supplied_private, supplied_private_len, classical_private,
                                         &classical_private_len);
    if (rc != PICOKEYS_OK) {
        rc = SW_WRONG_DATA();
        goto done;
    }
    if (!standalone) {
        rc = ml->keypair(ml_public, ml_secret, seed);
        if (rc != 0) {
            rc = SW_WRONG_DATA();
            goto done;
        }
    }
    rc = pqc_classical_public(classical, classical_private, classical_private_len, classical_public,
                              &classical_public_len);
    if (rc != PICOKEYS_OK) {
        rc = SW_WRONG_DATA();
        goto done;
    }
    pqc_private_record_build(&descriptor, seed, classical_private, classical_private_len, private_record);
    pqc_public_record_build(&descriptor, ml_public, ml_public_len, classical_public, classical_public_len,
                            public_record);
    rc = openpgp_key_container_store(fid, private_record, PQC_PRIVATE_RECORD_SIZE, public_record,
                                     PQC_PUBLIC_RECORD_SIZE, true);
    if (rc != PICOKEYS_OK) {
        rc = SW_EXEC_ERROR();
        goto done;
    }
    flash_commit();
    rc = pqc_public_response(ml_public, ml_public_len, classical_public, classical_public_len);

done:
    mbedtls_platform_zeroize(seed, sizeof(seed));
    mbedtls_platform_zeroize(classical_private, sizeof(classical_private));
    if (ml_secret) {
        mbedtls_platform_zeroize(ml_secret, ml->secret_key);
        free(ml_secret);
    }
    if (private_record) {
        mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
        free(private_record);
    }
    free(public_record);
    return rc;
}

static int pqc_get_public(uint8_t slot) {
    uint16_t fid = (uint16_t)(PQC_FID_FIRST + slot);
    uint32_t size = 0;
    int r = openpgp_key_container_public_size(fid, &size);
    if (r == PICOKEYS_ERR_FILE_NOT_FOUND) {
        return SW_REFERENCE_NOT_FOUND();
    }
    if (r != PICOKEYS_OK || size != PQC_PUBLIC_RECORD_SIZE) {
        return SW_EXEC_ERROR();
    }
    uint8_t *record = malloc(size);
    if (!record) {
        return SW_EXEC_ERROR();
    }
    byte_buffer_t output = BYTE_BUFFER(record, size);
    r = openpgp_key_container_read_public(fid, &output);
    if (r != PICOKEYS_OK || output.len != size) {
        free(record);
        return SW_EXEC_ERROR();
    }
    pqc_public_view_t view;
    r = pqc_public_record_parse(record, output.len, &view);
    int rc = r == PICOKEYS_OK ? pqc_public_response(view.ml_public, view.ml_public_len, view.classical_public,
                                                    view.classical_public_len)
                              : SW_EXEC_ERROR();
    free(record);
    return rc;
}

static int pqc_delete(uint8_t slot) {
    uint16_t fid = (uint16_t)(PQC_FID_FIRST + slot);
    if (!pqc_slot_present(fid)) {
        return SW_REFERENCE_NOT_FOUND();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    int r = openpgp_key_container_delete(fid, true);
    if (r != PICOKEYS_OK) {
        return SW_EXEC_ERROR();
    }
    flash_commit();
    return SW_OK();
}

static uint8_t pqc_efuse_prot_flags(esp_efuse_block_t block) {
    uint8_t flags = 0u;
    if (esp_efuse_get_key_dis_read(block)) {
        flags |= 0x01u;
    }
    if (esp_efuse_get_key_dis_write(block)) {
        flags |= 0x02u;
    }
    if (esp_efuse_get_keypurpose_dis_write(block)) {
        flags |= 0x04u;
    }
    return flags;
}

int cmd_pqc_status(void) {
    if (P1(apdu) != 0 || P2(apdu) != 0 || apdu.nc != 0) {
        return SW_INCORRECT_P1P2();
    }
    size_t expected_size = 0u;
    if (!pqc_status_response_size(3u, true, USB_BUFFER_SIZE, &expected_size)) {
        return SW_EXEC_ERROR();
    }
    uint8_t pw1_retries = 0, pw3_retries = 0;
    file_t *pw_status = file_search_by_fid(EF_PW_PRIV, NULL, SPECIFY_EF);
    if (file_has_data(pw_status) && file_get_size(pw_status) >= 7) {
        pw1_retries = file_get_data(pw_status)[4];
        pw3_retries = file_get_data(pw_status)[6];
    }

    uint8_t build_flags = 0u;
#ifdef PQCARD_LOCKDOWN
    build_flags |= 0x01u;
#endif
#ifdef OPENPGP_HMAC_KEY_ID
    build_flags |= 0x02u;
    const uint8_t hmac_block_id = (uint8_t)OPENPGP_HMAC_KEY_ID;
#else
    const uint8_t hmac_block_id = (uint8_t)PQCARD_EFUSE_HMAC_BLOCK;
#endif
    const esp_efuse_block_t hmac_block = (esp_efuse_block_t)(EFUSE_BLK_KEY0 + hmac_block_id);
    const esp_efuse_block_t fe1_block = (esp_efuse_block_t)(EFUSE_BLK_KEY0 + PQCARD_EFUSE_FE_BLOCK_1);
    const esp_efuse_block_t fe2_block = (esp_efuse_block_t)(EFUSE_BLK_KEY0 + PQCARD_EFUSE_FE_BLOCK_2);

    uint8_t crypt_cnt = 0u;
    if (esp_efuse_read_field_blob(ESP_EFUSE_SPI_BOOT_CRYPT_CNT, &crypt_cnt, 3u) != ESP_OK) {
        return SW_EXEC_ERROR();
    }
    crypt_cnt &= 0x07u;

    uint8_t sb_digest_mask = 0u;
    for (esp_efuse_block_t block = EFUSE_BLK_KEY0; block < EFUSE_BLK_KEY_MAX; ++block) {
        esp_efuse_purpose_t purpose = esp_efuse_get_key_purpose(block);
        if (purpose >= ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST0 &&
            purpose <= ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST2) {
            uint8_t idx = (uint8_t)(purpose - ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST0);
            sb_digest_mask |= (uint8_t)(1u << idx);
        }
    }
    for (unsigned idx = 0u; idx < 3u; ++idx) {
        if (esp_efuse_get_digest_revoke(idx)) {
            sb_digest_mask |= (uint8_t)(1u << (idx + 4u));
        }
    }

    uint8_t sec_flags = pqcard_download_status_desc.flags;
    if (esp_efuse_read_field_bit(ESP_EFUSE_SECURE_BOOT_EN)) {
        sec_flags |= 0x01u;
    }
    if (esp_efuse_read_field_bit(ESP_EFUSE_ENABLE_SECURITY_DOWNLOAD)) {
        sec_flags |= 0x02u;
    }
    if (esp_efuse_read_field_bit(ESP_EFUSE_HARD_DIS_JTAG)) {
        sec_flags |= 0x04u;
    }
    if (esp_efuse_read_field_bit(ESP_EFUSE_SOFT_DIS_JTAG)) {
        sec_flags |= 0x08u;
    }
    if (esp_efuse_read_field_bit(ESP_EFUSE_DIS_DOWNLOAD_MODE)) {
        sec_flags |= 0x10u;
    }

    size_t size = 0u;
    res_APDU[size++] = PQC_RECORD_VERSION;
    res_APDU[size++] = PQC_SLOT_COUNT;
    res_APDU[size++] = pw1_retries;
    res_APDU[size++] = pw3_retries;
    res_APDU[size++] = 3u;
    res_APDU[size++] = 44u;
    res_APDU[size++] = 65u;
    res_APDU[size++] = 87u;
    res_APDU[size++] = PQC_STATUS_SECURITY_VERSION;
    res_APDU[size++] = PQC_STATUS_SECURITY_PAYLOAD_LEN;
    res_APDU[size++] = build_flags;
    res_APDU[size++] = hmac_block_id;
    res_APDU[size++] = (uint8_t)esp_efuse_get_key_purpose(hmac_block);
    res_APDU[size++] = pqc_efuse_prot_flags(hmac_block);
    res_APDU[size++] = (uint8_t)esp_efuse_get_key_purpose(fe1_block);
    res_APDU[size++] = pqc_efuse_prot_flags(fe1_block);
    res_APDU[size++] = (uint8_t)esp_efuse_get_key_purpose(fe2_block);
    res_APDU[size++] = pqc_efuse_prot_flags(fe2_block);
    res_APDU[size++] = crypt_cnt;
    res_APDU[size++] = sb_digest_mask;
    res_APDU[size++] = sec_flags;
    res_APDU[size++] = 0u;
    if (size != expected_size) {
        return SW_EXEC_ERROR();
    }
    res_APDU_size = (uint16_t)size;
    return SW_OK();
}

int cmd_pqc_list(void) {
    if (P1(apdu) != 0 || P2(apdu) != 0 || apdu.nc != 0) {
        return SW_INCORRECT_P1P2();
    }
    size_t output_size = 0;
    for (uint8_t slot = 0; slot < PQC_SLOT_COUNT; slot++) {
        uint16_t fid = (uint16_t)(PQC_FID_FIRST + slot);
        uint32_t size = 0;
        if (openpgp_key_container_public_size(fid, &size) != PICOKEYS_OK || size != PQC_PUBLIC_RECORD_SIZE) {
            continue;
        }
        uint8_t *record = malloc(size);
        if (!record) {
            return SW_EXEC_ERROR();
        }
        byte_buffer_t body = BYTE_BUFFER(record, size);
        int r = openpgp_key_container_read_public(fid, &body);
        pqc_public_view_t view;
        if (r == PICOKEYS_OK) {
            r = body.len == size ? pqc_public_record_parse(record, body.len, &view) : PICOKEYS_WRONG_DATA;
        }
        if (r == PICOKEYS_OK) {
            size_t record_size = 0;
            if (!pqc_list_record_size(view.label_len, view.comment_len, &record_size) ||
                !pqc_output_has_room(output_size, record_size, USB_BUFFER_SIZE)) {
                free(record);
                res_APDU_size = 0;
                return SW_EXEC_ERROR();
            }
            uint8_t *out = res_APDU + output_size;
            out[0] = slot;
            out[1] = view.level;
            out[2] = view.classical;
            out[3] = view.flags;
            out[4] = view.label_len;
            memcpy(out + 5, view.label, view.label_len);
            out[5 + view.label_len] = view.comment_len;
            memcpy(out + 6 + view.label_len, view.comment, view.comment_len);
            output_size += record_size;
        }
        free(record);
    }
    res_APDU_size = (uint16_t)output_size;
    return SW_OK();
}

int cmd_pqc_key(void) {
    if (!pqc_slot_in_range(P2(apdu))) {
        return SW_INCORRECT_P1P2();
    }
    switch (P1(apdu)) {
    case 0x01:
        return pqc_generate(P2(apdu), apdu.data, apdu.nc);
    case 0x02:
        return pqc_import(P2(apdu), apdu.data, apdu.nc);
    case 0x03:
        if (apdu.nc != 0) {
            return SW_WRONG_LENGTH();
        }
        return pqc_delete(P2(apdu));
    case 0x04:
        if (apdu.nc != 0) {
            return SW_WRONG_LENGTH();
        }
        return pqc_get_public(P2(apdu));
    default:
        return SW_INCORRECT_P1P2();
    }
}

int cmd_pqc_sign(void) {
    if (P1(apdu) != 0x9e || !pqc_slot_in_range(P2(apdu))) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw1) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (apdu.nc != PQC_DIGEST_SIZE) {
        return SW_WRONG_LENGTH();
    }
    uint16_t fid = (uint16_t)(PQC_FID_FIRST + P2(apdu));
    if (!pqc_slot_present(fid)) {
        return SW_REFERENCE_NOT_FOUND();
    }

    uint8_t *private_record = malloc(PQC_PRIVATE_RECORD_SIZE);
    if (!private_record) {
        return SW_EXEC_ERROR();
    }
    byte_buffer_t secret = BYTE_BUFFER(private_record, PQC_PRIVATE_RECORD_SIZE);
    int rc = openpgp_key_container_read_private(fid, FILE_OBJECT_OPERATION_SIGN, true, &secret);
    pqc_private_view_t private_view;
    if (rc != PICOKEYS_OK || secret.len != PQC_PRIVATE_RECORD_SIZE) {
        rc = PICOKEYS_WRONG_DATA;
    }
    else {
        rc = pqc_private_record_parse(private_record, secret.len, &private_view);
    }
    if (rc != PICOKEYS_OK) {
        mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
        free(private_record);
        return SW_EXEC_ERROR();
    }
    const bool standalone = private_view.mode == PQC_MODE_SSH_ECDSA;
    const pqc_ml_t *ml = standalone ? NULL : pqc_ml_from_level(private_view.level);
    const pqc_classical_t *classical = pqc_classical_from_id(private_view.classical);
    if (!classical || (!standalone && !ml)) {
        mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
        free(private_record);
        return SW_EXEC_ERROR();
    }

    if ((private_view.flags & PQC_FLAG_REQUIRE_BUTTON) && wait_button_pressed_required(true)) {
        mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
        free(private_record);
        return SW_SECURE_MESSAGE_EXEC_ERROR();
    }

    if (standalone) {
        size_t classical_signature_len = 0;
        rc = pqc_classical_sign_digest(classical, private_view.classical_private, private_view.classical_private_len,
                                       apdu.data, apdu.nc, res_APDU, &classical_signature_len);
        mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
        free(private_record);
        if (rc != PICOKEYS_OK || classical_signature_len != classical->signature || inc_sig_count() != PICOKEYS_OK) {
            mbedtls_platform_zeroize(res_APDU, classical->signature);
            return SW_EXEC_ERROR();
        }
        res_APDU_size = (uint16_t)classical_signature_len;
        signal_private_key_use(PQC_UIF_FID);
        return SW_OK();
    }

    uint8_t mprime[PQC_MPRIME_SIZE];
    size_t mprime_len = PQC_PREFIX_SIZE + private_view.label_len + 1u + PQC_DIGEST_SIZE;
    memcpy(mprime, PQC_PREFIX, PQC_PREFIX_SIZE);
    memcpy(mprime + PQC_PREFIX_SIZE, private_view.label, private_view.label_len);
    mprime[PQC_PREFIX_SIZE + private_view.label_len] = 0x00;
    memcpy(mprime + PQC_PREFIX_SIZE + private_view.label_len + 1u, apdu.data, PQC_DIGEST_SIZE);

    uint8_t ml_public[MLDSA_PUBLICKEYBYTES(87)];
    uint8_t *ml_secret = malloc(ml->secret_key);
    size_t ml_signature_len = 0;
    size_t classical_signature_len = 0;
    rc = PICOKEYS_EXEC_ERROR;
    if (ml_secret) {
        rc = ml->keypair(ml_public, ml_secret, private_view.seed);
        if (rc == 0) {
            rc = ml->sign(res_APDU, &ml_signature_len, mprime, mprime_len, private_view.label, private_view.label_len,
                          ml_secret);
        }
        if (rc == 0) {
            rc = pqc_classical_sign(classical, private_view.classical_private, private_view.classical_private_len,
                                    mprime, mprime_len, res_APDU + ml_signature_len, &classical_signature_len);
        }
    }
    if (ml_secret) {
        mbedtls_platform_zeroize(ml_secret, ml->secret_key);
        free(ml_secret);
    }
    mbedtls_platform_zeroize(mprime, sizeof(mprime));
    mbedtls_platform_zeroize(private_record, PQC_PRIVATE_RECORD_SIZE);
    free(private_record);

    if (rc != PICOKEYS_OK || ml_signature_len != ml->signature || classical_signature_len != classical->signature ||
        inc_sig_count() != PICOKEYS_OK) {
        mbedtls_platform_zeroize(res_APDU, ml->signature + classical->signature);
        return SW_EXEC_ERROR();
    }
    res_APDU_size = (uint16_t)(ml_signature_len + classical_signature_len);
    signal_private_key_use(PQC_UIF_FID);
    return SW_OK();
}

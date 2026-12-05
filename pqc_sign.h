/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef OPENPGP_PQC_SIGN_H
#define OPENPGP_PQC_SIGN_H

#include <stdbool.h>
#include <stdint.h>

/* SSH composite key slots. The existing OpenPGP composite EFs 0x101e/0x101f
 * remain reserved for suites 30/31. */
#define PQC_SLOT_COUNT 8u
#define PQC_FID_FIRST 0x1020u
#define PQC_FID_LAST (PQC_FID_FIRST + PQC_SLOT_COUNT - 1u)
#define PQC_UIF_FID 0x00d9u

#define PQC_RECORD_VERSION 1u
#define PQC_MODE_SSH_COMPOSITE 1u
#define PQC_MODE_SSH_ECDSA 2u

/* A standalone classical key has no ML-DSA component. */
#define PQC_LEVEL_STANDALONE 0u
#define PQC_STANDALONE_P521_LABEL "ecdsa-sha2-nistp521"

#define PQC_FLAG_REQUIRE_BUTTON 0x01u

#define PQC_CLASSICAL_ED25519 1u
#define PQC_CLASSICAL_ED448 2u
#define PQC_CLASSICAL_ECDSA_P256 3u
#define PQC_CLASSICAL_ECDSA_P384 4u
#define PQC_CLASSICAL_ECDSA_P521 5u

#define PQC_LABEL_MAX 64u
#define PQC_COMMENT_MAX 128u
#define PQC_MLDSA_SEED_SIZE 32u
#define PQC_CLASSICAL_PRIVATE_MAX 66u
#define PQC_CLASSICAL_PUBLIC_MAX 133u

#define PQC_PRIVATE_RECORD_SIZE 169u
#define PQC_PUBLIC_RECORD_SIZE 2928u

#define PQC_DIGEST_SIZE 64u
#define PQC_MAX_SIGNATURE_SIZE (4627u + 133u)
#define PQC_MAX_PUBLIC_REPLY_SIZE (2u + 2592u + 2u + PQC_CLASSICAL_PUBLIC_MAX)

bool pqc_fid_supported(uint16_t fid);

/* Defined in openpgp.c. Unlike the OpenPGP UIF files, SSH composite keys
 * carry their presence requirement in the key record itself. */
bool wait_button_pressed_required(bool required);

int cmd_pqc_status(void);
int cmd_pqc_list(void);
int cmd_pqc_key(void);
int cmd_pqc_sign(void);

#endif

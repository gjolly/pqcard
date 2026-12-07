/*
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * CBMC proof harness for the APDU length arithmetic in pqc_sign.h.
 *
 * Assumptions (documented, because they are the firmware's contract):
 *   - PQC_SLOT_COUNT is the number of file IDs in the PQCARD range.
 *   - The APDU response buffer capacity is a compile-time constant; the
 *     firmware passes USB_BUFFER_SIZE (5120 bytes) and the harness checks the
 *     arithmetic for an arbitrary capacity.
 *   - Label and comment lengths originate from validated records. The
 *     dedicated helpers still have to reject out-of-range lengths, which is
 *     what the assertions below check.
 *
 * The harness includes the production header directly, so these are the same
 * static inline functions executed by cmd_pqc_key/cmd_pqc_list/cmd_pqc_sign.
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

#include "../../pqc_sign.h"
#include "../../pqc_update.h"

#define HARNESS_MAX_CAPACITY 8192u

void check_slot_bounds(void) {
    uint8_t slot;
    assert(pqc_slot_in_range(slot) == (slot < PQC_SLOT_COUNT));
}

void check_status_response_bounds(void) {
    size_t level_count;
    bool has_security;
    size_t capacity;
    size_t size;

    __CPROVER_assume(capacity <= HARNESS_MAX_CAPACITY);

    bool ok = pqc_status_response_size(level_count, has_security, capacity, &size);
    if (ok) {
        assert(level_count <= 16u);
        assert(size == 5u + level_count + (has_security ? PQC_STATUS_SECURITY_EXT_LEN : 0u));
        assert(size <= capacity);
    }
}

void check_public_response_bounds(void) {
    size_t ml_len;
    size_t classical_len;
    size_t capacity;
    size_t size;

    __CPROVER_assume(capacity <= HARNESS_MAX_CAPACITY);

    bool ok = pqc_public_response_size(ml_len, classical_len, capacity, &size);
    if (ok) {
        assert(ml_len <= PQC_MLDSA_PUBLIC_MAX);
        assert(classical_len <= PQC_CLASSICAL_PUBLIC_MAX);
        assert(size == 4u + ml_len + classical_len);
        assert(size <= capacity);
    }
}

void check_list_record_bounds(void) {
    size_t label_len;
    size_t comment_len;
    size_t size;

    bool ok = pqc_list_record_size(label_len, comment_len, &size);
    if (ok) {
        assert(label_len <= PQC_LABEL_MAX);
        assert(comment_len <= PQC_COMMENT_MAX);
        assert(size == 6u + label_len + comment_len);
        assert(size <= 6u + PQC_LABEL_MAX + PQC_COMMENT_MAX);
    }
}

void check_output_room(void) {
    size_t used;
    size_t record_size;
    size_t capacity;

    __CPROVER_assume(capacity <= HARNESS_MAX_CAPACITY);
    bool ok = pqc_output_has_room(used, record_size, capacity);
    if (ok) {
        assert(record_size <= capacity);
        assert(used + record_size <= capacity);
    }
}

void check_ota_bounds(void) {
    uint32_t image_size;
    uint32_t slot_size;
    if (pqc_ota_image_size_valid(image_size, slot_size)) {
        assert(image_size > 0u);
        assert(image_size <= slot_size);
    }

    uint32_t offset;
    uint32_t bytes_written;
    size_t chunk_len;
    uint32_t expected_size;
    if (pqc_ota_chunk_valid(offset, bytes_written, chunk_len, expected_size)) {
        assert(chunk_len > 0u && chunk_len <= PQC_OTA_MAX_CHUNK);
        assert(offset == bytes_written);
        assert(bytes_written <= expected_size);
        assert(chunk_len <= (size_t)(expected_size - bytes_written));
    }

    uint32_t next_offset = 0u;
    if (pqc_ota_next_offset(bytes_written, chunk_len, expected_size, &next_offset)) {
        assert(next_offset > bytes_written);
        assert(next_offset <= expected_size);
        assert(next_offset - bytes_written == (uint32_t)chunk_len);
    }

    size_t apdu_nc;
    size_t split_len = 0u;
    if (pqc_ota_data_apdu_split(apdu_nc, &split_len)) {
        assert(apdu_nc > PQC_OTA_DATA_HEADER_SIZE);
        assert(split_len > 0u && split_len <= PQC_OTA_MAX_CHUNK);
        assert(PQC_OTA_DATA_HEADER_SIZE + split_len == apdu_nc);
    }
}

void check_reachable_maxima(void) {
    size_t size = 0;

    assert(pqc_status_response_size(3u, true, HARNESS_MAX_CAPACITY, &size));
    assert(size == 8u + PQC_STATUS_SECURITY_EXT_LEN);
    assert(pqc_list_record_size(PQC_LABEL_MAX, PQC_COMMENT_MAX, &size));
    assert(size == 6u + PQC_LABEL_MAX + PQC_COMMENT_MAX);
    assert(pqc_public_response_size(PQC_MLDSA_PUBLIC_MAX, PQC_CLASSICAL_PUBLIC_MAX, HARNESS_MAX_CAPACITY, &size));
    assert(size == PQC_MAX_PUBLIC_REPLY_SIZE);

    uint32_t next = 0u;
    assert(pqc_ota_image_size_valid(0x100000u, 0x100000u));
    assert(pqc_ota_next_offset(0u, PQC_OTA_MAX_CHUNK, 0x100000u, &next));
    assert(next == PQC_OTA_MAX_CHUNK);
    assert(pqc_ota_data_apdu_split(PQC_OTA_DATA_HEADER_SIZE + PQC_OTA_MAX_CHUNK, &size));
    assert(size == PQC_OTA_MAX_CHUNK);
}

int main(void) {
    check_slot_bounds();
    check_status_response_bounds();
    check_public_response_bounds();
    check_list_record_bounds();
    check_output_room();
    check_ota_bounds();
    check_reachable_maxima();
    return 0;
}

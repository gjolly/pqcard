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

#define HARNESS_MAX_CAPACITY 8192u

void check_slot_bounds(void) {
    uint8_t slot;
    assert(pqc_slot_in_range(slot) == (slot < PQC_SLOT_COUNT));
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

void check_reachable_maxima(void) {
    size_t size = 0;

    assert(pqc_list_record_size(PQC_LABEL_MAX, PQC_COMMENT_MAX, &size));
    assert(size == 6u + PQC_LABEL_MAX + PQC_COMMENT_MAX);
    assert(pqc_public_response_size(PQC_MLDSA_PUBLIC_MAX, PQC_CLASSICAL_PUBLIC_MAX, HARNESS_MAX_CAPACITY, &size));
    assert(size == PQC_MAX_PUBLIC_REPLY_SIZE);
}

int main(void) {
    check_slot_bounds();
    check_public_response_bounds();
    check_list_record_bounds();
    check_output_room();
    check_reachable_maxima();
    return 0;
}

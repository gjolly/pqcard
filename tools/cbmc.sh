#!/usr/bin/env bash
# Run the CBMC property proof and a separate reachability (coverage) pass.
# CBMC does not allow --cover together with --unwinding-assertions, so the two
# concerns are deliberately separate invocations.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

harness=firmware/cbmc/pqc_bounds_harness.c
common=(
    --unwind 8
    --bounds-check
    --pointer-check
    --signed-overflow-check
    --unsigned-overflow-check
    --conversion-check
)

echo "==> CBMC: property checks"
property=$(cbmc "${common[@]}" --unwinding-assertions "$harness")
printf '%s\n' "$property"
if ! grep -q 'VERIFICATION SUCCESSFUL' <<<"$property"; then
    echo "CBMC property verification did not succeed" >&2
    exit 1
fi

echo "==> CBMC: reachability coverage"
coverage=$(cbmc "${common[@]}" --cover location "$harness")
printf '%s\n' "$coverage"

# The production helpers must each have at least one covered location. This is
# stronger than only checking the harness's own main().
for function in pqc_slot_in_range pqc_status_response_size \
                pqc_public_response_size \
                pqc_list_record_size pqc_output_has_room \
                pqc_ota_image_size_valid pqc_ota_chunk_valid \
                pqc_ota_next_offset pqc_ota_data_apdu_split; do
    if ! grep -q "${function}.coverage.*SATISFIED" <<<"$coverage"; then
        echo "CBMC did not reach production helper ${function}" >&2
        exit 1
    fi
done

if grep -q 'coverage.*FAILED' <<<"$coverage"; then
    echo "note: some harness blocks are unreachable (reported above); all production helpers were reached" >&2
fi

echo "CBMC passed"

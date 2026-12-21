#!/usr/bin/bash
# Pure policy tests; no service changes and no systemctl invocation.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
. scripts/modules/firewall.sh
count=0
expect() {
    local want=$1 got=0 output
    shift
    output=$(firewall_assess "$@" 2>&1) || got=$?
    [[ $got == "$want" ]] || { printf 'FAIL: %s (expected %s, got %s): %s\n' "$*" "$want" "$got" "$output"; exit 1; }
    printf 'PASS: %s -> %s\n' "$*" "$got"
    ((count+=1))
}
expect 0 check active enabled
expect 0 plan active enabled
expect 2 check active disabled
expect 0 plan active disabled
expect 2 check active enabled-runtime
expect 0 plan active enabled-runtime
expect 1 check active masked
expect 1 plan active static
expect 1 plan inactive enabled
expect 1 check active ''
expect 1 apply active enabled
printf '%s firewall policy tests passed.\n' "$count"

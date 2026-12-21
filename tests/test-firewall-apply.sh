#!/usr/bin/bash
# Synthetic service state and privilege boundary tests. Never calls real sudo/systemctl.
set -euo pipefail
[[ $EUID -ne 0 ]] || { echo 'Run tests as a normal user.' >&2; exit 1; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
. scripts/modules/firewall.sh
count=0
firewall_active_state() { [[ $mock_active != query-error ]] || return 1; printf '%s\n' "$mock_active"; }
firewall_enabled_state() { [[ $mock_enabled != query-error ]] || return 1; printf '%s\n' "$mock_enabled"; }
firewall_enable_persistent() {
    ((calls+=1))
    case $action in
        success) mock_enabled=enabled;;
        failure) return 1;;
        unchanged) :;;
        inactive) mock_enabled=enabled; mock_active=inactive;;
        query-error) mock_enabled=query-error;;
        *) return 1;;
    esac
}
expect() {
    local want=$1 want_calls=$2 mode=$3
    mock_active=$4 mock_enabled=$5 action=$6 calls=0
    local got=0
    firewall_run "$mode" || got=$?
    [[ $got == "$want" && $calls == "$want_calls" ]] || {
        printf 'FAIL: %s (%s, %s), expected rc=%s calls=%s, got rc=%s calls=%s\n' "$mode" "$4" "$5" "$want" "$want_calls" "$got" "$calls" >&2
        exit 1
    }
    ((count+=1))
}
expect 0 0 apply active enabled failure
expect 0 1 apply active disabled success
# Verify immediate reapplication is a no-op after successful enablement.
expect 0 0 apply active "$mock_enabled" failure
expect 0 1 apply active enabled-runtime success
expect 1 0 apply inactive disabled success
expect 1 0 apply active masked success
expect 1 0 apply active static success
expect 1 0 apply active '' success
expect 1 0 apply query-error disabled success
expect 1 0 apply active query-error success
expect 1 1 apply active disabled failure
expect 1 1 apply active disabled unchanged
expect 1 1 apply active disabled inactive
expect 1 1 apply active disabled query-error
expect 2 0 check active disabled success
expect 0 0 plan active disabled success
expect 1 0 unknown active disabled success
printf '%s firewall apply tests passed (mocked operations).\n' "$count"

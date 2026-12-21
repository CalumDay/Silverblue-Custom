#!/usr/bin/bash
# Read-only firewall policy module. Sourced by the explicit runner.
firewall_assess() {
    local mode=$1 active=$2 enabled=$3
    [[ $mode == check || $mode == plan ]] || return 1
    [[ $active == active ]] || { printf 'FAIL: Firewall is not active.\n' >&2; return 1; }
    case $enabled in
        enabled)
            printf 'PASS: firewalld is active and persistently enabled.\n';;
        disabled|enabled-runtime)
            if [[ $mode == plan ]]; then
                printf 'PLAN: Enable firewalld persistently at boot (currently %s).\n' "$enabled"
            else
                printf 'DRIFT: firewalld is not persistently enabled (%s).\n' "$enabled" >&2
                return 2
            fi;;
        *) printf 'FAIL: Unexpected firewalld unit-file state; investigate manually.\n' >&2; return 1;;
    esac
}
firewall_run() {
    local mode=$1 active enabled
    active=$(systemctl show --property=ActiveState --value firewalld.service) || return 1
    enabled=$(systemctl show --property=UnitFileState --value firewalld.service) || return 1
    firewall_assess "$mode" "$active" "$enabled"
}

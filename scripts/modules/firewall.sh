#!/usr/bin/bash
# Firewall enablement policy. The runner and all release code remain unprivileged.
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
firewall_active_state() {
    /usr/bin/systemctl --system show --property=ActiveState --value firewalld.service
}
firewall_enabled_state() {
    /usr/bin/systemctl --system show --property=UnitFileState --value firewalld.service
}
firewall_enable_persistent() (
    # Never elevate a downloaded script, interpreter or arbitrary arguments.
    # Ignore cached sudo authentication for this invocation; retain normal sudo policy.
    cd / || return 1
    /usr/bin/sudo -k -- /usr/bin/systemctl --system enable firewalld.service
)
firewall_run() {
    local mode=$1 active enabled
    [[ $mode == check || $mode == plan || $mode == apply ]] || return 1
    active=$(firewall_active_state) || { printf 'FAIL: Cannot query firewall activity.\n' >&2; return 1; }
    enabled=$(firewall_enabled_state) || { printf 'FAIL: Cannot query firewall enablement.\n' >&2; return 1; }
    if [[ $mode != apply ]]; then
        firewall_assess "$mode" "$active" "$enabled"
        return $?
    fi
    [[ $EUID -ne 0 ]] || { printf 'FAIL: Run apply as your normal user.\n' >&2; return 1; }
    [[ $active == active ]] || { printf 'FAIL: Firewall is not active; refusing apply.\n' >&2; return 1; }
    case $enabled in
        enabled)
            printf 'PASS: firewalld is already active and persistently enabled; no sudo or change needed.\n'
            return 0;;
        disabled|enabled-runtime)
            printf 'APPLY: Enable firewalld persistently at boot (currently %s).\n' "$enabled"
            printf 'Privileged command: /usr/bin/sudo -k -- /usr/bin/systemctl --system enable firewalld.service\n'
            firewall_enable_persistent || { printf 'FAIL: Firewall enablement command failed; inspect current state.\n' >&2; return 1; };;
        *) printf 'FAIL: Unexpected firewalld unit-file state; refusing apply.\n' >&2; return 1;;
    esac
    active=$(firewall_active_state) || { printf 'FAIL: Cannot verify firewall activity after apply.\n' >&2; return 1; }
    enabled=$(firewall_enabled_state) || { printf 'FAIL: Cannot verify firewall enablement after apply.\n' >&2; return 1; }
    firewall_assess check "$active" "$enabled" || { printf 'FAIL: Firewall policy not satisfied after apply.\n' >&2; return 1; }
}

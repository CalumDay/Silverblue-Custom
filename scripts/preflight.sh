#!/usr/bin/bash
# Silverblue-Custom: read-only baseline check for Fedora Silverblue 45.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ $# -eq 0 ]] || fail 'This version takes no arguments.'
[[ -r /etc/os-release ]] || fail 'Cannot read OS identification.'
# This file is supplied by the installed OS, not the configuration repository.
# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == fedora && ${VARIANT_ID:-} == silverblue && ${VERSION_ID:-} == 45 ]] \
    || fail 'Expected Fedora Silverblue 45; no changes made.'
[[ $(uname -m) == x86_64 ]] || fail 'Expected x86_64 architecture.'
[[ -e /run/ostree-booted ]] || fail 'Not booted into an OSTree deployment.'
pass 'Fedora Silverblue 45, x86_64, OSTree boot'

for tool in rpm-ostree findmnt lsblk mokutil getenforce systemctl grep; do
    command -v "$tool" >/dev/null 2>&1 || fail "Required command unavailable: $tool"
done

check_encrypted_mount() {
    local target=$1 source chain
    source=$(findmnt --noheadings --nofsroot --output SOURCE --target "$target") \
        || fail "Cannot identify filesystem for $target."
    [[ -b $source ]] || fail "Cannot identify a block device for $target."
    chain=$(lsblk --inverse --noheadings --raw --output TYPE,FSTYPE -- "$source") \
        || fail "Cannot inspect block-device ancestry for $target."
    # Require both an active crypt mapping and a LUKS ancestor on the stock layout.
    grep -Eq '^crypt( |$)' <<< "$chain" \
        || fail "No active crypt mapping found for $target."
    grep -Eq '^[^ ]+ +crypto_LUKS$' <<< "$chain" \
        || fail "No LUKS ancestor found for $target."
    pass "LUKS-backed storage for $target"
}

check_encrypted_mount /sysroot
check_encrypted_mount /var/home

secure_boot=$(mokutil --sb-state) || fail 'Unable to query Secure Boot.'
grep -Fxq 'SecureBoot enabled' <<< "$secure_boot" \
    || fail 'Secure Boot not reported enabled.'
pass 'Secure Boot enabled'

selinux=$(getenforce) || fail 'Unable to query SELinux.'
[[ $selinux == Enforcing ]] || fail 'SELinux not enforcing.'
pass 'SELinux enforcing'

systemctl is-active --quiet firewalld || fail 'firewalld is not active.'
pass 'firewalld active'

printf '\n=== Deployment status: manual origin/signature review required ===\n'
rpm-ostree status || fail 'Unable to query OSTree deployment status.'
printf '\nPASS: Automated baseline checks completed.\n'
printf 'Review the booted deployment origin and Fedora GPG signature separately.\n'

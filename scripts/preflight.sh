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

for tool in rpm-ostree findmnt lsblk mokutil getenforce systemctl grep python3; do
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

# rpm-ostree supplies verification results for the Fedora base commit.
# Use structured JSON and select the booted deployment, never a pending update.
# OSTree signature tuple fields: valid, signature expired, key expired,
# key revoked, key missing, signing fingerprint; see upstream API docs.
# https://ostreedev.github.io/ostree/reference/ostree-GPG-signature-verification-results.html
# Fedora 45 key: https://fedoraproject.org/security/
rpm-ostree status --json | python3 -I -c '
import json
import re
import sys

EXPECTED_ORIGIN = "fedora:fedora/45/x86_64/silverblue"
EXPECTED_KEY = "4F50A6114CD5C6976A7F1179655A4B02F577861E"


def fail(message):
    print("FAIL: " + message, file=sys.stderr)
    sys.exit(1)


try:
    status = json.load(sys.stdin)
    deployments = status["deployments"]
    if not isinstance(deployments, list) or not all(
        isinstance(d, dict) for d in deployments
    ):
        fail("Unexpected deployment data format.")
    booted = [d for d in deployments if d.get("booted") is True]
    if len(booted) != 1:
        fail("Expected exactly one booted deployment.")
    d = booted[0]
    if d.get("origin") != EXPECTED_ORIGIN:
        fail("Unexpected booted deployment origin.")
    if d.get("unlocked") != "none":
        fail("Booted deployment is unlocked or its state is unknown.")
    if d.get("gpg-enabled") is not True:
        fail("GPG verification is not reported enabled.")
    checksum = d.get("checksum")
    if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
        fail("Invalid booted deployment checksum.")
    # Initially require stock Fedora. Layered deployments have a separate
    # base checksum; later revisions must explicitly validate allowed layers.
    if d.get("base-checksum", checksum) != checksum or d.get("layered-commit-meta"):
        fail("Layered or locally modified deployment is not supported yet.")
    signatures = d.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        fail("No deployment signature results available.")
    if not any(
        isinstance(sig, list)
        and len(sig) >= 6
        and sig[0] is True
        and all(flag is False for flag in sig[1:5])
        and sig[5] == EXPECTED_KEY
        for sig in signatures
    ):
        fail("No valid signature from the pinned Fedora 45 signing key.")
except (ValueError, KeyError, TypeError, AttributeError):
    fail("Unable to parse deployment verification results.")

print("PASS: Official Fedora Silverblue 45 deployment origin")
print("PASS: Stock, locked OSTree deployment")
print("PASS: Valid Fedora 45 deployment signature reported by rpm-ostree")
' || fail 'Deployment verification failed.'

printf '\nRESULT: All implemented security preflight checks passed.\n'

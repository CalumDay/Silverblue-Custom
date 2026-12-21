#!/usr/bin/bash
# Silverblue-Custom: independently trusted, unprivileged testing bootstrap.
# Do not execute a copy fetched from the repository before authenticating it.
# Usage: bash bootstrap.sh RELEASE_TAG EXPECTED_TAG_OBJECT_ID [check|plan|apply|discover|storage-enrol|storage-plan MANIFEST]
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin
umask 077

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ $EUID -ne 0 ]] || fail 'Run as your normal user, not root.'
[[ $# -eq 2 || $# -eq 3 || $# -eq 4 ]] || fail 'Usage: bash bootstrap.sh RELEASE_TAG EXPECTED_TAG_OBJECT_ID [check|plan|apply|discover|storage-enrol|storage-plan MANIFEST]'
release=$1
expected=$2
mode=${3-preflight}
if [[ $# -eq 4 ]]; then
    [[ $mode == storage-plan && -n $4 ]] || fail 'Expected storage-plan and a private manifest path.'
    manifest=$4
elif [[ $# -eq 3 ]]; then
    [[ $mode == check || $mode == plan || $mode == apply || $mode == discover || $mode == storage-enrol ]] || fail 'Unsupported provisioning mode.'
fi
[[ $release =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-alpha\.[0-9]+)?$ ]] \
    || fail 'Unsupported release tag format.'
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail 'Expected a full SHA-256 tag object ID.'
[[ -n ${HOME:-} ]] || fail 'HOME is unset.'
trust="$HOME/.config/silverblue-custom/allowed_signers"
[[ -f $trust && ! -L $trust && -r $trust && -s $trust ]] \
    || fail 'Independent allowed-signers file missing or invalid.'
for tool in git env mktemp mkdir cp rm grep; do
    command -v "$tool" >/dev/null 2>&1 || fail "Required command unavailable: $tool"
done

url='https://github.com/CalumDay/Silverblue-Custom.git'
ref="refs/tags/$release"
workdir=$(mktemp -d /tmp/silverblue-custom.XXXXXXXX) || fail 'Cannot create temporary directory.'
trap 'rm -rf -- "$workdir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
repo="$workdir/repo"
mkdir -- "$repo" "$workdir/git-home"
cp -- "$trust" "$workdir/allowed_signers"

# Isolate Git from ambient configuration, credentials, hooks and overrides.
# Only HTTPS to the fixed public repository is permitted; no redirects.
git_safe() {
    env -i PATH="$PATH" LC_ALL=C HOME="$workdir/git-home" \
        GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GIT_TERMINAL_PROMPT=0 \
        git -C "$repo" \
        -c core.hooksPath=/dev/null \
        -c protocol.allow=never -c protocol.https.allow=always \
        -c http.sslVerify=true -c http.followRedirects=false \
        -c fetch.fsckObjects=true \
        -c gpg.format=ssh \
        -c gpg.ssh.allowedSignersFile="$workdir/allowed_signers" \
        -c gpg.minTrustLevel=fully "$@"
}

printf 'Fetching approved release: %s\n' "$release"
git_safe init --quiet --object-format=sha256 --template= \
    || fail 'Cannot initialise SHA-256 repository.'
git_safe fetch --no-tags --no-recurse-submodules "$url" "$ref:$ref" \
    || fail 'Cannot fetch the requested release.'
[[ $(git_safe rev-parse --show-object-format) == sha256 ]] \
    || fail 'Unexpected Git object format.'
actual=$(git_safe rev-parse --verify "$ref") || fail 'Release tag not found.'
[[ $actual == "$expected" ]] || fail 'Release tag object ID does not match trusted value.'
pass 'Exact approved SHA-256 tag object ID'
[[ $(git_safe cat-file -t "$actual") == tag ]] || fail 'Expected an annotated tag.'
# Require an SSH signature marker, then actually verify the cryptographic signature.
git_safe cat-file tag "$actual" | grep -Fx -- '-----BEGIN SSH SIGNATURE-----' >/dev/null \
    || fail 'Expected an SSH-signed release tag.'
git_safe verify-tag "$actual" || fail 'Release signature is invalid or untrusted.'
pass 'Release signature verified against independent trust file'
commit=$(git_safe rev-parse --verify "$actual^{commit}") \
    || fail 'Release does not resolve to a commit.'
# Extract only explicitly allowed, authenticated executable regular blobs.
# No checkout, hooks, filters or submodules.
extract_script() {
    local path=$1 entry oid
    entry=$(git_safe ls-tree "$commit" -- "$path") || fail "Cannot inspect $path."
    [[ $entry =~ ^100755\ blob\ ([0-9a-f]{64})$'\t'(.+)$ ]] || fail "Expected executable regular file: $path."
    oid=${BASH_REMATCH[1]}
    [[ ${BASH_REMATCH[2]} == "$path" ]] || fail "Unexpected tree path: $path."
    git_safe cat-file blob "$oid" > "$workdir/$path" || fail "Cannot extract $path."
    if [[ $path == *.sh ]]; then
        /usr/bin/bash -n "$workdir/$path" || fail "Syntax validation failed: $path."
    fi
}
mkdir -- "$workdir/scripts" "$workdir/scripts/modules"
extract_script scripts/preflight.sh
if [[ $mode == preflight ]]; then
    printf '\nRunning verified read-only preflight (no sudo).\n'
    env -i PATH="$PATH" LC_ALL=C HOME="$HOME" /usr/bin/bash --noprofile --norc \
        "$workdir/scripts/preflight.sh" || fail 'Preflight failed; no provisioning performed.'
    printf '\nRESULT: Approved release verified and preflight passed.\n'
elif [[ $mode == discover || $mode == storage-plan || $mode == storage-enrol ]]; then
    extract_script scripts/modules/storage-discovery.py
    printf '\nRunning verified security preflight before storage discovery.\n'
    env -i PATH="$PATH" LC_ALL=C HOME="$HOME" /usr/bin/bash --noprofile --norc \
        "$workdir/scripts/preflight.sh" || fail 'Preflight failed; discovery not performed.'
    if [[ $mode == storage-enrol ]]; then
        extract_script scripts/modules/storage-enrol.py
        lib=/var/lib/silverblue-custom/libexec
        # Only execute separately installed root-owned helpers matching this signed release.
        for path in /var /var/lib /var/lib/silverblue-custom "$lib"; do
            [[ -d $path && ! -L $path ]] || fail 'Root-owned helper directory missing or unsafe.'
            [[ $(/usr/bin/stat -c '%u' -- "$path") == 0 ]] || fail 'Unsafe helper directory owner.'
            perm=$(/usr/bin/stat -c '%a' -- "$path")
            [[ $perm =~ ^[0-7]{3,4}$ ]] && (( (8#$perm & 022) == 0 )) || fail 'Writable helper directory.'
        done
        for helper in storage-enrol.py storage-discovery.py; do
            [[ -f $lib/$helper && ! -L $lib/$helper ]] || fail 'Installed helper missing or unsafe.'
            [[ $(/usr/bin/stat -c '%u:%a:%h' -- "$lib/$helper") == 0:755:1 ]] || fail 'Unsafe installed helper owner or mode.'
            /usr/bin/cmp -s -- "$lib/$helper" "$workdir/scripts/modules/$helper" || fail 'Installed helper differs from approved release.'
        done
        [[ -t 0 && -t 1 ]] || fail 'Use a local interactive terminal.'
        printf '\nApproved root-owned helper matches release. Administrator authentication required.\n'
        /usr/bin/sudo -k -- /usr/bin/python3 -I -B "$lib/storage-enrol.py" || fail 'Enrolment did not complete; inspect output and retain any pending files.'
    elif [[ $mode == storage-plan ]]; then
        extract_script scripts/modules/storage-plan.py
        env -i PATH="$PATH" LC_ALL=C HOME="$HOME" /usr/bin/python3 -I -B \
            "$workdir/scripts/modules/storage-plan.py" "$manifest" || fail 'Storage plan did not complete; no storage changes performed.'
    else
        env -i PATH="$PATH" LC_ALL=C HOME="$HOME" /usr/bin/python3 -I -B \
            "$workdir/scripts/modules/storage-discovery.py" || fail 'Storage discovery failed.'
    fi
else
    extract_script scripts/provision.sh
    extract_script scripts/modules/firewall.sh
    printf '\nRunning verified provisioning %s.\n' "$mode"
    env -i PATH="$PATH" LC_ALL=C HOME="$HOME" /usr/bin/bash --noprofile --norc \
        "$workdir/scripts/provision.sh" "$mode" || fail 'Provisioning did not complete; inspect output before retrying.'
    if [[ $mode == apply ]]; then
        printf '\nRESULT: Approved release verified; apply completed.\n'
    else
        printf '\nRESULT: Approved release verified; %s completed without changes.\n' "$mode"
    fi
fi

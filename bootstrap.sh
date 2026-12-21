#!/usr/bin/bash
# Silverblue-Custom: independently trusted, unprivileged testing bootstrap.
# Do not execute a copy fetched from the repository before authenticating it.
# Usage: bash bootstrap.sh RELEASE_TAG EXPECTED_TAG_OBJECT_ID
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin
umask 077

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ $EUID -ne 0 ]] || fail 'Run as your normal user, not root.'
[[ $# -eq 2 ]] || fail 'Usage: bash bootstrap.sh RELEASE_TAG EXPECTED_TAG_OBJECT_ID'
release=$1
expected=$2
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
entry=$(git_safe ls-tree "$commit" -- scripts/preflight.sh) \
    || fail 'Cannot inspect preflight script.'
[[ $entry =~ ^100755\ blob\ [0-9a-f]{64}$'\t'scripts/preflight\.sh$ ]] \
    || fail 'Expected an executable regular preflight script in the release.'
# Extract only the authenticated blob; no checkout, hooks, filters or submodules.
git_safe cat-file blob "$commit:scripts/preflight.sh" > "$workdir/preflight.sh" \
    || fail 'Cannot extract verified preflight script.'
/usr/bin/bash -n "$workdir/preflight.sh" || fail 'Preflight syntax validation failed.'
printf '\nRunning verified read-only preflight (no sudo).\n'
env -i PATH="$PATH" LC_ALL=C HOME="$HOME" /usr/bin/bash --noprofile --norc \
    "$workdir/preflight.sh" || fail 'Preflight failed; no provisioning performed.'
printf '\nRESULT: Approved release verified and preflight passed.\n'

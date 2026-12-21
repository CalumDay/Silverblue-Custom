#!/usr/bin/bash
# Unprivileged provisioning entry point. Execute only from a verified release.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin
umask 077
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
[[ $EUID -ne 0 ]] || fail 'Run as your normal user, not root.'
[[ $# -eq 1 ]] || fail 'Usage: provision.sh check|plan|apply'
mode=$1
[[ $mode == check || $mode == plan || $mode == apply ]] || fail 'Unsupported provisioning mode.'
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || fail 'Cannot locate scripts.'
# Fixed module list; no discovery or user-supplied module paths.
for file in "$script_dir/preflight.sh" "$script_dir/modules/firewall.sh"; do
    [[ -f $file && ! -L $file && -r $file ]] || fail 'Required release file missing or invalid.'
done
/usr/bin/bash --noprofile --norc "$script_dir/preflight.sh" || fail 'Security preflight failed; no modules executed.'
printf '\n=== Provisioning mode: %s ===\n' "$mode"
# shellcheck source=scripts/modules/firewall.sh
. "$script_dir/modules/firewall.sh"
if firewall_run "$mode"; then
    if [[ $mode == check ]]; then
        printf 'RESULT: All implemented configuration checks passed.\n'
    elif [[ $mode == apply ]]; then
        printf 'RESULT: Apply completed; firewall policy verified.\n'
    else
        printf 'RESULT: Plan completed; no changes applied. Review any PLAN lines above.\n'
    fi
else
    rc=$?
    if [[ $mode == apply ]]; then
        printf 'RESULT: Apply failed; state may have changed. Inspect and rerun check.\n' >&2
    else
        printf 'RESULT: Configuration check or plan failed; no changes applied.\n' >&2
    fi
    exit "$rc"
fi

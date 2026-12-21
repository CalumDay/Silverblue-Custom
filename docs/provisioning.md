# Provisioning: early testing

The independently trusted bootstrap takes an approved release tag and exact SHA-256 tag object ID. Without a mode, it executes only preflight (backwards compatible). With `check`, `plan` or `apply`, it verifies the release before extracting the fixed executable preflight, runner and firewall module paths. No automatic module discovery.

- `check`: preflight, then check persistent firewall enablement. Known drift fails with code 2 in the module; the bootstrap reports failure.
- `plan`: preflight, then describe known drift without changes. Plan success is not proof of compliance.
- `apply`: explicit opt-in. Preflight first. If the firewall is active and already persistently enabled, return success without sudo. For an active but disabled/runtime-only unit, invoke exactly `/usr/bin/sudo -k -- /usr/bin/systemctl --system enable firewalld.service` and recheck activity and persistent enablement. Reject inactive, masked and unknown states; no automatic unmasking or service start/stop. No disk, package, secret or firewall rule changes.

## Privilege boundary (alpha.4)

All fetched scripts run as the normal user. The only elevated operation is the fixed installed systemctl binary with fixed arguments, using existing sudo policy (normally prompts for authentication with `-k`). No fetched file or shell runs as root; no sudoers or polkit rules are installed. This is a narrowly scoped operational boundary, not confinement of a compromised administrator session. The initial bootstrap, independently supplied tag ID and trust file must be trusted; user-level processes can modify user-owned files. Do not run the bootstrap with sudo. A stronger root-owned trust/dispatch boundary must be designed before arbitrary file deployment, secret handling or broader privileged operations. A failed apply may have changed state; inspect and retry after checking.

Run `bash tests/test-firewall.sh` and `bash tests/test-firewall-apply.sh` as a normal user for synthetic tests. Neither invokes actual sudo/systemctl. Real service and signed-release acceptance tests must be performed on the test machine. Do not intentionally stop the firewall. A controlled enablement-drift test on a disposable test installation can temporarily disable startup without stopping the active service; never reboot during this test, and restore persistent enablement manually if provisioning fails.

Keep actual machine configuration and secrets outside this public repository. Bitwarden is not required for development tests; use independent USB trust transfer. The initial bootstrap itself must be independently authenticated before running.

# Provisioning: early testing

The independently trusted bootstrap accepts an approved release tag and exact SHA-256 tag object ID. With no mode argument it runs only preflight (backwards compatible). With `check` or `plan` it fetches the same signed release and extracts only the fixed preflight, runner and firewall module paths. No arbitrary module discovery or system modification is supported.

- `check`: run preflight, then assess the persistent firewall enablement policy. Drift fails the check.
- `plan`: run preflight, then report known drift without applying changes. Plan success is not proof of compliance.
- `apply`: deliberately unsupported. A separate root-owned trust boundary is required before privileged changes.

The first policy is that firewalld must be active and persistently enabled. If the existing security preflight fails, the runner stops before planning. Unrecognised service states require manual investigation. No changes to services, disks, application packages or secrets occur in this release.

Run `bash tests/test-firewall.sh` for pure policy tests; no actual service operations are performed. The initial bootstrap itself must be independently authenticated before running; signed release verification cannot authenticate an already-running untrusted bootstrap. Keep actual machine configuration and secrets outside this public repository.

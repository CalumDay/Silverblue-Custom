# Storage discovery (alpha.5)

Run an independently trusted bootstrap as a normal user, with an independently approved tag object ID:

```bash
bash bootstrap.sh v0.1.0-alpha.5 APPROVED_TAG_OBJECT_ID discover
```

The bootstrap verifies the exact SHA-256 tag and trusted SSH signature, extracts the fixed discovery script, runs existing preflight, then invokes Python in isolated mode. No sudo, unlock, key enrolment, mounting or storage configuration changes occur. The existing check, plan and apply modes are unchanged.

The inventory uses lsblk JSON with explicit fields and findmnt for system mount sources. Device paths and major:minor values are observations, not persistent identity. LUKS UUIDs identify visible candidates; duplicate UUIDs, missing UUIDs, observed system ancestry and complex mappings are flagged. All volumes have `authorised: false`. `no-visible-mapping` does not prove a device is locked; a locked volume's inner filesystem cannot be identified. An existing visible crypt mapping may expose its inner filesystem UUID/type and mountpoints. System backing detection is observational, not sufficient for authorising any write; complete multi-device Btrfs topology, detached headers, and missing udev metadata are not guaranteed to be covered. Unknown volumes remain untouched. Inventory output contains private identifiers and must not be committed or published. Failure to correlate system sources aborts discovery. A successful scan is not proof that all attached drives were identified.

Run synthetic tests with `python3 -B tests/test-storage-discovery.py`. No real device changes occur in these tests. Actual Fedora metadata and cryptographic bootstrap integration require target acceptance testing. Future steps: explicit private volume registry, disposable-volume enrolment, key protection, host-stage crypttab/fstab and recovery. No new storage privileges are added here.

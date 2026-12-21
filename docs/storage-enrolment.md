# Physical storage enrolment (alpha.7 candidate)

Scope: Fedora Silverblue 45 on the tested single-device LUKS/Btrfs system layout;
independent physical disk or direct disk partition containing ordinary LUKS2 and
ext4 or single-device Btrfs. No formatting, keyslot removal, partitioning,
filesystem mounting, fstab/crypttab changes, initramfs changes or boot testing.
LUKS1, LUKS tokens, complex topologies and Btrfs multi-device volumes are refused.
Btrfs enrolment currently allows only explicit top-level (ID 5) selection; other
subvolumes need a later read-only selector. An existing mapping is inspected and
left open; a locked volume is briefly opened read-only and closed, not mounted.

## Trust boundary

The root helper is a new, explicitly reviewed privilege boundary. The normal-user
bootstrap must itself be independently trusted. After signing and verifying the
release, export `scripts/modules/storage-enrol.py` and the unchanged
`scripts/modules/storage-discovery.py` on the trusted development machine. Transfer
via the trusted test USB path, verify both SHA-256 checksums independently and
review the source before installation. Install both as root-owned 0755 regular
files in `/var/lib/silverblue-custom/libexec/` (root-owned directory 0755; all
ancestors root-owned and not group/world writable; no symlinks). For the initial
installation only, after checking the directory is absent and `/var/lib` is the
expected encrypted system storage, from the reviewed transfer directory:

```sh
sudo /usr/bin/install -d -o root -g root -m 0755 /var/lib/silverblue-custom/libexec
sudo /usr/bin/install -o root -g root -m 0755 storage-enrol.py storage-discovery.py /var/lib/silverblue-custom/libexec/
```

Do not use these commands to overwrite an unexpected existing directory/helper.
Do not add sudoers rules. The bootstrap compares both installed files byte for byte
with authenticated regular executable blobs from the exact approved tag after
preflight, validates ownership and mode and invokes installed Python in isolated
mode via existing sudo. It never copies downloaded code into the privileged
location automatically. The helper imports only the installed root-owned discovery
module. This assumes a trusted local administrator session and root-owned system;
not protection against an already compromised administrator or root. Do not use
remote/noninteractive terminals, sudo policies recording input, or terminal
recording during enrolment. The recovery passphrase is entered without echo and
passed through a subprocess stdin pipe (not argv, environment or files); Python
cannot guarantee memory erasure. Core dumps are disabled. No production keys or
Bitwarden on the test laptop.

## Use after signed release and installation

```sh
bash bootstrap-alpha7.sh v0.1.0-alpha.7 "$tag_id" storage-enrol
```

Use the independently obtained exact tag object ID. Select only the known disposable
secondary drive by menu number. No UUID or device path input. Confirm the displayed
size, device and LUKS UUID visually. Enter the existing recovery passphrase locally;
choose a unique logical role and required/optional status; type ENROL after the
final summary if correct. Do not disconnect, move, hotplug or change disks or
keyslots during enrolment. The helper re-resolves and probes the device and slots
before writes, but cannot exclude every concurrent/hotplug race. Unknown volumes
are never automatically enrolled. Cancel or stop on ambiguity. No valuable disk
should be selected until further physical testing, verified independent data and
header backups, and recovery testing are complete.

## Local state and repeat execution

Root-only `/var/lib/silverblue-custom/storage/<LUKS UUID>/` (0700) contains:

- `pending.json`: write intent, original occupied slots and selected new slot;
- `unlock.key`: independent random 64-byte keyfile, 0600;
- `header-before.img`: pre-enrolment header backup, 0600, synced before mutation;
- `manifest.json`: schema 2 portable identity/role manifest, 0600;
- `complete.json`: verified volume and keyslot record, written last, 0600.

The journal remains even after success; `complete.json` is the completion marker.
The helper checks that the key storage is on the same encrypted system block device,
checks system Btrfs is single-device and system backing is detected, excludes all
flagged candidates, rejects unsupported LUKS metadata, checks the old passphrase,
probes the inner identity, then generates a key and backs up the header before
adding exactly one new slot. It verifies old credential, explicit new slot and
filesystem identity afterward. When a mapping already exists, the new credential
is tested using cryptsetup test-passphrase; actual key-only reopen is deferred to
boot testing. Repeat selects the same UUID and verifies the stored key and filesystem
without a new slot, key or passphrase prompt (sudo authentication still applies).

An interrupted/failed operation retains the pending record, backup and key and
blocks further enrolment until reviewed. Do not delete files, remove slots, restore
headers or force-close mappings automatically. Header backups are sensitive and
can retain older credentials; this local backup is not independent disaster
recovery, nor has restoration been tested. No production recovery claim.

## Manifest compatibility

Schema 1 remains unchanged and means Btrfs. Schema 2 adds `filesystem_type` of
`ext4` or `btrfs`; `subvolume_id` is null for ext4 and an explicit ID for Btrfs.
The existing unprivileged planner still accepts only a private user-owned input
file; the generated root-owned manifest is for later trusted provisioning, not
readable by the unprivileged planner. It contains no passphrases or keys. Do not
publish personal manifests or UUIDs. Export/restore and multi-volume aggregation
are future work. The planner continues to deny write authorisation.

## Validation

Run `python3 -B tests/test-storage-enrol.py` as a normal user along with the existing
79 tests. The new tests mock all storage commands. They do not constitute actual
cryptsetup, sudo, device, signature, filesystem, boot, or recovery validation.
Test physical enrolment and repeat on the Dell before production use. Test Btrfs
separately before migration to Forge. Boot integration is the next milestone.

References: https://man.archlinux.org/man/core/cryptsetup/cryptsetup-luksAddKey.8.en ;
https://www.man7.org/linux/man-pages/man8/cryptsetup-luksheaderbackup.8.html ;
https://btrfs.readthedocs.io/en/stable/btrfs-inspect-internal.html .

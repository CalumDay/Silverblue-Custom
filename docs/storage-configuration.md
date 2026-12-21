# Portable storage configuration (alpha.6)

This is an incremental change to alpha.5. Keep the existing discovery module, preflight, provisioning runner, and firewall tests. Run as an ordinary user using an independently trusted bootstrap and approved signed tag ID:

```bash
bash bootstrap.sh v0.1.0-alpha.6 APPROVED_TAG_OBJECT_ID storage-plan "$HOME/.config/silverblue-custom/storage.json"
```

The bootstrap verifies the release before extracting the fixed discovery and planner scripts. The planner reads a private local JSON file and fresh read-only discovery metadata. The manifest is an operator selection for planning only, not signed by the public release and not sufficient to authorise root operations. The bootstrap never passes it to apply. No key retrieval, unlock, mount, directory creation at proposed targets, /etc changes, or storage writes occur.

## Schema 1

See `examples/storage.example.json` (synthetic UUIDs, never deploy as actual identities). An empty `volumes` array is valid. Each entry contains exactly:

- `role`: lowercase ASCII letter followed by up to 31 lowercase letters, digits or hyphens. Mount proposal is `/var/mnt/silverblue-custom/<role>`; this namespace is a design choice, not an existing directory requirement.
- `luks_uuid`: canonical lowercase LUKS UUID; not a device path.
- `filesystem_uuid`: expected inner Btrfs filesystem UUID, canonical lowercase.
- `subvolume_id`: explicit numeric Btrfs root ID (5 for top-level only if intended, or a normal subvolume ID >=256). Never assume 5 is the desired subvolume; inspect an already unlocked known volume before choosing. An ID persists within the same filesystem, not across a recreated filesystem/subvolume.
- `required`: JSON boolean; a missing required volume blocks the plan. An absent optional volume is skipped, not treated as proof of absence. Present ambiguous optional volumes still block.

One volume and one mount per LUKS/inner filesystem identity in this initial schema. Unique roles and identities, no arbitrary paths/options or key material. A future version can add explicitly validated multiple subvolumes per filesystem. The manifest may be reused unchanged across hosts; alternatively select a subset of entries in a separate private host profile. The proposed key reference is the LUKS UUID only; no actual keyfile exists yet. Keep real manifests, UUIDs and inventory output outside the public repository. Store under a private user-owned directory and use file mode 0600. The reader rejects non-regular files, final-component symlinks, other owners, group/world permissions, malformed/duplicate JSON keys, unexpected fields, and files larger than 64 KiB; at most 32 volumes. This is not a root trust boundary or protection against a compromised user session.

## Evaluation results

- `pending-verification`: selected candidate observed, no detected conflict. A locked volume is unverified; even a matching visible Btrfs UUID leaves subvolume, full topology, keys and safe mounting unverified.
- `skipped`: optional volume not discovered, without a detected conflict.
- `blocked`: missing required volume or detected identity, mount or topology conflict. Any blocked entry gives nonzero exit status; invalid manifests and discovery failures also fail. A zero status means the preliminary evaluation ran without a detected blocker, not that storage is safe or ready.

All outputs carry `write_authorised: false`. Unselected volumes are never unlocked or modified. Visible block metadata checks catch some occupied targets, unexpected mounts, and duplicate inner identities, not all mount conflicts, symlinks, nonempty directories, existing crypttab/fstab entries, detached headers or multi-device Btrfs configurations. A future privileged implementation must revalidate trusted root-owned policy, complete topology and exact devices at operation time, including mount paths, ownership, keys, boot ordering, backups and recovery. UUIDs are identifiers, not authentication. Do not use this plan as an executable script. No actual enrolment on existing drives until disposable volume tests, verified backups and recovery credentials.

## Tests

Run `python3 -B tests/test-storage-plan.py` alongside the previous suites. Tests reuse synthetic discovery fixtures and exercise manifest parsing, privacy checks, portability, missing/optional volumes, conflicts and conservative pending states. Actual signed release and live Fedora storage-plan acceptance remain required. Initial target acceptance can use empty and synthetic manifests without unlocking or altering any disk. The subsequent stage uses a disposable encrypted Btrfs volume for enrolment and boot integration.

References: https://btrfs.readthedocs.io/en/latest/btrfs-subvolume.html ; https://btrfs.readthedocs.io/en/latest/ch-mount-options.html .

## Schema 2 (alpha.7)

Schema 1 remains supported for Btrfs. Schema 2 requires `filesystem_type` (`ext4`
or `btrfs`) on each volume. For ext4, set `subvolume_id` to JSON null; for Btrfs,
retain an explicit numeric subvolume ID. The planner still performs no storage
writes. See [physical enrolment](storage-enrolment.md) for the root-owned local
registry and its current limitations.

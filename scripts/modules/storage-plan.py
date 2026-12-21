#!/usr/bin/python3
"""Preliminary, unprivileged storage manifest evaluation. Never executes a plan."""
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from collections import defaultdict

ROLE = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
LIMIT = 65536
MOUNT_BASE = "/var/mnt/silverblue-custom/"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonstandard JSON constant")


def parse_manifest(data):
    if len(data) > LIMIT:
        raise ValueError("manifest too large")
    raw = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_constant=reject_constant)
    if (not isinstance(raw, dict) or set(raw) != {"schema", "volumes"}
            or type(raw["schema"]) is not int or raw["schema"] not in (1, 2)
            or not isinstance(raw["volumes"], list) or len(raw["volumes"]) > 32):
        raise ValueError("expected schema 1 or 2 and up to 32 volumes")
    roles, luks, filesystems = set(), set(), set()
    for v in raw["volumes"]:
        fields = {"role", "luks_uuid", "filesystem_uuid", "subvolume_id", "required"}
        if raw["schema"] == 2:
            fields.add("filesystem_type")
        if not isinstance(v, dict) or set(v) != fields:
            raise ValueError("unexpected or missing volume fields")
        if not isinstance(v["role"], str) or not ROLE.fullmatch(v["role"]):
            raise ValueError("invalid role")
        for key in ("luks_uuid", "filesystem_uuid"):
            if (not isinstance(v[key], str) or not UUID.fullmatch(v[key])
                    or v[key] == "00000000-0000-0000-0000-000000000000"):
                raise ValueError("expected canonical lowercase nonzero UUID")
        n = v["subvolume_id"]
        fs = v.get("filesystem_type", "btrfs")
        if fs == "ext4":
            if n is not None:
                raise ValueError("ext4 must have null subvolume_id")
        elif fs == "btrfs":
            if type(n) is not int or not (n == 5 or 256 <= n < 2**64 - 256):
                raise ValueError("invalid explicit Btrfs subvolume ID")
        else:
            raise ValueError("unsupported filesystem type")
        if type(v["required"]) is not bool:
            raise ValueError("required must be boolean")
        for key, seen in (("role", roles), ("luks_uuid", luks), ("filesystem_uuid", filesystems)):
            if v[key] in seen:
                raise ValueError("duplicate volume identity or role")
            seen.add(v[key])
    if luks & filesystems:
        raise ValueError("overlapping LUKS and filesystem identities")
    return raw["volumes"]


def read_manifest(path):
    # No devices, pipes or final-component symlinks; bounded, single read.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("manifest must be a private user-owned regular file")
        return parse_manifest(handle.read(LIMIT + 1))


def evaluate(volumes, report, raw):
    """Use a discovery snapshot only. No claim of complete topology or write safety."""
    candidates = defaultdict(list)
    for v in report["volumes"]:
        candidates[v["luks_uuid"]].append(v)
    nodes = {}
    def visit(row):
        nodes[row["maj:min"]] = row
        for child in row.get("children", []):
            visit(child)
    for row in raw["blockdevices"]:
        visit(row)
    results = []
    for v in sorted(volumes, key=lambda item: item["role"]):
        target = MOUNT_BASE + v["role"]
        found = candidates[v["luks_uuid"]]
        fs_nodes = [n for n in nodes.values() if isinstance(n["uuid"], str)
                    and n["uuid"].lower() == v["filesystem_uuid"]]
        occupants = [n for n in nodes.values() if any(
            m and (m == target or m.startswith(target + "/")) for m in (n["mountpoints"] or []))]
        status, reason = "pending-verification", "locked-or-no-visible-mapping"
        if len(found) > 1:
            status, reason = "blocked", "duplicate-luks-identity"
        elif found and found[0]["flags"]:
            status, reason = "blocked", "flagged-discovery-candidate"
        elif not found:
            if fs_nodes or occupants:
                status, reason = "blocked", "identity-or-target-conflict"
            else:
                status, reason = ("blocked" if v["required"] else "skipped"), "not-discovered"
        elif found[0]["state"] == "no-visible-mapping" and not found[0]["visible_mappings"]:
            if fs_nodes or occupants:
                status, reason = "blocked", "identity-or-target-conflict"
        elif found[0]["state"] == "visible-crypt-mapping" and len(found[0]["visible_mappings"]) == 1:
            m = found[0]["visible_mappings"][0]
            if m["fstype"] != v.get("filesystem_type", "btrfs") or (m["uuid"] or "").lower() != v["filesystem_uuid"]:
                status, reason = "blocked", "inner-filesystem-mismatch-or-unknown"
            elif len(fs_nodes) != 1 or fs_nodes[0]["path"] != m["path"]:
                status, reason = "blocked", "ambiguous-inner-filesystem"
            elif any(n["path"] != m["path"] for n in occupants):
                status, reason = "blocked", "target-occupied-by-other-visible-device"
            elif any(p != target for p in m["mountpoints"]):
                status, reason = "blocked", "already-mounted-elsewhere"
            else:
                reason = ("visible-identity-matches-subvolume-and-topology-unverified" if v.get("filesystem_type", "btrfs") == "btrfs" else "visible-identity-matches-topology-unverified")
        else:
            status, reason = "blocked", "ambiguous-mapping"
        results.append({"role": v["role"], "required": v["required"],
                        "luks_uuid": v["luks_uuid"], "filesystem_uuid": v["filesystem_uuid"],
                        "subvolume_id": v["subvolume_id"], "proposed_mount": target,
                        **({"filesystem_type": v["filesystem_type"]} if "filesystem_type" in v else {}),
                        "proposed_key_reference": v["luks_uuid"], "status": status,
                        "reason": reason, "write_authorised": False})
    return {"schema": 1, "purpose": "preliminary-read-only-plan", "volumes": results,
            "unselected_visible_volumes": sum(v["luks_uuid"] not in {x["luks_uuid"] for x in volumes}
                                              for v in report["volumes"]),
            "write_authorised": False,
            "blocked": any(v["status"] == "blocked" for v in results)}


def main():
    if os.geteuid() == 0 or len(sys.argv) != 2:
        print("FAIL: Run as normal user with one private manifest path.", file=sys.stderr)
        return 1
    try:
        volumes = read_manifest(sys.argv[1])
        spec = importlib.util.spec_from_file_location("storage_discovery", Path(__file__).with_name("storage-discovery.py"))
        discovery = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(discovery)
        anchors = {discovery.mount_source(t) for t in ("/sysroot", "/var/home", "/boot", "/boot/efi")}
        raw = discovery.command("/usr/bin/lsblk", "--json", "--tree", "--output",
                                "NAME,PATH,TYPE,FSTYPE,UUID,MAJ:MIN,MOUNTPOINTS")
        report = discovery.inventory(raw, anchors)
        result = evaluate(volumes, report, raw)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        print("FAIL: Invalid private manifest or incomplete storage inventory; no changes made.", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=True))
    if result["blocked"]:
        print("RESULT: Preliminary storage plan blocked; no changes made.")
        return 1
    print("RESULT: Preliminary storage plan evaluated; no writes authorised or performed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

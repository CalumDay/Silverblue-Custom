#!/usr/bin/python3
"""Read-only block topology inventory. No device is authorised by discovery."""
import json
import os
import re
import stat
import subprocess
import sys
from collections import defaultdict

UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
MM = re.compile(r"[0-9]+:[0-9]+\Z")
FIELDS = ("path", "type", "fstype", "uuid", "mountpoints")


def inventory(raw, anchors):
    """Parse lsblk tree; major:minor is a snapshot identity, never a persistent ID."""
    nodes, parents, children = {}, defaultdict(set), defaultdict(set)

    def visit(row, parent=None):
        if not isinstance(row, dict) or any(k not in row for k in (*FIELDS, "maj:min")):
            raise ValueError("incomplete block metadata")
        mm = row["maj:min"]
        if not isinstance(mm, str) or not MM.fullmatch(mm):
            raise ValueError("invalid block identity")
        p, t, fs, uid, mounts = (row[k] for k in FIELDS)
        if not isinstance(p, str) or not p.startswith("/dev/") or not isinstance(t, str):
            raise ValueError("invalid block path or type")
        if any(v is not None and not isinstance(v, str) for v in (fs, uid)):
            raise ValueError("invalid filesystem metadata")
        if mounts is None:
            mounts = []
        if not isinstance(mounts, list) or any(v is not None and not isinstance(v, str) for v in mounts):
            raise ValueError("invalid mount metadata")
        data = dict(path=p, type=t, fstype=fs, uuid=uid,
                    mountpoints=sorted({v for v in mounts if v}))
        if mm in nodes and nodes[mm] != data:
            raise ValueError("conflicting metadata for repeated block device")
        nodes[mm] = data
        if parent is not None:
            parents[mm].add(parent)
            children[parent].add(mm)
        nested = row.get("children", [])
        if not isinstance(nested, list):
            raise ValueError("invalid block topology")
        for child in nested:
            visit(child, mm)

    def closure(start, edges):
        seen, pending = set(), list(start)
        while pending:
            mm = pending.pop()
            if mm not in seen:
                seen.add(mm)
                pending.extend(edges[mm] - seen)
        return seen

    if not isinstance(raw, dict) or not isinstance(raw.get("blockdevices"), list):
        raise ValueError("invalid lsblk JSON")
    for row in raw["blockdevices"]:
        visit(row)
    if not anchors or not set(anchors) <= nodes.keys():
        raise ValueError("cannot correlate system mount sources with block inventory")
    for mm in nodes:
        if mm in closure(children[mm], children):
            raise ValueError("cyclic block topology")
    # Include every visible member sharing an anchor Btrfs UUID. This is not
    # proof of complete multi-device topology; enrolment needs stronger checks.
    system = set(anchors)
    for mm in anchors:
        n = nodes[mm]
        if n["fstype"] == "btrfs":
            if not n["uuid"]:
                raise ValueError("system Btrfs UUID not visible")
            system.update(k for k, v in nodes.items() if v["fstype"] == "btrfs" and v["uuid"] == n["uuid"])
    backing = closure(system, parents)
    system_disk_related = closure(backing, children)
    by_uuid = defaultdict(set)
    luks = {mm: n for mm, n in nodes.items() if n["fstype"] == "crypto_LUKS"}
    for mm, n in luks.items():
        if n["uuid"] and UUID.fullmatch(n["uuid"]):
            by_uuid[n["uuid"].lower()].add(mm)
    result = []
    for mm, n in luks.items():
        uid = n["uuid"]
        valid = bool(uid and UUID.fullmatch(uid))
        desc = closure(children[mm], children)
        mappings = sorted(k for k in children[mm] if nodes[k]["type"] == "crypt")
        flags = []
        if mm in backing:
            flags.append("system-backing")
        elif mm in system_disk_related:
            flags.append("related-to-system-storage")
        if not valid:
            flags.append("missing-or-invalid-luks-uuid")
        elif len(by_uuid[uid.lower()]) > 1:
            flags.append("duplicate-luks-uuid")
        if desc - set(mappings) or len(mappings) > 1 or any(len(parents[k]) != 1 for k in mappings):
            flags.append("complex-topology")
        if not desc:
            state = "no-visible-mapping"
        elif len(mappings) == 1 and desc == set(mappings):
            state = "visible-crypt-mapping"
        else:
            state = "ambiguous-mapping"
        result.append(dict(luks_uuid=uid.lower() if valid else None,
                           observed_path=n["path"], state=state, flags=flags,
                           authorised=False,
                           visible_mappings=[dict(nodes[k]) for k in mappings]))
    return {"schema": 1, "purpose": "read-only-inventory-not-authorisation",
            "visible_block_devices": len(nodes),
            "unidentified_content_devices": sum(n["fstype"] is None for n in nodes.values()),
            "volumes": sorted(result, key=lambda r: (r["luks_uuid"] or "", r["observed_path"]))}


def command(*args):
    p = subprocess.run(args, check=True, capture_output=True, text=True,
                       timeout=30, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    return json.loads(p.stdout)


def mount_source(target):
    raw = command("/usr/bin/findmnt", "--json", "--nofsroot", "--target", target,
                  "--output", "SOURCE")
    rows = raw["filesystems"]
    if len(rows) != 1:
        raise ValueError("ambiguous system mount source")
    source = rows[0]["source"]
    if not isinstance(source, str) or not source.startswith("/dev/"):
        raise ValueError("system mount source is not a block device")
    info = os.stat(source)
    if not stat.S_ISBLK(info.st_mode):
        raise ValueError("system mount source is not a block device")
    return f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"


def main():
    if os.geteuid() == 0 or len(sys.argv) != 1:
        print("FAIL: Run discovery as a normal user with no arguments.", file=sys.stderr)
        return 1
    try:
        anchors = {mount_source(t) for t in ("/sysroot", "/var/home", "/boot", "/boot/efi")}
        raw = command("/usr/bin/lsblk", "--json", "--tree", "--output",
                      "NAME,PATH,TYPE,FSTYPE,UUID,MAJ:MIN,MOUNTPOINTS")
        report = inventory(raw, anchors)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        print("FAIL: Storage inventory incomplete or ambiguous; no changes made.", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, ensure_ascii=True))
    print("RESULT: Read-only discovery completed; no volume authorised or modified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

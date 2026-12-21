#!/usr/bin/python3
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

p = load("planner", ROOT / "scripts/modules/storage-plan.py")
d = load("fixtures", ROOT / "tests/test-storage-discovery.py")
A, B, C, F = d.A, d.B, d.C, d.F
E = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
TARGET = p.MOUNT_BASE + "data"


def volume(**kwargs):
    return dict(role="data", luks_uuid=B, filesystem_uuid=E, subvolume_id=5,
                required=True) | kwargs


def parse(*volumes):
    return p.parse_manifest(json.dumps(dict(schema=1, volumes=volumes)).encode())


def evaluate(volumes, *rows):
    raw = {"blockdevices": list(rows)}
    report = d.m.inventory(raw, ("253:0", "8:1"))
    return p.evaluate(parse(*volumes), report, raw)


def mapped(fs="btrfs", uid=E, mounts=()):
    return d.volume(kids=(d.node("253:1", "dm-1", "crypt", fs, uid, mounts=mounts),))


class ManifestTests(unittest.TestCase):
    def test_valid(self): self.assertEqual(parse(volume()), [volume()])
    def test_empty(self): self.assertEqual(parse(), [])
    def test_bad_schema(self):
        for schema in (True, 2, "1"):
            with self.assertRaises(ValueError): p.parse_manifest(json.dumps(dict(schema=schema, volumes=[])).encode())
    def test_duplicate_json(self):
        with self.assertRaises(ValueError): p.parse_manifest(b'{"schema":1,"schema":1,"volumes":[]}')
    def test_unknown_field(self):
        with self.assertRaises(ValueError): parse(volume(keyfile="secret"))
    def test_role(self):
        for role in ("../home", "a/b", "-foo", "Data", "a\n", "a"*33):
            with self.assertRaises(ValueError): parse(volume(role=role))
    def test_uuid(self):
        for uid in (B.upper(), "/dev/sda", "00000000-0000-0000-0000-000000000000"):
            with self.assertRaises(ValueError): parse(volume(luks_uuid=uid))
    def test_subvol(self):
        for n in (True, 0, -1, 6, "5", 2**64):
            with self.assertRaises(ValueError): parse(volume(subvolume_id=n))
        self.assertEqual(parse(volume(subvolume_id=256))[0]["subvolume_id"], 256)
    def test_required_type(self):
        with self.assertRaises(ValueError): parse(volume(required=1))
    def test_duplicate_role(self):
        with self.assertRaises(ValueError): parse(volume(), volume(luks_uuid=C, filesystem_uuid=F))
    def test_duplicate_luks(self):
        with self.assertRaises(ValueError): parse(volume(), volume(role="games", filesystem_uuid=F))
    def test_duplicate_fs(self):
        with self.assertRaises(ValueError): parse(volume(), volume(role="games", luks_uuid=C))
    def test_cross_identity(self):
        with self.assertRaises(ValueError): parse(volume(filesystem_uuid=B))
    def test_size(self):
        with self.assertRaises(ValueError): p.parse_manifest(b" " * (p.LIMIT + 1))
    def test_nonstandard_constant(self):
        with self.assertRaises(ValueError): p.parse_manifest(b'{"schema":NaN,"volumes":[]}')
    def test_file_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.json"
            path.write_text(json.dumps(dict(schema=1, volumes=[])))
            path.chmod(0o600)
            self.assertEqual(p.read_manifest(path), [])
            path.chmod(0o644)
            with self.assertRaises(ValueError): p.read_manifest(path)
            link = Path(tmp) / "link"; link.symlink_to(path)
            with self.assertRaises(OSError): p.read_manifest(link)
            fifo = Path(tmp) / "fifo"; os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError): p.read_manifest(fifo)


class PlanTests(unittest.TestCase):
    def status(self, v, *rows): return evaluate([v], d.system(), *rows)["volumes"][0]["status"]
    def test_required_missing(self): self.assertEqual(self.status(volume()), "blocked")
    def test_optional_missing(self): self.assertEqual(self.status(volume(required=False)), "skipped")
    def test_locked(self): self.assertEqual(self.status(volume(), d.volume()), "pending-verification")
    def test_migration(self):
        self.assertEqual(evaluate([volume()], d.system(), d.volume()), evaluate([volume()], d.system(), d.volume("259:7", "nvme2n1p1")))
    def test_system(self): self.assertEqual(self.status(volume(luks_uuid=A, filesystem_uuid=F)), "blocked")
    def test_duplicate_luks(self): self.assertEqual(self.status(volume(), d.volume(), d.volume("8:32", "sdc", B)), "blocked")
    def test_matches(self): self.assertEqual(self.status(volume(), mapped()), "pending-verification")
    def test_wrong_type(self): self.assertEqual(self.status(volume(), mapped("ext4")), "blocked")
    def test_wrong_uuid(self): self.assertEqual(self.status(volume(), mapped(uid=C)), "blocked")
    def test_already_elsewhere(self): self.assertEqual(self.status(volume(), mapped(mounts=("/run/media/data",))), "blocked")
    def test_expected_mount_still_pending(self): self.assertEqual(self.status(volume(), mapped(mounts=(TARGET,))), "pending-verification")
    def test_target_collision(self):
        self.assertEqual(self.status(volume(), d.volume(), d.node("8:32", "sdc", "disk", "ext4", C, mounts=(TARGET,))), "blocked")
    def test_inner_duplicate(self):
        self.assertEqual(self.status(volume(), mapped(), d.node("8:32", "sdc", "disk", "btrfs", E)), "blocked")
    def test_related_to_system(self):
        self.assertTrue(evaluate([volume()], d.system((d.volume("8:3", "sda3"),)))["blocked"])
    def test_unknown_ignored(self):
        r = evaluate([], d.system(), d.volume()); self.assertEqual(r["unselected_visible_volumes"], 2); self.assertFalse(r["blocked"])
    def test_multiple(self):
        r = evaluate([volume(), volume(role="games", luks_uuid=C, filesystem_uuid="dddddddd-dddd-4ddd-8ddd-dddddddddddd", required=False)], d.system(), d.volume())
        self.assertEqual([v["status"] for v in r["volumes"]], ["pending-verification", "skipped"])
        self.assertFalse(r["write_authorised"]); self.assertTrue(all(not v["write_authorised"] for v in r["volumes"]))
    def test_optional_conflict_not_skipped(self): self.assertEqual(self.status(volume(required=False), mapped(uid=C)), "blocked")
    def test_missing_but_inner_visible(self): self.assertEqual(self.status(volume(required=False), d.node("8:32", "sdc", "disk", "btrfs", E)), "blocked")


if __name__ == "__main__": unittest.main(verbosity=2)

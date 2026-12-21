#!/usr/bin/python3
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("storage_discovery", Path(__file__).resolve().parents[1] / "scripts/modules/storage-discovery.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
F = "ffffffff-ffff-4fff-8fff-ffffffffffff"


def node(mm, path, kind="part", fs=None, uid=None, kids=(), mounts=()):
    return {"maj:min": mm, "path": "/dev/" + path, "type": kind,
            "fstype": fs, "uuid": uid, "children": list(kids), "mountpoints": list(mounts)}


def system(extra=()):
    root = node("253:0", "dm-0", "crypt", "btrfs", F, mounts=("/sysroot", "/var/home"))
    luks = node("8:2", "sda2", fs="crypto_LUKS", uid=A, kids=(root,))
    boot = node("8:1", "sda1", fs="ext4", mounts=("/boot",))
    return node("8:0", "sda", "disk", kids=(boot, luks, *extra))


def volume(mm="8:16", path="sdb", uid=B, kids=()):
    return node(mm, path, "disk", "crypto_LUKS", uid, kids)


def run(*rows, anchors=("253:0", "8:1")):
    return m.inventory({"blockdevices": list(rows)}, anchors)["volumes"]


class DiscoveryTests(unittest.TestCase):
    def test_only_system(self):
        rows = run(system())
        self.assertEqual(len(rows), 1)
        self.assertIn("system-backing", rows[0]["flags"])
        self.assertFalse(rows[0]["authorised"])

    def test_locked(self):
        r = run(system(), volume())[1]
        self.assertEqual(r["state"], "no-visible-mapping")
        self.assertEqual(r["visible_mappings"], [])
        self.assertFalse(r["authorised"])

    def test_port_change(self):
        a = run(system(), volume())[1]
        b = run(system(), volume("259:7", "nvme2n1p1"))[1]
        self.assertEqual(a["luks_uuid"], b["luks_uuid"])
        self.assertNotEqual(a["observed_path"], b["observed_path"])

    def test_multiple_disks(self):
        self.assertEqual(len(run(system(), volume(), volume("8:32", "sdc", C))), 3)

    def test_visible_btrfs(self):
        inner = node("253:1", "dm-1", "crypt", "btrfs", F.replace("f", "e"), mounts=("/var/mnt/data",))
        r = run(system(), volume(kids=(inner,)))[1]
        self.assertEqual(r["state"], "visible-crypt-mapping")
        self.assertEqual(r["visible_mappings"][0]["fstype"], "btrfs")

    def test_duplicate_uuid(self):
        rows = run(system(), volume(), volume("8:32", "sdc", B.upper()))
        self.assertTrue(all("duplicate-luks-uuid" in r["flags"] for r in rows[1:]))

    def test_repeated_device(self):
        v = volume()
        self.assertEqual(len(run(system(), v, v)), 2)

    def test_conflicting_repeat(self):
        with self.assertRaises(ValueError):
            run(system(), volume(), volume(path="sdc"))

    def test_missing_uuid(self):
        r = next(r for r in run(system(), volume(uid=None)) if r["luks_uuid"] is None)
        self.assertIn("missing-or-invalid-luks-uuid", r["flags"])

    def test_system_disk_sibling(self):
        r = run(system((volume("8:3", "sda3"),)))[1]
        self.assertIn("related-to-system-storage", r["flags"])

    def test_shared_btrfs_system_uuid(self):
        inner = node("253:1", "dm-1", "crypt", "btrfs", F)
        r = run(system(), volume(kids=(inner,)))[1]
        self.assertIn("system-backing", r["flags"])

    def test_complex_mapping(self):
        inner = node("253:1", "dm-1", "crypt", "LVM2_member", kids=(node("253:2", "dm-2", "lvm"),))
        r = run(system(), volume(kids=(inner,)))[1]
        self.assertIn("complex-topology", r["flags"])
        self.assertEqual(r["state"], "ambiguous-mapping")

    def test_unknown_non_luks(self):
        self.assertEqual(len(run(system(), node("8:16", "sdb", "disk"))), 1)

    def test_missing_system_anchor(self):
        with self.assertRaises(ValueError):
            run(volume(), anchors=("253:0",))

    def test_malformed_input(self):
        with self.assertRaises(ValueError):
            m.inventory({}, ("253:0",))

    def test_null_mountpoints(self):
        v = volume(); v["mountpoints"] = None
        self.assertEqual(len(run(system(), v)), 2)

    def test_every_volume_unauthorised(self):
        self.assertTrue(all(not r["authorised"] for r in run(system(), volume(), volume("8:32", "sdc", C))))


if __name__ == "__main__":
    unittest.main(verbosity=2)

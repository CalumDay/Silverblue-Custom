#!/usr/bin/python3
"""Mocked physical enrolment tests. No block devices or sudo are used."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock
from contextlib import ExitStack, redirect_stdout
import io
import stat

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
m = load('enrol', ROOT/'scripts/modules/storage-enrol.py')
p = load('planner', ROOT/'scripts/modules/storage-plan.py')
f = load('fixtures', ROOT/'tests/test-storage-plan.py')
U, F = f.B, f.E
V = {'luks_uuid': U, 'flags': [], 'state': 'no-visible-mapping', 'visible_mappings': []}
N = {'path':'/dev/test', 'maj:min':'8:32', 'ro':False, 'physical_chain':True, 'type':'disk', 'mountpoints':[None]}

class Policy(unittest.TestCase):
    def test_candidate(self): self.assertTrue(m.candidate(V,N))
    def test_system(self): self.assertFalse(m.candidate(V|{'flags':['system-backing']},N))
    def test_duplicate(self): self.assertFalse(m.candidate(V|{'flags':['duplicate-luks-uuid']},N))
    def test_readonly(self): self.assertFalse(m.candidate(V,N|{'ro':True}))
    def test_complex(self): self.assertFalse(m.candidate(V|{'state':'ambiguous-mapping'},N))
    def test_nonphysical(self): self.assertFalse(m.candidate(V,N|{'type':'loop'}))
    def test_partition_on_loop(self): self.assertFalse(m.candidate(V,N|{'type':'part','physical_chain':False}))
    def test_mounted_container(self): self.assertFalse(m.candidate(V,N|{'mountpoints':['/boot']}))
    def test_slot(self): self.assertEqual(m.free_slot({0,2}),1)
    def test_full(self):
        with self.assertRaises(ValueError): m.free_slot(set(range(32)))
    def test_metadata(self):
        meta={'keyslots':{'0':{'type':'luks2'}},'segments':{'0':{'type':'crypt'}},'digests':{'0':{'segments':['0'],'keyslots':['0']}},'tokens':{},'config':{}}
        self.assertEqual(m.slots_from_metadata(meta),{0})
        for invalid in (meta|{'tokens':{'0':{}}},meta|{'digests':{}},meta|{'segments':{'0':{'type':'crypt','flags':['in-reencryption']}}}):
            with self.assertRaises(ValueError): m.slots_from_metadata(invalid)
    def test_ext4_manifest(self):
        v=m.make_volume(U,'ext4',F,'data',False,None)
        self.assertEqual(p.parse_manifest(json.dumps({'schema':2,'volumes':[v]}).encode()),[v])
        raw={'blockdevices':[f.d.system(), f.mapped('ext4')]}
        r=p.evaluate([v],f.d.m.inventory(raw,('253:0','8:1')),raw)
        self.assertEqual(r['volumes'][0]['status'],'pending-verification'); self.assertFalse(r['write_authorised'])
    def test_bad_ext4_subvol(self):
        v=f.volume(filesystem_type='ext4',subvolume_id=5)
        with self.assertRaises(ValueError): p.parse_manifest(json.dumps({'schema':2,'volumes':[v]}).encode())
    def test_btrfs_manifest(self):
        v=m.make_volume(U,'btrfs',F,'data',True,5)
        self.assertEqual(p.parse_manifest(json.dumps({'schema':2,'volumes':[v]}).encode()),[v])
    def test_bad_role(self):
        with self.assertRaises(ValueError): m.make_volume(U,'ext4',F,'../data',False,None)
    def test_btrfs_topology(self):
        with patch.object(m,'run',return_value=f'fsid\t{F}\nnum_devices\t2\n'):
            with self.assertRaises(ValueError): m.single_btrfs('/dev/test',F)
    def test_direct_identity(self):
        with patch.object(m,'snapshot',return_value=({'volumes':[V|{'observed_path':N['path']}]},{N['path']:N})), patch.object(m,'mm',return_value='8:32'), patch.object(m,'probe',return_value={'TYPE':'crypto_LUKS','UUID':F}):
            with self.assertRaises(ValueError): m.resolve(Mock(),U,'8:32')
    def test_replaced_device(self):
        with patch.object(m,'snapshot',return_value=({'volumes':[V|{'observed_path':N['path']}]},{N['path']:N})), patch.object(m,'mm',return_value='8:32'):
            with self.assertRaises(ValueError): m.resolve(Mock(),U,'8:99')

class Flow(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store=Path(self.tmp.name); self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.d=Mock(); self.d.mount_source.return_value='253:0'
        self.used={0}; self.commands=[]; self.fail_add=False; self.fail_key=False
        self.stack.enter_context(patch.object(m,'resolve',return_value=(V,N)))
        self.stack.enter_context(patch.object(m,'slots',side_effect=lambda path:set(self.used)))
        self.stack.enter_context(patch.object(m,'ask_passphrase',return_value=b'disposable-test-only'))
        self.stack.enter_context(patch.object(m,'inspect_inner',return_value=('ext4',F)))
        self.pass_test=self.stack.enter_context(patch.object(m,'test_pass'))
        self.key_test=self.stack.enter_context(patch.object(m,'test_key',side_effect=self.verify_key))
        self.stack.enter_context(patch.object(m,'run',side_effect=self.fake_run))
        self.stack.enter_context(patch.object(m,'root_dir'))
        self.stack.enter_context(patch.object(m,'root_file',side_effect=lambda path,mode:path.stat()))
        self.stack.enter_context(patch.object(m,'check_records',wraps=m.check_records))
    def verify_key(self,*args):
        if self.fail_key: raise ValueError('mock key failure')
    def fake_run(self,*args,**kwargs):
        self.commands.append(args)
        if args[1]=='luksHeaderBackup':
            Path(args[3]).write_bytes(b'mock backup'); Path(args[3]).chmod(0o600)
        elif args[1]=='luksAddKey':
            if self.fail_add: raise subprocess.CalledProcessError(1,args)
            self.used.add(1)
    def execute(self,approve=True):
        # The backup owner's root check is mocked for unprivileged synthetic tests.
        folder=self.store/U
        actual=Path.lstat
        def lstat(path):
            s=actual(path)
            if path.name=='header-before.img':
                fields=list(s); fields[4]=0; return __import__('os').stat_result(fields)
            return s
        with patch('builtins.input',side_effect=['data','','ENROL' if approve else 'no']), patch.object(Path,'lstat',lstat):
            m.enrol(self.d,self.store,U,'8:32')
        return folder
    def test_success(self):
        folder=self.execute(); self.assertEqual(self.used,{0,1}); self.assertEqual((folder/'unlock.key').stat().st_size,64)
        self.assertEqual(stat.S_IMODE((folder/'unlock.key').stat().st_mode),0o600)
        self.assertEqual([x[1] for x in self.commands],['luksHeaderBackup','luksAddKey'])
        self.assertTrue((folder/'complete.json').exists()); self.assertTrue((folder/'manifest.json').exists())
        self.assertGreaterEqual(self.pass_test.call_count,2); self.key_test.assert_called_once()
    def test_cancel(self):
        with self.assertRaises(ValueError): self.execute(False)
        self.assertEqual(self.commands,[]); self.assertEqual(list(self.store.iterdir()),[])
    def test_wrong_pass(self):
        self.pass_test.side_effect=ValueError('wrong pass')
        with self.assertRaises(ValueError): self.execute()
        self.assertEqual(self.commands,[])
    def test_failure_retains_recovery(self):
        self.fail_add=True
        with self.assertRaises(subprocess.CalledProcessError): self.execute()
        folder=self.store/U; self.assertTrue((folder/'pending.json').exists()); self.assertTrue((folder/'header-before.img').exists()); self.assertTrue((folder/'unlock.key').exists()); self.assertFalse((folder/'complete.json').exists())
        self.fail_add=False
        with self.assertRaises(ValueError): self.execute()
        self.assertEqual([x[1] for x in self.commands],['luksHeaderBackup','luksAddKey'])
    def test_postcheck_failure(self):
        self.fail_key=True
        with self.assertRaises(ValueError): self.execute()
        self.assertTrue((self.store/U/'unlock.key').exists()); self.assertFalse((self.store/U/'complete.json').exists())
    def test_repeat(self):
        folder=self.execute(); before=(folder/'unlock.key').read_bytes(); self.commands.clear()
        self.execute(); self.assertEqual(self.commands,[]); self.assertEqual((folder/'unlock.key').read_bytes(),before); self.assertEqual(self.used,{0,1})
    def test_missing_old_keyslot_on_repeat(self):
        self.execute(); self.used={0}; self.commands.clear()
        with self.assertRaises(ValueError): self.execute()
        self.assertEqual(self.commands,[])

if __name__=='__main__': unittest.main(verbosity=2)

#!/usr/bin/python3
"""Interactive, root-owned LUKS2 enrolment helper; no mount/format/remove operations."""
import fcntl
import getpass
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import secrets
import stat
import subprocess
import sys
import warnings

BASE = Path('/var/lib/silverblue-custom')
LIB = BASE / 'libexec'
STORE = BASE / 'storage'
CRYPT = '/usr/bin/cryptsetup'
BLKID = '/usr/bin/blkid'
BTRFS = '/usr/bin/btrfs'
ENV = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')
ROLE = re.compile(r'[a-z][a-z0-9-]{0,31}\Z')
ZERO = '00000000-0000-0000-0000-000000000000'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uuid_ok(value):
    return isinstance(value, str) and UUID.fullmatch(value) and value != ZERO


def run(*args, secret=None, capture=False):
    # Never interpolate a shell command or put a passphrase in argv/environment.
    p = subprocess.run(tuple(map(str, args)), input=secret, capture_output=capture,
                       check=True, env=ENV, timeout=180)
    return p.stdout.decode('utf-8', errors='strict') if capture else None


def ask_passphrase():
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        value = getpass.getpass('Existing LUKS recovery passphrase (not sudo password): ')
    require(bool(value), 'Empty passphrase refused.')
    return value.encode('utf-8')


def root_dir(path, private=False):
    for p in (path, *path.parents):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
                'Unsafe root-owned directory: ' + str(p))
    if private:
        require(stat.S_IMODE(path.stat().st_mode) == 0o700, 'Expected private mode 0700.')


def root_file(path, mode):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
            and stat.S_IMODE(s.st_mode) == mode and s.st_size > 0,
            'Unsafe root-owned file: ' + str(path))
    return s


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(path.parent)


def read_json(path):
    require(root_file(path, 0o600).st_size <= 65536, 'Record too large.')
    return json.loads(path.read_text())


def json_bytes(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()


def load_discovery():
    root_dir(LIB)
    root_file(LIB / 'storage-enrol.py', 0o755)
    p = LIB / 'storage-discovery.py'
    root_file(p, 0o755)
    spec = importlib.util.spec_from_file_location('trusted_discovery', p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def mm(path):
    s = os.stat(path)
    require(stat.S_ISBLK(s.st_mode), 'Expected block device.')
    return f'{os.major(s.st_rdev)}:{os.minor(s.st_rdev)}'


def probe(path):
    output = run(BLKID, '-p', '-o', 'export', path, capture=True)
    values = {}
    for line in output.splitlines():
        key, sep, value = line.partition('=')
        require(sep and key not in values, 'Ambiguous direct filesystem probe.')
        values[key] = value
    return values


def single_btrfs(path, expected):
    text = run(BTRFS, 'inspect-internal', 'dump-super', path, capture=True)
    require(re.findall(r'^num_devices\s+(\d+)\s*$', text, re.M) == ['1'],
            'Only single-device Btrfs is supported.')
    require(re.findall(r'^fsid\s+(\S+)\s*$', text, re.M) == [expected],
            'Btrfs superblock identity mismatch.')


def flatten(raw):
    nodes = {}
    def visit(n, parents=()):
        # Initial scope: whole physical disk or its direct partition, not loop/RAID/LVM partitions.
        physical = (n['type'] == 'disk' and not parents) or (n['type'] == 'part' and parents == ('disk',))
        old = nodes.get(n['path'])
        nodes[n['path']] = dict(n, physical_chain=physical and (old is None or old['physical_chain']))
        for ch in n.get('children', []):
            visit(ch, parents + (n['type'],))
    for row in raw['blockdevices']:
        visit(row)
    return nodes


def snapshot(d):
    run('/usr/bin/udevadm', 'settle', '--timeout=15')
    anchors = {d.mount_source(t) for t in ('/sysroot', '/var/home', '/boot', '/boot/efi', '/var/lib')}
    raw = d.command('/usr/bin/lsblk', '--json', '--tree', '--output',
                    'NAME,PATH,TYPE,FSTYPE,UUID,MAJ:MIN,MOUNTPOINTS,SIZE,MODEL,RO')
    return d.inventory(raw, anchors), flatten(raw)


def check_system(d):
    require(d.mount_source('/sysroot') == d.mount_source('/var/lib'),
            'Key storage does not share the encrypted system block device.')
    sysmm = d.mount_source('/sysroot')
    report, nodes = snapshot(d)
    sysnodes = [n for n in nodes.values() if n['maj:min'] == sysmm]
    require(len(sysnodes) == 1 and sysnodes[0]['type'] == 'crypt', 'Expected direct encrypted system mapping.')
    sysnode = sysnodes[0]
    require(sysnode['fstype'] == 'btrfs' and uuid_ok(sysnode['uuid']), 'Expected identifiable system Btrfs.')
    single_btrfs(sysnode['path'], sysnode['uuid'])
    require(any('system-backing' in v['flags'] and len(v['visible_mappings']) == 1
                and mm(v['visible_mappings'][0]['path']) == sysmm
                for v in report['volumes']), 'System LUKS backing not confirmed.')
    root_dir(BASE)
    require(d.mount_source(BASE) == sysmm, 'Helper base is not on encrypted system storage.')
    return sysmm


# lsblk emits [null] for unmounted nodes. No LUKS container should itself be mounted.
def candidate(v, n):
    return (not v['flags'] and uuid_ok(v['luks_uuid']) and n['type'] in ('disk', 'part')
            and n.get('physical_chain') is True
            and n['ro'] in (False, 0, '0') and n['ro'] is not None
            and v['state'] in ('no-visible-mapping', 'visible-crypt-mapping')
            and not any(n.get('mountpoints') or []))


def resolve(d, uid, original_mm=None):
    report, nodes = snapshot(d)
    matches = [v for v in report['volumes'] if v['luks_uuid'] == uid]
    require(len(matches) == 1, 'LUKS UUID absent or duplicated.')
    v = matches[0]
    n = nodes[v['observed_path']]
    require(candidate(v, n), 'Device is not an eligible independent writable physical LUKS volume.')
    require(mm(n['path']) == n['maj:min'], 'Device identity changed.')
    require(original_mm is None or n['maj:min'] == original_mm, 'Device changed during enrolment.')
    direct = probe(n['path'])
    require(direct.get('TYPE') == 'crypto_LUKS' and direct.get('UUID') == uid,
            'Direct LUKS identity check failed.')
    run(CRYPT, 'isLuks', '--type', 'luks2', n['path'])
    return v, n


def slots_from_metadata(meta):
    slots = meta['keyslots']
    segments = meta['segments']
    digests = meta['digests']
    require(isinstance(slots, dict) and bool(slots) and set(segments) == {'0'}
            and segments['0']['type'] == 'crypt' and not segments['0'].get('flags')
            and not meta['tokens'] and not meta['config'].get('requirements'),
            'Unsupported LUKS2 token, segment or metadata configuration.')
    require(all(re.fullmatch(r'0|[1-9][0-9]?', s) and int(s) < 32
                and k['type'] == 'luks2' for s, k in slots.items()), 'Unsupported keyslots.')
    bound = {s for dig in digests.values() if '0' in dig['segments'] for s in dig['keyslots']}
    require(bound == set(slots), 'Unbound or ambiguous keyslots refused.')
    return {int(s) for s in slots}


def slots(path):
    return slots_from_metadata(json.loads(run(CRYPT, 'luksDump', '--dump-json-metadata', path, capture=True)))


def free_slot(used):
    available = sorted(set(range(32)) - used)
    require(bool(available), 'No free LUKS2 keyslot.')
    return available[0]


def test_pass(path, password, slot=None):
    args = [CRYPT, 'open', '--type', 'luks', '--test-passphrase', '--key-file', '-']
    if slot is not None:
        args += ['--key-slot', str(slot)]
    run(*args, path, secret=password)


def test_key(path, key, slot):
    require(root_file(key, 0o600).st_size == 64, 'Unexpected unlock key length.')
    run(CRYPT, 'open', '--type', 'luks', '--test-passphrase', '--key-slot', str(slot),
        '--key-file', key, path)


def validate_mapping(path, backing_mm):
    ident = mm(path)
    slaves = list((Path('/sys/dev/block') / ident / 'slaves').iterdir())
    require(len(slaves) == 1 and (slaves[0] / 'dev').read_text().strip() == backing_mm,
            'Decrypted mapping is not backed solely by selected volume.')


def inspect_inner(d, v, n, password=None, key=None):
    """Use existing mapping unchanged, or create a private-named read-only one and close it."""
    temporary = v['state'] == 'no-visible-mapping'
    name = 'sbc-probe-' + secrets.token_hex(12)
    path = '/dev/mapper/' + name if temporary else v['visible_mappings'][0]['path']
    if temporary:
        require(not os.path.lexists(path), 'Temporary mapper already exists.')
    opened = False
    try:
        if temporary:
            args = [CRYPT, 'open', '--type', 'luks', '--readonly', '--key-file', str(key) if key else '-']
            run(*args, n['path'], name, secret=password if key is None else None)
            opened = True
        run('/usr/bin/udevadm', 'settle', '--timeout=15')
        validate_mapping(path, n['maj:min'])
        found = probe(path)
        fs, uid = found.get('TYPE'), found.get('UUID')
        require(fs in ('ext4', 'btrfs') and uuid_ok(uid) and uid != v['luks_uuid'],
                'Only identifiable ext4 or single-device Btrfs supported.')
        if fs == 'btrfs':
            single_btrfs(path, uid)
        _, nodes = snapshot(d)
        same = {x['maj:min'] for x in nodes.values() if (x.get('uuid') or '').lower() == uid}
        require(same == {mm(path)}, 'Inner filesystem UUID missing or duplicated in inventory.')
        return fs, uid
    finally:
        if temporary and (opened or os.path.lexists(path)):
            # Never close mappings we did not create or force-close a busy mapping.
            validate_mapping(path, n['maj:min'])
            run(CRYPT, 'close', name)
            run('/usr/bin/udevadm', 'settle', '--timeout=15')
            require(not os.path.lexists(path), 'Temporary mapping remains; stop and inspect.')


def make_volume(uid, fs, fsuid, role, required, subvol):
    require(uuid_ok(uid) and uuid_ok(fsuid) and uid != fsuid and ROLE.fullmatch(role)
            and type(required) is bool, 'Invalid volume record.')
    require((fs == 'ext4' and subvol is None) or (fs == 'btrfs' and subvol == 5),
            'Only ext4 or explicitly selected Btrfs top-level supported in this increment.')
    return {'role': role, 'luks_uuid': uid, 'filesystem_type': fs,
            'filesystem_uuid': fsuid, 'subvolume_id': subvol, 'required': required}


def check_records(store, selected):
    records = []
    for folder in sorted(store.iterdir()):
        require(uuid_ok(folder.name), 'Unexpected entry in storage registry.')
        root_dir(folder, private=True)
        require((folder / 'complete.json').exists(),
                'Incomplete earlier enrolment; preserve files and stop for recovery review.')
        record = read_json(folder / 'complete.json')
        require(set(record) == {'volume', 'keyslot'} and type(record['keyslot']) is int
                and 0 <= record['keyslot'] < 32, 'Invalid local enrolment record.')
        vol = record['volume']
        require(vol == make_volume(folder.name, vol['filesystem_type'], vol['filesystem_uuid'],
                                   vol['role'], vol['required'], vol['subvolume_id']), 'Invalid local volume record.')
        require(read_json(folder / 'manifest.json') == {'schema': 2, 'volumes': [vol]}, 'Manifest mismatch.')
        require(root_file(folder / 'unlock.key', 0o600).st_size == 64, 'Invalid existing keyfile.')
        root_file(folder / 'header-before.img', 0o600)
        records.append(record)
    require(len({r['volume']['role'] for r in records}) == len(records)
            and len({r['volume']['filesystem_uuid'] for r in records}) == len(records), 'Duplicate local registry identities.')
    return next((r for r in records if r['volume']['luks_uuid'] == selected), None), records


def enrol(d, store, selected, initial_mm):
    v, n = resolve(d, selected, initial_mm)
    used = slots(n['path'])
    previous, records = check_records(store, selected)
    folder = store / selected
    key = folder / 'unlock.key'
    if previous:
        slot = previous['keyslot']
        require(slot in used, 'Previously enrolled keyslot is missing.')
        test_key(n['path'], key, slot)
        fs, fsuid = inspect_inner(d, v, n, key=key)
        require((fs, fsuid) == (previous['volume']['filesystem_type'], previous['volume']['filesystem_uuid']),
                'Previously enrolled filesystem identity changed.')
        print('PASS: Existing enrolment verified; no new key or keyslot created.')
        print('RESULT: Enrolment already complete; boot and mounting configuration unchanged.')
        return
    newslot = free_slot(used)
    password = ask_passphrase()
    test_pass(n['path'], password)
    fs, fsuid = inspect_inner(d, v, n, password=password)
    require(fsuid not in {r['volume']['filesystem_uuid'] for r in records}, 'Filesystem already registered.')
    role = input('Storage role (e.g. data, games, projects): ').strip()
    require(bool(ROLE.fullmatch(role)) and role not in {r['volume']['role'] for r in records}, 'Invalid or duplicate role.')
    answer = input('Required at boot? [y/N]: ').strip().lower()
    require(answer in ('', 'n', 'y'), 'Expected y or n.')
    subvol = None
    if fs == 'btrfs':
        require(input('Btrfs detected. Type TOP-LEVEL to select subvolume ID 5 for future mounting: ') == 'TOP-LEVEL',
                'No subvolume selected; other subvolumes deferred.')
        subvol = 5
    volume = make_volume(selected, fs, fsuid, role, answer == 'y', subvol)
    print(f'Proposed {fs} volume {selected}, role {role}, new keyslot {newslot}.')
    print('Keep the drive connected. No format, mount, or keyslot removal. A local header backup will be retained.')
    require(input('Type ENROL to approve the displayed volume: ') == 'ENROL',
            'Enrolment cancelled before any header changes.')
    # Recheck after interactive delay, before creating local state or writing header.
    v, n = resolve(d, selected, initial_mm)
    require(slots(n['path']) == used, 'Keyslots changed during selection.')
    require(inspect_inner(d, v, n, password=password) == (fs, fsuid), 'Filesystem changed during selection.')
    require(d.mount_source(store) == d.mount_source('/sysroot'), 'Key storage mount changed.')
    folder.mkdir(mode=0o700, exist_ok=False)
    sync_dir(store)
    backup = folder / 'header-before.img'
    create_file(folder / 'pending.json', json_bytes({'volume': volume, 'old_slots': sorted(used), 'new_slot': newslot}))
    create_file(key, secrets.token_bytes(64))
    v, n = resolve(d, selected, initial_mm)
    require(slots(n['path']) == used, 'Keyslots changed before backup.')
    run(CRYPT, 'luksHeaderBackup', '--header-backup-file', backup, n['path'])
    # Some cryptsetup versions create a read-only backup; normalize only this fresh file.
    bs = backup.lstat()
    require(stat.S_ISREG(bs.st_mode) and bs.st_uid == 0 and bs.st_nlink == 1
            and stat.S_IMODE(bs.st_mode) in (0o400, 0o600), 'Unsafe header backup.')
    backup.chmod(0o600)
    root_file(backup, 0o600)
    with backup.open('rb') as f:
        os.fsync(f.fileno())
    sync_dir(folder)
    v, n = resolve(d, selected, initial_mm)
    require(slots(n['path']) == used, 'Keyslots changed before enrolment.')
    test_pass(n['path'], password)
    # The only operation that changes an existing volume's LUKS header.
    v, n = resolve(d, selected, initial_mm)
    require(slots(n['path']) == used, 'Keyslots changed immediately before write.')
    run(CRYPT, 'luksAddKey', '--batch-mode', '--key-file', '-', '--new-key-slot', str(newslot),
        n['path'], key, secret=password)
    v, n = resolve(d, selected, initial_mm)
    require(slots(n['path']) == used | {newslot}, 'Unexpected post-enrolment keyslot state.')
    test_pass(n['path'], password)
    del password
    test_key(n['path'], key, newslot)
    require(inspect_inner(d, v, n, key=key) == (fs, fsuid), 'Post-enrolment filesystem identity mismatch.')
    create_file(folder / 'manifest.json', json_bytes({'schema': 2, 'volumes': [volume]}))
    create_file(folder / 'complete.json', json_bytes({'volume': volume, 'keyslot': newslot}))
    print('PASS: Original passphrase, additional keyslot and filesystem identity verified.')
    print('RESULT: Enrolment complete; boot and mounting configuration unchanged.')


def main():
    if os.geteuid() != 0 or len(sys.argv) != 1 or not sys.stdin.isatty() or not sys.stdout.isatty():
        print('FAIL: Requires approved root-owned helper in an interactive local terminal, no arguments.', file=sys.stderr)
        return 1
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        require(Path(__file__).absolute() == LIB / 'storage-enrol.py', 'Run only installed helper.')
        osrel = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
        require(osrel.get('ID', '').strip('"') == 'fedora' and osrel.get('VARIANT_ID', '').strip('"') == 'silverblue'
                and osrel.get('VERSION_ID', '').strip('"') == '45' and Path('/run/ostree-booted').exists(), 'Unsupported system.')
        d = load_discovery()
        sysmm = check_system(d)
        STORE.mkdir(mode=0o700, exist_ok=True)
        root_dir(STORE, private=True)
        require(d.mount_source(STORE) == sysmm, 'Storage registry not on encrypted system.')
        lock = os.open(STORE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            report, nodes = snapshot(d)
            choices = [(v, nodes[v['observed_path']]) for v in report['volumes'] if candidate(v, nodes[v['observed_path']])]
            if not choices:
                print('No eligible secondary LUKS volumes discovered. No changes made.')
                return 0
            print('Eligible secondary LUKS volumes (LUKS2 checked after selection):')
            for i, (v, n) in enumerate(choices, 1):
                print(f"{i}. {n['path']!r} {n['size']!r} {n['model']!r} UUID={v['luks_uuid']} {v['state']}")
            choice = input('Select a volume number, or Enter to cancel: ').strip()
            if not choice:
                print('Cancelled; no volume changed.')
                return 0
            require(choice.isascii() and choice.isdecimal() and len(choice) <= 5 and 1 <= int(choice) <= len(choices),
                    'Invalid selection.')
            v, n = choices[int(choice)-1]
            enrol(d, STORE, v['luks_uuid'], n['maj:min'])
        finally:
            os.close(lock)
    except (ValueError, OSError, KeyError, TypeError, EOFError, KeyboardInterrupt,
            subprocess.SubprocessError, getpass.GetPassWarning, RuntimeError) as e:
        # CalledProcessError includes command argv, not passphrase input. Do not print it.
        print('FAIL: ' + (str(e) if isinstance(e, ValueError) else type(e).__name__)
              + '. Stop and inspect; any pending key/header files are retained. Do not retry blindly.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

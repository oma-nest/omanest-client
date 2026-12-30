"""Container-only synthetic fixture provisioning; never a production authority."""
import json
import os
from pathlib import Path
import signal
import stat
import sys
import socket
import time
import pwd


def private_json(path, value):
    path = Path(path)
    temporary = path.with_suffix('.new')
    with open(temporary, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as out:
        json.dump(value, out)
    temporary.replace(path)


def account_seed():
    # Fictional external lifecycle authority, deliberately NOT service runtime.
    # Never derive a generation from passwd, a UID, timestamps or /proc.
    accounts = []
    for uid, name, generation in [(1001, 'fiction-a', 'a' * 32), (1002, 'fiction-b', 'b' * 32)]:
        accounts.append(dict(uid=uid, gid=2400, name=name, home='/home/' + name, generation=generation))
    private_json('/state/accounts.json', dict(version=1, test_only=True, accounts=accounts))
    private_json('/state/account-generations.json', dict(version=1, external_generation=True,
        accounts=[dict(pin=a, active=True, non_admin=True) for a in accounts]))


ACCOUNT_PATHS = dict(pins='/state/accounts.json', registry='/state/account-generations.json',
                     passwd='/etc/passwd', group='/etc/group', nss='/etc/nsswitch.conf')


def account_corrupt(target, kind):
    path = Path(ACCOUNT_PATHS[target])
    saved = path.with_name(path.name + '.identity-saved')
    assert not saved.exists()
    path.rename(saved)
    if kind == 'missing':
        return
    if kind == 'symlink':
        path.symlink_to(saved)
        return
    if kind == 'hardlink':
        os.link(saved, path)
        return
    if kind == 'fifo':
        os.mkfifo(path, 0o600)
        return
    text = saved.read_text()
    if kind == 'oversized':
        text = 'x' * 65537
    elif kind == 'malformed':
        text = '{'
    elif kind == 'duplicate-field':
        text = text.replace('{', '{"version":1,', 1)
    elif target == 'registry' and kind != 'writable':
        value = json.loads(text)
        if kind == 'generation':
            value['accounts'][0]['pin']['generation'] = 'c' * 32
        elif kind == 'revoked':
            value['accounts'][0]['active'] = False
        elif kind == 'admin':
            value['accounts'][1]['non_admin'] = False
        elif kind == 'no-authority':
            value['external_generation'] = False
        else:
            raise ValueError(kind)
        text = json.dumps(value)
    elif target == 'pins' and kind == 'generation':
        value = json.loads(text)
        value['accounts'][0]['generation'] = 'c' * 32
        text = json.dumps(value)
    elif target == 'passwd':
        if kind == 'delete':
            text = ''.join(line for line in text.splitlines(keepends=True) if not line.startswith('fiction-a:'))
        elif kind == 'reuse':
            text = text.replace('fiction-a', 'replacement-a')
        elif kind == 'home':
            text = text.replace('/home/fiction-a', '/home/replacement-a')
        elif kind == 'duplicate':
            text += 'alias:x:1001:2400::/home/alias:/bin/sh\n'
        elif kind != 'writable':
            raise ValueError(kind)
    elif target == 'group' and kind == 'admin':
        text += 'custom-admin:x:800:fiction-b\n'
    elif target == 'nss' and kind == 'external':
        text = text.replace('passwd: files', 'passwd: files systemd')
    with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as out:
        out.write(text)
    path.chmod(0o666 if kind == 'writable' else 0o600 if target in ('pins', 'registry') else 0o644)


def stall():
    """Unprivileged adversarial client; never supplies an identity to the service."""
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(3)
        peer.connect('/probe/service.sock')
        peer.sendall(b'SE')
        print('TEST STALL READY', flush=True)
        assert sys.stdin.readline() == '\n'
        raw = peer.recv(65536)
        result = json.loads(raw)
        assert result['test_only'] is True
        assert result['access_granted'] is False and result['applied'] is False
        assert result['selection'] is None
        print('STALL DENIED', flush=True)

BINARY = b'omanest-boundary-probe'


def processes(mode, uid):
    found = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmd = (entry / 'cmdline').read_bytes().split(b'\0')
            status = dict(line.split(':', 1) for line in (entry / 'status').read_text().splitlines())
            if (cmd[:3] == [BINARY, mode.encode(), b'--test-only']
                    and list(map(int, status['Uid'].split())) == [uid] * 4):
                ticks = int((entry / 'stat').read_text().rsplit(')', 1)[1].split()[19])
                found.append((int(entry.name), ticks))
        except (OSError, ValueError, KeyError):
            continue
    return found


def main():
    payload = json.load(sys.stdin)
    action = payload['action']
    if action == 'account-observed':
        user = pwd.getpwuid(payload['uid'])
        print(json.dumps(dict(uid=user.pw_uid, name=user.pw_name, home=user.pw_dir)))
    elif action == 'account-seed':
        assert os.geteuid() == 0
        account_seed()
    elif action == 'account-corrupt':
        assert os.geteuid() == 0
        account_corrupt(payload['target'], payload['kind'])
    elif action == 'account-restore':
        assert os.geteuid() == 0
        path = Path(ACCOUNT_PATHS[payload['target']])
        path.unlink(missing_ok=True)
        path.with_name(path.name + '.identity-saved').rename(path)
    elif action == 'seed':
        assert os.geteuid() == 0
        fixture = payload['fixture']
        fixture['boot_id'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        for mapping in fixture['mappings']:
            if 'pid' not in mapping:
                matches = processes('client', mapping['uid'])
                assert len(matches) == 1, 'ambiguous test process'
                mapping['pid'], mapping['start_ticks'] = matches[0]
            if 'session' not in mapping:
                proc = Path('/proc') / str(mapping['pid'])
                mapping['session'] = (dict(
                    sid=int((proc / 'stat').read_text().rsplit(')', 1)[1].split()[3]),
                    login_uid=int((proc / 'loginuid').read_text()),
                    audit_session=int((proc / 'sessionid').read_text())) if proc.exists() else
                    dict(sid=1, login_uid=4294967295, audit_session=4294967295))
        path = Path('/state/fixture.new')
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as out:
            json.dump(fixture, out)
        path.replace('/state/fixture.json')
    elif action == 'stop-service':
        assert os.geteuid() == 0
        matches = processes('serve', 0)
        assert len(matches) == 1
        os.kill(matches[0][0], signal.SIGTERM)
    elif action == 'modes':
        result = {}
        for path in ['/probe', '/probe/service.sock', '/state', '/state/fixture.json']:
            info = Path(path).lstat()
            result[path] = [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]
        print(json.dumps(result))
    elif action == 'resources':
        assert os.geteuid() == 0
        matches = processes('serve', 0)
        assert len(matches) == 1
        proc = Path('/proc') / str(matches[0][0])
        tasks = list((proc / 'task').iterdir())
        assert all(not (task / 'children').read_text().strip() for task in tasks)
        print(json.dumps(dict(threads=len(tasks), fds=len(list((proc / 'fd').iterdir())))))
    elif action == 'saturate':
        assert os.geteuid() in (1001, 1002)
        started = time.monotonic()
        peers = []
        try:
            # Keep all 16 descriptors open together. Busy UID admission must
            # neither queue these nor launch more workers, even with forged IDs.
            for index in range(16):
                peer = socket.socket(socket.AF_UNIX)
                peers.append(peer)
                peer.settimeout(.75)
                peer.connect('/probe/service.sock')
                try:
                    peer.sendall([b'SE', b'SELECT\n', b'SELECT 1002\n', b'UPDATE\n'][index % 4])
                except (BrokenPipeError, ConnectionResetError):
                    pass  # Immediate close is also fail-closed admission.
            for peer in peers:
                try:
                    raw = peer.recv(65536)
                except ConnectionResetError:
                    raw = b''
                if raw:
                    result = json.loads(raw)
                    assert result['test_only'] is True
                    assert result['access_granted'] is False and result['applied'] is False
                    assert result['selection'] is None
            assert time.monotonic() - started < .75, 'saturation waited for a worker'
        finally:
            for peer in peers:
                peer.close()
        print('SATURATION DENIED')
    elif action == 'corrupt':
        assert os.geteuid() == 0
        path = Path('/state/fixture.json')
        saved = Path('/state/fixture.saved')
        assert not saved.exists()
        path.rename(saved)
        kind = payload['kind']
        if kind == 'symlink':
            path.symlink_to(saved)
        elif kind == 'hardlink':
            os.link(saved, path)
        elif kind == 'fifo':
            os.mkfifo(path, 0o600)
        elif kind != 'missing':
            with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as out:
                out.write('x' * 65537 if kind == 'oversized' else
                          '{' if kind == 'malformed' else saved.read_text())
            if kind == 'mode':
                path.chmod(0o644)
            elif kind == 'directory':
                Path('/state').chmod(0o755)
    elif action == 'restore':
        assert os.geteuid() == 0
        Path('/state').chmod(0o700)
        Path('/state/fixture.json').unlink(missing_ok=True)
        Path('/state/fixture.saved').rename('/state/fixture.json')
    elif action == 'tamper':
        for path in ['/state/fixture.json', '/state/accounts.json', '/state/account-generations.json',
                     '/etc/passwd', '/etc/group', '/etc/nsswitch.conf', '/probe/fixture.json', '/probe/service.sock']:
            try:
                with open(path, 'w') as out:
                    out.write('tampered')
            except OSError:
                continue
            raise AssertionError('child wrote protected path')
        try:
            Path('/probe/service.sock').unlink()
        except OSError:
            pass
        else:
            raise AssertionError('child unlinked socket')
        print('protected')
    else:
        raise ValueError('unknown test action')


if __name__ == '__main__':
    if sys.argv[1:] == ['stall']:
        stall()
    else:
        assert len(sys.argv) == 1
        main()

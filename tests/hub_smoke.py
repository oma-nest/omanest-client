"""Exercise an isolated Linux Docker Hub with synthetic data. No real credentials needed."""
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time
from urllib import request

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'target/debug/omanest'
PORT = '18787'
BASE = 'http://127.0.0.1:' + PORT
HTTP = request.build_opener(request.ProxyHandler({}))


def docker(*args):
    return sp.check_output(['docker', *args], text=True).strip()


def ready():
    for _ in range(50):
        try:
            with HTTP.open(BASE + '/healthz', timeout=1) as res:
                if json.load(res)['status'] == 'ok':
                    return
        except OSError:
            time.sleep(.2)
    raise RuntimeError('test Hub never became ready')


def test(container, directory):
    ready()
    key = docker('exec', container, '/hub', 'key')
    env = dict(os.environ, OMANEST_STATE_DIR=directory,
               HTTP_PROXY='http://127.0.0.1:1', NO_PROXY='')

    def api(route, data=None):
        headers = {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'}
        req = request.Request(BASE + '/api/' + route, headers=headers,
                              data=json.dumps(data).encode() if data else None)
        with HTTP.open(req, timeout=5) as res:
            return json.load(res)

    def cli(*args, secret='', success=True, state=directory):
        proc = sp.run([CLI, *args], env=dict(env, OMANEST_STATE_DIR=state),
                      text=True, input=secret, capture_output=True, timeout=12)
        output = proc.stdout + proc.stderr
        assert key not in output and (not secret or secret not in output)
        assert (proc.returncode == 0) == success, ('unexpected exit for', args[0], proc.returncode)
        return output

    def child(name):
        return api('profiles', dict(name=name, layout='guided', dailyMinutes=60,
                                    allowedApps=['drawing'], allowedHosts=['school.example']))

    a, b = child('Test A'), child('Test B')
    child('Unassigned')
    device = api('devices', dict(name='Test PC', profileIds=[a['id'], b['id']]))
    ident = {'id': device['id']}
    invitation = api('invite', ident)['invite']
    enroll = ('enroll', '--port', PORT)
    cli(*enroll, secret=invitation)
    cli(*enroll, secret=invitation, success=False, state=directory + '/other')
    assert 'healthy' in cli('doctor')
    state = Path(directory) / 'state.json'
    assert state.stat().st_mode & 0o777 == 0o600
    token = json.loads(state.read_text())['credential']['token']
    first = cli('profiles')
    assert all(k in first for k in ['Test A','Test B','school.example','drawing'])
    assert 'Unassigned' not in first and token not in first
    assert 'Revision 1' in cli('status')
    assert token not in cli('sync')
    print('PASS enrollment, replay rejection, diagnostics and scoped two-child cache')
    before_watch = state.stat().st_ino
    watcher = sp.Popen([CLI, 'watch', '1'], env=env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
    try:
        # Observe the initial atomic write, then change policy on a later poll.
        for _ in range(40):
            if state.stat().st_ino != before_watch:
                break
            time.sleep(.1)
        else:
            raise AssertionError('watcher never completed the first poll')
        a.update(paused=True, dailyMinutes=25)
        api('profiles', a)
        for _ in range(40):
            if 'Revision 2' in cli('status'):
                break
            time.sleep(.2)
        else:
            raise AssertionError('automatic refresh failed')
        changed = cli('profiles')
        assert '25 min' in changed and '60 min' in changed and changed.count('paused') == 1
        assert api('state')['devices'][0]['applied'] == 0, 'preview falsely acknowledged enforcement'
    finally:
        watcher.terminate()
        log, _ = watcher.communicate(timeout=8)
        assert token not in log and invitation not in log
    print('PASS automatic refresh, isolated pause and no applied acknowledgement')
    cached = state.read_bytes()
    docker('stop', container)
    assert 'offline' in cli('sync', success=False).lower()
    assert state.read_bytes() == cached
    # The relative age of the last successful sync can change while offline.
    assert cli('profiles').splitlines()[3:] == changed.splitlines()[3:]
    docker('start', container)
    ready()
    cli('sync')
    api('revoke', ident)
    assert 'revoked' in cli('sync', success=False).lower()
    assert not state.exists()
    cli('profiles', success=False)
    cli(*enroll, secret=api('invite', ident)['invite'])
    print('PASS offline reads, restart, revocation cleanup and fresh enrollment')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
        container = docker('run', '-d', '--publish', '127.0.0.1:' + PORT + ':8787',
                           '--read-only', '--volume', '/data',
                           'omanest-server-hub:latest')
        try:
            test(container, directory)
        finally:
            docker('rm', '-fv', container)

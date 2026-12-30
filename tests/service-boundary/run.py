#!/usr/bin/env python3
"""Bounded, local-Docker-only synthetic service boundary smoke for Fizzy #240."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('preview_harness', HERE.parent / 'account-preview/run.py')
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)

SOURCE_PATHS = preview.RUST_SOURCES + (
    'tests/service-boundary/run.py', 'tests/service-boundary/test_run.py',
    'tests/service-boundary/helper.py', 'tests/service-boundary/compose.json',
    'tests/service-boundary/Dockerfile', 'tests/account-preview/run.py',
)


def fixture(generation=1):
    profiles = []
    mappings = []
    for uid, name, revision, minutes, paused, app, host in [
            (1001, 'a', 3, 25, True, 'drawing', 'school.example'),
            (1002, 'b', 5, 90, False, 'game', 'games.example')]:
        profiles.append(dict(id=name, revision=revision, name='Fiction ' + name.upper(),
                             layout='guided' if uid == 1001 else 'standard', dailyMinutes=minutes,
                             paused=paused, allowedApps=[app], allowedHosts=[host]))
        mappings.append(dict(uid=uid, profile_id=name, profile_revision=revision, account_generation=name * 32))
    return dict(test_only=True, generation=generation, approved=True, policy_revision=7,
                policy=dict(schemaVersion=1, deviceId='boundary-test-device', revision=7, profiles=profiles),
                mappings=mappings)


class Session:
    def __init__(self, run, service, uid, mode):
        self.run = run
        self.label = f'{service} uid {uid} {mode}'
        command = (['python3', '/harness/helper.py', 'stall'] if mode == 'stall' else
                   ['omanest-boundary-probe', mode, '--test-only'])
        self.process = subprocess.Popen(
            ['docker', '--host', run.docker_host, *run.base[1:], 'exec', '-T', '--user', f'{uid}:2400',
             '-e', 'UID=1002', '-e', 'EUID=1002', '-e', 'USER=fiction-b', '-e', 'OMANEST_UID=1002',
             service, *command],
            env=run.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        run.sessions.append(self)
        assert self.line() == {'serve': 'TEST SERVICE READY', 'client': 'TEST CLIENT READY',
                               'stall': 'TEST STALL READY'}[mode]

    def line(self):
        # Unbuffered byte reads avoid hidden read-ahead; every line has one total deadline.
        deadline = min(self.run.deadline, time.monotonic() + 10)
        data = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while len(data) <= 65536:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise RuntimeError('bounded session response timed out')
                byte = os.read(self.process.stdout.fileno(), 1)
                if not byte:
                    raise RuntimeError('test process ended unexpectedly: ' + self.label)
                if byte == b'\n':
                    return data.decode()
                data.extend(byte)
        raise RuntimeError('oversized session response')

    def select(self, expected=None, request='SELECT\n'):
        self.request(request)
        return self.result(expected)

    def request(self, request='SELECT\n'):
        self.process.stdin.write(request.encode())
        self.process.stdin.flush()

    def result(self, expected=None):
        result = json.loads(self.line())
        assert result['test_only'] is True and result['access_granted'] is False and result['applied'] is False
        assert result['signed_binding'] is False and result['independent_head_inspected'] is False
        assert result['binding_denial'] == 'signed_account_generation_and_head_binding_unavailable'
        selection = result['selection']
        if expected is None:
            assert selection is None, 'unexpected profile selection'
        else:
            assert selection is not None, 'expected synthetic selection was denied'
            assert selection['id'] == expected
            assert result['identity_inspection'] == 'matched_external_generation'
        return selection

    def close(self):
        if self.process.stdin and not self.process.stdin.closed:
            try:
                self.process.stdin.close()
            except BrokenPipeError:
                pass
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.terminate()  # Only our Docker CLI; container cleanup follows.
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        self.process.stdout.close()


class Run(preview.Run):
    def __init__(self, env, project, compose_path):
        super().__init__(env, project)
        self.base = ['docker', 'compose', '-p', project, '-f', str(compose_path)]
        self.sessions = []

    def build(self):
        result = subprocess.run(['docker', '--host', self.docker_host, *self.base[1:],
                                 'build', '--builder', 'default', 'service'],
                                env=self.env, capture_output=True, text=True,
                                timeout=min(600, self.deadline - time.monotonic()))
        if result.returncode:
            # This context contains allowlisted source and synthetic tests only.
            print((result.stdout + result.stderr)[-9000:], flush=True)
            raise RuntimeError('synthetic source build or Linux tests failed')
        for line in (result.stdout + result.stderr).splitlines():
            if 'test result:' in line:
                print(line, flush=True)
        print('PASS Linux workspace locked tests, explicit service tests, fmt, warning-denied Clippy and release build', flush=True)

    def helper(self, payload, uid=0, service='service'):
        result = self.compose('exec', '-T', '--user', f'{uid}:2400' if uid else '0:0', service,
                              'python3', '/harness/helper.py', data=json.dumps(payload))
        return result.strip()

    def seed(self, value):
        self.helper(dict(action='seed', fixture=value))

    def isolation(self):
        ids = self.compose('ps', '-q').split()
        assert len(ids) == 3
        details = json.loads(self.command(['docker', 'inspect', *ids]))
        service_id = next(d['Id'] for d in details if d['Config']['Labels']['com.docker.compose.service'] == 'service')
        for detail in details:
            h = detail['HostConfig']
            assert not h['Privileged'] and h['ReadonlyRootfs']
            assert not h['PortBindings'] and not h['CapAdd'] and 'ALL' in h['CapDrop']
            assert 'no-new-privileges:true' in h['SecurityOpt'] and h['NetworkMode'] == 'none'
            assert all(m['Type'] == 'volume' for m in detail['Mounts'])
            name = detail['Config']['Labels']['com.docker.compose.service']
            mounts = {m['Destination']: m for m in detail['Mounts']}
            expected = {'/probe', '/state', '/etc'} if name == 'service' else {'/probe', '/etc'}
            assert set(mounts) == expected
            assert mounts['/etc']['Name'] == self.project + '_accounts'
            assert mounts['/etc']['RW'] == (name == 'service')
            assert mounts['/probe']['Name'] == self.project + '_socket'
            assert mounts['/probe']['RW'] == (name == 'service')
            if name == 'service':
                assert mounts['/state']['Name'] == self.project + '_state'
            else:
                assert h['PidMode'] == 'container:' + service_id
        self.mark('isolated read-only containers; no network, ports, host mounts or added capabilities; UI socket mount read-only')

    def scenario(self):
        server = Session(self, 'service', 0, 'serve')
        a = Session(self, 'ui', 1001, 'client')
        b = Session(self, 'ui', 1002, 'client')
        a.select()
        self.mark('missing service fixture denied')
        self.seed(fixture())
        a.select()  # passwd/proc alone cannot prove an account incarnation.
        self.helper(dict(action='account-seed'))
        for uid, name in [(1001, 'fiction-a'), (1002, 'fiction-b')]:
            assert json.loads(self.helper(dict(action='account-observed', uid=uid), uid, 'ui')) == dict(uid=uid, name=name, home='/home/' + name)
        assert a.select('a')['paused'] is True
        assert b.select('b')['dailyMinutes'] == 90
        a.select('a')
        self.mark('kernel peers 1001→A, 1002→B, 1001→A despite spoofed identity environment')
        baseline = json.loads(self.helper(dict(action='resources')))
        assert baseline['threads'] == 3, 'service must have only acceptor and two fixed workers'
        started = time.monotonic()
        stalled = Session(self, 'ui', 1001, 'stall')
        # Let the accepted partial request enter its read, without sending EOF.
        time.sleep(.15)
        b.select('b')
        elapsed = time.monotonic() - started
        assert elapsed < 1.5, f'UID 1002 blocked behind stalled UID 1001: {elapsed:.3f}s'
        assert self.helper(dict(action='saturate'), 1001, 'ui') == 'SATURATION DENIED'
        a.select()  # Even the pinned process fails closed while its UID is busy.
        b.select('b')
        occupied = json.loads(self.helper(dict(action='resources')))
        assert occupied['threads'] == 3 and occupied['fds'] <= baseline['fds'] + 3
        assert time.monotonic() - started < 2, 'saturation checks exceeded stalled read window'
        stalled.process.stdin.write(b'\n')
        stalled.process.stdin.flush()
        assert stalled.line() == 'STALL DENIED'
        stalled.close()
        a.select('a')
        self.mark(f'UID 1002 selected during UID 1001 partial-request stall in {elapsed:.3f}s (<1.5s, read deadline 2s)')
        # Saturate both reserved slots, then verify recovery without a restart.
        stalls = [Session(self, 'ui', uid, 'stall') for uid in (1001, 1002)]
        for uid in (1001, 1002):
            assert self.helper(dict(action='saturate'), uid, 'ui') == 'SATURATION DENIED'
        occupied = json.loads(self.helper(dict(action='resources')))
        assert occupied['threads'] == 3 and occupied['fds'] <= baseline['fds'] + 5
        for stalled in stalls:
            stalled.process.stdin.write(b'\n')
            stalled.process.stdin.flush()
            assert stalled.line() == 'STALL DENIED'
            stalled.close()
        self.select_pair(a, b, 'a', 'b')
        recovered = json.loads(self.helper(dict(action='resources')))
        assert recovered == baseline, 'worker/descriptor growth after saturation'
        self.mark('one/both UID slots saturated: bounded descriptors, exactly two workers, no child processes, prompt fail-closed excess connections and recovery')
        modes = json.loads(self.helper(dict(action='modes')))
        assert modes == {'/probe': [0, 2400, 0o2750], '/probe/service.sock': [0, 2400, 0o660],
                         '/state': [0, 0, 0o700], '/state/fixture.json': [0, 0, 0o600]}
        for uid in [1001, 1002]:
            assert self.helper(dict(action='tamper'), uid, 'ui') == 'protected'
            assert self.helper(dict(action='tamper'), uid, 'service') == 'protected'
        for kind in ['missing', 'mode', 'directory', 'symlink', 'hardlink', 'fifo', 'oversized', 'malformed']:
            self.helper(dict(action='corrupt', kind=kind))
            self.select_pair(a, b)
            self.helper(dict(action='restore'))
            a.select('a')
        self.mark('missing/unsafe/malformed/oversized service inputs deny without cached fallback')
        for uid in [0, 1003]:
            print(f'Checking kernel peer rejection: UID {uid}', flush=True)
            other = Session(self, 'ui', uid, 'client')
            other.select()
            other.close()
        # A different process with the SAME UID is deliberately not approved.
        other = Session(self, 'ui', 1001, 'client')
        other.select()
        other.close()
        a.close()
        print('Checking pinned admin-group process', flush=True)
        admin = Session(self, 'admin', 1001, 'client')
        self.seed(fixture(2))  # Pin this actual process: its admin group must still deny.
        admin.select()
        admin.close()
        a = Session(self, 'ui', 1001, 'client')
        a.select()  # old same-UID pin cannot approve a new process
        self.seed(fixture(3))
        for raw in ['SELECT 1002\n', '{"uid":1002}\n', 'UPDATE\n']:
            a.select(request=raw)
        self.compose('exec', '-T', '--user', '1001:2400', 'ui', 'omanest-boundary-probe',
                     'client', '--test-only', '--uid', '1002', success=False)
        a.select('a')
        self.mark('root/unknown/admin-group/unpinned same-UID process and identity/update requests denied; tampering blocked')
        generation = 3
        for mutation in ['duplicate_uid', 'duplicate_profile', 'foreign_device', 'foreign_profile',
                         'stale_policy', 'stale_profile', 'rollback_policy', 'rollback_profile',
                         'invalid_mapping_newer_policy', 'absent', 'revoked', 'reuse',
                         'session', 'login_uid', 'audit_session', 'account_generation']:
            generation += 1
            value = fixture(generation)
            if mutation == 'duplicate_uid':
                value['mappings'][1]['uid'] = 1001
            elif mutation == 'duplicate_profile':
                value['mappings'][1]['profile_id'] = 'a'
            elif mutation == 'foreign_device':
                value['policy']['deviceId'] = 'foreign'
            elif mutation == 'foreign_profile':
                value['mappings'][1]['profile_id'] = 'foreign'
            elif mutation == 'stale_policy':
                value['policy_revision'] = 6
            elif mutation == 'stale_profile':
                value['mappings'][1]['profile_revision'] = 4
            elif mutation == 'rollback_policy':
                value['policy']['revision'] = value['policy_revision'] = 6
            elif mutation == 'rollback_profile':
                value['policy']['revision'] = value['policy_revision'] = 8
                value['policy']['profiles'][1]['revision'] = value['mappings'][1]['profile_revision'] = 4
            elif mutation == 'invalid_mapping_newer_policy':
                value['policy']['revision'] = value['policy_revision'] = 8
                value['mappings'][1]['profile_id'] = 'foreign'
            elif mutation == 'absent':
                value['mappings'] = []
            elif mutation == 'revoked':
                value['approved'] = False
            elif mutation in ('session', 'login_uid', 'audit_session'):
                value['mappings'][0]['session'] = dict(sid=999999, login_uid=1002 if mutation == 'login_uid' else 4294967295,
                                                     audit_session=1 if mutation == 'audit_session' else 4294967295)
            elif mutation == 'account_generation':
                value['mappings'][0]['account_generation'] = 'c' * 32
            else:
                value['mappings'][0].update(pid=999999, start_ticks=1)
            self.seed(value)
            self.select_pair(a, b)
            # A rejected higher generation must not poison either history anchor.
            # Keep the same server and client processes throughout correction.
            print(f'Checking same-generation correction: {mutation}', flush=True)
            self.seed(fixture(generation))
            self.select_pair(a, b, 'a', 'b')
        self.mark('invalid higher-generation fixtures deny; corrected same-generation fixtures select without restart, including other UID process pins and policy history')
        self.seed(fixture(1))
        a.select()
        changed = fixture(generation)
        changed['mappings'] = changed['mappings'][:1]  # valid alone, but conflicts with accepted bytes
        self.seed(changed)
        a.select()
        self.seed(fixture(generation))
        a.select('a')
        b.select('b')
        self.mark('true generation rollback and changed previously valid same-generation fixture deny; exact accepted fixture still selects')
        generation += 1
        self.seed(fixture(generation))
        a.select('a')
        self.helper(dict(action='stop-service'))
        server.close()
        server = Session(self, 'service', 0, 'serve')
        a.select('a')
        generation += 1
        revoked = fixture(generation)
        revoked['approved'] = False
        self.seed(revoked)
        a.select()
        b.select()
        self.helper(dict(action='stop-service'))
        server.close()
        server = Session(self, 'service', 0, 'serve')
        a.select()
        b.select()
        self.mark('in-process generation rollback denied; restart reads protected current fixture and retains revocation')
        self.seed(fixture(generation + 1))
        a.select('a')
        server = self.account_scenarios(a, b, server, generation + 1)
        # Exercise the real monotonic two-minute ceiling; never change the host clock.
        expires = time.monotonic() + 121
        while time.monotonic() < expires:
            time.sleep(min(10, expires - time.monotonic()))
        a.select()
        b.select()
        self.mark('actual two-minute monotonic probe expiry denies both UIDs with intact fixture')
        # No Hub or network exists: even offline successful selection always grants nothing.
        self.helper(dict(action='stop-service'))
        server.close()
        a.close()
        b.close()
        self.mark('networkless selection only; every response access_granted=false and applied=false; no ACK path')

    def account_scenarios(self, a, b, server, generation):
        for target in ('pins', 'registry'):
            for kind in ('missing', 'writable', 'symlink', 'hardlink', 'fifo', 'oversized', 'malformed', 'duplicate-field'):
                self.helper(dict(action='account-corrupt', target=target, kind=kind))
                self.select_pair(a, b)
                self.helper(dict(action='account-restore', target=target))
                a.select('a')
        for target, kind in [('passwd', 'delete'), ('passwd', 'reuse'), ('passwd', 'home'), ('passwd', 'duplicate'),
                             ('passwd', 'writable'), ('group', 'admin'), ('nss', 'external'),
                             ('registry', 'admin'), ('registry', 'no-authority')]:
            self.helper(dict(action='account-corrupt', target=target, kind=kind))
            if kind == 'reuse':
                assert json.loads(self.helper(dict(action='account-observed', uid=1001))) == dict(uid=1001, name='replacement-a', home='/home/replacement-a')
            self.select_pair(a, b)
            self.helper(dict(action='account-restore', target=target))
            self.select_pair(a, b, 'a', 'b')
        self.mark('actual container passwd deletion/reused UID/name/home/duplicate, inactive admin membership and unsupported NSS deny; unsafe account pins/registry deny')
        # Byte-identical passwd after delete/recreate cannot reveal incarnation.
        # A fictional external lifecycle authority advances the current token.
        self.helper(dict(action='account-corrupt', target='passwd', kind='delete'))
        self.select_pair(a, b)
        self.helper(dict(action='account-restore', target='passwd'))
        self.helper(dict(action='account-corrupt', target='registry', kind='generation'))
        self.select_pair(a, b)
        self.helper(dict(action='stop-service'))
        server.close()
        server = Session(self, 'service', 0, 'serve')
        self.select_pair(a, b)
        # Even refreshing account pins cannot refresh an old process fixture.
        self.helper(dict(action='account-corrupt', target='pins', kind='generation'))
        self.select_pair(a, b)
        self.helper(dict(action='account-restore', target='pins'))
        self.helper(dict(action='account-restore', target='registry'))
        self.select_pair(a, b, 'a', 'b')
        self.helper(dict(action='account-corrupt', target='registry', kind='revoked'))
        self.select_pair(a, b)
        self.helper(dict(action='stop-service'))
        server.close()
        server = Session(self, 'service', 0, 'serve')
        self.select_pair(a, b)
        # Fictional lifecycle refresh after revocation/restart: advance both
        # protected account records, then explicitly refresh the process fixture.
        # Restoring registry bytes only prepares the helper's next mutation;
        # no selection is attempted until the new generation is installed.
        self.helper(dict(action='account-restore', target='registry'))
        self.helper(dict(action='account-corrupt', target='registry', kind='generation'))
        self.helper(dict(action='account-corrupt', target='pins', kind='generation'))
        self.select_pair(a, b)  # Existing process fixture still pins old generation.
        refreshed = fixture(generation + 1)
        refreshed['mappings'][0]['account_generation'] = 'c' * 32
        self.seed(refreshed)
        self.select_pair(a, b, 'a', 'b')
        self.helper(dict(action='stop-service'))
        server.close()
        server = Session(self, 'service', 0, 'serve')
        self.select_pair(a, b, 'a', 'b')
        # Use a newer fixture revision so denial tests the old account generation,
        # not just the volatile fixture rollback/conflicting-bytes check.
        self.seed(fixture(generation + 2))
        self.select_pair(a, b)
        refreshed['generation'] = generation + 2
        self.seed(refreshed)
        self.select_pair(a, b, 'a', 'b')
        self.mark('external generation mismatch and registry revocation deny across service restart; old fixture cannot inherit refreshed account pins')
        self.mark('refreshed fictional account/process generation selects after revocation/restart without grant; stale account generation at newer fixture revision still denies; corrected same revision selects')
        return server

    @staticmethod
    def select_pair(a, b, expected_a=None, expected_b=None):
        # Both requests are in flight before either response is consumed.
        a.request()
        b.request()
        a.result(expected_a)
        b.result(expected_b)

    def cleanup(self):
        session_errors = []
        for session in self.sessions:
            try:
                session.close()
            except (OSError, subprocess.SubprocessError) as error:
                session_errors.append(type(error).__name__)
        self.compose('down', '--volumes', '--remove-orphans', '--rmi', 'all', '--timeout', '3',
                     timeout=60, cleanup=True)
        label = 'label=com.docker.compose.project=' + self.project
        for args in [['ps', '-aq'], ['volume', 'ls', '-q'], ['network', 'ls', '-q']]:
            assert not self.command(['docker', *args, '--filter', label], timeout=10, cleanup=True).strip()
        tag = self.project + '-probe:latest'
        assert not self.command(['docker', 'image', 'ls', '-q', '--filter', 'reference=' + tag],
                                timeout=10, cleanup=True).strip()
        if session_errors:
            raise RuntimeError('session cleanup failed; project resource readback completed')
        self.mark('exact project container/volume/network/image readback empty after scoped cleanup')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-source', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    preview.invalidate_report(args.report)
    if not args.client_source.is_absolute() or not args.client_source.is_dir():
        parser.error('explicit absolute source directory required')
    env = preview.local_docker_environment(os.environ)  # before scratch/staging
    project = 'omanest-boundary-240-' + uuid.uuid4().hex[:12]
    def interrupted(_signal, _frame):
        raise RuntimeError('integration interrupted')
    for sig in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]:
        signal.signal(sig, interrupted)
    with tempfile.TemporaryDirectory(prefix=project + '-', dir=preview.scratch_root()) as temporary:
        source = Path(temporary)
        fingerprint = preview.stage(args.client_source, source, SOURCE_PATHS)
        env.update(TEST_PROJECT=project, CLIENT_CONTEXT=str(source))
        run = Run(env, project, source / 'tests/service-boundary/compose.json')
        print('Project: ' + project, flush=True)
        print('Source SHA-256: ' + fingerprint, flush=True)
        try:
            run.compose('config', '-q')
            run.build()
            run.compose('up', '-d', '--no-build', '--pull', 'never', timeout=60)
            run.isolation()
            run.scenario()
        finally:
            run.cleanup()
        report = dict(project=project, source_sha256=fingerprint,
            passed=run.passed, limits='TEST ONLY selection; no authenticated policy, access grant, ACK, enforcement, login integration or durable anti-rollback')
    preview.write_report(args.report, report)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAIL service-boundary probe: ' + str(error), flush=True)
        raise SystemExit(1) from None

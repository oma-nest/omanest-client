#!/usr/bin/env python3
"""Bounded Docker-only #240 preview integration; no host ports or installations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import subprocess
import tempfile
import time
import uuid
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent

# Exact reviewed paths, never extension/directory globs. New build inputs need
# an explicit review here; unrelated scratch files must not enter Docker contexts.
RUST_SOURCES = (
    'Cargo.toml', 'Cargo.lock',
    'crates/omanest-agent/Cargo.toml',
    'crates/omanest-agent/src/lib.rs',
    'crates/omanest-agent/src/preview.rs',
    'crates/omanest-agent/src/preview/tests.rs',
    'crates/omanest-api/Cargo.toml',
    'crates/omanest-api/src/lib.rs',
    'crates/omanest-api/src/preview.rs',
    'crates/omanest-boundary-probe/Cargo.toml',
    'crates/omanest-boundary-probe/src/accounts.rs',
    'crates/omanest-boundary-probe/src/accounts/tests.rs',
    'crates/omanest-boundary-probe/src/lib.rs',
    'crates/omanest-boundary-probe/src/linux.rs',
    'crates/omanest-boundary-probe/src/main.rs',
    'crates/omanest-boundary-probe/src/tests.rs',
    'crates/omanest-cli/Cargo.toml',
    'crates/omanest-cli/src/main.rs',
    'crates/omanest-cli/tests/cli.rs',
    'crates/omanest-core/Cargo.toml',
    'crates/omanest-core/src/account_binding.rs',
    'crates/omanest-core/src/account_binding/tests.rs',
    'crates/omanest-core/src/lib.rs',
    'crates/omanest-input-verifier/Cargo.toml',
    'crates/omanest-input-verifier/src/freshness/mod.rs',
    'crates/omanest-input-verifier/src/freshness/service.rs',
    'crates/omanest-input-verifier/src/freshness/service/tests.rs',
    'crates/omanest-input-verifier/src/freshness/tests.rs',
    'crates/omanest-input-verifier/src/lib.rs',
    'crates/omanest-input-verifier/src/tests.rs',
    'crates/omanest-input-verifier/tests/service_api.rs',
)
CLIENT_SOURCES = RUST_SOURCES + (
    'tests/account-preview/run.py', 'tests/account-preview/test_run.py',
    'tests/account-preview/helper.py', 'tests/account-preview/relay.py',
    'tests/account-preview/Desktop.Dockerfile',
)
HUB_SOURCES = (
    '.dockerignore', 'Dockerfile', 'go.mod', 'go.sum',
    'backup.go', 'backup_unsupported.go', 'backup_test.go',
    'backup_acl_darwin_test.go', 'backup_finalize_test.go',
    'bindings.go', 'bindings_test.go', 'bindings_atomic_test.go',
    'bindings_http_test.go', 'bindings_migration_test.go',
    'bindings_restore_test.go', 'bindings_snapshot_test.go',
    'hub.go', 'hub_test.go', 'main.go', 'parent.go', 'parent_test.go',
    'parent_atomic_test.go', 'parent_cli_test.go', 'parent_get_test.go',
    'parent_restore_test.go', 'storage.go', 'storage_test.go',
    'storage_unsupported.go', 'web/app.js', 'web/index.html', 'web/style.css',
)


def scratch_root():
    """Use only private scratch under the effective account's trusted home."""
    try:
        uid = os.geteuid()
        home_text = os.environ.get('HOME', '')
        home = Path(home_text)
        if (not home.is_absolute() or str(home) != home_text or '..' in home.parts
                or home_text != pwd.getpwuid(uid).pw_dir):
            raise ValueError

        def check(path, owners, private=False):
            info = path.lstat()  # Never follow a symlink, including a home alias.
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners
                    or info.st_mode & 0o022
                    or (private and stat.S_IMODE(info.st_mode) != 0o700)):
                raise ValueError

        # Validate parents before creating anything. Other accounts must not be
        # able to replace a path component; root and this account are trusted.
        for parent in reversed(home.parents):
            check(parent, (0, uid))
        check(home, (uid,))
        path = home
        for name in ['.hermes', 'cache', 'scratch']:
            path = path / name
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            check(path, (uid,), private=name == 'scratch')
        return path
    except (OSError, ValueError, KeyError):
        # Never repair an unsafe existing directory or fall back to system temp.
        raise RuntimeError('scratch root must be private, owned and under a trusted home') from None


class DockerPreflightError(RuntimeError):
    """Only fixed, nonsecret diagnostics may cross this boundary."""


def local_docker_environment(environment):
    """Resolve with the caller's environment before staging; pin the local daemon."""
    env = dict(environment)

    def command(args, environment, phase):
        try:
            result = subprocess.run(args, env=environment, text=True, capture_output=True,
                                    timeout=10, check=True)
            if result.returncode:
                raise DockerPreflightError('local Docker preflight: ' + phase + ' failed')
            return result.stdout
        except (OSError, subprocess.SubprocessError, UnicodeError):
            raise DockerPreflightError('local Docker preflight: ' + phase + ' failed or timed out') from None

    # No daemon contact: let this installed CLI resolve its effective context,
    # including DOCKER_HOST, DOCKER_CONTEXT and DOCKER_CONFIG precedence.
    raw = command(['docker', 'context', 'inspect'], env, 'effective context inspection')
    try:
        contexts = json.loads(raw)
        if not isinstance(contexts, list) or len(contexts) != 1:
            raise ValueError
        context = contexts[0]
        if not isinstance(context['Name'], str) or not context['Name'].strip():
            raise ValueError
        host = context['Endpoints']['docker']['Host']
    except (ValueError, KeyError, TypeError):
        raise DockerPreflightError('local Docker preflight: malformed effective context') from None

    def socket_path(endpoint):
        try:
            if not isinstance(endpoint, str) or any(c.isspace() or ord(c) < 32 for c in endpoint):
                raise ValueError
            url = urlsplit(endpoint)
            if (url.scheme != 'unix' or url.netloc or not url.path.startswith('/')
                    or url.path.startswith('//') or url.query or url.fragment
                    or '%' in endpoint or endpoint != 'unix://' + url.path):
                raise ValueError
            return Path(url.path)
        except ValueError:
            raise DockerPreflightError('local Docker preflight: only an absolute local Unix socket is allowed') from None

    # Refuse explicit nonlocal settings even when another setting masks them.
    if env.get('DOCKER_HOST'):
        socket_path(env['DOCKER_HOST'])
    path = socket_path(host)
    try:
        is_socket = stat.S_ISSOCK(path.stat().st_mode)
    except OSError:
        raise DockerPreflightError('local Docker preflight: Unix socket is missing or inaccessible') from None
    if not is_socket:
        raise DockerPreflightError('local Docker preflight: endpoint is not a Unix socket')

    # Freeze the endpoint, not the mutable context name. Compose/buildx must use
    # the built-in daemon builder, never an inherited remote builder or .env.
    for name in ['DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH',
                 'BUILDKIT_HOST', 'COMPOSE_ENV_FILES']:
        env.pop(name, None)
    env.update(DOCKER_HOST=host, BUILDX_BUILDER='default', COMPOSE_BAKE='false',
               COMPOSE_DISABLE_ENV_FILE='1')
    version = command(['docker', '--host', host, 'info', '--format', '{{.ServerVersion}}'],
                      env, 'local daemon availability check')
    if not version.strip():
        raise DockerPreflightError('local Docker preflight: local daemon returned no server version')
    return env


def stage(source, destination, paths):
    """Allowlisted source snapshot, including uncommitted bytes; never export .git/state."""
    files = []
    for name in sorted(set(paths)):
        relative = Path(name)
        if (relative.is_absolute() or '..' in relative.parts or str(relative) != name
                or any(c in name for c in '*?[]') or not relative.parts):
            raise RuntimeError('source allowlist requires exact relative paths')
        file = source / relative
        # Check every component, including in-tree directory aliases. Missing or
        # nonregular required inputs fail before any source bytes are copied.
        for component in (file, *file.parents):
            if component == source:
                break
            if component.is_symlink():
                raise RuntimeError('source symlink rejected')
        if not file.is_file() or source not in file.resolve().parents:
            raise RuntimeError('required source file missing or unsafe')
        files.append(file)
    digest = hashlib.sha256()
    for file in files:
        relative = file.relative_to(source)
        raw = file.read_bytes()
        digest.update(str(relative).encode() + b'\0' + raw + b'\0')
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return digest.hexdigest()


def invalidate_report(path):
    """A failed rerun must not leave a previous success at its report path."""
    if path is not None:
        path.unlink(missing_ok=True)


def write_report(path, report):
    """Publish complete JSON by same-directory atomic replacement after cleanup."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                                         prefix='.' + path.name + '-', suffix='.tmp',
                                         dir=path.parent, delete=False) as out:
            temporary = Path(out.name)
            out.write(json.dumps(report, indent=2) + '\n')
            out.flush()
            os.fsync(out.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class Run:
    def __init__(self, env, project):
        self.env = dict(env)
        self.docker_host = self.env['DOCKER_HOST']
        self.project = project
        self.deadline = time.monotonic() + 900
        self.base = ['docker', 'compose', '-p', project, '-f', str(HERE / 'compose.json')]
        self.secrets = []
        self.passed = []

    def command(self, args, *, data='', success=True, timeout=20, cleanup=False, combined=False):
        budget = timeout if cleanup else min(timeout, self.deadline - time.monotonic())
        if budget <= 0:
            raise RuntimeError('integration deadline exceeded')
        if args[0] == 'docker':
            args = ['docker', '--host', self.docker_host, *args[1:]]
        result = subprocess.run(args, input=data, text=True, capture_output=True,
                                env=self.env, timeout=budget)
        if (result.returncode == 0) != success:
            # Commands may return secrets; never include stdout/stderr in failures.
            raise RuntimeError('unexpected subprocess exit during current test phase')
        return result.stdout + result.stderr if combined else result.stdout

    def compose(self, *args, **kwargs):
        return self.command(self.base + list(args), **kwargs)

    def helper(self, payload, *, uid=1001, service='desktop'):
        raw = self.compose('exec', '-T', '--user', f'{uid}:{uid}', service,
                           'python3', '/harness/helper.py', data=json.dumps(payload))
        return json.loads(raw) if raw else None

    def api(self, route, token='', data=None, service='desktop'):
        return self.helper(dict(action='api', route=route, token=token, data=data), service=service)

    def local(self, *args, secret='', success=True):
        return self.compose('exec', '-T', 'hub', '/hub', *map(str, args),
                            data=secret, success=success).strip()

    def cli(self, *args, uid=1001, service='desktop', secret='', success=True, spoof=False):
        env = ['-e', f'OMANEST_STATE_DIR=/state/{uid}', '-e', 'HTTP_PROXY=http://127.0.0.1:1',
               '-e', 'HTTPS_PROXY=http://127.0.0.1:1', '-e', 'ALL_PROXY=http://127.0.0.1:1', '-e', 'NO_PROXY=']
        if spoof:
            env += ['-e', 'UID=1002', '-e', 'EUID=1002', '-e', 'USER=fiction-b', '-e', 'OMANEST_UID=1002']
        result = self.command(self.base + ['exec', '-T', '--user', f'{uid}:{uid}', *env,
                                         service, 'omanest', *args], data=secret, success=success, combined=True)
        if any(s and s in result for s in self.secrets + [secret]):
            raise RuntimeError('secret in CLI output')
        if args[0] == 'account-preview' and len(args) == 1:
            assert 'PREVIEW NOT ENFORCED' in result
            if not success:
                assert 'Fiction ' not in result and 'Apps:' not in result
        return result

    def mark(self, text):
        self.passed.append(text)
        print('PASS ' + text, flush=True)

    def ready(self):
        for _ in range(30):
            try:
                if self.api('/healthz')['status'] == 'ok':
                    return
            except RuntimeError:
                pass
            time.sleep(.2)
        raise RuntimeError('isolated Hub did not become ready')

    def enroll(self, session, device, service='desktop'):
        invitation = self.api('/api/invite', session, {'id': device['id']})['invite']
        self.secrets.append(invitation)
        self.cli('enroll', secret=invitation, service=service)
        state = self.helper({'action': 'read-state'}, service=service)
        self.secrets.append(state['credential']['token'])
        return state

    def inspect(self, key, device):
        return json.loads(self.local('bindings-inspect', device['id'], secret=key))

    def approve(self, key, device, pairs, *, expected=None, policy=None, success=True):
        snapshot = self.inspect(key, device)
        args = ['bindings-approve', device['id'],
                snapshot['policyRevision'] if policy is None else policy,
                snapshot['approvalRevision'] if expected is None else expected]
        for uid, profile in pairs:
            args += [uid, profile['id'], profile['revision']]
        self.local(*args, secret=key, success=success)

    def scenario(self):
        self.ready()
        key = self.local('key')
        self.secrets.append(key)
        code = self.local('setup-code')
        self.secrets.append(code)
        self.local('claim', 'UTC', secret=code)
        session = self.local('login', secret=key)
        self.secrets.append(session)

        def profile(name, layout, minutes, app, site):
            return self.api('/api/profiles', session, dict(name=name, layout=layout,
                dailyMinutes=minutes, allowedApps=[app], allowedHosts=[site]))

        a = profile('Fiction A', 'guided', 60, 'drawing', 'school.example')
        b = profile('Fiction B', 'standard', 90, 'game', 'games.example')
        s = profile('Fiction Sibling', 'standard', 40, 'puzzle', 'sibling.example')
        main = self.api('/api/devices', session, dict(name='Fiction shared desktop', profileIds=[a['id'], b['id']]))
        sibling = self.api('/api/devices', session, dict(name='Fiction sibling desktop', profileIds=[s['id']]))
        state = self.enroll(session, main)
        # Only these synthetic credentials are duplicated, inside disposable volumes.
        self.helper({'action': 'seed-fictional-state', 'state': state}, uid=1002)
        sibling_state = self.enroll(session, sibling, 'sibling')
        for uid in [1001, 1002, 0, 1003]:
            self.cli('account-preview', uid=uid, success=False)
        self.mark('claimed Hub; missing approvals/enrollment and kernel UID 0 denied')

        self.approve(key, main, [(1001, a), (1002, b)])
        self.approve(key, sibling, [(1001, s)])
        for uid, name, minutes, app, site, excluded in [
            (1001, 'Fiction A', 60, 'drawing', 'school.example', 'Fiction B'),
            (1002, 'Fiction B', 90, 'game', 'games.example', 'Fiction A'),
            (1001, 'Fiction A', 60, 'drawing', 'school.example', 'Fiction B'),
        ]:
            out = self.cli('account-preview', uid=uid, spoof=True)
            assert all(v in out for v in [name, f'{minutes} min/day', app, site])
            assert excluded not in out and 'Fiction Sibling' not in out
        self.cli('account-preview', '--uid', '1002', success=False)
        for uid in [0, 1003]:
            self.helper({'action': 'seed-fictional-state', 'state': state}, uid=uid)
        assert 'root caller' in self.cli('account-preview', uid=0, success=False, spoof=True)
        self.cli('account-preview', uid=1003, success=False)
        assert 'Fiction Sibling' in self.cli('account-preview', service='sibling')
        self.mark('actual CLI selects 1001→A, 1002→B, 1001→A; identity env/args ignored or rejected')

        before = self.inspect(key, main)
        self.approve(key, main, [(1001, a), (1002, b)], expected=0, success=False)
        self.approve(key, main, [(1001, a), (1001, b)], success=False)
        self.approve(key, main, [(1001, a), (1002, a)], success=False)
        self.approve(key, main, [(1001, s)], success=False)
        assert self.inspect(key, main) == before
        assert 'Fiction A' in self.cli('account-preview')
        # Swap only synthetic local state to prove foreign device data cannot fall
        # through to main-device approvals. The server scopes GET by token.
        foreign = dict(state, credential=dict(sibling_state['credential'], deviceId=main['id']))
        self.helper({'action': 'seed-fictional-state', 'state': foreign})
        self.cli('account-preview', success=False)
        self.helper({'action': 'seed-fictional-state', 'state': state})
        self.mark('stale/duplicate/sibling writes rejected; foreign token/device mismatch denied')

        a['paused'], a['dailyMinutes'] = True, 25
        a = self.api('/api/profiles', session, a)
        for uid in [1001, 1002]:
            self.cli('account-preview', uid=uid, success=False)
        self.approve(key, main, [(1001, a), (1002, b)], policy=1, success=False)
        self.approve(key, main, [(1001, a), (1002, b)])
        out = self.cli('account-preview')
        assert '25 min/day' in out and 'paused' in out
        assert '90 min/day' in self.cli('account-preview', uid=1002)
        assert 'Fiction Sibling' in self.cli('account-preview', service='sibling')
        self.mark('policy update invalidates whole set; refreshed exact pins preserve A pause and B rules')

        current = self.inspect(key, main)
        self.local('bindings-revoke', main['id'], current['approvalRevision'], secret=key)
        for uid in [1001, 1002]:
            self.cli('account-preview', uid=uid, success=False)
        self.approve(key, main, [(1001, a), (1002, b)], expected=current['approvalRevision'], success=False)
        self.approve(key, main, [(1001, a)])  # complete replacement deliberately omits B
        self.cli('account-preview', uid=1002, success=False)
        assert 'Fiction A' in self.cli('account-preview')
        self.approve(key, main, [(1001, a), (1002, b)])
        self.mark('revocation and omitted UID deny selection; stale approval cannot resurrect set')

        # Old commands/state schema still work; preview itself never saves an approval/cache.
        assert self.helper({'action': 'read-state'}) == state
        assert self.helper({'action': 'read-state'}, uid=1002) == state
        assert 'Fiction A' in self.cli('profiles') and 'Fiction B' in self.cli('profiles')
        self.cli('sync')
        self.cli('sync', uid=1002)
        before_offline = self.helper({'action': 'read-state'})
        self.compose('stop', '--timeout', '3', 'hub')
        for uid in [1001, 1002]:
            self.cli('account-preview', uid=uid, success=False)
            assert 'Fiction A' in self.cli('profiles', uid=uid)
        assert self.helper({'action': 'read-state'}) == before_offline
        self.compose('start', 'hub')
        self.ready()
        assert 'Fiction A' in self.cli('account-preview')
        assert 'Fiction B' in self.cli('account-preview', uid=1002)
        self.mark('offline preview denied despite readable cache; restart retains current approved mappings')

        self.api('/api/revoke', session, {'id': main['id']})
        self.cli('account-preview', success=False)
        self.cli('account-preview', uid=1002, success=False)
        self.cli('sync', success=False)  # existing sync clears denied enrollment
        replacement = self.enroll(session, main)
        self.cli('account-preview', success=False)
        self.helper({'action': 'seed-fictional-state', 'state': replacement}, uid=1002)
        self.cli('account-preview', uid=1002, success=False)
        self.approve(key, main, [(1001, a), (1002, b)])
        assert 'Fiction A' in self.cli('account-preview')
        assert 'Fiction B' in self.cli('account-preview', uid=1002)
        assert 'Fiction Sibling' in self.cli('account-preview', service='sibling')
        devices = self.api('/api/state', session)['devices']
        assert len(devices) == 2 and all(d['applied'] == 0 for d in devices)
        self.mark('device revocation/re-enrollment requires fresh approval; sibling unaffected; applied ACKs remain zero')

    def isolation(self):
        ids = self.compose('ps', '-q').split()
        assert len(ids) == 3
        details = json.loads(self.command(['docker', 'inspect', *ids]))
        for detail in details:
            config = detail['HostConfig']
            assert not config['Privileged'] and config['ReadonlyRootfs']
            assert not config['PortBindings'] and not config['CapAdd']
            assert 'ALL' in config['CapDrop']
            assert 'no-new-privileges:true' in config['SecurityOpt']
            assert all(m['Type'] == 'volume' for m in detail['Mounts'])
            assert all(n.startswith(self.project + '_') for n in detail['NetworkSettings']['Networks'])
        networks = json.loads(self.command(['docker', 'network', 'inspect', self.project + '_test']))
        assert networks[0]['Internal']
        self.mark('three read-only containers, internal network, no host ports/binds/socket/privilege/cap additions')

    def cleanup(self):
        self.compose('down', '--volumes', '--remove-orphans', '--rmi', 'all', '--timeout', '3',
                     timeout=60, cleanup=True)
        label = 'label=com.docker.compose.project=' + self.project
        for args in [['ps', '-aq'], ['volume', 'ls', '-q'], ['network', 'ls', '-q']]:
            assert not self.command(['docker', *args, '--filter', label], timeout=10, cleanup=True).strip()
        # Compose's two project tags (sibling shares desktop); build labels may
        # survive in cache, so read back exact references, not image labels/IDs.
        for service in ['hub', 'desktop']:
            tag = f'{self.project}-{service}:latest'
            remaining = self.command(['docker', 'image', 'ls', '-q', '--filter', 'reference=' + tag],
                                     timeout=10, cleanup=True)
            if remaining.strip():
                raise RuntimeError('project image tag remains after cleanup')
        self.mark('project-scoped containers, networks, volumes and image tags cleaned up')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-source', required=True, type=Path)
    parser.add_argument('--hub-source', required=True, type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    invalidate_report(args.report)
    for path in [args.client_source, args.hub_source]:
        if not path.is_absolute() or not path.is_dir():
            parser.error('source paths must be existing absolute directories')
    env = local_docker_environment(os.environ)
    project = 'omanest-240-' + uuid.uuid4().hex[:12]
    def interrupted(_signum, _frame):
        raise RuntimeError('integration interrupted')
    for sig in [signal.SIGTERM, signal.SIGINT, signal.SIGHUP]:
        signal.signal(sig, interrupted)
    with tempfile.TemporaryDirectory(prefix=project + '-', dir=scratch_root()) as temporary:
        temp = Path(temporary)
        client, hub = temp / 'client', temp / 'hub'
        fingerprints = {
            'client': stage(args.client_source, client, CLIENT_SOURCES),
            'hub': stage(args.hub_source, hub, HUB_SOURCES),
        }
        if not (hub / 'bindings.go').is_file() or not (client / 'crates/omanest-agent/src/preview.rs').is_file():
            raise RuntimeError('explicit sources lack #240 preview')
        env.update(TEST_PROJECT=project, CLIENT_CONTEXT=str(client), HUB_CONTEXT=str(hub))
        run = Run(env, project)
        print('Project: ' + project, flush=True)
        print('Source SHA-256: ' + json.dumps(fingerprints, sort_keys=True), flush=True)
        try:
            run.compose('config', '-q')
            print('Building explicit uncommitted source snapshots (bounded to 900 seconds total)...', flush=True)
            run.compose('build', '--builder', 'default', 'hub', 'desktop', timeout=600)
            run.compose('up', '-d', '--no-build', '--pull', 'never', timeout=60)
            run.isolation()
            run.scenario()
        finally:
            run.cleanup()
        report = dict(project=project, source_sha256=fingerprints, passed=run.passed,
                      limits='PREVIEW NOT ENFORCED; unsigned HTTP; two racing reads; no linearizability, OS enforcement or protected freshness')
    if args.report:
        write_report(args.report, report)
    print('PASS Docker account-preview integration complete; PREVIEW NOT ENFORCED', flush=True)


if __name__ == '__main__':
    try:
        main()
    except DockerPreflightError as error:
        print('FAIL account-preview integration: ' + str(error), flush=True)
        raise SystemExit(1) from None
    except Exception as error:
        # Exception details could contain subprocess arguments/output. Only type is safe.
        print('FAIL account-preview integration: ' + type(error).__name__, flush=True)
        raise SystemExit(1) from None

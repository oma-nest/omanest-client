"""Deterministic local-only boundary tests; never invoke a Docker daemon."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location('account_preview_run', Path(__file__).with_name('run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class StagingReached(RuntimeError):
    pass


class SourceAndReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='source-report-', dir=runner.scratch_root())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_exact_allowlists_exclude_unreviewed_matching_files_and_preserve_bytes(self):
        for paths, extras in [
                (runner.CLIENT_SOURCES, ['crates/extra/Cargo.toml', 'crates/extra/src/private.rs',
                                        'tests/account-preview/private.py', '.env']),
                (runner.HUB_SOURCES, ['private.go', 'web/private.json', 'web/private.js', '.env'])]:
            with self.subTest(paths=paths):
                source = self.root / ('client' if paths == runner.CLIENT_SOURCES else 'hub')
                for name in (*paths, *extras):
                    path = source / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text('fictional bytes: ' + name)
                destination = source.with_name(source.name + '-staged')
                fingerprint = runner.stage(source, destination, paths)
                staged = {str(p.relative_to(destination)) for p in destination.rglob('*') if p.is_file()}
                self.assertEqual(staged, set(paths))
                for name in paths:
                    self.assertEqual((destination / name).read_bytes(), (source / name).read_bytes())
                (source / extras[0]).write_text('unreviewed change')
                self.assertEqual(fingerprint, runner.stage(source, destination, paths))
                (source / paths[0]).write_text('reviewed path, current uncommitted bytes')
                self.assertNotEqual(fingerprint, runner.stage(source, destination, paths))

    def test_missing_nonregular_and_symlink_inputs_fail_before_copying(self):
        source = self.root / 'source'
        source.mkdir()
        (source / 'first.rs').write_text('fictional')
        destination = self.root / 'destination'
        for kind in ('missing', 'directory', 'fifo', 'file-symlink', 'parent-symlink'):
            bad = source / kind
            if kind == 'directory':
                bad.mkdir()
            elif kind == 'fifo':
                os.mkfifo(bad)
            elif kind == 'file-symlink':
                bad.symlink_to(source / 'first.rs')
            elif kind == 'parent-symlink':
                bad.symlink_to(source, target_is_directory=True)
                bad /= 'first.rs'
            with self.subTest(kind=kind), self.assertRaises(RuntimeError):
                runner.stage(source, destination, ['first.rs', str(bad.relative_to(source))])
            self.assertFalse(destination.exists())
        for name in ['*.rs', '**/Cargo.toml', '../outside', '/outside', './first.rs', '']:
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                runner.stage(source, destination, [name])
            self.assertFalse(destination.exists())
        alias = self.root / 'source-alias'
        alias.symlink_to(source, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            runner.stage(alias, destination, ['first.rs'])
        self.assertFalse(destination.exists())

    def test_success_report_is_complete_at_atomic_publish(self):
        report = self.root / 'report.json'
        value = dict(project='fictional', passed=['cleanup'])
        replace = Path.replace
        def publish(temporary, destination):
            self.assertEqual(destination, report)
            self.assertEqual(temporary.parent, report.parent)
            self.assertFalse(report.exists())
            self.assertEqual(json.loads(temporary.read_text()), value)
            return replace(temporary, destination)
        with patch.object(Path, 'replace', publish):
            runner.write_report(report, value)
        self.assertEqual(json.loads(report.read_text()), value)
        self.assertEqual(list(self.root.iterdir()), [report])

    def test_failed_report_write_never_publishes_partial_success(self):
        report = self.root / 'report.json'
        for operation in ('serialize', 'sync', 'replace'):
            target, name = {'serialize': (runner.json, 'dumps'), 'sync': (runner.os, 'fsync'),
                            'replace': (Path, 'replace')}[operation]
            with self.subTest(operation=operation), \
                    patch.object(target, name, side_effect=OSError('fictional failure')):
                with self.assertRaises(OSError):
                    runner.write_report(report, dict(passed=['fictional']))
            self.assertFalse(report.exists())
            self.assertEqual(list(self.root.iterdir()), [])

    def test_preview_rerun_failure_invalidates_old_success_and_cleanup_precedes_publish(self):
        report = self.root / 'report.json'
        for phase in ('source', 'preflight', 'stage', 'build', 'scenario', 'cleanup', 'success'):
            report.write_text('{"passed":["stale success"]}\n')
            fake = Mock(passed=['fictional scenario', 'cleanup'])
            if phase == 'build':
                def compose(*args, **kwargs):
                    if args[0] == 'build':
                        raise RuntimeError(phase)
                    return ''
                fake.compose.side_effect = compose
            elif phase in ('scenario', 'cleanup'):
                getattr(fake, phase).side_effect = RuntimeError(phase)
            def stage(source, destination, paths):
                self.assertFalse(report.exists())
                if phase == 'stage':
                    raise RuntimeError(phase)
                for relative in ['bindings.go', 'crates/omanest-agent/src/preview.rs']:
                    path = destination / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.touch()
                return 'fictional-fingerprint'
            write = runner.write_report
            # Capture the real writer so the publication hook cannot recurse.
            def checked_publish(path, value):
                fake.cleanup.assert_called_once()
                self.assertFalse(report.exists())
                self.assertFalse(any(self.root.glob('omanest-240-*')))
                write(path, value)
            argv = ['run.py', '--client-source', str(self.root / 'missing' if phase == 'source' else self.root),
                    '--hub-source', str(self.root), '--report', str(report)]
            with self.subTest(phase=phase), patch('sys.argv', argv), \
                    patch.object(runner, 'local_docker_environment', return_value={'DOCKER_HOST': 'unix:///fiction/docker.sock'},
                                 side_effect=RuntimeError(phase) if phase == 'preflight' else None), \
                    patch.object(runner, 'scratch_root', return_value=self.root), \
                    patch.object(runner, 'stage', side_effect=stage), \
                    patch.object(runner, 'Run', return_value=fake), \
                    patch.object(runner.signal, 'signal'), \
                    patch.object(runner, 'write_report', side_effect=checked_publish) as writer, \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                if phase == 'success':
                    runner.main()
                    self.assertEqual(json.loads(report.read_text())['passed'], fake.passed)
                    writer.assert_called_once()
                else:
                    with self.assertRaises((RuntimeError, SystemExit)):
                        runner.main()
                    self.assertFalse(report.exists())
                    writer.assert_not_called()
                if phase in ('build', 'scenario', 'cleanup'):
                    fake.cleanup.assert_called_once()


class ScratchRootTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='scratch-test-', dir=runner.scratch_root())
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name) / 'home'
        self.home.mkdir(mode=0o700)
        self.root = self.home / '.hermes/cache/scratch'
        self.environment = patch.dict(os.environ, HOME=str(self.home), TMPDIR='/nonexistent-temp')
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.account = patch.object(runner.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir=str(self.home)))
        self.account.start()
        self.addCleanup(self.account.stop)

    def test_creates_private_root_and_reuses_it(self):
        self.assertEqual(runner.scratch_root(), self.root)
        for path in [self.home / '.hermes', self.root.parent, self.root]:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            self.assertEqual(path.stat().st_uid, os.geteuid())
        marker = self.root / 'existing'
        marker.write_text('preserved')
        self.root.parent.chmod(0o755)  # A trusted cache parent need not be private.
        self.assertEqual(runner.scratch_root(), self.root)
        self.assertEqual(marker.read_text(), 'preserved')

    def test_unsafe_permissions_and_ownership_refused_without_repair(self):
        runner.scratch_root()
        for path, mode in [(self.home, 0o777), (self.home / '.hermes', 0o770),
                           (self.root.parent, 0o777), (self.root, 0o755)]:
            with self.subTest(path=path.name):
                original = stat.S_IMODE(path.stat().st_mode)
                path.chmod(mode)
                try:
                    with self.assertRaises(RuntimeError):
                        runner.scratch_root()
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                finally:
                    path.chmod(original)
        lstat = Path.lstat
        for path in [self.home, self.home / '.hermes', self.root.parent, self.root]:
            def foreign_owner(candidate):
                info = lstat(candidate)
                if candidate == path:
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 1)
                return info
            with self.subTest(owner=path.name), patch.object(Path, 'lstat', foreign_owner):
                with self.assertRaises(RuntimeError):
                    runner.scratch_root()

    def test_symlinks_and_files_refused_at_every_component(self):
        runner.scratch_root()
        for path in [self.root, self.root.parent, self.home / '.hermes', self.home]:
            original = path.with_name(path.name + '-original')
            path.rename(original)
            try:
                for kind in ['symlink', 'file']:
                    with self.subTest(path=path.name, kind=kind):
                        if kind == 'symlink':
                            path.symlink_to(original, target_is_directory=True)
                        else:
                            path.touch()
                        try:
                            with self.assertRaises(RuntimeError):
                                runner.scratch_root()
                        finally:
                            path.unlink()
            finally:
                original.rename(path)

    def test_missing_untrusted_or_aliased_home_refused(self):
        for home in [None, '', 'relative', str(self.home.parent),
                     str(self.home) + '/.', str(self.home) + '/../home']:
            with self.subTest(home=home), patch.dict(os.environ):
                if home is None:
                    os.environ.pop('HOME', None)
                else:
                    os.environ['HOME'] = home
                with self.assertRaises(RuntimeError):
                    runner.scratch_root()
                self.assertFalse(self.root.exists())


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.host = 'unix:///fiction/docker.sock'
        self.project = 'omanest-240-fiction'
        self.run = runner.Run({'DOCKER_HOST': self.host}, self.project)
        self.run.deadline = 0  # Cleanup must still read back after the scenario deadline.
        self.images = [f'{self.project}-{service}:latest' for service in ['hub', 'desktop']]

    def image_command(self, tag):
        return ['docker', '--host', self.host, 'image', 'ls', '-q', '--filter', 'reference=' + tag]

    def test_cleanup_reads_back_only_exact_project_resources_before_pass(self):
        label = 'label=com.docker.compose.project=' + self.project
        expected = [
            ['docker', '--host', self.host, *self.run.base[1:],
             'down', '--volumes', '--remove-orphans', '--rmi', 'all', '--timeout', '3'],
            *[['docker', '--host', self.host, *args, '--filter', label]
              for args in [['ps', '-aq'], ['volume', 'ls', '-q'], ['network', 'ls', '-q']]],
            *[self.image_command(tag) for tag in self.images],
        ]
        calls = []

        def command(args, **kwargs):
            self.assertFalse(self.run.passed, 'cleanup PASS preceded resource readback')
            self.assertEqual(kwargs['timeout'], 60 if not calls else 10)
            calls.append(args)
            # Model unrelated and similarly prefixed image tags still on the daemon.
            tags = ['unrelated:latest', self.images[0].replace(':', '-other:'),
                    self.images[1].replace(':latest', ':other')]
            matches = [tag for tag in tags if 'reference=' + tag in args]
            return subprocess.CompletedProcess(args, 0, '\n'.join(matches), '')

        with patch.object(runner.subprocess, 'run', side_effect=command), \
                contextlib.redirect_stdout(io.StringIO()):
            self.run.cleanup()
        self.assertEqual(calls, expected)
        self.assertEqual(len(self.run.passed), 1)

    def test_remaining_project_image_prevents_cleanup_pass(self):
        for tag in self.images:
            with self.subTest(tag=tag):
                def command(args, **kwargs):
                    output = 'sha256:fictional-image\n' if args == self.image_command(tag) else ''
                    return subprocess.CompletedProcess(args, 0, output, '')

                with patch.object(runner.subprocess, 'run', side_effect=command), \
                        contextlib.redirect_stdout(io.StringIO()) as output:
                    with self.assertRaisesRegex(RuntimeError, 'project image tag remains'):
                        self.run.cleanup()
                self.assertEqual(self.run.passed, [])
                self.assertNotIn('PASS', output.getvalue())

    def test_unavailable_image_readback_prevents_cleanup_pass(self):
        for tag in self.images:
            for failure in ['exit', FileNotFoundError(), subprocess.TimeoutExpired(['docker'], 10)]:
                with self.subTest(tag=tag, failure=type(failure).__name__):
                    def command(args, **kwargs):
                        if args == self.image_command(tag):
                            if failure == 'exit':
                                return subprocess.CompletedProcess(args, 1, '', 'private daemon error')
                            raise failure
                        return subprocess.CompletedProcess(args, 0, '', '')

                    with patch.object(runner.subprocess, 'run', side_effect=command), \
                            contextlib.redirect_stdout(io.StringIO()) as output:
                        with self.assertRaises((RuntimeError, FileNotFoundError, subprocess.TimeoutExpired)):
                            self.run.cleanup()
                    self.assertEqual(self.run.passed, [])
                    self.assertNotIn('PASS', output.getvalue())
                    self.assertNotIn('private daemon error', output.getvalue())


class LocalDockerTests(unittest.TestCase):
    def setUp(self):
        self.scratch = runner.scratch_root()
        self.temporary = tempfile.TemporaryDirectory(prefix='preview-test-', dir=self.scratch)
        self.addCleanup(self.temporary.cleanup)
        self.source = Path(self.temporary.name)
        self.socket_path = self.source / 'docker.sock'
        self.socket = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.socket.close)
        self.socket.bind(str(self.socket_path))
        self.host = 'unix://' + str(self.socket_path)
        self.env = {'PATH': '/fiction/bin', 'DOCKER_CONFIG': '/fiction/config', 'SENTINEL': 'inherited',
                    'HOME': os.environ['HOME'], 'TMPDIR': '/nonexistent-temp'}
        self.context = [{'Name': 'desktop-linux', 'Endpoints': {'docker': {'Host': self.host}}}]
        self.context_error = None
        self.info_error = None
        self.calls = []

    def subprocess(self, args, **kwargs):
        self.calls.append((list(args), dict(kwargs['env'])))
        if args == ['docker', 'context', 'inspect']:
            if self.context_error:
                raise self.context_error
            output = self.context if isinstance(self.context, str) else json.dumps(self.context)
        elif 'info' in args:
            if self.info_error:
                raise self.info_error
            output = '29.10.2\n'
        else:
            output = ''
        return subprocess.CompletedProcess(args, 0, output, '')

    @contextlib.contextmanager
    def invocation(self):
        argv = ['run.py', '--client-source', str(self.source), '--hub-source', str(self.source)]
        with patch.dict(os.environ, self.env, clear=True), \
                patch('sys.argv', argv), \
                patch.object(runner.subprocess, 'run', side_effect=self.subprocess), \
                patch.object(runner.signal, 'signal'), \
                contextlib.redirect_stdout(io.StringIO()):
            yield

    def assert_refused(self):
        # A regression cannot stage bytes, build, or even create a staging directory.
        with self.invocation(), \
                patch.object(runner, 'stage', side_effect=StagingReached('staging reached')) as stage, \
                patch.object(runner.tempfile, 'TemporaryDirectory', wraps=tempfile.TemporaryDirectory) as temporary:
            with self.assertRaises(RuntimeError):
                runner.main()
            stage.assert_not_called()
            temporary.assert_not_called()
        self.assertTrue(all(args == ['docker', 'context', 'inspect'] or
                            args[:4] == ['docker', '--host', self.host, 'info']
                            for args, _ in self.calls), self.calls)

    def test_remote_docker_host_rejected_before_staging(self):
        for host in ['ssh://fiction.invalid', 'tcp://fiction.invalid:2375', 'tcp://127.0.0.1:2375']:
            with self.subTest(host=host):
                self.env['DOCKER_HOST'] = host
                self.context[0]['Endpoints']['docker']['Host'] = host
                self.assert_refused()

    def test_remote_named_context_rejected_before_staging(self):
        for host in ['ssh://fiction.invalid', 'tcp://fiction.invalid:2376']:
            with self.subTest(host=host):
                self.env['DOCKER_CONTEXT'] = 'fiction-remote'
                self.context[0]['Name'] = 'fiction-remote'
                self.context[0]['Endpoints']['docker']['Host'] = host
                self.assert_refused()

    def test_remote_current_context_rejected_without_environment_overrides(self):
        self.context[0]['Endpoints']['docker']['Host'] = 'ssh://fiction.invalid'
        self.assert_refused()

    def test_remote_host_rejected_even_if_context_reports_local(self):
        self.env.update(DOCKER_HOST='tcp://fiction.invalid:2375', DOCKER_CONTEXT='desktop-linux')
        self.assert_refused()

    def test_local_host_does_not_mask_remote_context(self):
        self.env.update(DOCKER_HOST=self.host, DOCKER_CONTEXT='fiction-remote')
        self.context[0]['Endpoints']['docker']['Host'] = 'ssh://fiction.invalid'
        self.assert_refused()

    def test_malformed_context_refused(self):
        for value in ['not JSON', [], {}, [None], [{'Name': 'broken'}],
                      [{'Name': 'broken', 'Endpoints': {'docker': {'Host': None}}}],
                      self.context * 2]:
            with self.subTest(context=value):
                self.context = value
                self.assert_refused()

    def test_nonlocal_or_malformed_endpoint_refused(self):
        for host in ['', 'npipe:////./pipe/docker_engine', '/var/run/docker.sock',
                     'unix://fiction.invalid/tmp/docker.sock', 'unix:relative.sock',
                     self.host + '?host=fiction.invalid', self.host + '#fragment',
                     'unix:///tmp/%2fsocket', self.host + '\n']:
            with self.subTest(host=host):
                self.context[0]['Endpoints']['docker']['Host'] = host
                self.assert_refused()

    def test_unavailable_context_refused(self):
        for error in [FileNotFoundError(), subprocess.CalledProcessError(1, ['docker']),
                      subprocess.TimeoutExpired(['docker'], 10)]:
            with self.subTest(error=type(error).__name__):
                self.context_error = error
                self.assert_refused()

    def test_context_nonzero_exit_refused(self):
        with patch.object(self, 'subprocess', return_value=subprocess.CompletedProcess([], 1, '', 'private error')):
            self.assert_refused()

    def test_missing_socket_or_regular_file_refused(self):
        for path in [self.source / 'missing.sock', self.source / 'ordinary-file']:
            with self.subTest(path=path.name):
                if path.name == 'ordinary-file':
                    path.write_text('not a socket')
                self.context[0]['Endpoints']['docker']['Host'] = 'unix://' + str(path)
                self.assert_refused()

    def test_unavailable_local_daemon_refused_before_staging(self):
        for error in [subprocess.CalledProcessError(1, ['docker']),
                      subprocess.TimeoutExpired(['docker'], 10)]:
            with self.subTest(error=type(error).__name__):
                self.info_error = error
                self.assert_refused()

    def test_local_unix_host_and_desktop_context_accepted(self):
        for overrides in [{}, {'DOCKER_CONTEXT': 'desktop-linux'}, {'DOCKER_HOST': self.host}]:
            with self.subTest(overrides=overrides):
                self.calls.clear()
                self.env = dict(PATH='/fiction/bin', DOCKER_CONFIG='/fiction/config',
                                HOME=os.environ['HOME'], TMPDIR='/nonexistent-temp', **overrides)
                with self.invocation(), patch.object(runner, 'stage', side_effect=StagingReached), \
                        patch.object(runner.tempfile, 'TemporaryDirectory',
                                     wraps=tempfile.TemporaryDirectory) as temporary:
                    with self.assertRaises(StagingReached):
                        runner.main()
                    self.assertEqual(temporary.call_args.kwargs.get('dir'), self.scratch)
                self.assertGreaterEqual(len(self.calls), 2, 'local target was not verified before staging')
                self.assertEqual(self.calls[0], (['docker', 'context', 'inspect'], self.env))
                self.assertEqual(self.calls[1][0][:4], ['docker', '--host', self.host, 'info'])

    def test_all_docker_calls_and_cleanup_remain_pinned(self):
        self.env.update(DOCKER_CONTEXT='desktop-linux', DOCKER_TLS_VERIFY='1', DOCKER_TLS='1',
                        DOCKER_CERT_PATH='/fiction/certs', BUILDX_BUILDER='fiction-remote',
                        BUILDKIT_HOST='tcp://fiction.invalid:1234', COMPOSE_BAKE='true')

        def stage(source, destination, patterns):
            # These marker files only reach main's source validation, not a real build.
            for relative in ['bindings.go', 'crates/omanest-agent/src/preview.rs']:
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.touch()
            # Simulate environment changes after preflight.
            os.environ.update(DOCKER_CONTEXT='fiction-remote', DOCKER_HOST='ssh://fiction.invalid')
            return 'fictional-fingerprint'

        with self.invocation(), patch.object(runner, 'stage', side_effect=stage), \
                patch.object(runner.Run, 'isolation'), patch.object(runner.Run, 'scenario'):
            runner.main()
        self.assertEqual(self.calls[0], (['docker', 'context', 'inspect'], self.env))
        for args, env in self.calls[1:]:
            self.assertEqual(args[:3], ['docker', '--host', self.host])
            self.assertEqual(env['DOCKER_HOST'], self.host)
            for name in ['DOCKER_CONTEXT', 'DOCKER_TLS_VERIFY', 'DOCKER_TLS', 'DOCKER_CERT_PATH', 'BUILDKIT_HOST']:
                self.assertNotIn(name, env)
            self.assertEqual(env['BUILDX_BUILDER'], 'default')
            self.assertEqual(env['COMPOSE_BAKE'], 'false')
            self.assertEqual(env['COMPOSE_DISABLE_ENV_FILE'], '1')
            self.assertEqual(env['SENTINEL'], 'inherited')
            self.assertNotIn('prune', args)
        build = next(args for args, _ in self.calls if 'build' in args)
        self.assertEqual(build[build.index('build') + 1:][:2], ['--builder', 'default'])
        self.assertTrue(any('down' in args for args, _ in self.calls))
        self.assertTrue(any('volume' in args for args, _ in self.calls))
        self.assertTrue(any('network' in args for args, _ in self.calls))


if __name__ == '__main__':
    unittest.main()

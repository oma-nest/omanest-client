"""Runner safety checks; mocked Docker only, no daemon or remote connections."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, call, patch

spec = importlib.util.spec_from_file_location('boundary_run', Path(__file__).with_name('run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.run = runner.Run({'DOCKER_HOST': 'unix:///fiction/docker.sock'},
                              'omanest-boundary-fiction', '/fiction/compose.json')

    def test_preflight_failure_cannot_stage_or_create_resources(self):
        with patch('sys.argv', ['run.py', '--client-source', str(Path.cwd()), '--report', 'unused']), \
                patch.object(runner.preview, 'local_docker_environment', side_effect=RuntimeError('refused')), \
                patch.object(runner.preview, 'stage') as stage, \
                patch.object(runner.tempfile, 'TemporaryDirectory') as temp, \
                patch.object(runner.subprocess, 'run') as command:
            with self.assertRaises(RuntimeError):
                runner.main()
            stage.assert_not_called()
            temp.assert_not_called()
            command.assert_not_called()

    def test_exact_37_current_sources_stage_without_extra_matching_files(self):
        with tempfile.TemporaryDirectory(dir=runner.preview.scratch_root()) as temporary:
            root = Path(temporary)
            source, destination = root / 'source', root / 'staged'
            checkout = Path(__file__).resolve().parents[2]
            self.assertEqual(len(runner.SOURCE_PATHS), 37)
            self.assertEqual(len(set(runner.SOURCE_PATHS)), 37)
            for name in runner.SOURCE_PATHS:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((checkout / name).read_bytes())
            # These would all have entered the former expandable glob context.
            for name in ['tests/service-boundary/private.py', 'tests/service-boundary/private.json',
                         'crates/omanest-core/src/private.rs', 'crates/private/Cargo.toml']:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fictional private canary')
            fingerprint = runner.preview.stage(source, destination, runner.SOURCE_PATHS)
            self.assertEqual({str(p.relative_to(destination)) for p in destination.rglob('*') if p.is_file()},
                             set(runner.SOURCE_PATHS))
            # The exact set hashes identically when staged from the actual worktree.
            self.assertEqual(fingerprint, runner.preview.stage(checkout, root / 'actual', runner.SOURCE_PATHS))

    def test_rerun_failure_invalidates_old_report_and_success_waits_for_cleanup(self):
        with tempfile.TemporaryDirectory(dir=runner.preview.scratch_root()) as temporary:
            root = Path(temporary)
            report = root / 'report.json'
            for phase in ('source', 'preflight', 'stage', 'build', 'scenario', 'cleanup', 'success'):
                report.write_text('{"passed":["stale success"]}\n')
                fake = Mock(passed=['fictional scenario', 'cleanup'])
                if phase in ('build', 'scenario', 'cleanup'):
                    getattr(fake, phase).side_effect = RuntimeError(phase)
                def stage(*args):
                    self.assertFalse(report.exists())
                    if phase == 'stage':
                        raise RuntimeError(phase)
                    return 'fictional-fingerprint'
                write = runner.preview.write_report
                def publish(path, value):
                    fake.cleanup.assert_called_once()
                    self.assertFalse(report.exists())
                    self.assertFalse(any(root.glob('omanest-boundary-240-*')))
                    write(path, value)
                argv = ['run.py', '--client-source', str(root / 'missing' if phase == 'source' else root),
                        '--report', str(report)]
                with self.subTest(phase=phase), patch('sys.argv', argv), \
                        patch.object(runner.preview, 'local_docker_environment',
                                     return_value={'DOCKER_HOST': 'unix:///fiction/docker.sock'},
                                     side_effect=RuntimeError(phase) if phase == 'preflight' else None), \
                        patch.object(runner.preview, 'scratch_root', return_value=root), \
                        patch.object(runner.preview, 'stage', side_effect=stage), \
                        patch.object(runner, 'Run', return_value=fake), \
                        patch.object(runner.signal, 'signal'), \
                        patch.object(runner.preview, 'write_report', side_effect=publish) as writer, \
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

    def test_cleanup_pins_endpoint_and_reads_exact_tag_even_after_deadline(self):
        self.run.deadline = 0
        calls = []
        def command(args, **kwargs):
            calls.append(args)
            self.assertLessEqual(kwargs['timeout'], 60)
            self.assertFalse(self.run.passed)
            return subprocess.CompletedProcess(args, 0, '', '')
        with patch.dict(os.environ, DOCKER_HOST='ssh://forbidden.invalid'), \
                patch.object(runner.subprocess, 'run', side_effect=command), \
                contextlib.redirect_stdout(io.StringIO()):
            self.run.cleanup()
        self.assertEqual(len(calls), 5)
        for command in calls:
            self.assertEqual(command[:3], ['docker', '--host', self.run.docker_host])
            self.assertNotIn('prune', command)
        self.assertEqual(calls[-1][-1], 'reference=omanest-boundary-fiction-probe:latest')
        self.assertEqual(len(self.run.passed), 1)

    def test_remaining_or_unreadable_resource_prevents_cleanup_pass(self):
        for fail_at in range(1, 5):
            for failure in ['leftover', 'exit', 'timeout']:
                calls = []
                def command(args, **kwargs):
                    calls.append(args)
                    if len(calls) - 1 == fail_at:
                        if failure == 'timeout':
                            raise subprocess.TimeoutExpired(args, 10)
                        return subprocess.CompletedProcess(args, 1 if failure == 'exit' else 0,
                                                           'remaining' if failure == 'leftover' else '', '')
                    return subprocess.CompletedProcess(args, 0, '', '')
                with self.subTest(fail_at=fail_at, failure=failure), \
                        patch.object(runner.subprocess, 'run', side_effect=command), \
                        contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises((AssertionError, RuntimeError, subprocess.TimeoutExpired)):
                        self.run.cleanup()
                self.assertFalse(self.run.passed)

    def test_broken_session_cleanup_still_removes_and_reads_back_resources(self):
        self.run.sessions = [Mock(close=Mock(side_effect=OSError('closed pipe')))]
        with patch.object(runner.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as command:
            with self.assertRaises(RuntimeError):
                self.run.cleanup()
        self.assertEqual(command.call_count, 5)
        self.assertFalse(self.run.passed)

    def container_details(self):
        details = []
        for name in ['service', 'ui', 'admin']:
            details.append(dict(Id=name + '-id', Config={'Labels': {'com.docker.compose.service': name}},
                HostConfig=dict(Privileged=False, ReadonlyRootfs=True, PortBindings={}, CapAdd=[], CapDrop=['ALL'],
                    SecurityOpt=['no-new-privileges:true'], NetworkMode='none', PidMode='container:service-id'),
                Mounts=[dict(Type='volume', Destination='/etc', Name=self.run.project + '_accounts', RW=name == 'service'),
                        dict(Type='volume', Destination='/probe', Name=self.run.project + '_socket', RW=name == 'service')]
                    + ([dict(Type='volume', Destination='/state', Name=self.run.project + '_state', RW=True)]
                       if name == 'service' else [])))
        return details

    def test_isolation_rejects_a_foreign_pid_namespace(self):
        details = self.container_details()
        details[1]['HostConfig']['PidMode'] = 'container:foreign'
        with patch.object(self.run, 'compose', return_value='service-id ui-id admin-id'), \
                patch.object(self.run, 'command', return_value=json.dumps(details)), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(AssertionError):
                self.run.isolation()

    def test_account_database_volume_must_be_exact_and_read_only_for_callers(self):
        for mutation in ('writable', 'foreign', 'bind', 'extra'):
            details = self.container_details()
            mount = next(m for m in details[1]['Mounts'] if m['Destination'] == '/etc')
            if mutation == 'writable':
                mount['RW'] = True
            elif mutation == 'foreign':
                mount['Name'] = 'foreign'
            elif mutation == 'bind':
                mount['Type'] = 'bind'
            else:
                details[1]['Mounts'].append(dict(Type='volume', Destination='/extra', Name='foreign', RW=False))
            with self.subTest(mutation=mutation), \
                    patch.object(self.run, 'compose', return_value='service-id ui-id admin-id'), \
                    patch.object(self.run, 'command', return_value=json.dumps(details)), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(AssertionError):
                    self.run.isolation()
        self.assertFalse(self.run.passed)

    def test_stalled_client_uses_the_preflight_endpoint_and_unprivileged_uid(self):
        with patch.dict(os.environ, DOCKER_HOST='ssh://forbidden.invalid'), \
                patch.object(runner.subprocess, 'Popen') as popen, \
                patch.object(runner.Session, 'line', return_value='TEST STALL READY'):
            session = runner.Session(self.run, 'ui', 1001, 'stall')
        args = popen.call_args.args[0]
        self.assertEqual(args[:3], ['docker', '--host', self.run.docker_host])
        self.assertEqual(args[args.index('--user') + 1], '1001:2400')
        self.assertEqual(args[-4:], ['ui', 'python3', '/harness/helper.py', 'stall'])
        self.assertEqual(popen.call_args.kwargs['env'], self.run.env)
        self.assertIn(session, self.run.sessions)

    def test_pair_sends_both_requests_before_reading_and_checks_each_identity(self):
        clients = Mock()
        self.run.select_pair(clients.a, clients.b, 'a', 'b')
        self.assertEqual(clients.mock_calls,
                         [call.a.request(), call.b.request(), call.a.result('a'), call.b.result('b')])


if __name__ == '__main__':
    unittest.main()

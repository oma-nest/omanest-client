"""Offline synthetic contract tests; no target inventory or privileged operations."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('host_preflight', Path(__file__).with_name('host_preflight.py'))
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


def snapshot():
    """Hypothetical observations, deliberately not evidence of a host."""
    account = dict(local_name='absent', local_uid='absent', nss_name='absent',
                   nss_uid='absent', local_home='absent', nss_home='absent')
    return dict(version=1, test_only=True, evidence='synthetic-untrusted',
                root=dict(uid=0, gid=0, mode='0755'),
                nss=dict(passwd='files', group='files', initgroups='absent'),
                accounts={'omanest-probe-fiction-a': copy.deepcopy(account),
                          'omanest-probe-fiction-b': copy.deepcopy(account)},
                group=dict(local_name='absent', local_gid='absent',
                           nss_name='absent', nss_gid='absent'),
                paths={path: 'absent' for path in (
                    '/var/lib/omanest-host-probe-240',
                    '/var/lib/omanest-host-probe-240/home-a',
                    '/var/lib/omanest-host-probe-240/home-b',
                    '/run/omanest-host-probe-240')},
                docker_roots={'/state': 'present', '/probe': 'present'})


class HostPreflightTests(unittest.TestCase):
    def evaluate(self, value):
        report = preflight.evaluate(json.dumps(value).encode())
        self.assert_denied(report)
        return report

    def assert_denied(self, report):
        self.assertEqual(set(report), {'test_only', 'evidence', 'snapshot_status', 'blockers',
                                      'setup_allowed', 'access_granted', 'applied', 'real_login_supported'})
        self.assertIs(report['test_only'], True)
        self.assertEqual(report['evidence'], 'untrusted-advisory')
        for key in ('setup_allowed', 'access_granted', 'applied', 'real_login_supported'):
            self.assertIs(report[key], False)
        self.assertIn('offline_snapshot_cannot_authorize_host_provisioning', report['blockers'])

    def test_hypothetical_compatible_snapshot_still_cannot_clear_setup(self):
        report = self.evaluate(snapshot())
        self.assertEqual(report['snapshot_status'], 'well_formed')
        self.assertEqual(report['blockers'], ['offline_snapshot_cannot_authorize_host_provisioning'])

    def test_supplied_topology_is_rejected_without_inventing_missing_observations(self):
        value = snapshot()
        value['root']['mode'] = '0555'
        value['nss'].update(passwd='files systemd', group='files [SUCCESS=merge] systemd',
                            initgroups='unknown')
        value['docker_roots'] = {'/state': 'absent', '/probe': 'absent'}
        for account in value['accounts'].values():
            account.update({key: 'unknown' for key in account})
            account['nss_uid'] = 'absent'  # Numeric vacancy says nothing about names/homes.
        value['group'].update(local_name='unknown', local_gid='unknown',
                              nss_name='unknown', nss_gid='absent')
        report = self.evaluate(value)
        for blocker in ('root_contract_mismatch', 'nss.passwd:unsupported', 'nss.group:unsupported',
                        'nss.initgroups:unsupported', 'docker_roots./state:absent',
                        'docker_roots./probe:absent',
                        'accounts.omanest-probe-fiction-b.local_home:unknown'):
            self.assertIn(blocker, report['blockers'])

    def test_each_account_lookup_conflict_or_uncertainty_blocks_even_with_free_ids(self):
        for name, account in snapshot()['accounts'].items():
            for field in account:
                for state in ('conflict', 'unknown', 'ambiguous', 'unreadable'):
                    with self.subTest(name=name, field=field, state=state):
                        value = snapshot()
                        value['accounts'][name][field] = state
                        self.assertIn(f'accounts.{name}.{field}:{state}', self.evaluate(value)['blockers'])

    def test_group_name_and_numeric_local_and_nss_lookups_are_independent(self):
        for field in snapshot()['group']:
            for state in ('conflict', 'unknown', 'ambiguous', 'unreadable'):
                with self.subTest(field=field, state=state):
                    value = snapshot()
                    value['group'][field] = state
                    self.assertIn(f'group.{field}:{state}', self.evaluate(value)['blockers'])

    def test_every_existing_or_uncertain_project_path_blocks_including_homes(self):
        for path in snapshot()['paths']:
            for state in ('present', 'symlink', 'unreadable', 'unknown', 'ambiguous'):
                with self.subTest(path=path, state=state):
                    value = snapshot()
                    value['paths'][path] = state
                    self.assertIn(f'paths.{path}:{state}', self.evaluate(value)['blockers'])

    def test_root_and_nss_uncertainty_and_legacy_path_states_block(self):
        for field, state in [('uid', 1), ('gid', 1), ('mode', '0777'),
                             ('uid', 'unknown'), ('gid', 'unknown'), ('mode', 'unknown')]:
            value = snapshot()
            value['root'][field] = state
            self.assertIn('root_contract_mismatch', self.evaluate(value)['blockers'])
        for field in snapshot()['nss']:
            for state in ('other', 'unknown', 'ambiguous', 'unreadable'):
                value = snapshot()
                value['nss'][field] = state
                self.assertIn(f'nss.{field}:unsupported', self.evaluate(value)['blockers'])
        for path in snapshot()['docker_roots']:
            for state in ('absent', 'symlink', 'unreadable', 'unknown', 'ambiguous'):
                value = snapshot()
                value['docker_roots'][path] = state
                self.assertIn(f'docker_roots.{path}:{state}', self.evaluate(value)['blockers'])

    def test_missing_unknown_duplicate_fields_rejected_at_every_object(self):
        def objects(value, path=()):
            yield path, value
            for key, item in value.items():
                if isinstance(item, dict):
                    yield from objects(item, path + (key,))
        for path, obj in objects(snapshot()):
            for key in obj:
                value = snapshot()
                parent = value
                for part in path:
                    parent = parent[part]
                del parent[key]
                with self.subTest(path=path, missing=key):
                    self.assertEqual(self.evaluate(value)['snapshot_status'], 'invalid')
            value = snapshot()
            parent = value
            for part in path:
                parent = parent[part]
            parent['unexpected'] = 'private-canary'
            self.assertEqual(self.evaluate(value)['snapshot_status'], 'invalid')
            original = json.dumps(obj)
            key = next(iter(obj))
            duplicate = '{' + json.dumps(key) + ':' + json.dumps(obj[key]) + ',' + original[1:]
            raw = json.dumps(snapshot()).replace(original, duplicate, 1).encode()
            report = preflight.evaluate(raw)
            self.assert_denied(report)
            self.assertEqual(report['snapshot_status'], 'invalid')

    def test_wrong_types_values_and_arbitrary_paths_rejected(self):
        for key, value in [('version', True), ('version', 1.0), ('version', 2),
                           ('test_only', 1), ('test_only', False), ('evidence', 'verified'),
                           ('accounts', []), ('group', None), ('paths', {'/arbitrary': 'absent'})]:
            document = snapshot()
            document[key] = value
            self.assertEqual(self.evaluate(document)['snapshot_status'], 'invalid')
        for field, value in [('uid', True), ('uid', -1), ('gid', 2**32), ('mode', '755'),
                             ('mode', '0888'), ('mode', 493)]:
            document = snapshot()
            document['root'][field] = value
            self.assertEqual(self.evaluate(document)['snapshot_status'], 'invalid')
        for value in (False, None, [], {}, 'free', 'absent\n'):
            document = snapshot()
            document['group']['nss_name'] = value
            self.assertEqual(self.evaluate(document)['snapshot_status'], 'invalid')

    def test_malformed_oversized_deep_and_non_utf8_inputs_have_fixed_denial(self):
        for raw in (b'', b'{', b'{} {}', b'[]', b'null', b'\xff', b'\xef\xbb\xbf{}',
                    b'{"private-canary":NaN}', b'{"x":Infinity}', b' ' * 16385,
                    b'[' * 2000 + b']' * 2000):
            with self.subTest(raw_length=len(raw)):
                report = preflight.evaluate(raw)
                self.assert_denied(report)
                self.assertEqual(report['snapshot_status'], 'invalid')
                self.assertEqual(report['blockers'], [
                    'offline_snapshot_cannot_authorize_host_provisioning', 'invalid_snapshot'])
                self.assertNotIn('private-canary', json.dumps(report))

    def test_cli_reads_only_bounded_stdin_and_always_exits_denied(self):
        class BoundedInput(io.BytesIO):
            requested = None

            def read(self, size=-1):
                self.requested = size
                return super().read(size)
        source = BoundedInput(json.dumps(snapshot()).encode())
        output = io.StringIO()
        # No collector, account lookup, subprocess, filesystem read/write or network.
        with patch('builtins.open', side_effect=AssertionError('filesystem access')), \
                patch('subprocess.Popen', side_effect=AssertionError('execution')), \
                patch('socket.socket', side_effect=AssertionError('network')):
            self.assertEqual(preflight.main(['--test-only'], source, output), 2)
        self.assertEqual(source.requested, 16385)
        self.assert_denied(json.loads(output.getvalue()))
        self.assertEqual(json.loads(output.getvalue())['snapshot_status'], 'well_formed')

    def test_cli_rejects_any_other_arguments_without_reading_input(self):
        for args in ([], ['--setup'], ['--cleanup'], ['--test-only', '/arbitrary'],
                     ['--test-only', '--command', 'anything'], ['--help']):
            source, output = io.BytesIO(b'private-canary'), io.StringIO()
            self.assertEqual(preflight.main(args, source, output), 2)
            self.assertEqual(source.tell(), 0)
            report = json.loads(output.getvalue())
            self.assert_denied(report)
            self.assertIn('explicit_test_only_stdin_required', report['blockers'])

    def test_input_read_failure_is_a_fixed_denial(self):
        source, output = io.BytesIO(), io.StringIO()
        source.close()
        self.assertEqual(preflight.main(['--test-only'], source, output), 2)
        report = json.loads(output.getvalue())
        self.assert_denied(report)
        self.assertIn('snapshot_read_failed', report['blockers'])


if __name__ == '__main__':
    unittest.main()

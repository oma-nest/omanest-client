"""VM/network/KVM operations mocked; Bash map checks use private fixture files."""
import base64
from contextlib import contextmanager, ExitStack
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load('vm_runner', 'run.py')
guest = load('vm_guest', 'guest.py')
CID, IMAGE, TOKEN = 'a' * 64, 'b' * 64, 'c' * 32
INDEX_DIGEST = 'sha256:540a478fc25d266a6c63f13050b6dfd6232e9937c8af9025e7eb3c4e6e7d8a51'
expected_id_maps = runner.expected_id_maps


def completed(code=0, output=b''):
    return subprocess.CompletedProcess([], code, output, b'private-canary')


def manifest():
    return {'version': '4.6.3', 'channel': 'stable',
            'vm': {'url': runner.URL, 'sha256': runner.SHA256, 'size': runner.SIZE,
                   'user': 'omarchy', 'password': 'omarchy'}}


def inspection(runtime=True, status='created'):
    return {'Id': CID, 'Image': 'sha256:' + IMAGE,
            'ImageName': 'sha256:' + IMAGE if runtime else runner.FEDORA,
            'ImageDigest': INDEX_DIGEST, 'Name': 'omanest-240-' + TOKEN,
            'Config': {'Labels': {runner.LABEL: TOKEN}},
            'HostConfig': {'Privileged': False, 'NetworkMode': 'none' if runtime else 'bridge',
                           'PortBindings': {}, 'Memory': runner.MEMORY, 'MemorySwap': runner.MEMORY,
                           'PidsLimit': 128, 'CpuPeriod': 100000, 'CpuQuota': 200000,
                           'PidMode': 'private', 'IpcMode': 'private', 'CgroupnsMode': 'private',
                           'UsernsMode': '',
                           'ReadonlyRootfs': True, 'SecurityOpt': ['no-new-privileges'],
                           'Devices': [{'PathOnHost': '/dev/kvm', 'PathInContainer': '/dev/kvm',
                                        'CgroupPermissions': 'rw'}] if runtime else []},
            'NetworkSettings': {'Ports': {}}, 'Mounts': [],
            'State': {'Status': status, 'Running': status == 'running', 'Pid': 4242,
                      'ExitCode': 0, 'OOMKilled': False}}


def image_inspection():
    return {'Id': 'sha256:' + IMAGE, 'Digest': runner.FEDORA.split('@')[1],
            'RepoDigests': [runner.FEDORA, runner.FEDORA.split('@')[0] + '@' + INDEX_DIGEST],
            'Architecture': 'amd64'}


@contextmanager
def stream(module, data):
    """A live fake child; reads honor requested sizes, with no process/pipe execution."""
    process = Mock()
    process.stdout.fileno.return_value = 41
    process.poll.return_value = None
    process.wait.return_value = 0
    selector = MagicMock()
    selector.__enter__.return_value = selector
    selector.select.return_value = [(None, None)]
    offset = 0

    def read(_fd, size):
        nonlocal offset
        block = data[offset:offset + size]
        offset += len(block)
        return block

    with patch.object(module.subprocess, 'Popen', return_value=process) as popen, \
            patch.object(module.os, 'set_blocking'), \
            patch.object(module.os, 'read', side_effect=read) as reader, \
            patch.object(module.selectors, 'DefaultSelector', return_value=selector), \
            patch.object(module.time, 'monotonic', return_value=0):
        yield process, popen, reader, selector


class NoExecution(unittest.TestCase):
    def setUp(self):
        maps = patch.object(runner, 'expected_id_maps', return_value=[
            [[0, 1000, 1], [1, 100000, 65536]], [[0, 1000, 1], [1, 100000, 65536]]])
        maps.start()
        self.addCleanup(maps.stop)
        identity = patch.object(runner, 'host_identity', return_value={
            'machine': 'fictional-machine', 'boot': 'fictional-boot', 'uid': 1000})
        identity.start()
        self.addCleanup(identity.stop)
        # A forgotten mock fails the test instead of executing Podman/SSH/QEMU/network.
        for target in ('subprocess.run', 'subprocess.Popen', 'urllib.request.OpenerDirector.open',
                       'fcntl.ioctl'):
            mock = patch(target, side_effect=AssertionError('real execution forbidden'))
            mock.start()
            self.addCleanup(mock.stop)


class PinsAndFiles(NoExecution):
    def test_manifest_all_pins_and_public_credentials(self):
        runner.validate_manifest(manifest())
        changes = [('url', 'https://example.invalid/image'), ('sha256', '0' * 64),
                   ('size', runner.SIZE + 1), ('size', True), ('user', 'root'),
                   ('password', 'unknown')]
        for field, value in changes:
            data = manifest()
            data['vm'][field] = value
            with self.subTest(field=field), self.assertRaises(runner.Blocked):
                runner.validate_manifest(data)
        for field in ('version', 'channel'):
            data = manifest()
            data[field] = 'changed'
            with self.assertRaises(runner.Blocked):
                runner.validate_manifest(data)

    def test_https_exact_url_tls_no_config_proxy_or_redirect(self):
        body = json.dumps(manifest()).encode()
        trailer = ('\n200\n' + runner.MANIFEST).encode()
        with stream(runner, body + trailer) as (process, popen, _, _):
            process.poll.return_value = 0
            self.assertEqual(runner.verify_manifest(), body)
            args = popen.call_args.args[0]
            self.assertEqual(args[:2], ['/usr/bin/curl', '-q'])
            for option, value in (('--proxy', ''), ('--noproxy', '*'),
                                  ('--proto', '=https'), ('--proto-redir', '=https'),
                                  ('--max-redirs', '0'), ('--max-time', '20'),
                                  ('--url', runner.MANIFEST)):
                self.assertEqual(args[args.index(option) + 1], value)
            for forbidden in ('-k', '--insecure', '-L', '--location', '--cacert', '--capath'):
                self.assertNotIn(forbidden, args)
            self.assertEqual(set(popen.call_args.kwargs['env']),
                             {'PATH', 'HOME', 'LANG', 'XDG_RUNTIME_DIR'})
        for trailer in (b'\n301\n' + runner.MANIFEST.encode(),
                        b'\n200\nhttps://example.invalid/redirect', b'',
                        b'\n204\n' + runner.MANIFEST.encode()):
            with self.subTest(trailer=trailer), stream(runner, body + trailer), \
                    self.assertRaises(runner.Blocked):
                runner.verify_manifest()
        with self.assertRaises(runner.Blocked):
            json.loads('{"vm":1,"vm":2}', object_pairs_hook=runner.unique_object)

    def test_manifest_body_is_capped_while_child_is_live(self):
        trailer = ('\n200\n' + runner.MANIFEST).encode()
        for data in (b'x' * 16385 + trailer, b'x' * 100000):
            with stream(runner, data) as (process, _, read, _), \
                    self.assertRaisesRegex(runner.Blocked, 'output_too_large'):
                runner.verify_manifest()
            self.assertEqual(sum(call.args[1] for call in read.call_args_list),
                             16384 + len(trailer) + 1)
            process.kill.assert_called_once()
            process.terminate.assert_not_called()
        body = json.dumps(manifest()).encode()
        body += b' ' * (16384 - len(body))
        with stream(runner, body + trailer) as (process, _, _, _):
            process.poll.return_value = 0
            self.assertEqual(runner.verify_manifest(), body)

    def test_trickling_manifest_cannot_extend_external_elapsed_budget(self):
        with stream(runner, b'') as (process, _, read, selector), \
                patch.object(runner.time, 'monotonic', side_effect=[0, 1, 6, 11, 17, 18, 18]):
            read.side_effect = [b'{', b' ', b' ', b' ']
            with self.assertRaisesRegex(runner.Blocked, 'timed_out'):
                runner.verify_manifest()
            self.assertEqual(read.call_count, 4)
            self.assertEqual([call.args[0] for call in selector.select.call_args_list],
                             [17, 12, 7, 1])
            process.kill.assert_called_once()
            process.terminate.assert_not_called()
            process.wait.assert_called_once_with(timeout=2)
            process.stdout.close.assert_called_once()

    def test_manifest_eof_stall_and_failed_kill_reap_stay_bounded(self):
        for eof in (True, False):
            with self.subTest(eof=eof), stream(runner, b'') as (process, _, read, selector), \
                    patch.object(runner.time, 'monotonic',
                                 side_effect=[0, 1, 2, 19] if eof else [0, 1, 19]):
                if eof:
                    process.wait.side_effect = [subprocess.TimeoutExpired('redacted', 16), 0]
                else:
                    selector.select.return_value = []
                    process.wait.side_effect = subprocess.TimeoutExpired('redacted', 1)
                with self.assertRaises(runner.Blocked):
                    runner.verify_manifest()
                self.assertEqual([call.kwargs['timeout'] for call in process.wait.call_args_list],
                                 [16, 1] if eof else [1])
                process.kill.assert_called_once()
                process.terminate.assert_not_called()
                process.stdout.close.assert_called_once()

    def test_curl_tls_error_and_late_process_completion_reject_manifest(self):
        raw = json.dumps(manifest()).encode() + ('\n200\n' + runner.MANIFEST).encode()
        with stream(runner, raw) as (process, _, _, _):
            process.wait.return_value = process.poll.return_value = 60  # TLS verification error.
            with self.assertRaises(runner.Blocked):
                runner.verify_manifest()
        with stream(runner, raw) as (process, _, _, _), \
                patch.object(runner.time, 'monotonic', side_effect=[0, 1, 2, 17, 20]):
            process.poll.return_value = 0
            with self.assertRaisesRegex(runner.Blocked, 'timed_out'):
                runner.verify_manifest()
            process.wait.assert_called_once_with(timeout=1)

    def test_hash_is_required_and_copy_is_identical(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'base'
            path.write_bytes(b'fictional-disk')
            with patch.object(runner, 'SIZE', len(b'fictional-disk') + 1), \
                    patch.object(runner, 'SHA256', hashlib.sha256(b'fictional-disk').hexdigest()):
                with self.assertRaises(runner.Blocked):
                    runner.hash_file(path)
            with patch.object(runner, 'SIZE', len(path.read_bytes())), \
                    patch.object(runner, 'SHA256', hashlib.sha256(path.read_bytes()).hexdigest()):
                output = io.BytesIO()
                runner.hash_file(path, output)
                self.assertEqual(output.getvalue(), path.read_bytes())
                path.write_bytes(b'x' * len(path.read_bytes()))
                with self.assertRaises(runner.Blocked):
                    runner.hash_file(path)

    def test_symlinks_hardlinks_and_writable_files_deny(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'source'
            source.write_bytes(b'disk')
            alias = root / 'alias'
            alias.symlink_to(source)
            with self.assertRaises(OSError):
                runner.regular(alias)
            alias.unlink()
            os.link(source, alias)
            with self.assertRaises(runner.Blocked):
                runner.regular(source)
            alias.unlink()
            source.chmod(0o666)
            with self.assertRaises(runner.Blocked):
                runner.regular(source)

    def test_fifo_is_rejected_without_waiting_for_writer(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fifo'
            os.mkfifo(path, 0o600)
            with self.assertRaises(runner.Blocked):
                runner.regular(path)

    def test_identifiers_and_path_grammar_deny_injection(self):
        self.assertEqual(runner.identifier(CID), CID)
        for value in ('latest', 'a' * 12, 'sha256:' + CID, CID + '\n', '--all', None):
            with self.assertRaises(runner.Blocked):
                runner.identifier(value)
        for value in ('/project,a', '/project:b', '/project$(id)', '/project\nname', 'relative'):
            with self.assertRaises(runner.Blocked):
                runner.safe_path(Path(value))

    def test_arguments_deny_before_host_actions(self):
        for args in ([], ['boot'], ['boot', '--test-only'],
                     ['probe', '--test-only', '--allow-boot'], ['boot', '--test-only', '/tmp/path'],
                     ['boot', '--privileged'], ['cleanup', '--test-only']):
            with patch.object(runner, 'check_host') as host, patch('sys.stdout', new=io.StringIO()):
                self.assertEqual(runner.main(args), 2)
                host.assert_not_called()


class CommandsAndIsolation(NoExecution):
    def test_fixed_runtime_and_only_two_project_mounts(self):
        args = runner.runtime_args(IMAGE, runner.ROOT / ('run-' + TOKEN), 'boot')
        for arg in ('--memory=5g', '--memory-swap=5g', '--pids-limit=128',
                    '--cpu-quota=200000', '--network=none', '--pull=never',
                    '--read-only', '--cap-drop=all', '--security-opt=no-new-privileges',
                    '--device=/dev/kvm:/dev/kvm:rw', '--timeout=360'):
            self.assertIn(arg, args)
        self.assertEqual(args.count('--mount'), 2)
        self.assertEqual(sum(arg.startswith('--device=') for arg in args), 1)
        for bad in ('--privileged', '--network=host', '--publish', '--volume', '--pid=host'):
            self.assertNotIn(bad, args)
        self.assertTrue(all('src=' + str(runner.ROOT) in args[i + 1]
                            for i, arg in enumerate(args) if arg == '--mount'))
        self.assertIn('ro=true', args[args.index('--mount') + 1])
        self.assertEqual(args[-1], 'wait-boot')
        self.assertFalse(any(arg.startswith('--userns') for arg in args))
        self.assertIn('--env=OMANEST_HOST_UID=1000', args)
        self.assertIn('--env=OMANEST_HOST_GID=1000', args)

    def test_qemu_fixed_kvm_uefi_overlay_and_container_loopback(self):
        args = guest.qemu_command()
        self.assertEqual(args[args.index('-accel') + 1], 'kvm')
        self.assertEqual(args[args.index('-smp') + 1], '2')
        self.assertEqual(args[args.index('-m') + 1], '3072')
        self.assertEqual(args[args.index('-display') + 1], 'none')
        self.assertIn('type=11,path=/run/credential', args)
        self.assertIn('user,id=n0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:2222-:22', args)
        self.assertTrue(any('readonly=on' in arg and 'OVMF_CODE' in arg for arg in args))
        self.assertTrue(any('file=/work/run.qcow2' in arg for arg in args))
        for bad in ('tcg', '-kernel', '-initrd', '-virtfs', '-fsdev', '-daemonize', '-cdrom'):
            self.assertNotIn(bad, args)

    def test_public_key_only_systemd_credential(self):
        value = guest.credential('ssh-ed25519 AAAABBBB omanest-240\n')
        decoded = base64.b64decode(value.split('=', 1)[1]).decode()
        self.assertIn('/home/omarchy/.ssh/authorized_keys 0600 omarchy omarchy', decoded)
        self.assertIn('ssh-ed25519 AAAABBBB omanest-240', decoded)
        for value in ('PRIVATE KEY', 'ssh-ed25519 AAAA attacker\nf+ /etc/sudoers', ''):
            with self.assertRaises(guest.Blocked):
                guest.credential(value)

    def test_ssh_is_noninteractive_no_agent_forwarding_or_host_config(self):
        args = guest.ssh_command()
        for value in ('/dev/null', '/run/id_ed25519', 'BatchMode=yes', 'IdentityAgent=none',
                      'StrictHostKeyChecking=accept-new', 'ClearAllForwardings=yes',
                      'PasswordAuthentication=no', 'omarchy@127.0.0.1'):
            self.assertIn(value, args)
        self.assertNotIn('-A', args)
        self.assertNotIn('-R', args)
        self.assertIn('/sys/firmware/efi', args[-1])

    def test_resource_validation_each_mismatch_denies(self):
        values = {'memory.max': str(guest.MEMORY), 'memory.swap.max': '0',
                  'pids.max': '128', 'cpu.max': '200000 100000'}
        guest.validate_limits(values)
        for key in values:
            for invalid in ('max', '0', '999999999999'):
                if invalid == values[key]:
                    continue
                changed = dict(values, **{key: invalid})
                with self.subTest(key=key), self.assertRaises(guest.Blocked):
                    guest.validate_limits(changed)

    def test_inspect_rejects_resource_network_mount_device_and_cap_discrepancies(self):
        runner.validate_container(inspection(), TOKEN, True, [])
        changes = {'Privileged': True, 'NetworkMode': 'host', 'Memory': 0, 'MemorySwap': -1,
                   'PidsLimit': 0, 'CpuQuota': 0, 'CpuPeriod': 1, 'PidMode': 'host',
                   'IpcMode': 'host', 'CgroupnsMode': 'host', 'ReadonlyRootfs': False,
                   'SecurityOpt': [], 'Devices': [], 'PortBindings': {'22/tcp': []}}
        for key, value in changes.items():
            data = inspection()
            data['HostConfig'][key] = value
            with self.subTest(key=key), self.assertRaises(runner.Blocked):
                runner.validate_container(data, TOKEN, True, [])
        for mount in ({'Type': 'bind', 'Source': '/home', 'Destination': '/host', 'RW': False},
                      {'Type': 'volume', 'Name': 'unrelated'}):
            data = inspection()
            data['Mounts'].append(mount)
            with self.assertRaises(runner.Blocked):
                runner.validate_container(data, TOKEN, True, [])

    def test_command_timeouts_and_errors_are_redacted(self):
        for module in (runner, guest):
            with self.subTest(module=module.__name__):
                with patch.object(module.subprocess, 'Popen', side_effect=OSError('private-canary')), \
                        self.assertRaises(module.Blocked) as caught:
                    module.command(['secret'])
                self.assertNotIn('private-canary', str(caught.exception))
                with stream(module, b'private-canary') as (process, popen, read, selector):
                    selector.select.return_value = []
                    with self.assertRaises(module.Blocked):
                        module.command(['secret'])
                    process.terminate.assert_called_once()
                    process.wait.assert_called_once_with(timeout=2)
                    read.assert_not_called()
                    self.assertFalse(popen.call_args.kwargs.get('shell', False))
                    self.assertEqual(popen.call_args.kwargs['stderr'], subprocess.DEVNULL)
                    if module is runner:
                        self.assertNotIn('SSH_AUTH_SOCK', popen.call_args.kwargs['env'])
                        self.assertNotIn('CONTAINER_HOST', popen.call_args.kwargs['env'])
                with stream(module, b'private-canary') as (process, _, _, _):
                    process.wait.return_value = process.poll.return_value = 1
                    with self.assertRaises(module.Blocked) as caught:
                        module.command(['secret'])
                    self.assertNotIn('private-canary', str(caught.exception))

    def test_streaming_overflow_stops_live_child_before_exit(self):
        for module in (runner, guest):
            with self.subTest(module=module.__name__), \
                    stream(module, b'x' * (module.OUTPUT_LIMIT * 3)) as (process, _, read, _):
                process.wait.side_effect = [subprocess.TimeoutExpired('redacted', 2), 0]
                with self.assertRaisesRegex(module.Blocked, 'output_too_large'):
                    module.command(['fictional-noisy-child'])
                self.assertLess(module.OUTPUT_LIMIT, 1024 * 1024)
                self.assertEqual(sum(call.args[1] for call in read.call_args_list),
                                 module.OUTPUT_LIMIT + 1)
                process.terminate.assert_called_once()
                process.kill.assert_called_once()
                self.assertEqual([call.kwargs for call in process.wait.call_args_list],
                                 [{'timeout': 2}, {'timeout': 2}])
                process.stdout.close.assert_called_once()

    def test_exact_limit_and_multichunk_output_succeed(self):
        for module in (runner, guest):
            for count in (0, 9000, module.OUTPUT_LIMIT):
                with self.subTest(module=module.__name__, count=count), \
                        stream(module, b'x' * count) as (process, _, _, _):
                    process.poll.return_value = 0
                    result = module.command(['fictional-command'])
                    self.assertEqual(result.stdout if module is runner else result, b'x' * count)
                    process.terminate.assert_not_called()

    def test_continuous_output_still_obeys_deadline(self):
        for module in (runner, guest):
            with self.subTest(module=module.__name__), \
                    stream(module, b'x' * 9000) as (process, _, read, _), \
                    patch.object(module.time, 'monotonic', side_effect=[0, 1, 31]):
                with self.assertRaises(module.Blocked):
                    module.command(['fictional-command'])
                self.assertEqual(read.call_count, 1)
                process.terminate.assert_called_once()

    def test_eof_does_not_allow_unbounded_wait(self):
        for module in (runner, guest):
            with self.subTest(module=module.__name__), stream(module, b'') as (process, _, _, _):
                process.wait.side_effect = [subprocess.TimeoutExpired('redacted', 30), 0]
                with self.assertRaises(module.Blocked):
                    module.command(['fictional-command'])
                self.assertEqual([call.kwargs for call in process.wait.call_args_list],
                                 [{'timeout': 30}, {'timeout': 2}])
                process.terminate.assert_called_once()

    def test_nonblocking_read_race_retries_and_interrupt_terminates(self):
        for module in (runner, guest):
            with self.subTest(module=module.__name__), stream(module, b'') as (process, _, read, _):
                read.side_effect = [BlockingIOError(), b'ok', b'']
                process.poll.return_value = 0
                result = module.command(['fictional-command'])
                self.assertEqual(result.stdout if module is runner else result, b'ok')
            with stream(module, b'') as (process, _, _, selector):
                selector.select.side_effect = module.Blocked('interrupted')
                with self.assertRaisesRegex(module.Blocked, 'interrupted'):
                    module.command(['fictional-command'])
                process.terminate.assert_called_once()

    def test_noisy_guest_never_surfaces_output_or_marks_ssh_success(self):
        for payload in (b'private-canary', b'private-canary' * 10000):
            with stream(guest, payload), patch.object(guest, 'guard'), \
                    patch.object(guest.Path, 'touch') as touch, \
                    patch.object(guest.signal, 'signal'), patch.object(guest.os, 'umask'), \
                    patch('sys.stdout', new=io.StringIO()) as output:
                self.assertEqual(guest.main(['ssh']), 2)
                touch.assert_not_called()
                self.assertNotIn('private-canary', output.getvalue())
                self.assertEqual(json.loads(output.getvalue())['blocker'], 'container_proof_failed')

    def test_kvm_api_and_vm_creation_ioctl_required(self):
        status = 'CapEff:\t0\nCapPrm:\t0\nCapBnd:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\n'
        values = {'/proc/self/cgroup': '0::/\n', '/proc/self/status': status,
                  '/sys/fs/cgroup/memory.max': str(guest.MEMORY),
                  '/sys/fs/cgroup/memory.swap.max': '0', '/sys/fs/cgroup/pids.max': '128',
                  '/sys/fs/cgroup/cpu.max': '200000 100000', '/proc/net/route': 'header\n'}
        device = Mock(st_mode=0o20660, st_rdev=os.makedev(10, 232))
        with patch.object(guest.Path, 'read_text', autospec=True,
                          side_effect=lambda path: values[str(path)]), \
                patch.object(guest, 'userns_guard') as userns, \
                patch.object(guest.socket, 'if_nameindex', return_value=[(1, 'lo')]), \
                patch.object(guest.os, 'stat', return_value=device), \
                patch.object(guest.os, 'fstat', return_value=device), \
                patch.object(guest.os, 'open', return_value=41), \
                patch.object(guest.os, 'close') as close, \
                patch.object(guest.fcntl, 'ioctl', side_effect=[12, 42]) as ioctl:
            guest.guard()
            userns.assert_called_once()
            self.assertEqual([call.args for call in ioctl.call_args_list],
                             [(41, 0xAE00, 0), (41, 0xAE01, 0)])
            self.assertEqual([call.args for call in close.call_args_list], [(42,), (41,)])
            ioctl.reset_mock(side_effect=True)
            ioctl.side_effect = [11]
            with self.assertRaisesRegex(guest.Blocked, 'kvm_api'):
                guest.guard()
            self.assertEqual(ioctl.call_count, 1)
            ioctl.side_effect = [12, OSError('denied')]
            with self.assertRaises(OSError):
                guest.guard()
            values['/proc/self/status'] = status.replace('CapBnd:\t0', 'CapBnd:\t1')
            with self.assertRaisesRegex(guest.Blocked, 'capabilities'):
                guest.guard()

    def test_remote_rootful_and_non_cgroup_v2_hosts_deny(self):
        good = {'host': {'security': {'rootless': True}, 'cgroupVersion': 'v2',
                         'cgroupManager': 'systemd', 'arch': 'amd64', 'ociRuntime': {'name': 'crun'}}}
        with patch.object(runner.platform, 'system', return_value='Linux'), \
                patch.object(runner.platform, 'machine', return_value='x86_64'), \
                patch.object(runner.os, 'getuid', return_value=1000), \
                patch.object(runner.os, 'geteuid', return_value=1000), \
                patch.object(runner, 'podman') as podman:
            podman.return_value = completed(output=json.dumps(good).encode())
            runner.check_host()
            for key, value in (('security', {'rootless': False}), ('cgroupVersion', 'v1'),
                               ('cgroupManager', 'cgroupfs'), ('ociRuntime', {'name': 'runc'})):
                changed = {'host': dict(good['host'], **{key: value})}
                podman.return_value = completed(output=json.dumps(changed).encode())
                with self.assertRaises(runner.Blocked):
                    runner.check_host()
        self.assertIn('--remote=false', runner.PODMAN)


class Devices(NoExecution):
    def test_empty_device_metadata_requires_exact_immutable_create_argv(self):
        with lifecycle_fixture() as (container, control, calls, directory):
            args = runner.runtime_args(IMAGE, directory, 'probe')
            with container:
                container.create(args)
                expected = (*runner.PODMAN, *calls.call_args_list[0].args)
                self.assertEqual(container.create_argv, expected)
                self.assertIs(type(container.create_argv), tuple)
                args.append('--device=/dev/null:/dev/null:rw')
                self.assertEqual(container.create_argv, expected)
                with self.assertRaisesRegex(runner.Blocked, 'container_create_already_attempted'):
                    container.create(args)
                self.assertEqual(container.create_argv, expected)
                with self.assertRaises(AttributeError):
                    container.create_argv = ()
                info = control['info']
                info['Config']['CreateCommand'] = list(expected)
                for devices in ([], None, 'omitted'):
                    info['HostConfig']['Devices'] = devices
                    if devices == 'omitted':
                        del info['HostConfig']['Devices']
                    runner.validate_container(info, TOKEN, True, [], create_argv=expected)
            self.assertFalse(control['exists'])
            self.assertEqual([call.args for call in calls.call_args_list][-2:],
                             [('rm', CID), ('container', 'exists', CID)])

    def test_missing_malformed_or_tampered_create_command_denies(self):
        with lifecycle_fixture() as (container, control, _, directory):
            with container:
                container.create(runner.runtime_args(IMAGE, directory, 'probe'))
                expected = container.create_argv
                info = control['info']
                info['HostConfig']['Devices'] = []
                with self.assertRaisesRegex(runner.Blocked, 'device_create_command_mismatch'):
                    runner.validate_container(info, TOKEN, True, [], create_argv=expected)
                changes = [None, [], {}, ' '.join(expected), list(reversed(expected))]
                # Every argv position is pinned, including executable/global
                # flags, name, label, cidfile, both mounts, image and entrypoint.
                for index in range(len(expected)):
                    changed = list(expected)
                    changed[index] += '-tampered'
                    changes.append(changed)
                for extra in ('--device=/dev/null:/dev/null:rw',
                              '--device=/dev/kvm:/dev/kvm:rw', '--privileged',
                              '--device-cgroup-rule=c 1:3 rw', '--network=host'):
                    changes.append([*expected[:5], extra, *expected[5:]])
                changes.append([arg for arg in expected if not arg.startswith('--device=')])
                for command in changes:
                    info['Config']['CreateCommand'] = command
                    with self.subTest(command=command), self.assertRaisesRegex(
                            runner.Blocked, 'device_create_command_mismatch'):
                        runner.validate_container(info, TOKEN, True, [], create_argv=expected)
                for intent in ((), list(expected), expected + ('--device=/dev/null:/dev/null:rw',),
                               tuple(arg for arg in expected if not arg.startswith('--device='))):
                    info['Config']['CreateCommand'] = list(intent)
                    with self.assertRaisesRegex(runner.Blocked, 'device_create_command_mismatch'):
                        runner.validate_container(info, TOKEN, True, [], create_argv=intent)

    def test_populated_devices_remain_authoritative_and_malformed_devices_deny(self):
        info = inspection()
        runner.validate_container(info, TOKEN, True, [])  # No CreateCommand needed.
        good = info['HostConfig']['Devices'][0]
        for devices in ([good, good], [dict(good, PathOnHost='/dev/null')],
                        [dict(good, PathInContainer='/dev/null')],
                        [dict(good, CgroupPermissions='rwm')], [{}], ['kvm'], False, {}, ''):
            info['HostConfig']['Devices'] = devices
            with self.subTest(devices=devices), self.assertRaisesRegex(
                    runner.Blocked, 'unexpected_device'):
                runner.validate_container(info, TOKEN, True, [])

    def test_bad_argv_denies_before_start_and_keeps_nonforce_exact_cleanup(self):
        with lifecycle_fixture() as (container, control, calls, directory):
            with self.assertRaisesRegex(runner.Blocked, 'device_create_command_mismatch'):
                with container:
                    container.create(runner.runtime_args(IMAGE, directory, 'probe'))
                    control['info']['HostConfig']['Devices'] = []
                    control['info']['Config']['CreateCommand'] = [
                        *container.create_argv, '--device=/dev/null:/dev/null:rw']
                    runner.validate_container(control['info'], TOKEN, True, [],
                                              create_argv=container.create_argv)
                    container.start()
            self.assertFalse(control['exists'])
            self.assertFalse((directory / 'start-intent.json').exists())
            self.assertEqual([call.args for call in calls.call_args_list][-2:],
                             [('rm', CID), ('container', 'exists', CID)])

    def test_false_kvm_node_denies_before_open_or_ioctl(self):
        for mode, device in ((stat.S_IFREG | 0o660, os.makedev(10, 232)),
                             (stat.S_IFLNK | 0o777, os.makedev(10, 232)),
                             (stat.S_IFBLK | 0o660, os.makedev(10, 232)),
                             (stat.S_IFCHR | 0o660, os.makedev(1, 3)),
                             (stat.S_IFCHR | 0o660, os.makedev(10, 231)),
                             (stat.S_IFCHR | 0o6660, os.makedev(10, 232)),
                             (stat.S_IFCHR | 0o777, os.makedev(10, 232)),
                             (stat.S_IFCHR | 0o440, os.makedev(10, 232))):
            with self.subTest(mode=mode, device=device), \
                    patch.object(guest.os, 'stat', return_value=Mock(st_mode=mode, st_rdev=device)), \
                    patch.object(guest.os, 'open') as opened, \
                    patch.object(guest.fcntl, 'ioctl') as ioctl, \
                    self.assertRaisesRegex(guest.Blocked, 'unexpected_kvm_device'):
                try:
                    guest.kvm_probe()
                finally:
                    opened.assert_not_called()
                    ioctl.assert_not_called()

    def test_kvm_descriptor_and_path_identity_mode_must_match_before_ioctl(self):
        values = dict(st_dev=4, st_ino=9, st_rdev=os.makedev(10, 232),
                      st_mode=stat.S_IFCHR | 0o660, st_uid=0, st_gid=10)
        node = Mock(**values)
        for field in values:
            for changed_at in ('fd', 'path'):
                changed = Mock(**dict(values, **{field: values[field] + 1}))
                with self.subTest(field=field, changed_at=changed_at), \
                        patch.object(guest.os, 'stat', side_effect=[
                            node, changed if changed_at == 'path' else node]), \
                        patch.object(guest.os, 'fstat', return_value=changed if changed_at == 'fd' else node), \
                        patch.object(guest.os, 'open', return_value=41) as opened, \
                        patch.object(guest.os, 'close') as close, \
                        patch.object(guest.fcntl, 'ioctl') as ioctl:
                    with self.assertRaisesRegex(guest.Blocked, 'kvm_device_changed'):
                        guest.kvm_probe()
                    opened.assert_called_once_with('/dev/kvm', os.O_RDWR | os.O_CLOEXEC
                                                   | os.O_NOFOLLOW | os.O_NONBLOCK)
                    ioctl.assert_not_called()
                    close.assert_called_once_with(41)

    def test_unreadable_kvm_evidence_fails_closed_and_closes_open_descriptor(self):
        for failure in ('stat', 'open', 'fstat', 'reread'):
            node = Mock(st_mode=stat.S_IFCHR | 0o660, st_rdev=os.makedev(10, 232))
            with self.subTest(failure=failure), \
                    patch.object(guest.os, 'stat', side_effect=[
                        OSError() if failure == 'stat' else node,
                        OSError() if failure == 'reread' else node]), \
                    patch.object(guest.os, 'open', side_effect=OSError() if failure == 'open' else None,
                                 return_value=41), \
                    patch.object(guest.os, 'fstat', side_effect=OSError() if failure == 'fstat' else None,
                                 return_value=node), \
                    patch.object(guest.os, 'close') as close, \
                    patch.object(guest.fcntl, 'ioctl') as ioctl:
                with self.assertRaises(OSError):
                    guest.kvm_probe()
                ioctl.assert_not_called()
                self.assertEqual(close.call_count, int(failure in ('fstat', 'reread')))

    def test_verified_kvm_modes_require_ioctls_and_false_node_blocks_permit_and_boot(self):
        for mode in (0o600, 0o660, 0o666):
            node = Mock(st_mode=stat.S_IFCHR | mode, st_rdev=os.makedev(10, 232))
            with self.subTest(mode=mode), patch.object(guest.os, 'stat', return_value=node), \
                    patch.object(guest.os, 'fstat', return_value=node), \
                    patch.object(guest.os, 'open', return_value=41), \
                    patch.object(guest.os, 'close'), \
                    patch.object(guest.fcntl, 'ioctl', side_effect=[12, 42]) as ioctl:
                guest.kvm_probe()
                self.assertEqual([call.args for call in ioctl.call_args_list],
                                 [(41, 0xAE00, 0), (41, 0xAE01, 0)])
        for stage in (guest.permit, guest.boot):
            # Isolate the KVM part of guard; the full guard is exercised above.
            with patch.object(guest, 'guard', side_effect=guest.kvm_probe), \
                    patch.object(guest.os, 'stat', return_value=Mock(st_mode=stat.S_IFREG | 0o660)), \
                    patch.object(guest.Path, 'touch') as touch, \
                    patch.object(guest, 'packages') as packages, \
                    self.assertRaisesRegex(guest.Blocked, 'unexpected_kvm_device'):
                try:
                    stage()
                finally:
                    touch.assert_not_called()
                    packages.assert_not_called()

    def test_empty_devices_runtime_gates_and_cleanup_with_real_controller(self):
        for stage in ('probe', 'boot'):
            for fault in (None, 'prestart', 'after_start', 'after_probe', 'node',
                          'network', 'mount', 'memory', 'security'):
                if stage == 'probe' and fault == 'after_probe':
                    continue
                with self.subTest(stage=stage, fault=fault), lifecycle_fixture() as (
                        container, control, calls, directory):
                    root = directory / 'root'
                    root.mkdir()
                    prepared = {'image_id': IMAGE, 'source_sha256': 'source', 'base': runner.FEDORA}
                    (root / 'image.json').write_text(json.dumps(prepared))
                    info = control['info']
                    info['HostConfig']['Devices'] = []
                    info['HostConfig']['CgroupnsMode'] = None
                    info['Mounts'] = [
                        {'Type': 'bind', 'Source': str(root / 'base.qcow2'),
                         'Destination': '/base/base.qcow2', 'RW': False},
                        {'Type': 'bind', 'Source': str(directory / 'work'),
                         'Destination': '/work', 'RW': True}]
                    dispatcher = calls.side_effect
                    executions = []

                    def execute(*args, **kwargs):
                        if args[0] == 'create':
                            info['Config']['CreateCommand'] = [*runner.PODMAN, *args]
                            if fault == 'prestart':
                                info['Config']['CreateCommand'].append('--privileged')
                            if fault in ('network', 'memory', 'security'):
                                field, value = {'network': ('NetworkMode', 'host'),
                                                'memory': ('Memory', 0),
                                                'security': ('SecurityOpt', [])}[fault]
                                info['HostConfig'][field] = value
                            if fault == 'mount':
                                info['Mounts'][0]['Source'] = '/unexpected'
                        if args[0] == 'start' and fault == 'after_start':
                            del info['Config']['CreateCommand']
                        if args[0] == 'exec':
                            executions.append(args[-1])
                            if args[-1] == 'probe':
                                if fault == 'node':
                                    with patch.object(guest.os, 'stat', return_value=Mock(
                                            st_mode=stat.S_IFREG | 0o660)):
                                        self.assertEqual(guest.main(['probe']), 2)
                                    raise runner.Blocked('container_command_failed')
                                if fault == 'after_probe':
                                    info['Config']['CreateCommand'].append('--device=/dev/null:/dev/null:rw')
                            return completed()
                        return dispatcher(*args, **kwargs)

                    calls.side_effect = execute
                    with Namespaces.kernel(self, info), \
                            patch.object(runner, 'ROOT', root), \
                            patch.object(runner, 'source_hash', return_value='source'), \
                            patch.object(runner, 'stage_base', return_value=b'{}'), \
                            patch.object(runner.shutil, 'disk_usage', return_value=Mock(free=100 * 1024**3)), \
                            patch.object(runner, 'Container', return_value=container), \
                            patch.object(runner, 'wait_exit'), \
                            patch.object(guest, 'guard', side_effect=guest.kvm_probe), \
                            patch.object(guest.signal, 'signal'), patch.object(guest.os, 'umask'), \
                            patch('sys.stdout', new=io.StringIO()):
                        runner.publish_probe(runner.probe_binding(prepared))
                        if fault:
                            with self.assertRaises(runner.Blocked):
                                runner.runtime(directory, TOKEN, stage, boot_authorized=stage == 'boot')
                            self.assertEqual(executions, ['probe'] if fault in ('node', 'after_probe') else [])
                        else:
                            runner.runtime(directory, TOKEN, stage, boot_authorized=stage == 'boot')
                            self.assertEqual(executions, ['probe', 'permit', 'ssh']
                                             if stage == 'boot' else ['probe'])
                        if stage == 'probe':
                            self.assertEqual((root / 'probe.json').exists(), fault is None)
                    self.assertFalse(control['exists'])
                    self.assertEqual([call.args for call in calls.call_args_list][-2:],
                                     [('rm', CID), ('container', 'exists', CID)])


class Namespaces(NoExecution):
    @contextmanager
    def kernel(self, info):
        values = {f'/proc/4242/{name}': f'0 {value} 1\n1 100000 65536\n'
                  for name, value in (('uid_map', 1000), ('gid_map', 1000))}
        private = Mock(st_dev=4, st_ino=10)
        host = Mock(st_dev=4, st_ino=11)
        read_text, stat = runner.Path.read_text, runner.Path.stat

        def namespace(path):
            if str(path) in ('/proc/self/ns/user', '/proc/self/ns/cgroup'):
                return host
            return private if str(path).startswith('/proc/') else stat(path)

        with patch.object(runner.Path, 'read_text', autospec=True,
                          side_effect=lambda path: values[str(path)] if str(path).startswith('/proc/')
                          else read_text(path)), \
                patch.object(runner.Path, 'stat', autospec=True, side_effect=namespace) as ns, \
                patch.object(runner, 'inspect', return_value=info) as inspect:
            yield values, ns, inspect, private

    def test_prestart_cgroup_omission_requires_explicit_private_create_request(self):
        for runtime in (False, True):
            for omitted in (False, True):
                info = inspection(runtime)
                info['HostConfig']['CgroupnsMode'] = None
                if omitted:
                    del info['HostConfig']['CgroupnsMode']
                with self.subTest(runtime=runtime, omitted=omitted), \
                        patch.object(runner.Path, 'stat', side_effect=AssertionError('prestart procfs')), \
                        patch.object(runner, 'inspect', side_effect=AssertionError('prestart reread')):
                    runner.validate_container(info, TOKEN, runtime, [], create_args=runner.LIMITS)
                    for args in ((), ['--cgroupns=host'], ['--cgroupns', 'private'],
                                 ['--cgroupns=private', '--cgroupns=host'],
                                 ['--cgroupns=private', '--cgroupns', 'host'],
                                 ['--cgroupns=private'] * 2):
                        with self.subTest(args=args), self.assertRaisesRegex(
                                runner.Blocked, 'container_namespace_mismatch'):
                            runner.validate_container(info, TOKEN, runtime, [], create_args=args)

    def test_cgroup_explicit_shared_or_unknown_inspection_always_denies(self):
        for status in ('created', 'running'):
            for mode in ('host', 'shared', 'container:' + CID, 'ns:/proc/1/ns/cgroup',
                         '', 'unknown', False, [], {}):
                info = inspection(status=status)
                info['HostConfig']['CgroupnsMode'] = mode
                with self.subTest(status=status, mode=mode), self.assertRaisesRegex(
                        runner.Blocked, 'container_namespace_mismatch'):
                    runner.validate_container(info, TOKEN, True, [], create_args=runner.LIMITS)

    def test_running_private_cgroup_requires_kernel_proof_even_with_private_inspection(self):
        for runtime in (False, True):
            for mode in ('private', None, 'omitted'):
                info = inspection(runtime, status='running')
                info['HostConfig']['CgroupnsMode'] = mode
                if mode == 'omitted':
                    del info['HostConfig']['CgroupnsMode']
                with self.subTest(runtime=runtime, mode=mode), self.kernel(info) as (_, ns, reread, _):
                    runner.validate_container(info, TOKEN, runtime, [], create_args=runner.LIMITS)
                    self.assertEqual([str(call.args[0]) for call in ns.call_args_list], [
                        '/proc/4242/ns/user', '/proc/self/ns/user',
                        '/proc/4242/ns/cgroup', '/proc/self/ns/cgroup',
                        '/proc/4242/ns/user', '/proc/4242/ns/cgroup'])
                    reread.assert_called_once_with(CID)

    def test_running_host_changed_or_unreadable_cgroup_denies(self):
        for mode in ('private', None):
            for fault in ('host', 'changed', 'device_changed', 'unreadable', 'reread_unreadable'):
                info = inspection(status='running')
                info['HostConfig']['CgroupnsMode'] = mode
                with self.subTest(mode=mode, fault=fault), self.kernel(info) as (_, ns, _, _):
                    original = ns.side_effect
                    reads = 0
                    def namespace(path):
                        nonlocal reads
                        if str(path) == '/proc/4242/ns/cgroup':
                            reads += 1
                            if fault == 'host':
                                return Mock(st_dev=4, st_ino=11)
                            if fault == 'changed' and reads == 2:
                                return Mock(st_dev=4, st_ino=12)
                            if fault == 'device_changed' and reads == 2:
                                return Mock(st_dev=5, st_ino=10)
                            if fault == 'unreadable' or (fault == 'reread_unreadable' and reads == 2):
                                raise OSError('fictional procfs denial')
                        return original(path)
                    ns.side_effect = namespace
                    with self.assertRaises((runner.Blocked, OSError)):
                        runner.validate_container(info, TOKEN, True, [], create_args=runner.LIMITS)

    def test_running_cgroup_reread_rejects_pid_state_config_and_image_changes(self):
        for field, value in (('State', dict(inspection(status='running')['State'], Pid=4243)),
                             ('State', inspection(status='exited')['State']),
                             ('HostConfig', dict(inspection()['HostConfig'], CgroupnsMode='host')),
                             ('Config', {'Labels': {runner.LABEL: 'changed'}}),
                             ('Image', 'sha256:' + 'e' * 64)):
            info = inspection(status='running')
            info['HostConfig']['CgroupnsMode'] = None
            with self.subTest(field=field), self.kernel(info) as (_, _, reread, _):
                reread.return_value = dict(info, **{field: value})
                with self.assertRaisesRegex(runner.Blocked, 'namespace_changed'):
                    runner.validate_container(info, TOKEN, True, [], create_args=runner.LIMITS)

    def test_cgroup_denial_preserves_exact_nonforce_cleanup(self):
        with lifecycle_fixture() as (container, control, calls, directory):
            info = control['info']
            info['HostConfig']['CgroupnsMode'] = None
            with self.kernel(info) as (_, ns, _, _):
                original = ns.side_effect
                ns.side_effect = lambda path: Mock(st_dev=4, st_ino=11) \
                    if str(path) == '/proc/4242/ns/cgroup' else original(path)
                with self.assertRaisesRegex(runner.Blocked, 'host_cgroup_namespace_rejected'):
                    with container:
                        container.create([*runner.LIMITS, 'sha256:' + IMAGE])
                        runner.validate_container(info, TOKEN, True, [], create_args=runner.LIMITS)
                        container.start()
                        runner.validate_container(info, TOKEN, True, [], create_args=runner.LIMITS)
            self.assertFalse(control['exists'])
            self.assertEqual([call.args for call in calls.call_args_list][-3:], [
                ('stop', '--time=5', CID), ('rm', CID), ('container', 'exists', CID)])
            for name in ('resolved-container.json', 'start-intent.json',
                         'stop-intent.json', 'remove-intent.json'):
                self.assertTrue((directory / name).exists())

    def test_real_namespace_checks_precede_preparation_permit(self):
        for fault in (None, 'host', 'changed'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                directory = root / 'run'
                directory.mkdir()
                info = inspection(False)
                info['HostConfig']['CgroupnsMode'] = None
                info['Mounts'] = [{'Type': 'bind', 'Source': str(directory / 'input'),
                                   'Destination': '/input', 'RW': False}]
                container = MagicMock()
                container.__enter__.return_value = container
                container.__exit__.return_value = False
                container.create.return_value = CID
                container.start.side_effect = lambda: info.update(State=inspection(status='running')['State'])
                with self.kernel(info) as (_, ns, reread, _), \
                        patch.object(runner, 'ROOT', root), \
                        patch.object(runner, 'Container', return_value=container), \
                        patch.object(runner, 'wait_exit') as wait, \
                        patch.object(runner, 'podman', return_value=completed(output=IMAGE.encode())) as podman:
                    original = ns.side_effect
                    reads = 0
                    def namespace(path):
                        nonlocal reads
                        if str(path) == '/proc/4242/ns/cgroup':
                            self.assertFalse((directory / 'input/permit').exists())
                            reads += 1
                            if fault == 'host' or (fault == 'changed' and reads == 2):
                                return Mock(st_dev=4, st_ino=11)
                        return original(path)
                    ns.side_effect = namespace
                    def waited(*_args):
                        self.assertEqual(reads, 2)
                        self.assertEqual((directory / 'input/permit').read_text(), 'namespace_verified\n')
                    wait.side_effect = waited
                    if fault:
                        with self.assertRaises(runner.Blocked):
                            runner.prepare(directory, TOKEN)
                        self.assertFalse((directory / 'input/permit').exists())
                        self.assertFalse((root / 'image.json').exists())
                        wait.assert_not_called()
                        podman.assert_not_called()
                    else:
                        runner.prepare(directory, TOKEN)
                        wait.assert_called_once_with(CID, 900)
                        podman.assert_called_once_with('commit', '--pause=false', CID, timeout=120)
                    container.__exit__.assert_called_once()

    def test_real_namespace_checks_gate_probe_and_recheck_before_boot_permit(self):
        validate = runner.validate_container
        for stage in ('probe', 'boot'):
            for fault in (None, 'host', 'changed', 'after_probe'):
                if stage == 'probe' and fault == 'after_probe':
                    continue
                with self.subTest(stage=stage, fault=fault), runtime_fixture() as (
                        root, directory, prepared, container, podman):
                    runner.publish_probe(runner.probe_binding(prepared))
                    info = inspection()
                    info['HostConfig']['CgroupnsMode'] = None
                    info['Mounts'] = [
                        {'Type': 'bind', 'Source': str(root / 'base.qcow2'),
                         'Destination': '/base/base.qcow2', 'RW': False},
                        {'Type': 'bind', 'Source': str(directory / 'work'),
                         'Destination': '/work', 'RW': True}]
                    container.start.side_effect = lambda: info.update(State=inspection(status='running')['State'])
                    with self.kernel(info) as (_, ns, reread, _), \
                            patch.object(runner, 'validate_container', wraps=validate):
                        original = ns.side_effect
                        reads = 0
                        executions = []
                        def namespace(path):
                            nonlocal reads
                            if str(path) == '/proc/4242/ns/cgroup':
                                reads += 1
                                self.assertNotIn('permit', executions)
                                if (fault == 'host' or (fault == 'changed' and reads == 2)
                                        or (fault == 'after_probe' and reads == 4)):
                                    return Mock(st_dev=4, st_ino=11)
                            return original(path)
                        ns.side_effect = namespace
                        def execute(*args, **_kwargs):
                            self.assertEqual(args[:2], ('exec', CID))
                            executions.append(args[-1])
                            self.assertEqual(reads, 2 if args[-1] == 'probe' else 4)
                            return completed()
                        podman.side_effect = execute
                        if fault:
                            with self.assertRaises(runner.Blocked):
                                runner.runtime(directory, TOKEN, stage, boot_authorized=stage == 'boot')
                            self.assertEqual(executions, ['probe'] if fault == 'after_probe' else [])
                            if stage == 'probe':
                                self.assertFalse((root / 'probe.json').exists())
                        else:
                            runner.runtime(directory, TOKEN, stage, boot_authorized=stage == 'boot')
                            self.assertEqual(executions, ['probe', 'permit', 'ssh']
                                             if stage == 'boot' else ['probe'])
                        container.__exit__.assert_called_once()

    def test_default_maps_with_default_inspection_and_explicit_maps(self):
        for runtime in (False, True):
            for mode in ('', 'private'):
                info = inspection(runtime, status='running')
                info['HostConfig']['UsernsMode'] = mode
                if mode == 'private':
                    info['HostConfig']['IDMappings'] = {
                        key: [f'0:{value}:1', '1:100000:65536']
                        for key, value in (('UidMap', 1000), ('GidMap', 1000))}
                with self.subTest(runtime=runtime, mode=mode), self.kernel(info):
                    runner.validate_container(info, TOKEN, runtime, [])

    def test_host_shared_unknown_and_mismatched_inspection_denied(self):
        for mode in ('host', 'container:' + CID, 'ns:/proc/1/ns/user', None, 'unknown'):
            info = inspection()
            info['HostConfig']['UsernsMode'] = mode
            with self.subTest(mode=mode), self.assertRaises(runner.Blocked):
                runner.validate_namespaces(info)
        for mapping in (None, {}, [], {'UidMap': [], 'GidMap': []},
                        {'UidMap': ['0:0:4294967295'], 'GidMap': ['0:0:4294967295']},
                        {'UidMap': ['0:0:65537'], 'GidMap': ['0:0:65537']}):
            info = inspection()
            info['HostConfig']['IDMappings'] = mapping
            with self.subTest(mapping=mapping), self.assertRaises(runner.Blocked):
                runner.validate_namespaces(info)
        for key in ('UidMap', 'GidMap'):
            for bad in (['0:1001:1', '1:100000:65536'], ['0:1000:1', '1:200000:65536'],
                        ['0:1000:1'], ['0:1000:1', '1:100000:65535']):
                info = inspection()
                info['HostConfig']['IDMappings'] = {
                    'UidMap': ['0:1000:1', '1:100000:65536'],
                    'GidMap': ['0:1000:1', '1:100000:65536']}
                info['HostConfig']['IDMappings'][key] = bad
                with self.subTest(key=key, bad=bad), self.assertRaises(runner.Blocked):
                    runner.validate_namespaces(info)
        info = inspection()
        info['HostConfig']['UsernsMode'] = 'private'
        with self.assertRaisesRegex(runner.Blocked, 'unknown'):
            runner.validate_namespaces(info)

    def test_kernel_maps_must_match_even_when_inspection_claims_default(self):
        info = inspection(status='running')
        for name in ('uid_map', 'gid_map'):
            for bad in ('', '0 0 4294967295\n', '0 0 65537\n', 'unknown',
                        '0 1001 1\n1 100000 65536\n', '0 1000 1\n1 200000 65536\n'):
                with self.subTest(name=name, bad=bad), self.kernel(info) as (values, _, _, _):
                    values[f'/proc/4242/{name}'] = bad
                    with self.assertRaisesRegex(runner.Blocked, 'kernel_id_mapping'):
                        runner.validate_namespaces(info)
        with self.kernel(info) as (_, namespace, _, private):
            namespace.side_effect = None
            namespace.return_value = private
            with self.assertRaisesRegex(runner.Blocked, 'host_user_namespace'):
                runner.validate_namespaces(info)
        for pid in (None, 0, True, '4242'):
            info['State']['Pid'] = pid
            with self.assertRaisesRegex(runner.Blocked, 'pid_unknown'):
                runner.validate_namespaces(info)

    def test_process_change_or_unreadable_mapping_denies(self):
        info = inspection(status='running')
        with self.kernel(info) as (_, _, inspect, _):
            changed = inspection(status='running')
            changed['State']['Pid'] += 1
            inspect.return_value = changed
            with self.assertRaisesRegex(runner.Blocked, 'namespace_changed'):
                runner.validate_namespaces(info)
        with self.kernel(info), patch.object(runner.Path, 'read_text', side_effect=OSError):
            with self.assertRaises(OSError):
                runner.validate_namespaces(info)

    def test_expected_maps_use_separate_local_uid_gid_and_reject_root(self):
        with patch.object(runner.os, 'getuid', return_value=1000) as uid, \
                patch.object(runner.os, 'getgid', return_value=1002) as gid:
            self.assertEqual(expected_id_maps(), [[[0, 1000, 1], [1, 100000, 65536]],
                                                  [[0, 1002, 1], [1, 100000, 65536]]])
            for invalid in (0, -1, 100000):
                for changed in (uid, gid):
                    changed.return_value = invalid
                    with self.assertRaises(runner.Blocked):
                        expected_id_maps()
                    changed.return_value = 1000

    def test_inside_runtime_maps_and_missing_expectations_deny_before_kvm(self):
        good = '   0   1000   1\n   1 100000 65536\n'
        values = {'/proc/self/uid_map': good, '/proc/self/gid_map': good}
        with patch.dict(guest.os.environ, {'OMANEST_HOST_UID': '1000', 'OMANEST_HOST_GID': '1000'}), \
                patch.object(guest.Path, 'read_text', autospec=True,
                             side_effect=lambda path: values[str(path)]):
            guest.userns_guard()
            for name in values:
                for bad in ('', '0 0 4294967295\n', '0 0 65537\n',
                            '0 1001 1\n1 100000 65536\n',
                            '0 1000 1\n1 100000 65535\n', good + '2 3 4\n'):
                    values[name] = bad
                    with self.subTest(name=name, bad=bad), self.assertRaises(guest.Blocked):
                        guest.guard()  # First check, before cgroups, files or KVM.
                values[name] = good
            for bad in ('', '0', '100000', 'unknown', '01000'):
                with patch.dict(guest.os.environ, {'OMANEST_HOST_UID': bad}), \
                        self.assertRaises(guest.Blocked):
                    guest.userns_guard()

    def test_failed_running_validation_never_releases_preparation_or_runtime(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            container = MagicMock()
            container.__enter__.return_value = container
            container.__exit__.return_value = False
            container.create.return_value = CID
            with patch.object(runner, 'Container', return_value=container), \
                    patch.object(runner, 'inspect', return_value=inspection(False, status='running')), \
                    patch.object(runner, 'validate_container', side_effect=[None, runner.Blocked('maps')]), \
                    patch.object(runner, 'podman') as podman, \
                    patch.object(runner, 'wait_exit') as wait, self.assertRaises(runner.Blocked):
                runner.prepare(directory, TOKEN)
            self.assertFalse((directory / 'input/permit').exists())
            podman.assert_not_called()
            wait.assert_not_called()
        with runtime_fixture() as (_, directory, _, _, podman), \
                patch.object(runner, 'validate_container', side_effect=[None, runner.Blocked('maps')]), \
                self.assertRaises(runner.Blocked):
            runner.runtime(directory, TOKEN, 'probe')
        podman.assert_not_called()


class PreparationMapChecks(unittest.TestCase):
    def test_bash_map_guard_with_synthetic_maps_only(self):
        # Execute only this builtin-only function, never the preparation script.
        script = Path(__file__).with_name('prepare.sh').read_text()
        function = script[script.index('check_map() {'):script.index('\ncheck_map "')]
        self.assertLess(script.index('check_map "'), script.index('dnf -y'))
        self.assertLess(script.index('until test -f /input/permit'), script.index('dnf -y'))
        self.assertIn('deadline=$((SECONDS + 30))', script)
        good = '   0 1000 1\n   1 100000 65536\n'
        cases = [(good, '1000', True), (good, '1001', False), (good, '', False),
                 ('0 0 4294967295\n', '1000', False), ('0 0 65537\n', '1000', False),
                 ('', '1000', False), ('unknown\n', '1000', False),
                 ('0 1000 1\n1 200000 65536\n', '1000', False),
                 (good + '2 3 4\n', '1000', False), (good + 'unknown', '1000', False)]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fictional-map'
            for value, expected, passed in cases:
                path.write_text(value)
                result = subprocess.run(['/bin/bash', '-c', 'set -euo pipefail\n' + function
                                         + '\ncheck_map "$1" "$2"', 'map-test', expected, str(path)],
                                        capture_output=True, timeout=5)
                with self.subTest(value=value, expected=expected):
                    self.assertEqual(result.returncode == 0, passed)
                    self.assertEqual(result.stdout, b'')


@contextmanager
def runtime_fixture():
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        root = Path(temp)
        directory = root / ('run-' + TOKEN)
        directory.mkdir()
        prepared = {'image_id': IMAGE, 'source_sha256': 'source', 'base': runner.FEDORA}
        (root / 'image.json').write_text(json.dumps(prepared))
        container = MagicMock()
        container.__enter__.return_value = container
        container.__exit__.return_value = False
        container.create.return_value = CID
        stack.enter_context(patch.object(runner, 'ROOT', root))
        stack.enter_context(patch.object(runner, 'source_hash', return_value='source'))
        stack.enter_context(patch.object(runner, 'stage_base', return_value=b'{}'))
        stack.enter_context(patch.object(runner.shutil, 'disk_usage', return_value=Mock(free=100 * 1024**3)))
        stack.enter_context(patch.object(runner, 'Container', return_value=container))
        stack.enter_context(patch.object(runner, 'inspect', return_value=inspection(status='running')))
        stack.enter_context(patch.object(runner, 'validate_container'))
        stack.enter_context(patch.object(runner, 'wait_exit'))
        podman = stack.enter_context(patch.object(runner, 'podman', return_value=completed()))
        yield root, directory, prepared, container, podman


class PackageCapabilities(NoExecution):
    DEVICES = ('virtio-blk-pci', 'virtio-vga', 'virtio-rng-pci', 'virtio-net-pci')
    NETDEVS = b'Available netdev backend types:\nuser\nsocket\ntap\n'

    def setUp(self):
        super().setUp()
        for name in ('CODE', 'VARS'):
            firmware = Mock()
            firmware.is_file.return_value = True
            firmware.is_symlink.return_value = False
            patcher = patch.object(guest, name, firmware)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(guest.shutil, 'which', return_value='/fictional/binary')
        patcher.start()
        self.addCleanup(patcher.stop)

    def devices(self, missing=None):
        return ('Display devices:\n' + ''.join(
            f'name "{name}", bus PCI, desc "fictional device"\n'
            for name in self.DEVICES if name != missing)).encode()

    def assert_boot_blocked(self, devices, netdevs, reason):
        with patch.object(guest, 'guard') as guard, \
                patch.object(guest, 'command', side_effect=[devices, netdevs]) as command, \
                patch.object(guest.Path, 'iterdir') as work, \
                patch.object(guest.resource, 'setrlimit') as limits, \
                patch.object(guest.shutil, 'copyfile') as copy, \
                patch.object(guest.Path, 'write_text') as write, \
                patch.object(guest, 'credential') as credential, \
                patch.object(guest.subprocess, 'Popen') as launch:
            with self.assertRaisesRegex(guest.Blocked, reason):
                guest.boot()
            guard.assert_called_once_with()
            for operation in (work, limits, copy, write, credential, launch):
                operation.assert_not_called()
            self.assertGreater(command.call_count, 0)
            for call in command.call_args_list:
                self.assertEqual(call.args[0][0], 'qemu-system-x86_64')
                self.assertEqual(call.args[0][-1], 'help')
                self.assertEqual(call.kwargs, {'timeout': 5})

    def test_exact_boot_devices_and_user_backend_use_bounded_help_only(self):
        args = guest.qemu_command()
        self.assertEqual({args[i + 1].split(',')[0] for i, arg in enumerate(args)
                          if arg == '-device'}, set(self.DEVICES))
        with patch.object(guest, 'command', side_effect=[self.devices(), self.NETDEVS]) as command:
            guest.packages()
        self.assertEqual([call.args[0] for call in command.call_args_list], [
            ['qemu-system-x86_64', '-no-user-config', '-nodefaults', '-device', 'help'],
            ['qemu-system-x86_64', '-no-user-config', '-nodefaults', '-netdev', 'help']])
        self.assertTrue(all(call.kwargs == {'timeout': 5} for call in command.call_args_list))

    def test_each_missing_device_denies_before_overlay_credentials_or_vm(self):
        for name in self.DEVICES:
            with self.subTest(device=name):
                self.assert_boot_blocked(self.devices(missing=name), self.NETDEVS,
                                         'qemu_device_missing')

    def test_device_alias_substring_or_description_is_not_exact_model(self):
        for line in (b'name "virtio-vga-gl", bus PCI\n',
                     b'name "other", desc "virtio-vga"\n',
                     b'alias "virtio-vga"\n', b'name "virtio-vga"-suffix\n'):
            with self.subTest(line=line):
                self.assert_boot_blocked(self.devices(missing='virtio-vga') + line,
                                         self.NETDEVS, 'qemu_device_missing')

    def test_missing_or_similar_user_backend_denies_before_boot_mutations(self):
        for output in (b'', b'Available netdev backend types:\nsocket\ntap\n',
                       b'user-extra\n', b'description: user\n'):
            with self.subTest(output=output):
                self.assert_boot_blocked(self.devices(), output, 'qemu_user_net_missing')

    def test_empty_or_unrecognized_device_listing_denies(self):
        for output in (b'', b'private-canary', b'virtio-vga\n', b'\xff\n'):
            with self.subTest(output=output):
                self.assert_boot_blocked(output, self.NETDEVS, 'qemu_device_missing')

    def test_query_failure_timeout_and_overflow_are_bounded_and_redacted(self):
        bounded_command = guest.command
        for stage in ('-device', '-netdev'):
            for failure in ('exit', 'timeout', 'overflow'):
                output = io.StringIO()
                payload = b'private-canary' * (10000 if failure == 'overflow' else 1)

                def query(args, **kwargs):
                    if stage in args:
                        return bounded_command(args, **kwargs)
                    return self.devices()

                with self.subTest(stage=stage, failure=failure), \
                        stream(guest, payload) as (process, popen, read, selector), \
                        patch.object(guest, 'command', side_effect=query), \
                        patch.object(guest.signal, 'signal'), patch.object(guest.os, 'umask'), \
                        patch('sys.stdout', output):
                    if failure == 'exit':
                        process.wait.return_value = process.poll.return_value = 1
                    elif failure == 'timeout':
                        selector.select.return_value = []
                    self.assertEqual(guest.main(['packages']), 2)
                    self.assertEqual(json.loads(output.getvalue()),
                                     {'passed': False, 'blocker': 'container_proof_failed'})
                    self.assertEqual(popen.call_args.kwargs['stderr'], subprocess.DEVNULL)
                    if failure != 'exit':
                        process.terminate.assert_called_once()
                        process.wait.assert_called_once_with(timeout=2)
                    if failure == 'timeout':
                        selector.select.assert_called_once_with(5)
                        read.assert_not_called()
                    elif failure == 'overflow':
                        self.assertEqual(sum(call.args[1] for call in read.call_args_list),
                                         guest.OUTPUT_LIMIT + 1)
                    process.stdout.close.assert_called_once()

    def test_missing_firmware_or_executable_denies_before_queries(self):
        for path in (guest.CODE, guest.VARS):
            for attribute in ('is_file', 'is_symlink'):
                with patch.object(path, attribute, return_value=attribute == 'is_symlink'), \
                        patch.object(guest, 'command') as command, \
                        self.assertRaisesRegex(guest.Blocked, 'ovmf_layout_unsupported'):
                    guest.packages()
                command.assert_not_called()
        for missing in ('qemu-system-x86_64', 'qemu-img', 'ssh', 'ssh-keygen'):
            with patch.object(guest.shutil, 'which', side_effect=lambda name:
                              None if name == missing else '/fictional/binary'), \
                    patch.object(guest, 'command') as command, \
                    self.assertRaisesRegex(guest.Blocked, 'package_missing'):
                guest.packages()
            command.assert_not_called()


class ProbeReceipts(NoExecution):
    def test_changed_guest_or_prepare_rejects_prepared_receipt_before_create(self):
        source_hash = runner.source_hash
        for name in ('guest.py', 'prepare.sh'):
            with self.subTest(source=name), runtime_fixture() as (
                    root, directory, prepared, container, podman):
                source = root / 'fictional-source'
                source.mkdir()
                for filename in ('run.py', 'guest.py', 'prepare.sh'):
                    (source / filename).write_bytes((runner.SOURCE / filename).read_bytes())
                with patch.object(runner, 'SOURCE', source), \
                        patch.object(runner, 'source_hash', wraps=source_hash), \
                        patch.object(runner, 'stage_base') as stage_base:
                    prepared['source_sha256'] = runner.source_hash()
                    receipt = json.dumps(prepared)
                    (root / 'image.json').write_text(receipt)
                    runner.publish_probe(runner.probe_binding(prepared))
                    path = source / name
                    path.write_bytes(path.read_bytes() + b'\n# changed\n')
                    with self.assertRaisesRegex(runner.Blocked, 'prepared_source_mismatch'):
                        runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
                    self.assertEqual((root / 'image.json').read_text(), receipt)
                    stage_base.assert_not_called()
                    container.create.assert_not_called()
                    podman.assert_not_called()

    def test_probe_publishes_exact_receipt_only_after_cleanup(self):
        with runtime_fixture() as (root, directory, prepared, container, podman):
            expected = runner.probe_binding(prepared)
            def exited(*_args):
                self.assertFalse((root / 'probe.json').exists())
                return False
            container.__exit__.side_effect = exited
            self.assertEqual(runner.runtime(directory, TOKEN, 'probe'),
                             'limits_kvm_proven_no_boot')
            self.assertEqual(json.loads((root / 'probe.json').read_text()), expected)
            self.assertEqual([call.args[-1] for call in podman.call_args_list
                              if call.args[0] == 'exec'], ['probe'])
            self.assertEqual(set(expected['sources']), {'run.py', 'guest.py', 'prepare.sh'})
            self.assertEqual(expected['image_id'], IMAGE)
            self.assertEqual(expected['verified_base_sha256'], runner.SHA256)

    def test_boot_missing_corrupt_and_stale_receipts_deny_before_create(self):
        mutations = [None, 'invalid-json', {}, {'unexpected': 'field'}]
        with runtime_fixture() as (root, directory, prepared, container, podman):
            expected = runner.probe_binding(prepared)
            mutations.append(dict(expected, schema=True))
            for key in expected:
                changed = json.loads(json.dumps(expected))
                changed[key] = 'stale'
                mutations.append(changed)
            for name in expected['sources']:
                changed = json.loads(json.dumps(expected))
                changed['sources'][name] = 'stale'
                mutations.append(changed)
            for key in expected['host']:
                changed = json.loads(json.dumps(expected))
                changed['host'][key] = 'another-host-or-boot'
                mutations.append(changed)
            for key in expected['expected_limits']:
                changed = json.loads(json.dumps(expected))
                changed['expected_limits'][key] = 'different-limit'
                mutations.append(changed)
            for index, value in enumerate(mutations):
                if value is not None:
                    (root / 'probe.json').write_text(value if isinstance(value, str)
                                                    else json.dumps(value))
                with self.subTest(mutation=index), self.assertRaises(runner.Blocked):
                    runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
                container.create.assert_not_called()
                podman.assert_not_called()

    def test_changed_current_image_launcher_guest_prepare_host_and_limits_deny(self):
        with runtime_fixture() as (root, directory, prepared, container, podman):
            runner.publish_probe(runner.probe_binding(prepared))
            prepared['image_id'] = 'd' * 64
            (root / 'image.json').write_text(json.dumps(prepared))
            with self.assertRaisesRegex(runner.Blocked, 'probe_receipt_stale'):
                runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
            prepared['image_id'] = IMAGE
            (root / 'image.json').write_text(json.dumps(prepared))
            source = root / 'fictional-source'
            source.mkdir()
            for path in runner.SOURCE.glob('*'):
                if path.name in ('run.py', 'guest.py', 'prepare.sh'):
                    (source / path.name).write_bytes(path.read_bytes())
            with patch.object(runner, 'SOURCE', source):
                for name in ('run.py', 'guest.py', 'prepare.sh'):
                    original = (source / name).read_bytes()
                    (source / name).write_bytes(original + b'\n# changed\n')
                    with self.subTest(source=name), self.assertRaises(runner.Blocked):
                        runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
                    (source / name).write_bytes(original)
            with patch.object(runner, 'host_identity', return_value={'uid': 1001}), \
                    self.assertRaises(runner.Blocked):
                runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
            with patch.object(runner, 'LIMITS', [*runner.LIMITS, '--changed']), \
                    self.assertRaises(runner.Blocked):
                runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
            container.create.assert_not_called()
            podman.assert_not_called()

    def test_explicit_boot_gate_required_even_with_matching_receipt(self):
        with runtime_fixture() as (_, directory, prepared, container, podman):
            runner.publish_probe(runner.probe_binding(prepared))
            with self.assertRaisesRegex(runner.Blocked, 'explicit_boot_gate'):
                runner.runtime(directory, TOKEN, 'boot')
            container.create.assert_not_called()
            podman.assert_not_called()

    def test_probe_failure_invalidates_previous_receipt(self):
        for failure in ('exec', 'cleanup', 'source-change'):
            with self.subTest(failure=failure), \
                    runtime_fixture() as (root, directory, prepared, container, podman):
                original = runner.probe_binding(prepared)
                runner.publish_probe(original)
                if failure == 'exec':
                    podman.side_effect = runner.Blocked('failed')
                elif failure == 'cleanup':
                    container.__exit__.side_effect = runner.Unverified('cleanup_UNVERIFIED')
                else:
                    def changed_host(*_args, **_kwargs):
                        runner.host_identity.return_value = {'uid': 1001}
                        return completed()
                    podman.side_effect = changed_host
                with self.assertRaises(runner.Blocked):
                    runner.runtime(directory, TOKEN, 'probe')
                self.assertFalse((root / 'probe.json').exists())

    def test_receipt_rechecked_before_permit(self):
        with runtime_fixture() as (root, directory, prepared, container, podman):
            runner.publish_probe(runner.probe_binding(prepared))
            def command(*args, **_kwargs):
                if args[-1] == 'probe':
                    (root / 'probe.json').write_text('{}')
                return completed()
            podman.side_effect = command
            with self.assertRaises(runner.Blocked):
                runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
            self.assertFalse(any(call.args[-1] == 'permit' for call in podman.call_args_list))
            container.__exit__.assert_called_once()

    def test_probe_publication_syncs_file_and_directory(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(runner, 'ROOT', Path(temp)), \
                patch.object(runner.os, 'fsync', wraps=os.fsync) as sync:
            runner.publish_probe({'fictional': 'receipt'})
            self.assertEqual(sync.call_count, 3)  # file, temporary entry, renamed entry
            self.assertEqual(json.loads((Path(temp) / 'probe.json').read_text()),
                             {'fictional': 'receipt'})


class LateCreateIdentity(NoExecution):
    def test_ambiguous_create_and_lookup_failures_remain_unverified(self):
        for failure in ('bad-json', 'lookup-timeout', 'invalid-cidfile'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                def podman(*args, **_kwargs):
                    if args[0] == 'create':
                        if failure == 'invalid-cidfile':
                            (directory / 'container.cid').write_text('foreign-short-id')
                        raise runner.Blocked('command_failed_or_timed_out')
                    if failure == 'lookup-timeout':
                        raise runner.Blocked('command_failed_or_timed_out')
                    if args[:2] == ('container', 'exists'):
                        return completed()
                    if args[0] == 'inspect':
                        return completed(output=b'private-canary')
                    self.fail('unexpected mutation')
                with patch.object(runner, 'podman', side_effect=podman), \
                        self.assertRaises(runner.Unverified) as caught:
                    with runner.Container(directory, TOKEN, 'sha256:' + IMAGE) as container:
                        container.create(['sha256:' + IMAGE])
                self.assertNotIn('private-canary', str(caught.exception))

    def test_failed_removal_after_reconciliation_is_unverified(self):
        with tempfile.TemporaryDirectory() as temp:
            calls = []
            def podman(*args, **_kwargs):
                calls.append(args)
                if args[0] == 'create':
                    raise runner.Blocked('command_failed_or_timed_out')
                if args[0] == 'inspect':
                    return completed(output=json.dumps([inspection()]).encode())
                return completed()  # Still exists after exact-ID removal.
            with patch.object(runner, 'podman', side_effect=podman), \
                    patch.object(runner, 'inspect', return_value=inspection()), \
                    self.assertRaises(runner.Unverified):
                with runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE) as container:
                    container.create(['sha256:' + IMAGE])
            self.assertIn(('rm', CID), calls)
            self.assertEqual(calls[-1], ('container', 'exists', CID))

    def test_late_create_without_cidfile_resolves_only_intended_name_and_id(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            calls = []
            name_checks = 0
            removed = False
            def podman(*args, **_kwargs):
                nonlocal name_checks, removed
                calls.append(args)
                if args[0] == 'create':
                    intent = json.loads((directory / 'container-intent.json').read_text())
                    self.assertEqual(intent, {'name': 'omanest-240-' + TOKEN,
                                              'label_key': runner.LABEL, 'label': TOKEN,
                                              'image': 'sha256:' + IMAGE})
                    self.assertEqual(args[args.index('--name') + 1], intent['name'])
                    raise runner.Blocked('command_failed_or_timed_out')
                if args[:2] == ('container', 'exists'):
                    if args[2] == 'omanest-240-' + TOKEN:
                        name_checks += 1
                        return completed(1 if name_checks == 1 else 0)
                    self.assertEqual(args[2], CID)
                    return completed(1 if removed else 0)
                if args[0] == 'inspect':
                    self.assertEqual(args[2], 'omanest-240-' + TOKEN)
                    return completed(output=json.dumps([inspection()]).encode())
                self.assertEqual(args, ('rm', CID))
                resolved = json.loads((directory / 'resolved-container.json').read_text())
                self.assertEqual(resolved['id'], CID)
                removed = True
                return completed()
            with patch.object(runner, 'podman', side_effect=podman), \
                    patch.object(runner, 'inspect', return_value=inspection()), \
                    patch.object(runner.time, 'sleep') as sleep, \
                    self.assertRaisesRegex(runner.Blocked, 'timed_out'):
                with runner.Container(directory, TOKEN, 'sha256:' + IMAGE) as container:
                    container.create(['sha256:' + IMAGE])
            sleep.assert_called_once_with(1)
            self.assertTrue(removed)
            self.assertFalse((directory / 'container.cid').exists())
            self.assertEqual(calls[-1], ('container', 'exists', CID))

    def test_unresolved_late_create_reports_unverified_never_removes(self):
        with tempfile.TemporaryDirectory() as temp:
            calls = []
            def podman(*args, **_kwargs):
                calls.append(args)
                if args[0] == 'create':
                    raise runner.Blocked('command_failed_or_timed_out')
                self.assertEqual(args, ('container', 'exists', 'omanest-240-' + TOKEN))
                return completed(1)
            with patch.object(runner, 'podman', side_effect=podman), \
                    patch.object(runner.time, 'sleep'), self.assertRaises(runner.Unverified) as caught:
                with runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE) as container:
                    container.create(['sha256:' + IMAGE])
            self.assertEqual(str(caught.exception), 'podman_create_failed_or_timed_out__'
                             'container_cleanup_UNVERIFIED_preserve_project')
            self.assertEqual(len(calls), 6)
            self.assertTrue((Path(temp) / 'container-intent.json').exists())
            self.assertFalse((Path(temp) / 'resolved-container.json').exists())

    def test_failed_create_is_fixed_redacted_and_never_retried(self):
        for failure in ('command_failed', 'command_failed_or_timed_out',
                        'command_output_too_large', 'private-canary'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                def podman(*args, **_kwargs):
                    if args[0] == 'create':
                        raise runner.Blocked(failure)
                    self.assertEqual(args, ('container', 'exists', 'omanest-240-' + TOKEN))
                    return completed(1)
                with patch.object(runner, 'podman', side_effect=podman) as calls, \
                        patch.object(runner.time, 'sleep'), self.assertRaises(runner.Unverified) as caught:
                    with runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE) as container:
                        container.create(['sha256:' + IMAGE])
                self.assertEqual(str(caught.exception), 'podman_create_failed_or_timed_out__'
                                 'container_cleanup_UNVERIFIED_preserve_project')
                self.assertEqual([call.args[0] for call in calls.call_args_list],
                                 ['create'] + ['container'] * 5)
                self.assertFalse((Path(temp) / 'container.cid').exists())

    def test_foreign_malformed_multiple_and_conflicting_identities_never_remove(self):
        foreign_label = inspection()
        foreign_label['Config']['Labels'][runner.LABEL] = 'foreign'
        foreign_name = dict(inspection(), Name='foreign')
        short_id = dict(inspection(), Id='a' * 12)
        cases = [[], [inspection(), inspection()], [foreign_label], [foreign_name],
                 [short_id], [{'Id': CID}], [dict(inspection(), Id='d' * 64)],
                 [dict(inspection(), Config=None)],
                 [dict(inspection(), Config={'Labels': None})], [[]]]
        for items in cases:
            with self.subTest(items=items), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                def podman(*args, **_kwargs):
                    if args[0] == 'create':
                        (directory / 'container.cid').write_text(CID)
                        raise runner.Blocked('command_failed_or_timed_out')
                    if args[:2] == ('container', 'exists'):
                        return completed()
                    if args[0] == 'inspect':
                        return completed(output=json.dumps(items).encode())
                    self.fail('unexpected cleanup mutation')
                with patch.object(runner, 'podman', side_effect=podman), \
                        self.assertRaises(runner.Unverified):
                    with runner.Container(directory, TOKEN, 'sha256:' + IMAGE) as container:
                        container.create(['sha256:' + IMAGE])
                self.assertFalse((directory / 'resolved-container.json').exists())

    def test_identity_rechecked_by_full_id_before_removal(self):
        with tempfile.TemporaryDirectory() as temp:
            container = runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE)
            container.cid = CID
            foreign = dict(inspection(), Name='foreign')
            with patch.object(runner, 'podman', return_value=completed()) as podman, \
                    patch.object(runner, 'inspect', return_value=foreign), \
                    self.assertRaisesRegex(runner.Blocked, 'identity_mismatch'):
                container.cleanup()
            podman.assert_called_once_with('container', 'exists', CID, allowed=(0, 1))

    def test_intent_sync_failure_prevents_create(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(runner.os, 'fsync', side_effect=OSError('disk failure')), \
                patch.object(runner, 'podman') as podman, self.assertRaises(OSError):
            with runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE) as container:
                container.create(['sha256:' + IMAGE])
        podman.assert_not_called()

    def test_main_reports_unverified_without_exception_details(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(runner, 'PROJECT', Path(temp)), \
                patch.object(runner, 'ROOT', Path(temp) / 'target' / 'host-vm-240'), \
                patch.object(runner, 'check_host'), patch.object(runner, 'safe_path'), \
                patch.object(runner.signal, 'signal'), patch.object(runner.os, 'umask'), \
                patch.object(runner, 'runtime', side_effect=runner.Unverified('cleanup_UNVERIFIED')), \
                patch('sys.stdout', new=io.StringIO()) as output:
            self.assertEqual(runner.main(['probe', '--test-only']), 2)
            result = json.loads(output.getvalue().splitlines()[-1])
            self.assertEqual(result['result'], 'UNVERIFIED')
            self.assertFalse(result['passed'])


@contextmanager
def lifecycle_fixture():
    """Model only exact-name lookups and exact-ID lifecycle operations."""
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        container = runner.Container(directory, TOKEN, 'sha256:' + IMAGE)
        control = {'info': inspection(), 'exists': True, 'cidfile': True,
                   'image_info': image_inspection(),
                   'create_error': False, 'start_error': False, 'stop_error': False,
                   'remove_error': False, 'stop_status': 'exited', 'remove_absent': True}

        def podman(*args, **kwargs):
            assert not any(value in args for value in ('--force', '-f', '--all', '-a',
                                                       'prune', 'kill', 'ps', '--latest'))
            if args[0] == 'create':
                assert args[args.index('--name') + 1] == container.name
                assert args[args.index('--label') + 1] == runner.LABEL + '=' + TOKEN
                assert (directory / 'container-intent.json').exists()
                if control['cidfile']:
                    (directory / 'container.cid').write_text(CID)
                if control['create_error']:
                    raise runner.Blocked('command_failed_or_timed_out')
                return completed(output=CID.encode())
            if args[:2] == ('container', 'exists'):
                assert len(args) == 3 and args[2] in (container.name, CID)
                return completed(0 if control['exists'] else 1)
            if args[0] == 'inspect':
                assert args in (('inspect', '--type=container', CID),
                                ('inspect', '--type=container', container.name))
                return completed(output=json.dumps([control['info']]).encode())
            if args == ('image', 'inspect', runner.FEDORA):
                return completed(output=json.dumps([control['image_info']]).encode())
            if args == ('start', CID):
                control['info']['State'] = inspection(status='running')['State']
                if control['start_error']:
                    raise runner.Blocked('command_failed_or_timed_out')
                return completed()
            if args == ('stop', '--time=5', CID):
                assert kwargs['timeout'] == 10
                assert json.loads((directory / 'stop-intent.json').read_text()) == {'id': CID}
                if control['stop_error']:
                    raise runner.Blocked('command_failed_or_timed_out')
                control['info']['State'] = inspection(status=control['stop_status'])['State']
                return completed()
            if args == ('rm', CID):
                assert kwargs['timeout'] == 20
                assert json.loads((directory / 'remove-intent.json').read_text()) == {'id': CID}
                if control['remove_error']:
                    raise runner.Blocked('command_failed_or_timed_out')
                control['exists'] = not control['remove_absent']
                return completed()
            raise AssertionError('unexpected Podman operation')

        with patch.object(runner, 'podman', side_effect=podman) as calls:
            yield container, control, calls, directory


class FedoraImageIdentity(NoExecution):
    def test_exact_index_and_manifest_bind_to_pinned_local_image(self):
        for prefix in ('', 'sha256:'):
            with self.subTest(prefix=prefix):
                container = runner.Container(Path('/unused'), TOKEN, runner.FEDORA)
                local = dict(image_inspection(), Id=prefix + IMAGE)
                with patch.object(runner, 'podman', return_value=completed(
                        output=json.dumps([local]).encode())) as podman:
                    self.assertEqual(container.check_identity(inspection(False)), CID)
                podman.assert_called_once_with('image', 'inspect', runner.FEDORA)
                self.assertEqual(container.image_id, IMAGE)

    def test_arbitrary_container_digest_in_extra_repo_digest_denies(self):
        digest = 'sha256:' + 'e' * 64
        local = image_inspection()
        local['RepoDigests'].append(runner.FEDORA.split('@')[0] + '@' + digest)
        container = runner.Container(Path('/unused'), TOKEN, runner.FEDORA)
        with patch.object(runner, 'podman', return_value=completed(
                output=json.dumps([local]).encode())), self.assertRaises(runner.Blocked):
            container.check_identity(dict(inspection(False), ImageDigest=digest))
        self.assertIsNone(container.image_id)

    def test_reversed_or_coincident_index_manifest_relationship_denies(self):
        manifest_digest = runner.FEDORA.split('@')[1]
        for container_digest, image_digest in ((manifest_digest, INDEX_DIGEST),
                                               (manifest_digest, manifest_digest),
                                               (INDEX_DIGEST, INDEX_DIGEST)):
            with self.subTest(container_digest=container_digest, image_digest=image_digest):
                container = runner.Container(Path('/unused'), TOKEN, runner.FEDORA)
                local = dict(image_inspection(), Digest=image_digest)
                with patch.object(runner, 'podman', return_value=completed(
                        output=json.dumps([local]).encode())), self.assertRaises(runner.Blocked):
                    container.check_identity(dict(inspection(False), ImageDigest=container_digest))
                self.assertIsNone(container.image_id)

    def test_forged_container_digest_reference_and_config_id_deny(self):
        for field, values in (
                ('ImageDigest', (None, '', 'sha256:short', 'sha256:' + 'e' * 64,
                                 'sha256:' + IMAGE, runner.FEDORA)),
                ('ImageName', (None, 'fedora:latest',
                               runner.FEDORA.split('@')[0] + '@' + INDEX_DIGEST,
                               'foreign.invalid/fedora@' + runner.FEDORA.split('@')[1])),
                ('Image', (None, 'short', 'sha256:' + 'e' * 64))):
            for value in values:
                with self.subTest(field=field, value=value):
                    container = runner.Container(Path('/unused'), TOKEN, runner.FEDORA)
                    with patch.object(runner, 'podman', return_value=completed(
                            output=json.dumps([image_inspection()]).encode())) as podman, \
                            self.assertRaises(runner.Blocked):
                        container.check_identity(dict(inspection(False), **{field: value}))
                    self.assertIsNone(container.image_id)
                    for call in podman.call_args_list:
                        self.assertEqual(call.args, ('image', 'inspect', runner.FEDORA))

    def test_missing_forged_or_wrong_architecture_local_binding_denies(self):
        index_ref = image_inspection()['RepoDigests'][1]
        changes = {
            'RepoDigests': (None, [], runner.FEDORA, [runner.FEDORA], [index_ref],
                            [runner.FEDORA, INDEX_DIGEST],
                            [runner.FEDORA, 'foreign.invalid/fedora@' + INDEX_DIGEST],
                            ['fedora:latest', index_ref], [runner.FEDORA, None]),
            'Digest': (None, INDEX_DIGEST, 'sha256:' + 'e' * 64),
            'Id': (None, 'short', 'sha256:' + 'e' * 64),
            'Architecture': (None, 'arm64', 'x86_64', ''),
        }
        for field, values in changes.items():
            for value in (*values, 'missing'):
                with self.subTest(field=field, value=value):
                    local = image_inspection()
                    if value == 'missing':
                        del local[field]
                    else:
                        local[field] = value
                    container = runner.Container(Path('/unused'), TOKEN, runner.FEDORA)
                    with patch.object(runner, 'podman', return_value=completed(
                            output=json.dumps([local]).encode())), self.assertRaises(runner.Blocked):
                        container.check_identity(inspection(False))
                    self.assertIsNone(container.image_id)

    def test_malformed_or_failed_image_inspection_denies_without_fallback(self):
        for output in (b'private-canary', b'null', b'{}', b'[]', b'[null]', b'[{},{}]',
                       b'[{"Id":"first","Id":"second"}]'):
            container = runner.Container(Path('/unused'), TOKEN, runner.FEDORA)
            with self.subTest(output=output), patch.object(runner, 'podman',
                    return_value=completed(output=output)) as podman, \
                    self.assertRaises((runner.Blocked, ValueError)):
                container.check_identity(inspection(False))
            podman.assert_called_once_with('image', 'inspect', runner.FEDORA)
        with patch.object(runner, 'podman', side_effect=runner.Blocked('command_failed_or_timed_out')) \
                as podman, self.assertRaises(runner.Blocked):
            container.check_identity(inspection(False))
        podman.assert_called_once_with('image', 'inspect', runner.FEDORA)

    def test_pinned_binding_reconciles_created_container_and_removes_without_force(self):
        for ambiguous in (False, True):
            with self.subTest(ambiguous=ambiguous), lifecycle_fixture() as (container, control, calls, directory):
                container.image = runner.FEDORA
                control.update(info=inspection(False), create_error=ambiguous, cidfile=not ambiguous)
                if ambiguous:
                    with self.assertRaises(runner.CreateFailed):
                        with container:
                            container.create([runner.FEDORA])
                else:
                    with container:
                        container.create([runner.FEDORA])
                self.assertFalse(control['exists'])
                args = [call.args for call in calls.call_args_list]
                self.assertEqual([arg for arg in args if arg[0] in ('start', 'stop', 'rm')],
                                 [('rm', CID)])
                self.assertEqual(args.count(('image', 'inspect', runner.FEDORA)), 2)
                self.assertEqual(args[-1], ('container', 'exists', CID))
                resolved = json.loads((directory / 'resolved-container.json').read_text())
                self.assertEqual((resolved['id'], resolved['image_id']), (CID, IMAGE))

    def test_cleanup_rechecks_binding_and_preserves_changed_or_unknown_identity(self):
        for change in ('name', 'label', 'digest', 'reference', 'image-id', 'architecture',
                       'repo-digests', 'extra-repo-digest', 'both-image-ids', 'inspection-failure', 'running'):
            with self.subTest(change=change), lifecycle_fixture() as (container, control, calls, directory):
                container.image = runner.FEDORA
                control['info'] = inspection(False)
                container.create([runner.FEDORA])
                if change in ('name', 'digest', 'reference', 'image-id', 'both-image-ids'):
                    field = {'name': 'Name', 'digest': 'ImageDigest', 'reference': 'ImageName',
                             'image-id': 'Image', 'both-image-ids': 'Image'}[change]
                    control['info'][field] = 'sha256:' + 'e' * 64
                    if change == 'both-image-ids':
                        control['image_info']['Id'] = control['info']['Image']
                elif change == 'label':
                    control['info']['Config']['Labels'][runner.LABEL] = 'foreign'
                elif change == 'architecture':
                    control['image_info']['Architecture'] = 'arm64'
                elif change == 'repo-digests':
                    control['image_info']['RepoDigests'] = [runner.FEDORA]
                elif change == 'extra-repo-digest':
                    digest = 'sha256:' + 'e' * 64
                    control['info']['ImageDigest'] = digest
                    control['image_info']['RepoDigests'].append(
                        runner.FEDORA.split('@')[0] + '@' + digest)
                elif change == 'running':
                    control['info']['State'] = inspection(False, status='running')['State']
                else:
                    original = calls.side_effect
                    def failed(*args, **kwargs):
                        if args == ('image', 'inspect', runner.FEDORA):
                            raise runner.Blocked('command_failed_or_timed_out')
                        return original(*args, **kwargs)
                    calls.side_effect = failed
                with self.assertRaises(runner.Unverified):
                    with container:
                        pass
                self.assertTrue(control['exists'])
                self.assertFalse((directory / 'remove-intent.json').exists())
                self.assertFalse(any(call.args[0] in ('start', 'stop', 'rm')
                                     for call in calls.call_args_list))


class ConservativeCleanup(NoExecution):
    def mutations(self, calls):
        return [call.args for call in calls.call_args_list if call.args[0] in ('stop', 'rm')]

    def test_late_running_create_with_or_without_cidfile_is_preserved(self):
        for cidfile in (False, True):
            with self.subTest(cidfile=cidfile), lifecycle_fixture() as (container, control, calls, directory):
                control.update(create_error=True, cidfile=cidfile, info=inspection(status='running'))
                with self.assertRaises(runner.Unverified):
                    with container:
                        container.create(['sha256:' + IMAGE])
                self.assertEqual(self.mutations(calls), [])
                self.assertTrue(control['exists'])
                self.assertTrue(container.ambiguous)
                resolved = json.loads((directory / 'resolved-container.json').read_text())
                self.assertEqual((resolved['id'], resolved['image_id']), (CID, IMAGE))
                self.assertEqual(resolved['image'], 'sha256:' + IMAGE)
                self.assertEqual((directory / 'container.cid').exists(), cidfile)

    def test_successful_create_unexpectedly_running_is_not_stopped(self):
        with lifecycle_fixture() as (container, control, calls, directory):
            control['info'] = inspection(status='running')
            with self.assertRaises(runner.Unverified):
                with container:
                    container.create(['sha256:' + IMAGE])
                    container.start()
            self.assertFalse(container.started)
            self.assertFalse(any(call.args[0] == 'start' for call in calls.call_args_list))
            self.assertEqual(self.mutations(calls), [])
            self.assertTrue((directory / 'resolved-container.json').exists())

    def test_start_timeout_does_not_grant_stop_authority(self):
        with lifecycle_fixture() as (container, control, calls, directory):
            control['start_error'] = True
            with self.assertRaises(runner.Unverified):
                with container:
                    container.create(['sha256:' + IMAGE])
                    container.start()
            self.assertEqual(control['info']['State']['Status'], 'running')
            self.assertFalse(container.started)
            self.assertEqual(self.mutations(calls), [])
            self.assertTrue((directory / 'start-intent.json').exists())

    def test_known_started_container_stops_verifies_exited_removes_verifies_absent(self):
        with lifecycle_fixture() as (container, control, calls, directory):
            with container:
                container.create(['sha256:' + IMAGE])
                container.start()
            self.assertFalse(control['exists'])
            self.assertEqual(self.mutations(calls), [('stop', '--time=5', CID), ('rm', CID)])
            args = [call.args for call in calls.call_args_list]
            stop = args.index(('stop', '--time=5', CID))
            self.assertEqual(args[stop:], [('stop', '--time=5', CID),
                                          ('inspect', '--type=container', CID), ('rm', CID),
                                          ('container', 'exists', CID)])
            for name in ('container-intent.json', 'resolved-container.json', 'start-intent.json',
                         'stop-intent.json', 'remove-intent.json'):
                self.assertTrue((directory / name).exists())

    def test_known_started_already_exited_needs_no_stop(self):
        with lifecycle_fixture() as (container, control, calls, _):
            with container:
                container.create(['sha256:' + IMAGE])
                container.start()
                control['info']['State'] = inspection(status='exited')['State']
            self.assertEqual(self.mutations(calls), [('rm', CID)])

    def test_stop_timeout_or_unverified_exit_never_removes_or_retries(self):
        for failure in ('timeout', 'running', 'created'):
            with self.subTest(failure=failure), lifecycle_fixture() as (container, control, calls, directory):
                control.update(stop_error=failure == 'timeout', stop_status=failure)
                with self.assertRaises(runner.Unverified):
                    with container:
                        container.create(['sha256:' + IMAGE])
                        container.start()
                self.assertEqual(self.mutations(calls), [('stop', '--time=5', CID)])
                self.assertTrue(control['exists'])
                self.assertTrue((directory / 'stop-intent.json').exists())
                self.assertFalse((directory / 'remove-intent.json').exists())
                count = calls.call_count
                with self.assertRaisesRegex(runner.Blocked, 'retry_refused'):
                    container.cleanup()
                self.assertEqual(calls.call_count, count)

    def test_remove_timeout_or_remaining_container_never_retries(self):
        for failure in ('timeout', 'still-present'):
            with self.subTest(failure=failure), lifecycle_fixture() as (container, control, calls, directory):
                control.update(remove_error=failure == 'timeout', remove_absent=False)
                with self.assertRaises(runner.Unverified):
                    with container:
                        container.create(['sha256:' + IMAGE])
                self.assertEqual(self.mutations(calls), [('rm', CID)])
                self.assertTrue((directory / 'remove-intent.json').exists())
                self.assertTrue(control['exists'])
                count = calls.call_count
                with self.assertRaisesRegex(runner.Blocked, 'retry_refused'):
                    container.cleanup()
                self.assertEqual(calls.call_count, count)

    def test_unknown_inconsistent_or_active_state_never_mutates(self):
        states = [None, {}, {'Status': 'exited'}, {'Status': 'exited', 'Running': True},
                  {'Status': 'running', 'Running': False}, {'Status': 'paused', 'Running': True},
                  {'Status': 'stopping', 'Running': True}, {'Status': 'exited', 'Running': 0}]
        for state in states:
            with self.subTest(state=state), lifecycle_fixture() as (container, control, calls, _):
                control['info']['State'] = state
                with self.assertRaises(runner.Unverified):
                    with container:
                        container.create(['sha256:' + IMAGE])
                self.assertEqual(self.mutations(calls), [])

    def test_stop_and_removal_postcheck_timeouts_preserve_evidence_without_retry(self):
        for operation in ('stop', 'rm'):
            with self.subTest(operation=operation), lifecycle_fixture() as (container, control, calls, directory):
                original = calls.side_effect
                performed = False
                def uncertain(*args, **kwargs):
                    nonlocal performed
                    if performed:
                        raise runner.Blocked('command_failed_or_timed_out')
                    result = original(*args, **kwargs)
                    if args[0] == operation:
                        performed = True
                    return result
                calls.side_effect = uncertain
                with self.assertRaises(runner.Unverified):
                    with container:
                        container.create(['sha256:' + IMAGE])
                        container.start()
                expected = [('stop', '--time=5', CID)]
                if operation == 'rm':
                    expected.append(('rm', CID))
                self.assertEqual(self.mutations(calls), expected)
                self.assertTrue((directory / 'resolved-container.json').exists())
                self.assertEqual((directory / 'remove-intent.json').exists(), operation == 'rm')
                count = calls.call_count
                with self.assertRaisesRegex(runner.Blocked, 'retry_refused'):
                    container.cleanup()
                self.assertEqual(calls.call_count, count)

    def test_preparation_digest_and_resolved_image_id_are_both_required(self):
        for changed in (False, True):
            with self.subTest(changed=changed), lifecycle_fixture() as (container, control, calls, directory):
                container.image = runner.FEDORA
                control['info'] = inspection(runtime=False)
                container.create([runner.FEDORA])
                resolved = json.loads((directory / 'resolved-container.json').read_text())
                self.assertEqual(resolved['image'], runner.FEDORA)
                self.assertEqual(resolved['image_id'], IMAGE)
                if changed:
                    control['info']['Image'] = 'sha256:' + 'd' * 64
                    with self.assertRaises(runner.Unverified):
                        with container:
                            pass
                    self.assertEqual(self.mutations(calls), [])
                else:
                    with container:
                        pass
                    self.assertEqual(self.mutations(calls), [('rm', CID)])

    def test_wrong_immutable_image_never_reconciles_or_mutates(self):
        for image in ('sha256:' + IMAGE, runner.FEDORA):
            for field, value in (('Image', 'sha256:' + 'd' * 64), ('Image', None),
                                 ('ImageName', 'latest'), ('ImageDigest', 'sha256:' + 'e' * 64)):
                if image != runner.FEDORA and field in ('ImageName', 'ImageDigest'):
                    continue  # Runtime identity uses the exact local image ID.
                with self.subTest(image=image, field=field), lifecycle_fixture() as (container, control, calls, directory):
                    container.image = image
                    control.update(create_error=True, cidfile=False,
                                   info=inspection(runtime=image != runner.FEDORA))
                    control['info'][field] = value
                    with self.assertRaises(runner.Unverified):
                        with container:
                            container.create([image])
                    self.assertEqual(self.mutations(calls), [])
                    self.assertFalse((directory / 'resolved-container.json').exists())

    def test_identity_changed_after_stop_prevents_removal(self):
        with lifecycle_fixture() as (container, control, calls, _):
            original = calls.side_effect
            def changed(*args, **kwargs):
                result = original(*args, **kwargs)
                if args[0] == 'stop':
                    control['info']['Image'] = 'sha256:' + 'd' * 64
                return result
            calls.side_effect = changed
            with self.assertRaises(runner.Unverified):
                with container:
                    container.create(['sha256:' + IMAGE])
                    container.start()
            self.assertEqual(self.mutations(calls), [('stop', '--time=5', CID)])

    def test_running_race_at_remove_is_nonforce_failure_without_retry(self):
        with lifecycle_fixture() as (container, control, calls, _):
            original = calls.side_effect
            def raced(*args, **kwargs):
                if args[0] == 'rm':
                    control['info']['State'] = inspection(status='running')['State']
                    control['remove_error'] = True
                return original(*args, **kwargs)
            calls.side_effect = raced
            with self.assertRaises(runner.Unverified):
                with container:
                    container.create(['sha256:' + IMAGE])
            self.assertEqual(self.mutations(calls), [('rm', CID)])
            self.assertTrue(control['exists'])


class CleanupAndStages(NoExecution):
    def test_preparation_pin_limits_mount_and_exact_commit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / ('run-' + TOKEN)
            directory.mkdir()
            calls = []
            container = Mock()
            container.__enter__ = Mock(return_value=container)
            container.__exit__ = Mock(return_value=False)
            container.create.return_value = CID

            def podman(*args, **kwargs):
                calls.append(args)
                return completed(output=('sha256:' + IMAGE + '\n').encode())

            def validated(*_args, **_kwargs):
                self.assertFalse((directory / 'input/permit').exists())
                self.assertEqual(_kwargs['create_args'], container.create.call_args.args[0])

            def waited(*_args):
                self.assertEqual(validate.call_count, 2)
                self.assertEqual((directory / 'input/permit').read_text(), 'namespace_verified\n')

            with patch.object(runner, 'ROOT', root), \
                    patch.object(runner, 'Container', return_value=container), \
                    patch.object(runner, 'source_hash', return_value='source'), \
                    patch.object(runner, 'inspect', side_effect=[inspection(False),
                                 inspection(False, status='running')]), \
                    patch.object(runner, 'validate_container', side_effect=validated) as validate, \
                    patch.object(runner, 'wait_exit', side_effect=waited), \
                    patch.object(runner, 'podman', side_effect=podman):
                self.assertEqual(runner.prepare(directory, TOKEN), 'packages_prepared_not_vm_verified')
            args = container.create.call_args.args[0]
            for expected in (runner.FEDORA, '--network=bridge', '--memory=5g',
                             '--pids-limit=128', '--timeout=900', '--cpu-quota=200000'):
                self.assertIn(expected, args)
            self.assertFalse(any(arg.startswith('--device') for arg in args))
            self.assertNotIn('--privileged', args)
            self.assertFalse(any(arg.startswith('--userns') for arg in args))
            self.assertIn('--env=OMANEST_HOST_UID=1000', args)
            self.assertIn('--env=OMANEST_HOST_GID=1000', args)
            self.assertEqual(args.count('--mount'), 1)
            self.assertIn(('commit', '--pause=false', CID), calls)
            self.assertEqual(json.loads((root / 'image.json').read_text())['image_id'], IMAGE)
            self.assertEqual({path.name for path in (directory / 'input').iterdir()},
                             {'guest.py', 'prepare.sh', 'permit'})
            self.assertEqual(validate.call_args.args[1:3], (TOKEN, False))
            container.__exit__.assert_called_once()

    def test_create_timeout_recovers_exact_id_and_cleans(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            calls = []

            def podman(*args, **kwargs):
                calls.append(args)
                if args[0] == 'create':
                    (directory / 'container.cid').write_text(CID)
                    raise runner.Blocked('command_failed_or_timed_out')
                if args[0] == 'inspect':
                    return completed(output=json.dumps([inspection()]).encode())
                if args[:2] == ('container', 'exists'):
                    return completed(1 if any(c[0] == 'rm' for c in calls) else 0)
                return completed()

            with patch.object(runner, 'podman', side_effect=podman), \
                    patch.object(runner, 'inspect', return_value=inspection()), \
                    self.assertRaisesRegex(runner.Blocked, 'timed_out'):
                with runner.Container(directory, TOKEN, 'sha256:' + IMAGE) as container:
                    container.create(['sha256:' + IMAGE])
            self.assertIn(('rm', CID), calls)
            self.assertEqual(calls[-1], ('container', 'exists', CID))

    def test_missing_id_and_foreign_label_never_remove(self):
        with tempfile.TemporaryDirectory() as temp:
            container = runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE)
            with patch.object(runner, 'podman') as podman, self.assertRaises(runner.Blocked):
                container.cleanup()
            podman.assert_not_called()
            container = runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE)
            container.cid = CID
            data = inspection()
            data['Config']['Labels'][runner.LABEL] = 'another-run'
            with patch.object(runner, 'podman', return_value=completed()) as podman, \
                    patch.object(runner, 'inspect', return_value=data), \
                    self.assertRaises(runner.Blocked):
                container.cleanup()
            self.assertEqual(podman.call_count, 1)

    def test_removal_must_be_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            container = runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE)
            container.cid = CID
            with patch.object(runner, 'podman', return_value=completed()) as podman, \
                    patch.object(runner, 'inspect', return_value=inspection()), \
                    self.assertRaisesRegex(runner.Blocked, 'cleanup_not_verified'):
                container.cleanup()
            self.assertEqual(podman.call_args.args, ('container', 'exists', CID))

    def test_already_absent_container_is_noop(self):
        with tempfile.TemporaryDirectory() as temp:
            container = runner.Container(Path(temp), TOKEN, 'sha256:' + IMAGE)
            container.cid = CID
            with patch.object(runner, 'podman', return_value=completed(1)) as podman:
                container.cleanup()
            podman.assert_called_once_with('container', 'exists', CID, allowed=(0, 1))

    def test_runtime_proof_sequence_and_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / ('run-' + TOKEN)
            directory.mkdir()
            (root / 'image.json').write_text(json.dumps({
                'image_id': IMAGE, 'source_sha256': 'source', 'base': runner.FEDORA}))
            calls = []
            removed = False
            status = 'created'

            def podman(*args, **kwargs):
                nonlocal removed, status
                calls.append(args)
                if args[0] == 'create':
                    (directory / 'container.cid').write_text(CID)
                    return completed(output=CID.encode() + b'\n')
                if args[0] == 'rm':
                    removed = True
                if args[0] == 'start':
                    status = 'running'
                if args[0] == 'stop':
                    status = 'exited'
                if args[:2] == ('container', 'exists'):
                    return completed(1 if removed else 0)
                return completed()

            with patch.object(runner, 'ROOT', root), patch.object(runner, 'source_hash', return_value='source'), \
                    patch.object(runner, 'stage_base', return_value=b'{}'), \
                    patch.object(runner.shutil, 'disk_usage', return_value=Mock(free=100 * 1024**3)), \
                    patch.object(runner, 'podman', side_effect=podman), \
                    patch.object(runner, 'inspect', side_effect=lambda _cid: inspection(status=status)), \
                    patch.object(runner, 'validate_container') as validate, \
                    patch.object(runner, 'wait_exit') as wait:
                runner.publish_probe(runner.probe_binding({
                    'image_id': IMAGE, 'source_sha256': 'source'}))
                self.assertEqual(runner.runtime(directory, TOKEN, 'boot', boot_authorized=True),
                                 'uefi_ssh_proven_lifecycle_unverified')
            stages = [args[-1] for args in calls if args[0] == 'exec']
            self.assertEqual(stages, ['probe', 'permit', 'ssh'])
            self.assertEqual(validate.call_count, 3)
            wait.assert_called_once_with(CID, 15)
            self.assertTrue(removed)

    def test_failed_guard_never_starts_qemu(self):
        with patch.object(guest, 'guard', side_effect=guest.Blocked('limits')), \
                patch.object(guest, 'packages') as packages:
            with self.assertRaises(guest.Blocked):
                guest.boot()
            packages.assert_not_called()

    def test_qemu_timeout_terminates_and_kills_only_owned_child(self):
        vm = Mock()
        vm.__enter__ = Mock(return_value=vm)
        vm.__exit__ = Mock(return_value=False)
        vm.wait.side_effect = [subprocess.TimeoutExpired('qemu', 5), 0]
        with patch.object(guest, 'guard'), patch.object(guest, 'packages'), \
                patch.object(guest.Path, 'iterdir', return_value=iter([])), \
                patch.object(guest, 'command', return_value=json.dumps(
                    {'format': 'qcow2', 'virtual-size': 1000000}).encode()) as command, \
                patch.object(guest.resource, 'setrlimit'), patch.object(guest.shutil, 'copyfile'), \
                patch.object(guest.Path, 'read_text', return_value='ssh-ed25519 AAAA omanest-240'), \
                patch.object(guest.Path, 'write_text'), \
                patch.object(guest.time, 'monotonic', side_effect=[0, 301]), \
                patch.object(guest.subprocess, 'Popen', return_value=vm):
            with self.assertRaisesRegex(guest.Blocked, 'uefi_ssh_deadline'):
                guest.boot()
        vm.terminate.assert_called_once()
        vm.kill.assert_called_once()
        calls = [call.args[0] for call in command.call_args_list]
        self.assertIn(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
                       '-b', '/base/base.qcow2', '/work/run.qcow2'], calls)
        self.assertTrue(any(args[:2] == ['ssh-keygen', '-q'] for args in calls))

    def test_inspection_failure_cleans_and_never_permits_boot(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / ('run-' + TOKEN)
            directory.mkdir()
            (root / 'image.json').write_text(json.dumps({
                'image_id': IMAGE, 'source_sha256': 'source', 'base': runner.FEDORA}))
            container = Mock()
            container.__enter__ = Mock(return_value=container)
            container.__exit__ = Mock(return_value=False)
            container.create.return_value = CID
            with patch.object(runner, 'ROOT', root), patch.object(runner, 'source_hash', return_value='source'), \
                    patch.object(runner, 'stage_base', return_value=b'{}'), \
                    patch.object(runner.shutil, 'disk_usage', return_value=Mock(free=100 * 1024**3)), \
                    patch.object(runner, 'Container', return_value=container), \
                    patch.object(runner, 'inspect', return_value=inspection()), \
                    patch.object(runner, 'validate_container', side_effect=runner.Blocked('discrepancy')), \
                    patch.object(runner, 'podman') as podman, self.assertRaises(runner.Blocked):
                runner.publish_probe(runner.probe_binding({
                    'image_id': IMAGE, 'source_sha256': 'source'}))
                runner.runtime(directory, TOKEN, 'boot', boot_authorized=True)
            podman.assert_not_called()
            container.__exit__.assert_called_once()

    def test_container_cli_and_errors_never_echo_sensitive_content(self):
        output = io.StringIO()
        with patch('sys.stdout', output), patch.object(guest.signal, 'signal'), \
                patch.object(guest.os, 'umask'), \
                patch.object(guest, 'guard', side_effect=OSError('private-canary')):
            self.assertEqual(guest.main(['probe']), 2)
        self.assertNotIn('private-canary', output.getvalue())

    def test_prepare_is_distro_signed_and_installs_inside_only(self):
        script = Path(__file__).with_name('prepare.sh').read_text()
        for expected in ('gpgcheck=1', 'localpkg_gpgcheck=1', "'*.gpgcheck=1'",
                         'qemu-system-x86-core', 'qemu-device-display-virtio-vga',
                         'edk2-ovmf', 'openssh-clients',
                         '/sys/fs/cgroup/pids.max', '/sys/fs/cgroup/memory.max'):
            self.assertIn(expected, script)
        self.assertNotIn('nogpgcheck', script)
        self.assertNotIn('ssh-keygen', script)
        self.assertNotIn('sudo', script)


if __name__ == '__main__':
    unittest.main()

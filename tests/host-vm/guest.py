"""Container-only proof stages. No provisioning, arbitrary commands or host SSH."""
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import shutil
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time

MEMORY = 5 * 1024**3
WORK = Path('/work')
CODE = Path('/usr/share/edk2/ovmf/OVMF_CODE.fd')
VARS = Path('/usr/share/edk2/ovmf/OVMF_VARS.fd')
BASE = '/base/base.qcow2'


class Blocked(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


OUTPUT_LIMIT = 65536  # Strictly below 1 MiB, including during execution.


def command(args, timeout=30):
    # Never echo argv, stderr or captured bytes, including in exceptions.
    process = None
    try:
        deadline = time.monotonic() + timeout
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   bufsize=0)
        output = bytearray()
        os.set_blocking(process.stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired('redacted', timeout)
                if not selector.select(remaining):
                    raise subprocess.TimeoutExpired('redacted', timeout)
                try:
                    block = os.read(process.stdout.fileno(),
                                    min(8192, OUTPUT_LIMIT - len(output) + 1))
                except BlockingIOError:
                    continue
                if not block:
                    break
                require(len(output) + len(block) <= OUTPUT_LIMIT, 'container_output_too_large')
                output.extend(block)
        code = process.wait(timeout=max(0, deadline - time.monotonic()))
        require(code == 0, 'container_command_failed')
        return bytes(output)
    except (OSError, subprocess.SubprocessError):
        raise Blocked('container_command_failed') from None
    finally:
        if process is not None:
            # No context-manager wait: both termination waits must be bounded.
            try:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
            except (OSError, subprocess.SubprocessError):
                raise Blocked('container_command_failed') from None
            finally:
                process.stdout.close()


def validate_limits(values):
    expected = {'memory.max': str(MEMORY), 'memory.swap.max': '0',
                'pids.max': '128', 'cpu.max': '200000 100000'}
    require(values == expected, 'cgroup_limits_mismatch')


def userns_guard():
    for name, variable in (('uid_map', 'OMANEST_HOST_UID'), ('gid_map', 'OMANEST_HOST_GID')):
        value = os.environ.get(variable, '')
        require(re.fullmatch(r'[1-9][0-9]{0,4}', value) is not None,
                'expected_host_id_missing_or_invalid')
        rows = [line.split() for line in (Path('/proc/self') / name).read_text().splitlines()]
        require(rows == [['0', value, '1'], ['1', '100000', '65536']],
                'private_id_mapping_required')


def guard():
    userns_guard()
    require(Path('/proc/self/cgroup').read_text().strip() == '0::/',
            'private_cgroup_namespace_required')
    validate_limits({key: (Path('/sys/fs/cgroup') / key).read_text().strip()
                     for key in ('memory.max', 'memory.swap.max', 'pids.max', 'cpu.max')})
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
                  if ':' in line)
    require(all(int(status[key].strip(), 16) == 0
                for key in ('CapEff', 'CapPrm', 'CapBnd', 'CapAmb')),
            'capabilities_not_empty')
    require(status['NoNewPrivs'].strip() == '1', 'no_new_privileges_required')
    require([name for _, name in socket.if_nameindex()] == ['lo'], 'network_not_loopback_only')
    require(len(Path('/proc/net/route').read_text().splitlines()) == 1,
            'unexpected_ipv4_route')
    # IPv6 loopback routes are harmless; no other interface is allowed above.
    kvm_probe()


def kvm_probe():
    # Inspect inside the runtime container, before any KVM ioctl or boot permit.
    # Missing/unreadable nodes, symlinks and replacement during open fail closed.
    node = os.stat('/dev/kvm', follow_symlinks=False)
    require(stat.S_ISCHR(node.st_mode) and os.major(node.st_rdev) == 10
            and os.minor(node.st_rdev) == 232
            and stat.S_IMODE(node.st_mode) in (0o600, 0o660, 0o666),
            'unexpected_kvm_device')
    fd = os.open('/dev/kvm', os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        def identity(value):
            return (value.st_dev, value.st_ino, value.st_rdev, value.st_mode,
                    value.st_uid, value.st_gid)
        require(identity(os.fstat(fd)) == identity(node)
                and identity(os.stat('/dev/kvm', follow_symlinks=False)) == identity(node),
                'kvm_device_changed')
        require(fcntl.ioctl(fd, 0xAE00, 0) == 12, 'kvm_api_mismatch')
        vm = fcntl.ioctl(fd, 0xAE01, 0)  # KVM_CREATE_VM, no vCPU/guest execution.
        os.close(vm)
    finally:
        os.close(fd)


def packages():
    for path in (CODE, VARS):
        require(path.is_file() and not path.is_symlink(), 'ovmf_layout_unsupported')
    for name in ('qemu-system-x86_64', 'qemu-img', 'ssh', 'ssh-keygen'):
        require(shutil.which(name) is not None, 'package_missing')
    # Help queries exit without creating a VM, opening disks or setting up a NIC.
    # Fedora splits device modules from the core executable. Check exact models,
    # not substrings in descriptions/aliases, both at preparation and before boot.
    qemu = ['qemu-system-x86_64', '-no-user-config', '-nodefaults']
    listing = command([*qemu, '-device', 'help'], timeout=5)
    devices = set(re.findall(rb'^name "([^"\r\n]+)"(?:,|$)', listing, re.MULTILINE))
    require(all(name in devices for name in
                (b'virtio-blk-pci', b'virtio-vga', b'virtio-rng-pci', b'virtio-net-pci')),
            'qemu_device_missing')
    backends = command([*qemu, '-netdev', 'help'], timeout=5)
    require(b'user' in backends.splitlines(), 'qemu_user_net_missing')


def credential(public):
    require(re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2} omanest-240\n?', public)
            is not None, 'public_key_invalid')
    config = ('d /home/omarchy/.ssh 0700 omarchy omarchy -\n'
              'f+ /home/omarchy/.ssh/authorized_keys 0600 omarchy omarchy - '
              + public.strip() + '\n')
    return 'io.systemd.credential.binary:tmpfiles.extra=' + base64.b64encode(config.encode()).decode()


def qemu_command():
    return ['qemu-system-x86_64', '-no-user-config', '-nodefaults',
            '-machine', 'q35,dump-guest-core=off,mem-merge=off', '-accel', 'kvm',
            '-cpu', 'host', '-smp', '2', '-m', '3072',
            '-drive', f'if=pflash,format=raw,unit=0,readonly=on,file={CODE}',
            '-drive', 'if=pflash,format=raw,unit=1,file=/work/OVMF_VARS.fd',
            '-drive', 'file=/work/run.qcow2,format=qcow2,if=none,id=d0',
            '-device', 'virtio-blk-pci,drive=d0',
            '-smbios', 'type=11,path=/run/credential',
            '-device', 'virtio-vga', '-device', 'virtio-rng-pci',
            '-display', 'none', '-monitor', 'none', '-serial', 'none',
            '-netdev', 'user,id=n0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:2222-:22',
            '-device', 'virtio-net-pci,netdev=n0', '-no-reboot']


def ssh_command():
    return ['ssh', '-F', '/dev/null', '-i', '/run/id_ed25519', '-p', '2222',
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
            '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
            '-o', 'StrictHostKeyChecking=accept-new', '-o', 'UserKnownHostsFile=/run/known_hosts',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=2',
            '-o', 'ConnectionAttempts=1', '-o', 'ServerAliveInterval=2',
            '-o', 'ServerAliveCountMax=2', '-o', 'ClearAllForwardings=yes',
            '-o', 'LogLevel=ERROR', 'omarchy@127.0.0.1',
            'test "$(id -un)" = omarchy && test -d /sys/firmware/efi && printf OMANEST_240_UEFI_SSH_OK']


def boot():
    guard()
    packages()
    require(list(WORK.iterdir()) == [], 'work_directory_not_empty')
    info = json.loads(command(['qemu-img', 'info', '--output=json', BASE]))
    require(info.get('format') == 'qcow2' and not info.get('backing-filename')
            and not info.get('data-file') and 0 < info.get('virtual-size', 0) <= 128 * 1024**3,
            'unexpected_base_image_layout')
    # Bound individual overlay growth; also applies to QEMU. This is not a disk quota.
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**3, 8 * 1024**3))
    command(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
             '-b', BASE, '/work/run.qcow2'])
    shutil.copyfile(VARS, WORK / 'OVMF_VARS.fd')
    command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'omanest-240',
             '-f', '/run/id_ed25519'])
    Path('/run/credential').write_text(credential(Path('/run/id_ed25519.pub').read_text()))
    # Popen handle, never a pidfile supplied by a guest. No daemonization/fallback.
    with subprocess.Popen(qemu_command(), stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as vm:
        try:
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                require(vm.poll() is None, 'qemu_exited_before_ssh')
                if Path('/run/ssh-ok').exists():
                    return
                time.sleep(1)
            raise Blocked('uefi_ssh_deadline_exceeded')
        finally:
            vm.terminate()
            try:
                vm.wait(timeout=5)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait(timeout=5)


def ssh_probe():
    guard()
    require(command(ssh_command(), timeout=8) == b'OMANEST_240_UEFI_SSH_OK',
            'guest_proof_mismatch')
    Path('/run/ssh-ok').touch(exist_ok=False)


def wait_boot():
    guard()
    deadline = time.monotonic() + 30
    while not Path('/run/permit').exists():
        require(time.monotonic() < deadline, 'host_validation_deadline_exceeded')
        time.sleep(0.2)
    boot()


def permit():
    guard()
    Path('/run/permit').touch(exist_ok=False)


def idle():
    guard()
    time.sleep(30)


def interrupted(_signum, _frame):
    raise Blocked('interrupted')


def main(argv):
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        stages = {'packages': packages, 'probe': guard, 'wait-boot': wait_boot,
                  'permit': permit, 'idle': idle, 'ssh': ssh_probe}
        require(len(argv) == 1 and argv[0] in stages,
                'invalid_container_stage')
        stages[argv[0]]()
        print(json.dumps({'stage': argv[0], 'passed': True, 'lifecycle_supported': False}))
        return 0
    except (Blocked, OSError, ValueError, KeyError, subprocess.SubprocessError):
        # Deliberately fixed: no guest bytes, private keys or command output.
        print(json.dumps({'passed': False, 'blocker': 'container_proof_failed'}))
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

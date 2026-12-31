"""#240 fixed rootless Podman/QEMU proof launcher. Explicit operator execution only."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time

SOURCE = Path(__file__).resolve().parent
PROJECT = SOURCE.parent.parent
ROOT = PROJECT / 'target' / 'host-vm-240'
MANIFEST = 'https://nightly.omarchy.org/stable/latest.json'
URL = 'https://nightly.omarchy.org/stable/4.6.3/558/omarchy-4.6.3.qcow2'
SHA256 = 'e45a7154a9cae82711e859bb082b90544449a67105c871493a2e7e67016140b8'
SIZE = 4902223872
FEDORA_MANIFEST_DIGEST = 'sha256:1ace973b468d2a1c986dfe3d29ae1525937af78b13877e45028a5aa955044bcf'
FEDORA_INDEX_DIGEST = 'sha256:540a478fc25d266a6c63f13050b6dfd6232e9937c8af9025e7eb3c4e6e7d8a51'
FEDORA = 'registry.fedoraproject.org/fedora@' + FEDORA_MANIFEST_DIGEST
PODMAN = ['/usr/bin/podman', '--remote=false', '--runtime=crun', '--cgroup-manager=systemd']
LABEL = 'org.omanest.proof240'
MEMORY = 5368709120
LIMITS = ['--memory=5g', '--memory-swap=5g', '--cpu-period=100000',
          '--cpu-quota=200000', '--pids-limit=128', '--cgroupns=private',
          '--pid=private', '--ipc=private', '--uts=private',
          '--ulimit=core=0:0', '--log-driver=none', '--http-proxy=false']


class Blocked(Exception):
    pass


class Unverified(Blocked):
    """A possibly created container has not been proven absent."""


class CreateFailed(Blocked):
    """Create command failed; this is not proof of container absence."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def identifier(value):
    require(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None,
            'invalid_exact_id')
    return value


def environment():
    home = pwd.getpwuid(os.getuid()).pw_dir
    return {'PATH': '/usr/bin:/bin', 'HOME': home, 'LANG': 'C.UTF-8',
            'XDG_RUNTIME_DIR': f'/run/user/{os.getuid()}'}


OUTPUT_LIMIT = 524288  # Strictly below 1 MiB, including during execution.


def command(args, timeout=30, allowed=(0,), *, output_limit=OUTPUT_LIMIT, hard_budget=False):
    # Never echo argv, stderr or captured bytes, including in exceptions.
    process = None
    try:
        hard_deadline = time.monotonic() + timeout
        # Reserve two seconds for killing/reaping the retrieval child inside its
        # total elapsed budget. Other command termination behavior is unchanged.
        deadline = hard_deadline - 2 if hard_budget else hard_deadline
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   bufsize=0, env=environment())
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
                                    min(8192, output_limit - len(output) + 1))
                except BlockingIOError:
                    continue
                if not block:
                    break
                require(len(output) + len(block) <= output_limit, 'command_output_too_large')
                output.extend(block)
        code = process.wait(timeout=max(0, deadline - time.monotonic()))
        if hard_budget and time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired('redacted', timeout)
        require(code in allowed, 'command_failed')
        return subprocess.CompletedProcess(args, code, bytes(output))
    except (OSError, subprocess.SubprocessError):
        raise Blocked('command_failed_or_timed_out') from None
    finally:
        if process is not None:
            # No context-manager wait: both termination waits must be bounded.
            try:
                if process.poll() is None:
                    if hard_budget:
                        process.kill()
                        process.wait(timeout=max(0, hard_deadline - time.monotonic()))
                    else:
                        process.terminate()
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2)
            except (OSError, subprocess.SubprocessError):
                raise Blocked('command_failed_or_timed_out') from None
            finally:
                process.stdout.close()


def podman(*args, timeout=30, allowed=(0,)):
    return command([*PODMAN, *args], timeout, allowed)


def regular(path, maximum=None):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.getuid() and not info.st_mode & 0o022,
                'unsafe_regular_file')
        require(maximum is None or info.st_size <= maximum, 'oversized_file')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def safe_path(path):
    # Reject symlink ancestors and mount grammar, never accept paths via argv/JSON.
    require(path.is_absolute() and path == path.resolve(), 'unsafe_project_path')
    require(re.fullmatch(r'/[A-Za-z0-9_./ -]+', str(path)) is not None,
            'unsupported_project_path_characters')
    for parent in (path, *path.parents):
        if parent.exists():
            info = parent.lstat()
            require(not stat.S_ISLNK(info.st_mode) and not info.st_mode & 0o022,
                    'writable_or_symlink_ancestor')


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, 'unsafe_private_directory')
    sync_directory(path.parent)


def write_new(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as output:
        output.write(value)
        output.flush()
        os.fsync(output.fileno())
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def validate_manifest(document):
    require(type(document) is dict and document.get('version') == '4.6.3'
            and document.get('channel') == 'stable', 'manifest_version_mismatch')
    vm = document.get('vm')
    require(type(vm) is dict and vm.get('url') == URL and vm.get('sha256') == SHA256
            and type(vm.get('size')) is int and vm['size'] == SIZE
            and vm.get('user') == 'omarchy' and vm.get('password') == 'omarchy',
            'manifest_vm_pin_mismatch')


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, 'duplicate_json_field')
        obj[key] = value
    return obj


def verify_manifest():
    # -q must be first: ignore curlrc. The scrubbed environment supplies no CA,
    # proxy or TLS overrides. No -k/-L; require the exact URL and HTTP 200.
    trailer = ('\n200\n' + MANIFEST).encode()
    result = command(['/usr/bin/curl', '-q', '--silent', '--fail',
                      '--proxy', '', '--noproxy', '*', '--proto', '=https',
                      '--proto-redir', '=https', '--max-redirs', '0', '--max-time', '20',
                      '--write-out', '\n%{http_code}\n%{url_effective}', '--url', MANIFEST],
                     timeout=20, output_limit=16384 + len(trailer), hard_budget=True)
    require(result.stdout.endswith(trailer), 'manifest_https_failed')
    raw = result.stdout[:-len(trailer)]
    require(len(raw) <= 16384, 'manifest_too_large')
    validate_manifest(json.loads(raw, object_pairs_hook=unique_object))
    return raw


def hash_file(path, copy_to=None):
    digest = hashlib.sha256()
    with regular(path, SIZE) as source:
        before = os.fstat(source.fileno())
        require(before.st_size == SIZE, 'base_size_mismatch')
        while block := source.read(4 * 1024 * 1024):
            digest.update(block)
            if copy_to is not None:
                copy_to.write(block)
        after = os.fstat(source.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                 before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size,
                                       after.st_mtime_ns, after.st_ctime_ns),
                'base_changed_during_hash')
    require(digest.hexdigest() == SHA256, 'base_hash_mismatch')


def stage_base():
    manifest = verify_manifest()
    destination = ROOT / 'base.qcow2'
    if destination.exists() or destination.is_symlink():
        hash_file(destination)
    else:
        cache = Path(pwd.getpwuid(os.getuid()).pw_dir) / '.cache/omanest-240-vm/omarchy-4.6.3.qcow2'
        safe_path(cache)
        require(shutil.disk_usage(ROOT).free >= SIZE + 10 * 1024**3,
                'insufficient_project_disk_space')
        temporary = ROOT / ('base-' + secrets.token_hex(16) + '.partial')
        try:
            with temporary.open('xb') as output:
                hash_file(cache, output)
                output.flush()
                os.fsync(output.fileno())
            temporary.chmod(0o400)
            # Exclusive publication; no existing project file is overwritten.
            os.link(temporary, destination)
        finally:
            if temporary.exists():
                temporary.unlink()
    # Manifest is evidence only; never source it as commands or path parameters.
    return manifest


def check_host():
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64'
            and os.getuid() != 0 and os.geteuid() == os.getuid(), 'linux_x86_rootless_required')
    info = json.loads(podman('info', '--format=json').stdout)
    host = info['host']
    require(host['security']['rootless'] is True and host['cgroupVersion'] == 'v2'
            and host['cgroupManager'] == 'systemd' and host['arch'] == 'amd64'
            and host['ociRuntime']['name'] == 'crun', 'unsupported_rootless_runtime')


def source_hash():
    digest = hashlib.sha256()
    for name in ('guest.py', 'prepare.sh'):
        with regular(SOURCE / name, 65536) as source:
            digest.update(name.encode() + b'\0' + source.read())
    return digest.hexdigest()


def host_identity():
    # Bind to this account and this boot, without publishing raw machine IDs.
    identity = {'uid': os.getuid(), 'node': platform.node(),
                'kernel': platform.release(), 'arch': platform.machine()}
    for key, path in (('machine', '/etc/machine-id'),
                      ('boot', '/proc/sys/kernel/random/boot_id')):
        with open(path, 'rb') as source:
            value = source.read(257)
        require(0 < len(value) <= 256, 'host_identity_unavailable')
        identity[key] = hashlib.sha256(value).hexdigest()
    return identity


def probe_binding(prepared):
    hashes = {}
    for name in ('run.py', 'guest.py', 'prepare.sh'):
        with regular(SOURCE / name, 65536) as source:
            hashes[name] = hashlib.sha256(source.read()).hexdigest()
    return {'schema': 1, 'result': 'limits_kvm_proven_no_boot',
            'image_id': identifier(prepared['image_id']), 'fedora_base': FEDORA,
            'prepared_source_sha256': prepared['source_sha256'],
            'verified_base_sha256': SHA256, 'verified_base_size': SIZE,
            'sources': hashes, 'host': host_identity(),
            'expected_limits': {'container_flags': list(LIMITS), 'memory': MEMORY,
                                'memory_swap': MEMORY, 'pids': 128,
                                'cpu_period': 100000, 'cpu_quota': 200000,
                                'runtime_seconds': 360, 'qemu_mib': 3072,
                                'qemu_vcpus': 2}}


def require_probe(binding):
    try:
        with regular(ROOT / 'probe.json', 16384) as source:
            receipt = json.load(source, object_pairs_hook=unique_object)
        require(json.dumps(receipt, sort_keys=True) == json.dumps(binding, sort_keys=True),
                'probe_receipt_stale_or_mismatched')
    except (OSError, ValueError, TypeError, RecursionError):
        raise Blocked('probe_receipt_missing_or_invalid') from None


def publish_probe(binding):
    temporary = ROOT / ('probe-' + secrets.token_hex(16) + '.partial')
    write_new(temporary, json.dumps(binding, sort_keys=True) + '\n')
    os.replace(temporary, ROOT / 'probe.json')
    sync_directory(ROOT)


def inspect(cid):
    items = json.loads(podman('inspect', '--type=container', identifier(cid)).stdout)
    require(type(items) is list and len(items) == 1 and items[0]['Id'] == cid,
            'container_inspection_mismatch')
    return items[0]


def expected_id_maps():
    # Narrow target contract: default rootless mapping, no CLI/config override.
    # A different subordinate allocation requires a reviewed contract change.
    ids = (os.getuid(), os.getgid())
    require(all(0 < value < 100000 for value in ids), 'unsupported_host_ids')
    return [[[0, value, 1], [1, 100000, 65536]] for value in ids]


def userns_args():
    uid, gid = expected_id_maps()
    return [f'--env=OMANEST_HOST_UID={uid[0][1]}',
            f'--env=OMANEST_HOST_GID={gid[0][1]}']


def validate_namespaces(info):
    host = info['HostConfig']
    mode = host.get('UsernsMode')
    require(mode in ('', 'private'), 'container_user_namespace_mismatch')
    expected = expected_id_maps()
    mappings = host.get('IDMappings')
    if mappings is None:
        # Podman may omit mappings for its outer default rootless namespace.
        # This alone is NOT proof: the running PID must pass the kernel check.
        require(mode == '' and 'IDMappings' not in host, 'container_id_mapping_unknown')
    else:
        require(type(mappings) is dict and mappings == {
            key: [':'.join(map(str, row)) for row in rows]
            for key, rows in zip(('UidMap', 'GidMap'), expected)
        }, 'container_id_mapping_mismatch')
    state = info['State']
    if state.get('Running') is True:
        require(state.get('Status') == 'running', 'container_user_namespace_not_running')
        pid = state.get('Pid')
        require(type(pid) is int and pid > 0, 'container_pid_unknown')
        process = Path('/proc') / str(pid)
        namespaces = {}
        for name in ('user', 'cgroup'):
            namespace = (process / 'ns' / name).stat()
            host_namespace = (Path('/proc/self/ns') / name).stat()
            namespaces[name] = (namespace.st_dev, namespace.st_ino)
            require(namespaces[name] != (host_namespace.st_dev, host_namespace.st_ino),
                    f'host_{name}_namespace_rejected')
        for name, rows in zip(('uid_map', 'gid_map'), expected):
            actual = [line.split() for line in (process / name).read_text().splitlines()]
            require(actual == [[str(value) for value in row] for row in rows],
                    'container_kernel_id_mapping_mismatch')
        # Do not release a gate using evidence for an exited/replaced process.
        current = inspect(info['Id'])
        current_namespaces = {}
        for name in namespaces:
            namespace = (process / 'ns' / name).stat()
            current_namespaces[name] = (namespace.st_dev, namespace.st_ino)
        require(current['State'].get('Running') is True
                and current['State'].get('Status') == 'running'
                and current['State'].get('Pid') == pid
                and current['HostConfig'] == host
                and current['Config'] == info['Config']
                and current['Image'] == info['Image'],
                'container_user_namespace_changed')
        for name in namespaces:
            require(current_namespaces[name] == namespaces[name],
                    f'container_{name}_namespace_changed')
    else:
        require(state.get('Running') is False
                and state.get('Status') in ('created', 'configured'),
                'container_user_namespace_not_running')


def validate_container(info, token, runtime, mounts, *, create_args=(), create_argv=()):
    host = info['HostConfig']
    require(info['Config']['Labels'].get(LABEL) == token, 'container_receipt_mismatch')
    require(host['Privileged'] is False and host['NetworkMode'] == ('none' if runtime else 'bridge')
            and not host.get('PortBindings') and not info['NetworkSettings'].get('Ports'),
            'container_network_or_privilege_mismatch')
    require(host['Memory'] == MEMORY and host['MemorySwap'] == MEMORY
            and host['PidsLimit'] == 128 and host['CpuPeriod'] == 100000
            and host['CpuQuota'] == 200000, 'container_resource_mismatch')
    # Missing/null inspect metadata is not namespace evidence. Only our explicit
    # private create request allows it, and running containers still need procfs.
    cgroup_mode = host.get('CgroupnsMode')
    cgroup_flags = [arg for arg in create_args
                    if arg == '--cgroupns' or arg.startswith('--cgroupns=')]
    require(host['PidMode'] == 'private' and host['IpcMode'] == 'private'
            and (cgroup_mode == 'private' or
                 (cgroup_mode is None and cgroup_flags == ['--cgroupns=private'])),
            'container_namespace_mismatch')
    actual = {(m['Source'], m['Destination'], m['RW']) for m in info['Mounts']
              if m['Type'] == 'bind'}
    require(actual == set(mounts), 'unexpected_host_share')
    require(all(m['Type'] in ('bind', 'tmpfs') for m in info['Mounts']),
            'unexpected_volume')
    devices = host.get('Devices')
    if runtime:
        if devices is None or devices == []:
            # Podman 6.2.1 can omit device metadata. Match every argv element to
            # the immutable request captured BEFORE create, never an inspect-
            # derived expectation or a search for a KVM substring. This permits
            # only startup; guest.guard must still prove the live KVM descriptor.
            reported = info['Config'].get('CreateCommand')
            require(type(create_argv) is tuple and len(create_argv) > len(PODMAN)
                    and create_argv[:len(PODMAN) + 1] == (*PODMAN, 'create')
                    and all(type(arg) is str for arg in create_argv)
                    and [arg for arg in create_argv if arg.startswith('--device')]
                    == ['--device=/dev/kvm:/dev/kvm:rw']
                    and type(reported) is list and tuple(reported) == create_argv,
                    'device_create_command_mismatch')
        else:
            require(type(devices) is list and len(devices) == 1
                    and type(devices[0]) is dict
                    and devices[0].get('PathOnHost') == '/dev/kvm'
                    and devices[0].get('PathInContainer') == '/dev/kvm'
                    and devices[0].get('CgroupPermissions') == 'rw', 'unexpected_device')
        require(host['ReadonlyRootfs'] is True
                and 'no-new-privileges' in host['SecurityOpt'], 'runtime_security_mismatch')
    else:
        require(devices is None or devices == [], 'preparation_device_not_empty')
    # Last check before the caller releases preparation, probe or boot gates:
    # both live namespace identities and the exact running PID must survive reread.
    validate_namespaces(info)


class Container:
    """Receipt-based exact-ID lifecycle, including create timeout reconciliation."""
    def __init__(self, directory, token, image):
        require(re.fullmatch(r'[0-9a-f]{32}', token) is not None, 'invalid_run_token')
        require(image == FEDORA or (type(image) is str
                and re.fullmatch(r'sha256:[0-9a-f]{64}', image) is not None),
                'immutable_container_image_required')
        self.directory, self.token = directory, token
        self.image, self.image_id = image, None
        self.name = 'omanest-240-' + token
        self.cidfile = directory / 'container.cid'
        self.cid = None
        self.attempted = False
        self.ambiguous = False
        self.started = False
        self.cleanup_attempted = False
        self._create_argv = ()

    @property
    def create_argv(self):
        return self._create_argv

    def check_identity(self, info):
        require(type(info) is dict and type(info.get('Config')) is dict,
                'invalid_container_identity_preserve_project')
        labels = info['Config'].get('Labels')
        require(type(labels) is dict, 'invalid_container_identity_preserve_project')
        cid = identifier(info.get('Id'))
        require(info.get('Name') == self.name and labels.get(LABEL) == self.token,
                'cleanup_identity_mismatch_preserve_project')
        require(self.cid is None or self.cid == cid, 'conflicting_container_ids_preserve_project')
        image = info.get('Image')
        require(type(image) is str, 'invalid_container_image_preserve_project')
        image_id = identifier(image.removeprefix('sha256:'))
        if self.image == FEDORA:
            require(info.get('ImageName') == FEDORA
                    and info.get('ImageDigest') == FEDORA_INDEX_DIGEST,
                    'container_image_mismatch_preserve_project')
            # The observed container reports the pinned multiarch index; FEDORA
            # pins its linux/amd64 single manifest. Require both exact pins and
            # inspect only the intended reference, never a container-supplied ref.
            items = json.loads(podman('image', 'inspect', FEDORA).stdout,
                               object_pairs_hook=unique_object)
            require(type(items) is list and len(items) == 1 and type(items[0]) is dict,
                    'invalid_pinned_image_inspection_preserve_project')
            pinned = items[0]
            repo = FEDORA.split('@')[0]
            digests = pinned.get('RepoDigests')
            require(type(digests) is list and all(type(value) is str for value in digests)
                    and FEDORA in digests and repo + '@' + FEDORA_INDEX_DIGEST in digests
                    and pinned.get('Digest') == FEDORA_MANIFEST_DIGEST
                    and pinned.get('Architecture') == 'amd64',
                    'pinned_image_binding_mismatch_preserve_project')
            pinned_id = pinned.get('Id')
            require(type(pinned_id) is str
                    and identifier(pinned_id.removeprefix('sha256:')) == image_id,
                    'container_image_mismatch_preserve_project')
        else:
            require('sha256:' + image_id == self.image, 'container_image_mismatch_preserve_project')
        require(self.image_id is None or self.image_id == image_id,
                'container_image_changed_preserve_project')
        self.image_id = image_id
        return cid

    def record_identity(self):
        write_new(self.directory / 'resolved-container.json',
                  json.dumps({'name': self.name, 'label': self.token, 'id': self.cid,
                              'image': self.image, 'image_id': self.image_id},
                             sort_keys=True) + '\n')

    def state(self):
        info = inspect(self.cid)
        self.check_identity(info)
        state = info.get('State')
        require(type(state) is dict and type(state.get('Running')) is bool,
                'invalid_container_state_preserve_project')
        status = state.get('Status')
        require(status in ('created', 'configured', 'exited', 'running')
                and state['Running'] == (status == 'running'),
                'ambiguous_container_state_preserve_project')
        return status

    def reconcile(self):
        # Only the durable intended name is queried; never enumerate/prune containers.
        for attempt in range(5):
            exists = podman('container', 'exists', self.name, timeout=5, allowed=(0, 1))
            if exists.returncode == 0:
                items = json.loads(podman('inspect', '--type=container', self.name,
                                          timeout=5).stdout)
                require(type(items) is list and len(items) == 1,
                        'ambiguous_container_identity_preserve_project')
                self.cid = self.check_identity(items[0])
                self.record_identity()
                # A resolved identity does not turn an ambiguous create into a
                # successful create/start receipt. A running result stays intact.
                return
            if attempt < 4:
                time.sleep(1)
        # Absence now cannot exclude a create completing after this window.
        raise Unverified('late_create_unresolved_preserve_project')

    def recover_id(self):
        if self.cid is None and self.cidfile.exists():
            with regular(self.cidfile, 65) as source:
                self.cid = identifier(source.read().decode().strip())
        if self.attempted and (self.ambiguous or self.cid is None):
            self.reconcile()
        require(self.cid is not None, 'container_id_missing_preserve_project')
        return self.cid

    def create(self, args):
        require(not self.attempted, 'container_create_already_attempted')
        require(args.count(self.image) == 1, 'create_image_intent_mismatch')
        self._create_argv = (*PODMAN, 'create', '--name', self.name,
                             '--cidfile', str(self.cidfile),
                             '--label', LABEL + '=' + self.token, *args)
        # Durable intent precedes any create side effect, including cidfile creation.
        write_new(self.directory / 'container-intent.json',
                  json.dumps({'name': self.name, 'label_key': LABEL, 'label': self.token,
                              'image': self.image},
                             sort_keys=True) + '\n')
        self.attempted = self.ambiguous = True
        try:
            result = podman(*self.create_argv[len(PODMAN):], timeout=180)
        except Blocked:
            raise CreateFailed('podman_create_failed_or_timed_out') from None
        with regular(self.cidfile, 65) as source:
            self.cid = identifier(source.read().decode().strip())
        require(result.stdout.decode().strip() == self.cid, 'create_receipt_mismatch')
        self.check_identity(inspect(self.cid))
        self.record_identity()
        self.ambiguous = False
        return self.cid

    def start(self):
        require(not self.ambiguous and self.cid is not None and not self.started,
                'start_receipt_missing_preserve_project')
        require(self.state() in ('created', 'configured'), 'unexpected_state_before_start')
        write_new(self.directory / 'start-intent.json', json.dumps({'id': self.cid}) + '\n')
        podman('start', self.cid)
        self.started = True  # Only a successful exact-ID start grants stop authority.

    def cleanup(self):
        require(not self.cleanup_attempted, 'cleanup_retry_refused_preserve_project')
        self.cleanup_attempted = True
        cid = self.recover_id()
        exists = podman('container', 'exists', cid, allowed=(0, 1))
        if exists.returncode == 1:
            return
        status = self.state()
        if status == 'running':
            require(self.started and not self.ambiguous, 'unexpected_running_container_preserve_project')
            write_new(self.directory / 'stop-intent.json', json.dumps({'id': cid}) + '\n')
            podman('stop', '--time=5', cid, timeout=10)
            require(self.state() == 'exited', 'container_stop_unverified_preserve_project')
        elif self.started:
            require(status == 'exited', 'container_exit_unverified_preserve_project')
        write_new(self.directory / 'remove-intent.json', json.dumps({'id': cid}) + '\n')
        # A concurrent start makes non-force rm fail; never escalate or retry.
        podman('rm', cid, timeout=20)
        require(podman('container', 'exists', cid, allowed=(0, 1)).returncode == 1,
                'cleanup_not_verified_preserve_project')

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if not self.attempted:
            return
        try:
            self.cleanup()
        except (Blocked, OSError, ValueError, KeyError, TypeError, RecursionError):
            if isinstance(exc, CreateFailed):
                raise Unverified('podman_create_failed_or_timed_out__'
                                 'container_cleanup_UNVERIFIED_preserve_project') from None
            raise Unverified('container_cleanup_UNVERIFIED_preserve_project') from None


def runtime_args(image, directory, stage):
    return [*LIMITS, *userns_args(), '--pull=never', '--network=none', '--read-only',
            '--read-only-tmpfs=false', '--cap-drop=all', '--security-opt=no-new-privileges',
            '--device=/dev/kvm:/dev/kvm:rw', '--group-add=keep-groups',
            '--timeout=360', '--stop-timeout=5', '--user=0:0',
            '--tmpfs=/run:rw,nosuid,nodev,noexec,size=16m,mode=0700',
            '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=0700',
            '--mount', f'type=bind,src={ROOT / "base.qcow2"},dst=/base/base.qcow2,ro=true',
            '--mount', f'type=bind,src={directory / "work"},dst=/work,rw=true',
            '--entrypoint=python3', 'sha256:' + identifier(image),
            '-I', '/opt/omanest-vm/guest.py', 'wait-boot' if stage == 'boot' else 'idle']


def wait_exit(cid, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = inspect(cid)['State']
        if state['Status'] == 'exited':
            require(state['ExitCode'] == 0 and not state.get('OOMKilled'), 'container_stage_failed')
            return
        require(state['Status'] == 'running', 'container_not_running')
        time.sleep(1)
    raise Blocked('stage_deadline_exceeded')


def prepare(directory, token):
    fingerprint = source_hash()
    input_dir = directory / 'input'
    private_directory(input_dir)
    for name in ('prepare.sh', 'guest.py'):
        with regular(SOURCE / name, 65536) as source:
            write_new(input_dir / name, source.read().decode())
    with Container(directory, token, FEDORA) as container:
        create_args = [*LIMITS, *userns_args(), '--user=0:0',
                       '--pull=always', '--network=bridge', '--timeout=900',
                       '--mount', f'type=bind,src={input_dir},dst=/input,ro=true',
                       '--entrypoint=/bin/bash', FEDORA, '/input/prepare.sh']
        cid = container.create(create_args)
        validate_container(inspect(cid), token, False, [(str(input_dir), '/input', False)],
                           create_args=create_args)
        container.start()
        running = inspect(cid)
        require(running['State'].get('Running') is True, 'preparation_not_running')
        validate_container(running, token, False, [(str(input_dir), '/input', False)],
                           create_args=create_args)
        write_new(input_dir / 'permit', 'namespace_verified\n')
        wait_exit(cid, 900)
        require(source_hash() == fingerprint, 'source_changed_during_preparation')
        result = podman('commit', '--pause=false', cid, timeout=120)
        image = result.stdout.decode().strip().removeprefix('sha256:')
        identifier(image)
        # No image tags/rmi/prune: parent can review the exact retained image ID.
        receipt = {'image_id': image, 'source_sha256': fingerprint, 'base': FEDORA}
        write_new(ROOT / 'image.json', json.dumps(receipt, sort_keys=True) + '\n')
    return 'packages_prepared_not_vm_verified'


def runtime(directory, token, stage, *, boot_authorized=False):
    require(stage in ('probe', 'boot'), 'invalid_runtime_stage')
    require(stage != 'boot' or boot_authorized is True, 'explicit_boot_gate_required')
    if stage == 'probe' and (ROOT / 'probe.json').exists():
        # A failed fresh probe must not leave an older success usable.
        (ROOT / 'probe.json').unlink()
        sync_directory(ROOT)
    with regular(ROOT / 'image.json', 4096) as source:
        receipt = json.load(source, object_pairs_hook=unique_object)
    require(receipt['source_sha256'] == source_hash() and receipt['base'] == FEDORA,
            'prepared_source_mismatch')
    manifest = stage_base()
    binding = probe_binding(receipt)
    if stage == 'boot':
        require_probe(binding)
    write_new(directory / 'stable-latest.json', manifest.decode())
    require(shutil.disk_usage(ROOT).free >= 10 * 1024**3, 'insufficient_overlay_space')
    private_directory(directory / 'work')
    with Container(directory, token, 'sha256:' + identifier(receipt['image_id'])) as container:
        create_args = runtime_args(receipt['image_id'], directory, stage)
        cid = container.create(create_args)
        mounts = [(str(ROOT / 'base.qcow2'), '/base/base.qcow2', False),
                  (str(directory / 'work'), '/work', True)]
        validate_container(inspect(cid), token, True, mounts, create_args=create_args,
                           create_argv=container.create_argv)
        container.start()
        running = inspect(cid)
        require(running['State'].get('Running') is True, 'runtime_not_running')
        validate_container(running, token, True, mounts, create_args=create_args,
                           create_argv=container.create_argv)
        podman('exec', cid, 'python3', '-I', '/opt/omanest-vm/guest.py', 'probe')
        if stage == 'boot':
            require(probe_binding(receipt) == binding, 'probe_inputs_changed_during_run')
            require_probe(binding)
            validate_container(running, token, True, mounts, create_args=create_args,
                               create_argv=container.create_argv)
            podman('exec', cid, 'python3', '-I', '/opt/omanest-vm/guest.py', 'permit')
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                require(inspect(cid)['State']['Status'] == 'running', 'vm_exited_before_proof')
                result = podman('exec', cid, 'python3', '-I', '/opt/omanest-vm/guest.py',
                                'ssh', timeout=12, allowed=(0, 2))
                if result.returncode == 0:
                    wait_exit(cid, 15)
                    break
                time.sleep(1)
            else:
                raise Blocked('uefi_ssh_not_proven_no_fallback')
    # Only after verified container removal; no recursive deletion or guest paths.
    for name in ('run.qcow2', 'OVMF_VARS.fd'):
        path = directory / 'work' / name
        if path.exists():
            with regular(path):
                pass
            path.unlink()
    require(list((directory / 'work').iterdir()) == [], 'unexpected_overlay_files_preserved')
    if stage == 'probe':
        require(probe_binding(receipt) == binding, 'probe_inputs_changed_during_run')
        publish_probe(binding)
    return 'uefi_ssh_proven_lifecycle_unverified' if stage == 'boot' else 'limits_kvm_proven_no_boot'


def interrupted(_signum, _frame):
    raise Blocked('interrupted')


def main(argv):
    try:
        require(argv in ([stage, '--test-only'] for stage in ('verify', 'prepare', 'probe'))
                or argv == ['boot', '--test-only', '--allow-boot'],
                'usage: run.py {verify|prepare|probe} --test-only OR boot --test-only --allow-boot')
        os.umask(0o077)
        signal.signal(signal.SIGINT, interrupted)
        signal.signal(signal.SIGTERM, interrupted)
        check_host()
        safe_path(PROJECT)
        (PROJECT / 'target').mkdir(exist_ok=True)
        sync_directory(PROJECT)
        safe_path(ROOT)
        private_directory(ROOT)
        fd = os.open(ROOT / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'r+') as lock:
            require(os.fstat(lock.fileno()).st_nlink == 1, 'unsafe_lock')
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if argv[0] == 'verify':
                stage_base()
                result = 'https_manifest_and_local_base_verified_not_signed'
            else:
                if argv[0] == 'prepare':
                    require(not (ROOT / 'image.json').exists(), 'prepared_receipt_already_exists')
                token = secrets.token_hex(16)
                directory = ROOT / ('run-' + token)
                private_directory(directory)
                print(json.dumps({'stage': argv[0], 'run': directory.name}), flush=True)
                result = (prepare(directory, token) if argv[0] == 'prepare'
                          else runtime(directory, token, argv[0],
                                       boot_authorized=argv == ['boot', '--test-only', '--allow-boot']))
        print(json.dumps({'passed': True, 'result': result, 'lifecycle_supported': False}))
        return 0
    except (Blocked, OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        # Only our constant blocker labels may reach output, never subprocess data.
        reason = str(error) if isinstance(error, Blocked) else 'proof_failed_preserve_project'
        print(json.dumps({'passed': False, 'blocker': reason,
                          'result': 'UNVERIFIED' if isinstance(error, Unverified) else 'BLOCKED',
                          'lifecycle_supported': False}))
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

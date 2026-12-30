"""TEST ONLY offline advisory rejection; no host operations or authorization."""
import json
import sys

LIMIT = 16384
LOOKUP = frozenset(('absent', 'conflict', 'unknown', 'ambiguous', 'unreadable'))
PATH = frozenset(('absent', 'present', 'symlink', 'unknown', 'ambiguous', 'unreadable'))
NSS = frozenset(('files', 'files systemd', 'files [SUCCESS=merge] systemd',
                 'other', 'unknown', 'ambiguous', 'unreadable'))
# These identifiers describe one proposal, never configurable execution targets.
# A/B use UIDs 1001/1002, primary GID 2400, group omanest-probe-fiction.
ACCOUNTS = ('omanest-probe-fiction-a', 'omanest-probe-fiction-b')
PROJECT_PATHS = ('/var/lib/omanest-host-probe-240',
                 '/var/lib/omanest-host-probe-240/home-a',
                 '/var/lib/omanest-host-probe-240/home-b',
                 '/run/omanest-host-probe-240')
SCHEMA = {
    'version': 1, 'test_only': True, 'evidence': 'synthetic-untrusted',
    'root': {'uid': 'id', 'gid': 'id', 'mode': 'mode'},
    'nss': {'passwd': NSS, 'group': NSS, 'initgroups': NSS | {'absent'}},
    'accounts': {name: {field: LOOKUP for field in (
        'local_name', 'local_uid', 'nss_name', 'nss_uid', 'local_home', 'nss_home')}
        for name in ACCOUNTS},
    'group': {field: LOOKUP for field in ('local_name', 'local_gid', 'nss_name', 'nss_gid')},
    'paths': {path: PATH for path in PROJECT_PATHS},
    'docker_roots': {'/state': PATH, '/probe': PATH},
}


def report(status, blockers):
    return dict(test_only=True, evidence='untrusted-advisory', snapshot_status=status,
                setup_allowed=False, access_granted=False, applied=False, real_login_supported=False,
                blockers=['offline_snapshot_cannot_authorize_host_provisioning', *blockers])


def closed_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate field')
        value[key] = item
    return value


def valid(value, schema):
    if isinstance(schema, dict):
        return (type(value) is dict and value.keys() == schema.keys()
                and all(valid(value[key], spec) for key, spec in schema.items()))
    if isinstance(schema, frozenset):
        return type(value) is str and value in schema
    if schema == 'id':
        return value == 'unknown' or type(value) is int and 0 <= value < 2**32
    if schema == 'mode':
        return (type(value) is str and (value == 'unknown' or
                len(value) == 4 and all(char in '01234567' for char in value)))
    return type(value) is type(schema) and value == schema


def reject_constant(_value):
    raise ValueError('non-JSON constant')


def evaluate(raw):
    """Validate bounded untrusted UTF-8 JSON bytes; never consult the machine."""
    try:
        if type(raw) is not bytes or len(raw) > LIMIT:
            raise ValueError('bounded bytes required')
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=closed_object,
                           parse_constant=reject_constant)
        if not valid(value, SCHEMA):
            raise ValueError('closed schema required')
    except (ValueError, UnicodeError, RecursionError):
        return report('invalid', ['invalid_snapshot'])

    blockers = []
    if value['root'] != dict(uid=0, gid=0, mode='0755'):
        blockers.append('root_contract_mismatch')
    for field, state in value['nss'].items():
        if state != 'files' and not (field == 'initgroups' and state == 'absent'):
            blockers.append(f'nss.{field}:unsupported')
    for name, fields in value['accounts'].items():
        for field, state in fields.items():
            if state != 'absent':
                blockers.append(f'accounts.{name}.{field}:{state}')
    for section, expected in (('group', 'absent'), ('paths', 'absent'), ('docker_roots', 'present')):
        for field, state in value[section].items():
            if state != expected:
                blockers.append(f'{section}.{field}:{state}')
    return report('well_formed', blockers)


def main(argv, source, output):
    if argv != ['--test-only']:
        result = report('not_read', ['explicit_test_only_stdin_required'])
    else:
        try:
            raw = source.read(LIMIT + 1)
        except (OSError, ValueError):
            result = report('not_read', ['snapshot_read_failed'])
        else:
            result = evaluate(raw)
    output.write(json.dumps(result, sort_keys=True) + '\n')
    return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:], sys.stdin.buffer, sys.stdout))

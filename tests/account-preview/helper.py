"""Container-only test IO. Secrets arrive on stdin and never appear in argv."""
import json
import os
from pathlib import Path
import sys
from urllib import request


def main():
    payload = json.load(sys.stdin)
    action = payload['action']
    path = Path('/state') / str(os.geteuid()) / 'state.json'
    if action == 'read-state':
        sys.stdout.write(path.read_text())
    elif action == 'seed-fictional-state':
        # Test-only: duplicate one synthetic device enrollment into private UID
        # directories. This is not a real multi-user enrollment/service design.
        with open(path, 'w', opener=lambda p, f: os.open(p, f, 0o600)) as target:
            json.dump(payload['state'], target)
    elif action == 'api':
        route = payload['route']
        assert route.startswith('/api/') or route == '/healthz'
        data = payload.get('data')
        headers = {'Content-Type': 'application/json'}
        if payload.get('token'):
            headers['Authorization'] = 'Bearer ' + payload['token']
        req = request.Request('http://127.0.0.1:8787' + route, headers=headers,
                              data=None if data is None else json.dumps(data).encode())
        opener = request.build_opener(request.ProxyHandler({}))
        with opener.open(req, timeout=5) as response:
            sys.stdout.write(response.read(1024 * 1024).decode())
    else:
        raise ValueError('unknown helper action')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # No tracebacks containing request data or credentials.
        print('Container test helper failed', file=sys.stderr)
        sys.exit(1)

"""Master-only private key setup/check. Does not enable proxy or restart services.

Run with the master service's user on Linux. Keys are entered through getpass,
never command arguments. Deliberately no automatic activation or permit recovery.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import stat
import sys

from uplv_auth_proxy import KiotProvider, ProxyUnavailable


def validate_keys(keys):
    if (not isinstance(keys, list) or not 1 <= len(keys) <= 100
            or any(not isinstance(k, str) or not re.fullmatch(r'K[A-Za-z0-9]{16,128}', k) for k in keys)
            or len(keys) != len(set(keys))):
        raise ValueError('Invalid or duplicate provider keys')
    return keys


def private_root(path):
    if path.is_symlink():
        raise ValueError('Private directory must not be a symlink')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError('Private directory must be owned by this user, mode 0700')
    return path


def read_keys(path):
    if path.is_symlink():
        raise ValueError('Key file must not be a symlink')
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError('Key file must be owned by this user, mode 0600')
    return validate_keys(json.loads(path.read_text(encoding='utf8')))


def write_keys(root, keys):
    validate_keys(keys)
    private_root(root)
    path = root/'kiotproxy-keys.json'
    # Replacing keys while broker state exists can forget active permit owners.
    # Rotation/recovery is a separate operator-reviewed maintenance operation.
    if path.exists() or path.is_symlink() or (root/'auth-proxy-state.json').exists():
        raise ValueError('Existing keys/state preserved; refusing overwrite')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf8') as stream:
        json.dump(keys, stream)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return path


def check_current(keys):
    import time
    provider = KiotProvider(validate_keys(keys))
    results = []
    for index in range(len(keys)):
        try:
            data = provider.fetch(index, False)  # No get-new/allocation/rotation.
            remaining = max(0, int(data['expires_at'] - time.time()))
            results.append(dict(key_index=index + 1, password_socks5=True,
                                remaining_seconds=remaining, admission_lifetime_ok=remaining > 100))
        except ProxyUnavailable:
            results.append(dict(key_index=index + 1, password_socks5=False,
                                reason='provider_or_route_unavailable'))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('init', 'status', 'check-current'))
    parser.add_argument('--directory', type=Path,
                        default=Path.home()/'.local/state/checkpass-auth-proxy')
    args = parser.parse_args(argv)
    if os.name != 'posix':
        parser.error('Run this master-only utility on Linux')
    root = args.directory.expanduser().absolute()
    try:
        if args.action == 'init':
            if not sys.stdin.isatty():
                raise ValueError('Interactive terminal required for hidden key entry')
            if not root.is_absolute() or any(c in str(root) for c in '\r\n\0"%'):
                raise ValueError('Unsupported private directory path')
            count = int(input('Number of KiotProxy keys (1..100): '))
            if not 1 <= count <= 100:
                raise ValueError('Invalid key count')
            keys = [getpass.getpass(f'Key {i+1} (hidden): ').strip() for i in range(count)]
            path = write_keys(root, keys)
            # This env file is a template, not a systemd drop-in. It is never
            # attached to or reloaded by the running production service here.
            template = root/'master-proxy.env.disabled'
            fd = os.open(template, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf8') as stream:
                stream.write('UPLV_AUTH_PROXY_ENABLED=0\nUPLV_KIOTPROXY_CONFIRMED=kiotproxy.com\n'
                             f'UPLV_KIOTPROXY_KEYS_FILE="{path}"\n'
                             f'UPLV_AUTH_PROXY_STATE_FILE="{root / "auth-proxy-state.json"}"\n'
                             'UPLV_AUTH_PROXY_MAX_PARALLEL=4\n')
            print(json.dumps(dict(ok=True, keys_saved=len(keys), enabled=False,
                                  directory=str(root), service_changed=False)))
        elif args.action == 'status':
            keys = read_keys(root/'kiotproxy-keys.json')
            print(json.dumps(dict(ok=True, configured_keys=len(keys),
                                  state_present=(root/'auth-proxy-state.json').exists(),
                                  service_changed=False)))
        else:
            results = check_current(read_keys(root/'kiotproxy-keys.json'))
            print(json.dumps(dict(ok=all(r['password_socks5'] and r.get('admission_lifetime_ok') for r in results),
                                  operation='get-current', results=results, service_changed=False)))
    except (ValueError, OSError, ProxyUnavailable):
        # Input/provider exceptions can contain secrets; never print raw errors.
        print(json.dumps(dict(ok=False, reason='setup_or_provider_check_failed', service_changed=False)))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

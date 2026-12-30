"""Provision an optional private CPython without changing service configuration.

Only runs before the worker starts claiming chunks. All subprocess output is
discarded: package-manager errors can include authenticated proxy/index URLs.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

PYTHON_VERSION = '3.14.3'
BOOTSTRAP_TIMEOUT = 240
REEXEC_MARKER = 'CHECKPASS_INVENTORY_REEXEC'
ROOT = Path(__file__).resolve().parent


def _available():
    from inventory_reader import runtime_available
    return runtime_available()


def _fingerprint(root):
    digest = hashlib.sha256(('bootstrap-v1:' + PYTHON_VERSION).encode())
    paths = [root / 'requirements.txt', root / 'inventory_reader.py']
    paths += sorted(path for path in (root / 'inventory_runtime').rglob('*')
                    if path.is_file() and '__pycache__' not in path.parts
                    and path.suffix in {'.py', '.pyc', '.json'})
    for path in paths:
        digest.update(str(path.relative_to(root)).replace('\\', '/').encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:24]


def _python(venv):
    return venv / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')


def _run(args, *, root, env, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('Runtime setup deadline exceeded')
    subprocess.run([str(arg) for arg in args], cwd=root, env=env,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=remaining)


def _validate(python, *, root, env, deadline):
    _run([python, '-B', '-c',
          "import sys; assert sys.implementation.name == 'cpython'; "
          "assert sys.version_info[:2] == (3, 14); "
          "import satellite_worker, inventory_reader; "
          "assert inventory_reader.runtime_available()"],
         root=root, env=env, deadline=min(deadline, time.monotonic() + 20))


@contextmanager
def _setup_lock(path):
    # OS-owned lock is released even after a crash; never delete a user's cache.
    with path.open('a+b') as handle:
        if os.name == 'nt':
            import msvcrt
            if handle.tell() == 0:
                handle.write(b'0')
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            if os.name == 'nt':
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def _prepare(root, cache, env, deadline):
    cache.mkdir(parents=True, exist_ok=True)
    key = _fingerprint(root)
    venv = cache / ('venv-' + key)
    python = _python(venv)
    marker = cache / (key + '.ready.json')
    with _setup_lock(cache / 'setup.lock'):
        if marker.is_file() and python.is_file():
            try:
                _validate(python, root=root, env=env, deadline=deadline)
                return python
            except (OSError, subprocess.SubprocessError):
                pass
        # uv is installed by the existing requirements build step, not curl|sh.
        uv = [sys.executable, '-m', 'uv', '--no-config']
        setup_env = dict(env, UV_PYTHON_INSTALL_DIR=str(cache / 'python'),
                         UV_CACHE_DIR=str(cache / 'uv'), UV_NO_PROGRESS='1',
                         UV_HTTP_TIMEOUT='30', UV_HTTP_RETRIES='1')
        _run(uv + ['venv', '--python', 'cpython@' + PYTHON_VERSION,
                   '--managed-python', '--clear', venv],
             root=root, env=setup_env, deadline=deadline)
        _run(uv + ['pip', 'install', '--python', python, '--only-binary', ':all:',
                   '-r', root / 'requirements.txt'],
             root=root, env=setup_env, deadline=deadline)
        _validate(python, root=root, env=env, deadline=deadline)
        pending = marker.with_suffix('.tmp')
        pending.write_text(json.dumps({'fingerprint': key, 'python': PYTHON_VERSION}),
                           encoding='utf-8')
        pending.replace(marker)
        return python


def ensure_inventory_runtime():
    """Re-exec once with the same argv/ENV, or safely continue ban-only.

    The health server must already be running. No accounts or network game
    sessions are used by validation. A failed setup is not retried in this boot.
    """
    if _available():
        return
    if os.environ.get(REEXEC_MARKER) == '1':
        print('[runtime] Runtime chua san sang; tiep tuc che do check ban.', flush=True)
        return
    print('[runtime] Dang chuan bi Python 3.14 rieng; giu nguyen ENV va pool.', flush=True)
    try:
        # Repository-specific cache avoids sharing mutable venvs across apps.
        repo_key = hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
        cache = Path.home() / '.cache' / 'checkpass-inventory' / repo_key
        child_env = dict(os.environ)
        # A host PYTHONHOME cannot describe a different interpreter/venv.
        child_env.pop('PYTHONHOME', None)
        python = _prepare(ROOT, cache, child_env, time.monotonic() + BOOTSTRAP_TIMEOUT)
        child_env[REEXEC_MARKER] = '1'
        child_env['VIRTUAL_ENV'] = str(python.parent.parent)
        child_env['PATH'] = str(python.parent) + os.pathsep + child_env.get('PATH', '')
        args = list(getattr(sys, 'orig_argv', [sys.executable, *sys.argv]))[1:]
        print('[runtime] Runtime da xac minh; khoi dong lai ve tinh cung lenh start.', flush=True)
        argv = [str(python), *args]
        if os.name == 'nt':
            # The Windows CRT exec family joins argv without adding quotes.
            argv = [subprocess.list2cmdline([arg]) for arg in argv]
        os.execve(str(python), argv, child_env)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        # Never log exception text, subprocess argv, credentials or ENV values.
        print('[runtime] Khong chuan bi duoc runtime; van check ban, khong nhan job vat pham.',
              flush=True)

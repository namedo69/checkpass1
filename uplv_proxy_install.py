"""Guarded VPS master installer; fails closed while any UpLv work is owned.

Candidates/expected.json must be prepared from freshly captured customized live
sources. This tool never modifies tasks, leases, keys, env or sibling services.
It deliberately requires siblings not to depend on the master via Requires,
BindsTo, or PartOf: adjust deployment ownership separately, never automatically.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import urllib.request


SERVICE = 'checkpass-master.service'
SIBLINGS = ('checkpass-satellite.service', 'checkpass-satellite-vvip.service')
FILES = {'master_server.py', 'uplv_coordinator.py', 'uplv_auth_proxy.py',
         'uplv_proxy_setup.py', 'uplv_proxy_admin.py', 'uplv_admin.html'}


def show(service, field):
    return subprocess.check_output(['systemctl', '--user', 'show', service, '-p', field, '--value'],
                                   timeout=15).decode().strip()


def require_idle(database_url):
    import psycopg
    with psycopg.connect(database_url, connect_timeout=10) as conn:
        conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        conn.execute("SET LOCAL statement_timeout='15s'")
        rooms = conn.execute("SELECT count(*) FROM uplv_rooms WHERE status IN ('running','interrupted')").fetchone()[0]
        jobs = conn.execute("SELECT count(*) FROM uplv_jobs WHERE status='open'").fetchone()[0]
        if rooms or jobs:
            raise RuntimeError('Active UpLv work; maintenance installation refused')
        return dict(conn.execute("SELECT id,status FROM uplv_tasks WHERE status IN ('success','failed','stopped')").fetchall())


def check_sources(root, stage, manifest):
    if set(manifest) != FILES:
        raise RuntimeError('Unexpected installation scope')
    for name, record in manifest.items():
        path = root/name
        if path.is_symlink():
            raise RuntimeError('Symlink target refused')
        current = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
        if current != record['before']:
            raise RuntimeError('Live source differs from captured version')
        data = (stage/name).read_bytes()
        if hashlib.sha256(data).hexdigest() != record['after']:
            raise RuntimeError('Staged candidate changed')
        if name.endswith('.py'):
            compile(data, name, 'exec')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', type=Path, required=True)
    parser.add_argument('--install', action='store_true', help='Install only if all maintenance checks pass')
    args = parser.parse_args(argv)
    root, stage = Path('/opt/checkpass'), args.stage.absolute()
    stopped = False
    installed = []
    backup = None
    try:
        manifest = json.loads((stage/'install-manifest.json').read_text())
        check_sources(root, stage, manifest)
        pid = show(SERVICE, 'MainPID')
        env = dict(v.decode().split('=', 1) for v in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0') if b'=' in v)
        if env.get('UPLV_AUTH_PROXY_ENABLED') == '1':
            raise RuntimeError('Compatibility install requires proxy disabled')
        # Check idle even in dry-run, before making backups or service changes.
        terminal_before = require_idle(env['DATABASE_URL'])
        siblings = {s: show(s, 'MainPID') for s in SIBLINGS}
        for sibling in SIBLINGS:
            for relation in ('Requires', 'BindsTo', 'PartOf'):
                if SERVICE in show(sibling, relation).split():
                    raise RuntimeError('Sibling dependency requires separate safe maintenance')
        if not args.install:
            print(json.dumps(dict(ok=True, ready_for_idle_install=True, installed=False)))
            return 0
        backup = Path.home()/('uplv-proxy-backup-'+time.strftime('%Y%m%d_%H%M%S'))
        backup.mkdir(mode=0o700)
        for name, record in manifest.items():
            if record['before'] is not None:
                shutil.copy2(root/name, backup/name)
        check_sources(root, stage, manifest)
        require_idle(env['DATABASE_URL'])
        subprocess.run(['systemctl','--user','stop',SERVICE], check=True, timeout=35, capture_output=True)
        stopped = True
        # Recheck after the only process that can admit rooms is stopped.
        terminal_before = require_idle(env['DATABASE_URL'])
        for name in manifest:
            temporary = root/(name+'.auth-proxy-new')
            if temporary.exists() or temporary.is_symlink():
                raise RuntimeError('Existing installation temporary file preserved')
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, 'wb') as stream:
                stream.write((stage/name).read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, root/name)
            installed.append(name)
        subprocess.run(['systemctl','--user','start',SERVICE], check=True, timeout=35, capture_output=True)
        stopped = False
        with urllib.request.urlopen('http://127.0.0.1:8761/healthz', timeout=20) as response:
            if not json.load(response).get('ok'):
                raise RuntimeError('Master health failed')
        if any(show(s, 'MainPID') != pid for s, pid in siblings.items()):
            raise RuntimeError('Sibling process changed')
        terminal_after = require_idle(env['DATABASE_URL'])
        if any(terminal_after.get(task) != status for task, status in terminal_before.items()):
            raise RuntimeError('Historical terminal state changed')
        print(json.dumps(dict(ok=True, installed=True, proxy_enabled=False, backup=str(backup),
                              sibling_pids_preserved=True, terminal_states_preserved=True)))
        return 0
    except Exception:
        # Do not dump env/DB/HTTP exceptions, which can include credentials.
        if installed:
            subprocess.run(['systemctl','--user','stop',SERVICE], timeout=35, capture_output=True)
            stopped = True
            for name in installed:
                if manifest[name]['before'] is None:
                    (root/name).unlink()
                else:
                    shutil.copy2(backup/name, root/name)
        if stopped:
            subprocess.run(['systemctl','--user','start',SERVICE], timeout=35, capture_output=True)
        print(json.dumps(dict(ok=False, installed=False, reason='maintenance_or_source_guard_failed',
                              rolled_back=bool(installed))))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

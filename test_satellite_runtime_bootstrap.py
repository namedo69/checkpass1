"""Offline tests: no runtime download and no account authentication."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import satellite_runtime_bootstrap as boot
import satellite_worker as worker


class BootstrapTests(unittest.TestCase):
    def test_ready_python_314_is_noop(self):
        with patch.object(boot, '_available', return_value=True), \
                patch.object(boot, '_prepare') as prepare, patch.object(boot.os, 'execve') as execute:
            boot.ensure_inventory_runtime()
        prepare.assert_not_called()
        execute.assert_not_called()

    def test_python_313_reexec_preserves_args_environment_and_pool(self):
        with tempfile.TemporaryDirectory() as tmp:
            python = boot._python(Path(tmp) / 'private')
            for pool, entry in [('normal', 'service-litesel.py'),
                                ('vvip', 'service-liteselVVIP.py'),
                                ('vvip', 'satellite_worker.py')]:
                with self.subTest(pool=pool, entry=entry), \
                        patch.dict(os.environ, {'PYTHON_VERSION': '3.13.5',
                            'SATELLITE_SERVICE_TYPE': pool, 'MASTER_TOKEN': 'offline-secret',
                            'PYTHONHOME': '/host/python', boot.REEXEC_MARKER: ''}), \
                        patch.object(boot, '_available', return_value=False), \
                        patch.object(boot, '_prepare', return_value=python), \
                        patch.object(sys, 'orig_argv', ['python', '-u', '-B', entry, '--example']), \
                        patch.object(boot.os, 'execve') as execute, \
                        patch('sys.stdout', new_callable=io.StringIO) as output:
                    boot.ensure_inventory_runtime()
                    executable, argv, env = execute.call_args.args
                    self.assertEqual(executable, str(python))
                    expected = [str(python), '-u', '-B', entry, '--example']
                    if os.name == 'nt':
                        expected = [subprocess.list2cmdline([arg]) for arg in expected]
                    self.assertEqual(argv, expected)
                    self.assertEqual(env['PYTHON_VERSION'], '3.13.5')
                    self.assertEqual(env['SATELLITE_SERVICE_TYPE'], pool)
                    self.assertEqual(env['MASTER_TOKEN'], 'offline-secret')
                    self.assertEqual(env[boot.REEXEC_MARKER], '1')
                    self.assertNotIn('PYTHONHOME', env)
                    self.assertEqual(os.environ['PYTHONHOME'], '/host/python')
                    self.assertEqual(env['PATH'].split(os.pathsep)[0], str(python.parent))
                    self.assertNotIn('offline-secret', output.getvalue())

    def test_reexec_marker_prevents_loops_if_runtime_unavailable(self):
        with patch.dict(os.environ, {boot.REEXEC_MARKER: '1'}), \
                patch.object(boot, '_available', return_value=False), \
                patch.object(boot, '_prepare') as prepare, patch('sys.stdout', new_callable=io.StringIO):
            boot.ensure_inventory_runtime()
        prepare.assert_not_called()

    def test_windows_reexec_quotes_paths_and_command_arguments(self):
        if os.name != 'nt':
            self.skipTest('Windows CRT quoting only')
        python = Path('C:/private runtime/Scripts/python.exe')
        original = ['python', '-B', '-c', "print('offline check')"]
        with patch.dict(os.environ, {boot.REEXEC_MARKER: ''}), \
                patch.object(boot, '_available', return_value=False), \
                patch.object(boot, '_prepare', return_value=python), \
                patch.object(sys, 'orig_argv', original), \
                patch.object(boot.os, 'execve') as execute, \
                patch('sys.stdout', new_callable=io.StringIO):
            boot.ensure_inventory_runtime()
        self.assertEqual(execute.call_args.args[1],
                         [subprocess.list2cmdline([arg]) for arg in [str(python), *original[1:]]])

    def test_setup_or_exec_failure_falls_back_without_logging_secrets(self):
        for error in [OSError('secret proxy URL'), TimeoutError('secret'),
                      subprocess.CalledProcessError(1, ['secret command'])]:
            with self.subTest(error=type(error).__name__), \
                    patch.dict(os.environ, {boot.REEXEC_MARKER: ''}), \
                    patch.object(boot, '_available', return_value=False), \
                    patch.object(boot, '_prepare', side_effect=error), \
                    patch.object(boot.os, 'execve') as execute, \
                    patch('sys.stdout', new_callable=io.StringIO) as output:
                boot.ensure_inventory_runtime()
                execute.assert_not_called()
                self.assertNotIn('secret', output.getvalue())
        with patch.dict(os.environ, {boot.REEXEC_MARKER: ''}), \
                patch.object(boot, '_available', return_value=False), \
                patch.object(boot, '_prepare', return_value=Path('private/python')), \
                patch.object(boot.os, 'execve', side_effect=OSError('secret')), \
                patch('sys.stdout', new_callable=io.StringIO) as output:
            boot.ensure_inventory_runtime()
            self.assertNotIn('secret', output.getvalue())

    def root(self, tmp):
        root = Path(tmp) / 'source'
        root.mkdir()
        (root / 'requirements.txt').write_text('uv==0.14.0', encoding='utf-8')
        (root / 'inventory_reader.py').write_text('# reader', encoding='utf-8')
        runtime = root / 'inventory_runtime'
        runtime.mkdir()
        (runtime / 'manifest.json').write_text('{}', encoding='utf-8')
        return root

    def test_cache_requires_validation_but_skips_download_and_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.root(tmp)
            cache = Path(tmp) / 'cache'
            cache.mkdir()
            key = boot._fingerprint(root)
            python = boot._python(cache / ('venv-' + key))
            python.parent.mkdir(parents=True)
            python.touch()
            (cache / (key + '.ready.json')).write_text('{}')
            with patch.object(boot, '_validate') as validate, patch.object(boot, '_run') as run:
                actual = boot._prepare(root, cache, {}, time.monotonic() + 240)
            self.assertEqual(actual, python)
            validate.assert_called_once()
            run.assert_not_called()

    def test_new_runtime_installs_requirements_then_validates_and_marks_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.root(tmp)
            cache = Path(tmp) / 'cache'
            env = {'MASTER_TOKEN': 'offline-secret', 'PYTHON_VERSION': '3.13.5'}
            with patch.object(boot, '_validate') as validate, patch.object(boot, '_run') as run:
                python = boot._prepare(root, cache, env, time.monotonic() + 240)
            self.assertEqual(run.call_count, 2)
            create, install = run.call_args_list
            self.assertIn('cpython@3.14.3', create.args[0])
            self.assertIn('--managed-python', create.args[0])
            self.assertEqual(install.args[0][-1], root / 'requirements.txt')
            self.assertEqual(create.kwargs['env']['MASTER_TOKEN'], 'offline-secret')
            self.assertEqual(create.kwargs['env']['PYTHON_VERSION'], '3.13.5')
            self.assertEqual(create.kwargs['env']['UV_HTTP_RETRIES'], '1')
            validate.assert_called_once_with(python, root=root, env=env,
                                             deadline=create.kwargs['deadline'])
            self.assertEqual(len(list(cache.glob('*.ready.json'))), 1)

    def test_invalid_cached_runtime_is_repaired(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.root(tmp)
            cache = Path(tmp) / 'cache'
            key = boot._fingerprint(root)
            python = boot._python(cache / ('venv-' + key))
            python.parent.mkdir(parents=True)
            python.touch()
            (cache / (key + '.ready.json')).write_text('{}')
            with patch.object(boot, '_validate', side_effect=[OSError('bad runtime'), None]) as validate, \
                    patch.object(boot, '_run') as run:
                self.assertEqual(boot._prepare(root, cache, {}, time.monotonic() + 240), python)
            self.assertEqual(validate.call_count, 2)
            self.assertEqual(run.call_count, 2)

    def test_failed_install_or_validation_does_not_mark_ready(self):
        for stage in ('install', 'validate'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                root = self.root(tmp)
                cache = Path(tmp) / 'cache'
                with patch.object(boot, '_run', side_effect=OSError() if stage == 'install' else None), \
                        patch.object(boot, '_validate', side_effect=OSError() if stage == 'validate' else None):
                    with self.assertRaises(OSError):
                        boot._prepare(root, cache, {}, time.monotonic() + 240)
                self.assertEqual(list(cache.glob('*.ready.json')), [])

    def test_dependencies_runtime_and_decoder_changes_invalidate_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.root(tmp)
            previous = boot._fingerprint(root)
            for name in ['requirements.txt', 'inventory_reader.py', 'inventory_runtime/manifest.json']:
                with self.subTest(file=name):
                    (root / name).write_text('changed', encoding='utf-8')
                    current = boot._fingerprint(root)
                    self.assertNotEqual(current, previous)
                    previous = current
            pycache = root / 'inventory_runtime' / '__pycache__'
            pycache.mkdir()
            (pycache / 'ignored.pyc').write_bytes(b'cache')
            self.assertEqual(boot._fingerprint(root), previous)

    def test_subprocess_deadline_and_output_are_bounded(self):
        with patch.object(boot.subprocess, 'run') as run:
            with self.assertRaises(TimeoutError):
                boot._run(['uv'], root=Path('.'), env={}, deadline=time.monotonic() - 1)
            run.assert_not_called()
            boot._run(['uv'], root=Path('.'), env={}, deadline=time.monotonic() + 10)
        kwargs = run.call_args.kwargs
        self.assertLessEqual(kwargs['timeout'], 10)
        self.assertEqual(kwargs['stdout'], subprocess.DEVNULL)
        self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)

    def test_lock_prevents_parallel_mutation_and_releases_on_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'setup.lock'
            with boot._setup_lock(path):
                with self.assertRaises(OSError):
                    with boot._setup_lock(path):
                        self.fail('Concurrent lock should not succeed')
            with boot._setup_lock(path):
                pass

    def test_worker_starts_health_before_bootstrap_and_claims_afterwards(self):
        calls = []
        def thread(**kwargs):
            result = Mock()
            result.start.side_effect = lambda: calls.append(kwargs['name'])
            return result
        with patch.object(worker.tcp_ui, 'configure_console_encoding'), \
                patch.object(worker.threading, 'Thread', side_effect=thread), \
                patch.object(boot, 'ensure_inventory_runtime', side_effect=lambda: calls.append('runtime')), \
                patch.object(worker, '_worker_loop', side_effect=lambda: calls.append('claims')), \
                patch.object(worker, 'print'):
            self.assertEqual(worker.main(), 0)
        self.assertEqual(calls, ['health', 'self-ping', 'runtime', 'claims'])


if __name__ == '__main__':
    unittest.main()

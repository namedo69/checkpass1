"""Master secret-entry tool tests; synthetic keys only, no network."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from uplv_proxy_setup import check_current, validate_keys, write_keys
from uplv_proxy_install import check_sources, require_idle

KEYS = ['K' + 'a'*24, 'K' + 'b'*24]


class ProxySetupTests(unittest.TestCase):
    def test_validation_rejects_bad_duplicate_and_empty_keys(self):
        for keys in ([], ['bad'], [KEYS[0]]*2, 'not-a-list', [None]):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                validate_keys(keys)

    @unittest.skipUnless(os.name == 'posix', 'POSIX private file permissions')
    def test_private_write_never_overwrites_existing_keys_or_broker_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)/'private'
            path = write_keys(root, KEYS)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(ValueError):
                write_keys(root, KEYS[::-1])
            other = Path(temporary)/'other'
            other.mkdir(mode=0o700)
            (other/'auth-proxy-state.json').write_text('[]')
            with self.assertRaises(ValueError):
                write_keys(other, KEYS)

    def test_check_uses_current_only_and_redacts_credentials(self):
        provider = Mock()
        provider.fetch.return_value = dict(expires_at=9999999999, route=dict(password='fixture-secret'))
        with patch('uplv_proxy_setup.KiotProvider', return_value=provider):
            results = check_current(KEYS)
        self.assertEqual([call.args for call in provider.fetch.call_args_list], [(0, False), (1, False)])
        self.assertNotIn('fixture-secret', str(results))
        self.assertNotIn(KEYS[0], str(results))
        self.assertTrue(all(r['admission_lifetime_ok'] for r in results))

    def test_docker_contains_all_imported_proxy_modules(self):
        docker = (Path(__file__).parent/'Dockerfile.uplv').read_text()
        for name in ('uplv_auth_proxy.py','uplv_auth_proxy_transport.py','uplv_control_tls.py'):
            self.assertIn(name, docker)

    def test_installer_refuses_active_work_before_stopping_any_service(self):
        conn = Mock()
        conn.execute.return_value.fetchone.side_effect = [(1,), (1,)]
        connection = Mock()
        connection.__enter__ = Mock(return_value=conn)
        connection.__exit__ = Mock(return_value=False)
        with patch('psycopg.connect',return_value=connection), \
                patch('uplv_proxy_install.subprocess.run') as control:
            with self.assertRaises(RuntimeError):
                require_idle('synthetic-unused')
        control.assert_not_called()

    def test_installer_rejects_unknown_files_and_modified_live_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(RuntimeError):
                check_sources(root,root,{'unexpected.py':{}})
            manifest = {name:dict(before='not-the-live-hash',after='unused') for name in
                        ('master_server.py','uplv_coordinator.py','uplv_auth_proxy.py')}
            with self.assertRaises(RuntimeError):
                check_sources(root,root,manifest)

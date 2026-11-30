"""Admin secret provisioning guards; no network or production files."""
import io
import json
import os
from email.message import Message
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import uplv_proxy_admin as admin

KEY = 'K'+'a'*24


class ProxyAdminTests(unittest.TestCase):
    def handler(self, body=None, origin='https://check.sp1s.shop', authorized=True):
        raw = json.dumps(body if body is not None else {'keys':[KEY]}).encode()
        headers = Message()
        headers['Origin'] = origin
        headers['Content-Type'] = 'application/json'
        headers['Content-Length'] = str(len(raw))
        headers['Sec-Fetch-Site'] = 'same-origin'
        return SimpleNamespace(headers=headers, rfile=io.BytesIO(raw),
            server=SimpleNamespace(uplv=SimpleNamespace(auth_proxy=None)),
            _require_admin=Mock(return_value={'is_admin':True} if authorized else None),
            _public_base_url=Mock(return_value='https://check.sp1s.shop'), _json=Mock())

    def test_unauthorized_never_reads_body_or_storage(self):
        handler = self.handler(authorized=False)
        handler.rfile = Mock()
        with patch.object(admin,'snapshot') as read,patch.object(admin,'write_keys') as write:
            admin.handle(handler,save=True)
        handler.rfile.read.assert_not_called()
        read.assert_not_called();write.assert_not_called()

    def test_save_requires_https_same_origin_json_and_bounded_body(self):
        for change in ('http','foreign','missing_origin','content_type','oversized','transfer','cross_site'):
            h = self.handler()
            if change=='http':h._public_base_url.return_value='http://check.sp1s.shop'
            if change=='foreign':h.headers.replace_header('Origin','https://foreign.example')
            if change=='missing_origin':del h.headers['Origin']
            if change=='content_type':h.headers.replace_header('Content-Type','text/plain')
            if change=='oversized':h.headers.replace_header('Content-Length','999999')
            if change=='transfer':h.headers['Transfer-Encoding']='chunked'
            if change=='cross_site':h.headers.replace_header('Sec-Fetch-Site','cross-site')
            h.rfile=Mock()
            with self.subTest(change=change),patch.object(admin,'write_keys') as write:
                admin.handle(h,save=True)
                self.assertIn(h._json.call_args.args[0],(403,413))
                write.assert_not_called();h.rfile.read.assert_not_called()

    def test_success_never_echoes_key_or_enables_broker(self):
        h=self.handler()
        state=dict(ok=True,configured_keys=0,enabled=False,state_present=False,can_save=True)
        saved=dict(state,configured_keys=1,can_save=False)
        with patch.object(admin,'snapshot',side_effect=[state,saved]), \
                patch.object(admin,'write_keys') as write,patch.object(admin,'key_root',return_value=Path('/fixture')), \
                patch.object(admin.os,'name','posix'):
            admin.handle(h,save=True)
        write.assert_called_once_with(Path('/fixture'),[KEY])
        self.assertEqual(h._json.call_args.args[0],200)
        reply=h._json.call_args.args[1]
        self.assertTrue(reply['saved']);self.assertFalse(reply['enabled'])
        self.assertNotIn(KEY,json.dumps(reply))
        self.assertIsNone(h.server.uplv.auth_proxy)

    def test_existing_keys_or_state_cannot_be_overwritten(self):
        h=self.handler()
        with patch.object(admin,'snapshot',return_value=dict(can_save=False)), \
                patch.object(admin,'write_keys') as write,patch.object(admin.os,'name','posix'):
            admin.handle(h,save=True)
        self.assertEqual(h._json.call_args.args[0],409);write.assert_not_called()

    def test_storage_or_parsing_exception_is_redacted(self):
        h=self.handler()
        with patch.object(admin,'snapshot',side_effect=OSError(KEY)):
            admin.handle(h)
        self.assertEqual(h._json.call_args.args[0],400)
        self.assertNotIn(KEY,str(h._json.call_args))

    def test_custom_state_paths_must_match_key_directory(self):
        with patch.dict(os.environ,{'UPLV_KIOTPROXY_KEYS_FILE':'/a/keys.json',
                                   'UPLV_AUTH_PROXY_STATE_FILE':'/b/state.json'}):
            with self.assertRaises(ValueError):admin.key_root()

    @unittest.skipUnless(os.name=='posix','Linux private permissions')
    def test_real_private_save_and_get_only_returns_count(self):
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(admin,'key_root',return_value=Path(temporary)/'private'):
            h=self.handler();admin.handle(h,save=True)
            self.assertEqual(h._json.call_args.args[0],200)
            saved=json.loads((Path(temporary)/'private/kiotproxy-keys.json').read_text())
            self.assertEqual(saved,[KEY])
            g=self.handler();admin.handle(g)
            self.assertEqual(g._json.call_args.args[1]['configured_keys'],1)
            self.assertNotIn(KEY,str(g._json.call_args))

    def test_ui_has_password_fields_and_does_not_persist_keys_in_browser_storage(self):
        html=(Path(__file__).parent/'uplv_admin.html').read_text(encoding='utf8')
        self.assertIn('id="authProxyKey1"',html)
        self.assertIn('type="password" autocomplete="new-password"',html)
        self.assertIn("keys.fill('')",html)
        self.assertNotIn('localStorage.setItem',html)
        self.assertNotIn('sessionStorage.setItem',html)

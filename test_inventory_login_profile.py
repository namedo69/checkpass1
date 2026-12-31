"""Offline regressions for the inventory-only lobby resource profile."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import threading
import unittest

import inventory_reader
from inventory_runtime.login_profile import APP_WORD, RESOURCE_WORD, inventory_login_config


class InventoryLoginProfileTests(unittest.TestCase):
    def setUp(self):
        self.vendor = Path(__file__).resolve().parent / 'inventory_runtime/account_runtime/vendor'
        self.config = json.loads((self.vendor / 'protocol_config.json').read_bytes())

    def test_only_resource_words_change_without_mutating_source(self):
        original = copy.deepcopy(self.config)
        actual = inventory_login_config(self.config)
        self.assertEqual(self.config, original)
        self.assertIsNot(actual['verified_runtime'], self.config['verified_runtime'])
        for key, app, offset in (('login_body', 0, 4), ('reconnect_body', 4, 8)):
            old, new = (base64.b64decode(config[key]) for config in (original, actual))
            self.assertEqual(len(new), len(old))
            self.assertEqual(new[app:app + 4], APP_WORD)
            self.assertEqual(new[offset:offset + 4], RESOURCE_WORD)
            self.assertEqual(new[:offset], old[:offset])
            self.assertEqual(new[offset + 4:], old[offset + 4:])
        self.assertEqual(actual['verified_runtime']['resource_version'], '1.64.1.16')
        self.assertEqual(RESOURCE_WORD, bytes.fromhex('03000090'))
        self.assertEqual(actual['verified_runtime']['resource_packed_version'], 50331792)

    def test_previous_15_profile_is_updated_without_changing_other_bytes(self):
        config = copy.deepcopy(self.config)
        for key, offset in (('login_body', 4), ('reconnect_body', 8)):
            data = bytearray(base64.b64decode(config[key]))
            data[offset:offset + 4] = bytes.fromhex('0300008f')
            config[key] = base64.b64encode(data).decode('ascii')
        original = copy.deepcopy(config)
        actual = inventory_login_config(config)
        self.assertEqual(config, original)
        for key, offset in (('login_body', 4), ('reconnect_body', 8)):
            old, new = (base64.b64decode(c[key]) for c in (original, actual))
            self.assertEqual(new[offset:offset + 4], bytes.fromhex('03000090'))
            self.assertEqual(new[:offset] + new[offset + 4:], old[:offset] + old[offset + 4:])

    def test_idempotent(self):
        actual = inventory_login_config(self.config)
        self.assertEqual(inventory_login_config(actual), actual)

    def test_unknown_app_resource_and_truncated_templates_rejected(self):
        for key, app, offset in (('login_body', 0, 4), ('reconnect_body', 4, 8)):
            for position in (app, offset):
                with self.subTest(key=key, position=position):
                    bad = copy.deepcopy(self.config)
                    data = bytearray(base64.b64decode(bad[key]))
                    data[position:position + 4] = b'\xff' * 4
                    bad[key] = base64.b64encode(data).decode('ascii')
                    before = copy.deepcopy(bad)
                    with self.assertRaises(ValueError):
                        inventory_login_config(bad)
                    self.assertEqual(bad, before)
            bad = dict(self.config, **{key: base64.b64encode(b'\0').decode('ascii')})
            with self.assertRaises(ValueError):
                inventory_login_config(bad)

    def test_invalid_base64_rejected(self):
        for key in ('login_body', 'reconnect_body'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                inventory_login_config(dict(self.config, **{key: '!invalid!'}))

    def test_vendor_bytes_still_match_manifest(self):
        manifest = json.loads((self.vendor / 'manifest.json').read_bytes())
        for name, digest in manifest['files'].items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((self.vendor / name).read_bytes()).hexdigest(), digest)

    def test_real_session_uses_profile_without_network_or_vendor_edits(self):
        session = inventory_reader.make_session(threading.Event())
        self.addCleanup(session.close)
        self.assertEqual(session.config, inventory_login_config(self.config))
        self.assertEqual(json.loads((self.vendor / 'protocol_config.json').read_bytes()), self.config)
        self.assertEqual(session.ALLOWED, frozenset({1002, 1041, 1108, 1261, 5307}))


if __name__ == '__main__':
    unittest.main()

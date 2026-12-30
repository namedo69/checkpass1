"""Secret-safe production diagnostics; offline only."""
import json
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import inventory_reader as inventory


class InventoryDiagnosticsTests(unittest.TestCase):
    def test_error_text_class_name_and_unknown_stage_cannot_leak(self):
        error_type = type('SECRET_TOKEN', (RuntimeError,), {})
        error = error_type('password=SECRET_TOKEN')
        error.auth_stage = 'SECRET_TOKEN'
        error.code = 'SECRET_TOKEN'
        with patch('satellite_log_view.trace_event') as trace:
            inventory._trace_failure('authenticate', error)
        self.assertEqual(trace.call_args.args, ('inventory_failure',))
        self.assertEqual(trace.call_args.kwargs, {'stage': 'authenticate', 'error_class': 'OtherError'})
        self.assertNotIn('SECRET', str(trace.call_args))

    def test_known_numeric_code_and_auth_stage(self):
        error = ValueError('SECRET')
        error.code, error.auth_stage = 105, 'prepare'
        with patch('satellite_log_view.trace_event') as trace:
            inventory._trace_failure('authenticate', error)
        self.assertEqual(trace.call_args.kwargs,
                         {'stage': 'authenticate:prepare', 'error_class': 'ValueError', 'code': 105})

    def test_authentication_failure_preserves_unknowns_and_closes(self):
        closed = threading.Event()
        def authenticate(*args):
            raise TimeoutError('SECRET')
        session = SimpleNamespace(values={}, authenticate=authenticate, close=closed.set)
        with patch('satellite_log_view.trace_event') as trace, patch.object(inventory, 'INVENTORY_MAX_ATTEMPTS', 1):
            result = inventory.read_inventory('not-live', 'SECRET', session_factory=lambda _: session)
        self.assertTrue(closed.is_set())
        self.assertEqual(result['inventory_status'], 'unavailable')
        self.assertTrue(all(result[k] is None for k in inventory.INVENTORY_FIELDS))
        self.assertEqual(trace.call_args_list[0].kwargs, {'stage': 'authenticate', 'error_class': 'TimeoutError'})
        self.assertNotIn('SECRET', json.dumps(result) + str(trace.call_args))

    def test_runtime_failure_is_distinguished(self):
        with patch.object(inventory, 'runtime_available', return_value=False), \
                patch('satellite_log_view.trace_event') as trace:
            result = inventory.read_inventory('not-live', 'SECRET')
        self.assertEqual(result['inventory_status'], 'unavailable')
        self.assertEqual(trace.call_args_list[0].kwargs, {'stage': 'runtime'})


if __name__ == '__main__':
    unittest.main()

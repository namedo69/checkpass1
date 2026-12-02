"""Offline end-to-end checks of the satellite result log and RAM allowlist."""
import json
import threading
import unittest
from unittest.mock import Mock, patch

import satellite_log_view as logs
import satellite_worker as worker


class CtnvFleetLogTests(unittest.TestCase):
    def test_pending_diagnostics_survive_worker_and_buffer_without_secrets(self):
        row = {'stt': '1', 'status': 'CHƯA THỂ CHECK',
               'kientuong_failure_stage': 'OAUTH_LOGIN',
                'kientuong_http_status': '403', 'kientuong_failure_reason': 'AUTH_DENIED',
                'tcp_oauth_failure_detail': 'CODE_LENGTH_INVALID',
               'account': 'PRIVATE_USER', '_credential': 'PRIVATE_PASS',
               'uid': 'PRIVATE_UID', 'session_key': 'PRIVATE_KEY'}
        def batch(*args, **kwargs):
            kwargs['on_result'](row)
        with logs._lock:
            logs._logs.clear()
        with patch.object(worker.api_test, 'run_batch_core', side_effect=batch), \
                patch.object(worker, '_release_unused_memory'), patch('builtins.print'):
            worker._process_chunk(Mock(), None,
                {'chunk_id': 42, 'accounts': ['PRIVATE_USER|PRIVATE_PASS']}, threading.Event())
        entries = [e['data'] for e in logs._logs if e['data'].get('event') == 'account_result']
        self.assertEqual(len(entries), 1)
        for key in ('kientuong_failure_stage', 'kientuong_http_status', 'kientuong_failure_reason',
                    'tcp_oauth_failure_detail'):
            self.assertEqual(entries[0][key], row[key])
        for secret in ('PRIVATE_USER', 'PRIVATE_PASS', 'PRIVATE_UID', 'PRIVATE_KEY'):
            self.assertNotIn(secret, json.dumps(entries))

    def test_buffer_remains_bounded(self):
        with logs._lock:
            logs._logs.clear()
        with patch('builtins.print'):
            for i in range(550):
                logs.trace_event('status', attempt=i, password='PRIVATE_PASS')
        self.assertEqual(len(logs._logs), 500)
        self.assertNotIn('PRIVATE_PASS', json.dumps(list(logs._logs)))


if __name__ == '__main__':
    unittest.main()

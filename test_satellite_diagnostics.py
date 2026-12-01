import json
import threading
import unittest
from unittest.mock import Mock, patch
import satellite_worker as worker
import garena_api_test_chrome1 as api


class DiagnosticsTests(unittest.TestCase):
    def test_status_logs_every_five_seconds_without_error_details(self):
        stop = Mock()
        stop.wait.side_effect = [False, False, True]
        with patch('builtins.print') as output:
            worker._status_log_loop(stop)
        self.assertEqual(stop.wait.call_args_list, [((5.0,),)] * 3)
        self.assertEqual(output.call_count, 2)
        event = json.loads(output.call_args.args[0].split(' ', 1)[1])
        self.assertEqual(event['event'], 'status')
        self.assertNotIn('last_error', event)

    def test_sso_failure_is_persisted_without_keys(self):
        result = {'tcp': {'ok': True, 'uid': 123, 'sso_rejection_command': 442,
                          'sso_rejection_result': 3, 'rate_limit_suspected': True,
                          'sso_error': 'SECRET'}, 'web_auth': {}, 'apis': {}}
        gate, stop = Mock(), Mock()
        gate.wait.return_value = True
        stop.wait.return_value = False
        with patch.object(api, 'run_api_tests', return_value=result), patch('builtins.print'):
            row = api.batch_check_one(api.BatchAccount(1, 'PRIVATE_USER', 'PRIVATE_PASS'), None, 8, gate, stop)
        public = api.public_batch_row(row)
        self.assertEqual(public['sso_rejection_command'], '442')
        self.assertEqual(public['sso_rejection_result'], '3')
        self.assertEqual(public['tcp_login_ok'], '1')
        self.assertEqual(public['sso_ok'], '0')
        self.assertEqual(public['check_attempts'], '4')
        self.assertNotIn('SECRET', json.dumps(public))

    def test_chunk_logs_only_allowlisted_fields(self):
        row = {'stt': '1', 'account': 'PRIVATE_USER', '_credential': 'PRIVATE_PASS',
               'uid': 'PRIVATE_UID', 'session_key': 'PRIVATE_KEY',
               'status': 'CHƯA THỂ CHECK', 'sso_rejection_command': '442',
               'sso_rejection_result': '3', 'tcp_login_ok': '1', 'sso_ok': '0'}
        def batch(*args, **kwargs):
            kwargs['on_result'](row)
        client = Mock()
        with patch.object(worker.api_test, 'run_batch_core', side_effect=batch), \
             patch.object(worker, '_release_unused_memory'), patch('builtins.print') as output:
            worker._process_chunk(client, None, {'chunk_id': 42, 'accounts': ['PRIVATE_USER|PRIVATE_PASS']}, threading.Event())
        logs = [call.args[0] for call in output.call_args_list if call.args[0].startswith('[satellite-diag]')]
        self.assertEqual(len(logs), 2)
        text = '\n'.join(logs)
        for secret in ('PRIVATE_USER', 'PRIVATE_PASS', 'PRIVATE_UID', 'PRIVATE_KEY'):
            self.assertNotIn(secret, text)
        event = json.loads(logs[0].split(' ', 1)[1])
        self.assertEqual(event['chunk_id'], 42)
        self.assertEqual(event['sso_rejection_result'], '3')


if __name__ == '__main__':
    unittest.main()

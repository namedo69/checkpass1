"""Offline packet-refusal -> route selection -> API -> batch regressions."""
import contextlib
import io
import os
import struct
import threading
import unittest
from unittest.mock import Mock, patch

import garena_api_test_chrome1 as api


PROXY = 'http://backup.invalid:8080'


def synthetic_tcp(outcomes):
    """Use the real resilient request parser, with no sockets or encryption."""
    routes, closed, current = [], [], []
    pending = iter(outcomes)

    class Client:
        def __init__(self, timeout, proxy=None):
            self.timeout, self.proxy = timeout, proxy
            self.uid, self.session_key = 0, None
            self.socket = Mock()
            self.socket.gettimeout.return_value = timeout
            self.socket.getpeername.return_value = ('127.0.0.1', 19000)

        def __enter__(self):
            routes.append(self.proxy)
            self.outcome = next(pending)
            if isinstance(self.outcome, Exception):
                raise self.outcome
            current[:] = self.outcome
            return self

        def __exit__(self, *_args):
            closed.append(self.proxy)

        def _next_id(self):
            return 1

        def _receive_exact(self, size):
            return struct.pack('<I', 1) if size == 4 else b'x'

        def login(self, account, password):
            command, code = self.outcome
            if not code:
                self.uid, self.session_key = 123, b'k' * 16
                return self.uid
            self._request(command, b'')
            raise AssertionError('An explicit refusal must raise')

        def _request(self, command, payload, key=None):
            raise AssertionError('Use the resilient request implementation')

    class Tcp:
        GarenaTcpClient = Client
        GarenaError = RuntimeError
        _encode_packet = Mock(return_value=b'synthetic')
        struct = __import__('struct')

        @staticmethod
        def _decode_packet(packet, key):
            command, code = current
            return {4: command, 5: code}, b''

        @staticmethod
        def _first_int(header, field):
            return header.get(field, 0)

    return Tcp, routes, closed


class LoginProxyRejectionTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            'GARENA_KIENTUONG_AUTH_FLOW': 'tcp439',
            'GARENA_TCP_PROXY': PROXY, 'GARENA_TCP_PROXY_LIST': '',
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(api.resilient_tcp_client_type.cache_clear)

    def test_explicit_refusal_is_not_replaced_by_backup_transport_failure(self):
        for command, code in ((0x100, 105), (0x101, 105), (0x101, 3), (0x100, 1)):
            with self.subTest(command=command, code=code):
                tcp, routes, closed = synthetic_tcp([
                    (command, code), TimeoutError('backup unavailable'),
                ])
                with patch.object(api, 'WebSession') as web, patch.object(api, 'trace_event') as trace:
                    result = api.run_api_tests(tcp, 'synthetic', 'dummy-password', 1)
                self.assertTrue(result['tcp']['credential_rejected'])
                self.assertEqual(result['tcp']['rejection_command'], command)
                self.assertEqual(result['tcp']['rejection_result'], code)
                self.assertEqual(routes, [None])
                self.assertEqual(closed, [None])
                self.assertFalse(any(c.kwargs.get('stage') == 'TCP_PROXY_FALLBACK'
                                     for c in trace.call_args_list))
                web.assert_not_called()

    def run_batch(self, outcomes, *, expect_no_web=True):
        tcp, routes, closed = synthetic_tcp(outcomes)
        gate, stop = Mock(), Mock()
        gate.wait.return_value, stop.wait.return_value = True, False
        stop.is_set.return_value = False
        with patch.object(api, 'WebSession', side_effect=OSError('offline web unavailable')) as web, \
                patch.object(api, 'trace_event') as trace, \
                contextlib.redirect_stdout(io.StringIO()):
            row = api.batch_check_one(api.BatchAccount(1, 'synthetic', 'dummy-password'),
                                      tcp, 1, gate, stop)
        if expect_no_web:
            web.assert_not_called()
        return row, routes, closed, trace

    def test_real_refusal_path_finalizes_on_third_105_without_fourth_attempt(self):
        for command in (0x100, 0x101):
            with self.subTest(command=command):
                row, routes, closed, trace = self.run_batch([(command, 105)] * 3)
                self.assertEqual(row['status'], 'FAIL')
                self.assertEqual(row['result_type'], 'Không thể log')
                self.assertEqual(row['check_attempts'], '3')
                self.assertEqual(row['login_rejection_confirmations'], '3')
                self.assertEqual(row['last_tcp_rejection_result'], '105')
                self.assertEqual(row['last_tcp_rejection_stage'],
                                 'LOGIN_PREPARE' if command == 0x100 else 'LOGIN')
                self.assertEqual(routes, [None] * 3)
                self.assertEqual(closed, [None] * 3)
                responses = [c.kwargs['code'] for c in trace.call_args_list
                             if c.args == ('tcp_response',)]
                self.assertEqual(responses, [105] * 3)

    def test_transport_failures_still_use_backup_and_do_not_count_as_105(self):
        tcp, routes, _ = synthetic_tcp([
            TimeoutError('direct unavailable'), OSError('backup unavailable'),
        ])
        result = api.run_api_tests(tcp, 'synthetic', 'dummy-password', 1)
        self.assertEqual(routes, [None, PROXY])
        self.assertFalse(result['tcp']['credential_rejected'])
        self.assertFalse(api.batch_login_105_rejected(result))
        self.assertEqual(result['tcp']['rejection_result'], 0)

    def test_backup_refusal_after_direct_transport_failure_keeps_metadata(self):
        tcp, routes, _ = synthetic_tcp([TimeoutError('direct unavailable'), (0x100, 105)])
        result = api.run_api_tests(tcp, 'synthetic', 'dummy-password', 1)
        self.assertEqual(routes, [None, PROXY])
        self.assertTrue(api.batch_login_105_rejected(result))

    def test_transport_error_between_refusals_resets_batch_counter(self):
        row, routes, _, _ = self.run_batch([
            (0x100, 105), TimeoutError('direct'), TimeoutError('backup'),
            (0x100, 105), (0x100, 105),
        ], expect_no_web=False)  # The older main engine has a mocked web fallback on network errors.
        self.assertEqual(row['status'], 'CHƯA THỂ CHECK')
        self.assertEqual(row['check_attempts'], '4')
        self.assertEqual(row['login_rejection_confirmations'], '2')
        self.assertEqual(routes, [None, None, PROXY, None, None])

    def test_other_codes_keep_existing_batch_confirmation_rules(self):
        for command, code, attempts, status in (
                (0x101, 3, 2, 'FAIL'), (0x100, 1, 4, 'CHƯA THỂ CHECK')):
            with self.subTest(command=command, code=code):
                row, routes, _, _ = self.run_batch([(command, code)] * attempts)
                self.assertEqual(row['status'], status)
                self.assertEqual(row['check_attempts'], str(attempts))
                self.assertEqual(routes, [None] * attempts)

    def test_transport_failure_can_recover_on_backup(self):
        tcp, routes, closed = synthetic_tcp([TimeoutError('direct'), (0x100, 0)])
        with api.login_with_proxy_fallback(api.resilient_tcp_client_type(tcp),
                                           'synthetic', 'dummy-password', 1, PROXY) as (_, uid):
            self.assertEqual(uid, 123)
        self.assertEqual(routes, [None, PROXY])
        self.assertEqual(closed, [PROXY])

    def test_downstream_failure_does_not_trigger_another_login(self):
        tcp, routes, closed = synthetic_tcp([(0x100, 0)])
        with self.assertRaisesRegex(ValueError, 'downstream'):
            with api.login_with_proxy_fallback(api.resilient_tcp_client_type(tcp),
                                               'synthetic', 'dummy-password', 1, PROXY):
                raise ValueError('downstream')
        self.assertEqual(routes, [None])
        self.assertEqual(closed, [None])

    def test_stopped_check_never_opens_either_route(self):
        tcp, routes, _ = synthetic_tcp([])
        stop = threading.Event()
        stop.set()
        with self.assertRaises(RuntimeError):
            with api.login_with_proxy_fallback(api.resilient_tcp_client_type(tcp),
                                               'synthetic', 'dummy-password', 1, PROXY, stop):
                self.fail('Stopped check yielded a client')
        self.assertEqual(routes, [])


if __name__ == '__main__':
    unittest.main()

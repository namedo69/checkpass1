"""Offline bounded retries of inventory only, without game/master mutations."""
import ssl
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import inventory_reader as inventory
import garena_api_test_chrome1 as api


class InventoryRetryTests(unittest.TestCase):
    def setUp(self):
        self.delays = patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0))
        self.delays.start()
        self.addCleanup(self.delays.stop)
        self.trace = patch('satellite_log_view.trace_event').start()
        self.addCleanup(patch.stopall)

    def session(self, error=None, values=None):
        return SimpleNamespace(values=values or {}, bag_known=True,
            authenticate=Mock(side_effect=error), connect=Mock(), send_game=Mock(),
            receive_game=Mock(), close=Mock(), identity='PRIVATE', cipher='PRIVATE')

    def complete(self):
        return self.session(values={'gts': 0, 'gs': 7, 'gold': 0, 'ruby': 41})

    def test_timeout_then_success_uses_fresh_session_and_keeps_zero(self):
        sessions = [self.session(TimeoutError('PRIVATE')), self.complete()]
        factory = Mock(side_effect=sessions)
        result = inventory.read_inventory('offline', 'PRIVATE', session_factory=factory)
        self.assertEqual(factory.call_count, 2)
        self.assertEqual(result, {'gts': 0, 'gs': 7, 'gold': 0, 'ruby': 41, 'inventory_status': 'ok'})
        self.assertIsNot(factory.call_args_list[0].args[0], factory.call_args_list[1].args[0])
        for session in sessions:
            session.close.assert_called_once()
            self.assertIsNone(session.identity)
            self.assertIsNone(session.cipher)
        retries = [call for call in self.trace.call_args_list if call.args[0] == 'inventory_retry']
        self.assertEqual(len(retries), 1)
        self.assertNotIn('PRIVATE', str(self.trace.call_args_list))

    def test_persistent_transport_failure_stops_after_25(self):
        factory = Mock(side_effect=lambda _: self.session(ConnectionError('PRIVATE')))
        result = inventory.read_inventory('offline', 'PRIVATE', session_factory=factory)
        self.assertEqual(factory.call_count, 25)
        self.assertEqual(result['inventory_status'], 'unavailable')
        self.assertTrue(all(result[k] is None for k in inventory.INVENTORY_FIELDS))

    def test_unknown_auth_failure_retried_but_typed_rejection_never_retried(self):
        from inventory_runtime.account_session import AuthenticationError
        from inventory_runtime.core_reconstruction.lobby_session import LoginRejected
        from requests.exceptions import SSLError
        errors = [(AuthenticationError('unknown'), 25),
                  (AuthenticationError('timeout', retryable=True), 25),
                  (AuthenticationError('connection', retryable=True), 25),
                  (AuthenticationError('timeout', retryable=False), 1),
                  (AuthenticationError('rejected', code=3), 1),
                  (AuthenticationError('tls'), 1), (AuthenticationError('schema'), 1),
                  (LoginRejected('PRIVATE', 91121, retryable=False), 1),
                  (ValueError('bad packet PRIVATE'), 1), (ssl.SSLError('PRIVATE'), 1),
                  (SSLError('PRIVATE'), 1)]
        for error, attempts in errors:
            with self.subTest(error=type(error).__name__, attempts=attempts):
                factory = Mock(side_effect=lambda _: self.session(error))
                inventory.read_inventory('offline', 'PRIVATE', session_factory=factory)
                self.assertEqual(factory.call_count, attempts)

    def test_best_partial_snapshot_survives_later_failure_without_summing(self):
        sessions = [self.session(TimeoutError(), {'gts': 0, 'gs': 2, 'gold': 6}),
                    self.session(TimeoutError(), {'ruby': 8})] + [self.session(TimeoutError()) for _ in range(23)]
        result = inventory.read_inventory('offline', 'PRIVATE', session_factory=Mock(side_effect=sessions))
        self.assertEqual(result, {'gts': 0, 'gs': 2, 'gold': 6, 'ruby': None, 'inventory_status': 'partial'})

    def test_stop_during_backoff_preserves_partial_and_never_reopens(self):
        stop = threading.Event()
        def wait(delay):
            stop.set()
            return True
        factory = Mock(return_value=self.session(TimeoutError(), {'gold': 0}))
        with patch.object(stop, 'wait', side_effect=wait):
            result = inventory.read_inventory('offline', 'PRIVATE', stop, session_factory=factory)
        self.assertEqual(factory.call_count, 1)
        self.assertEqual(result['inventory_status'], 'stopped')
        self.assertEqual(result['gold'], 0)

    def test_no_total_deadline_even_past_100_seconds_and_25th_attempt_succeeds(self):
        clock = [0]
        unknown = {**{key: None for key in inventory.INVENTORY_FIELDS}, 'inventory_status': 'unavailable'}
        deadlines = []
        def attempt(account, password, stop, deadline, factory):
            deadlines.append(deadline)
            clock[0] += 30
            return (({**self.complete().values, 'inventory_status': 'ok'}, False)
                    if len(deadlines) == 25 else (unknown, True))
        with patch.object(inventory.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(inventory, '_read_inventory_attempt', side_effect=attempt):
            result = inventory.read_inventory('offline', 'PRIVATE')
        self.assertEqual(len(deadlines), 25)
        self.assertEqual(clock[0], 750)
        self.assertEqual(deadlines, list(range(30, 751, 30)))
        self.assertEqual(result['inventory_status'], 'ok')

    def test_explicit_timeout_is_per_attempt_not_total(self):
        unknown = {**{key: None for key in inventory.INVENTORY_FIELDS}, 'inventory_status': 'unavailable'}
        with patch.object(inventory, '_read_inventory_attempt', return_value=(unknown, True)) as attempt, \
                patch.object(inventory.time, 'monotonic', return_value=1000):
            inventory.read_inventory('offline', 'PRIVATE', timeout=1)
        self.assertEqual(attempt.call_count, 25)
        self.assertTrue(all(call.args[3] == 1001 for call in attempt.call_args_list))

    def test_backoff_stays_capped_at_four_seconds(self):
        stop = threading.Event()
        factory = Mock(side_effect=lambda _: self.session(TimeoutError()))
        with patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (2, 4)), \
                patch.object(stop, 'wait', return_value=False) as wait:
            inventory.read_inventory('offline', 'PRIVATE', stop, session_factory=factory)
        self.assertEqual(factory.call_count, 25)
        self.assertEqual([call.args[0] for call in wait.call_args_list], [2] + [4] * 23)

    def test_attempt_timeout_closes_session_before_retry(self):
        closed = threading.Event()
        def authenticate(*args):
            if not closed.wait(1):
                raise AssertionError('watchdog did not close')
            raise ConnectionError('PRIVATE')
        first = self.session()
        first.authenticate = authenticate
        first.close = Mock(side_effect=closed.set)
        factory = Mock(side_effect=[first, self.complete()])
        with patch.object(inventory, 'INVENTORY_ATTEMPT_SECONDS', 0.02):
            result = inventory.read_inventory('offline', 'PRIVATE', session_factory=factory)
        self.assertTrue(closed.is_set())
        self.assertEqual(result['inventory_status'], 'ok')
        self.assertEqual(factory.call_count, 2)

    def test_close_error_does_not_destroy_success_or_reauthenticate(self):
        session = self.complete()
        session.close.side_effect = OSError('PRIVATE')
        factory = Mock(return_value=session)
        result = inventory.read_inventory('offline', 'PRIVATE', session_factory=factory)
        self.assertEqual(result['inventory_status'], 'ok')
        factory.assert_called_once()

    def test_combined_path_retries_inventory_not_ban_and_erases_password(self):
        credential = api.BatchAccount(1, 'offline', 'PRIVATE', check_mode='ban_inventory')
        success = {'tcp': {'ok': True, 'uid': '123'}, 'apis': {'kientuong_player': {
            'ok': True, 'body': {'player': {'level': 20}}}}}
        sessions = [self.session(ConnectionError()), self.complete()]
        with patch.object(api, 'run_api_tests', return_value=success) as ban, \
                patch.object(inventory, 'runtime_available', return_value=True), \
                patch.object(inventory, 'make_session', side_effect=sessions) as factory, \
                patch('builtins.print'):
            row = api.batch_check_one(credential, None, 8, SimpleNamespace(wait=lambda _: True), threading.Event())
        ban.assert_called_once()
        self.assertEqual(factory.call_count, 2)
        self.assertEqual(row['status'], 'OK')
        self.assertEqual(row['check_attempts'], '1')
        self.assertEqual(row['inventory_status'], 'ok')
        self.assertEqual(credential.password, '')


if __name__ == '__main__':
    unittest.main()

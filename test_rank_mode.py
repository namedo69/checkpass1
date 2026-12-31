"""Offline rank decoding, optional retries, routing, exports and ban isolation."""
import io
import json
from pathlib import Path
import struct
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import garena_api_test_chrome1 as api
import inventory_reader as inventory
import master_server as master
from inventory_runtime import rank_reader
from inventory_runtime.rank import RANKS, RANK_FIELDS, decode_rank, public_rank, rank_values
import test_inventory_mode as fixtures


def packet(rank_id=1, stars=0):
    body = bytearray(52)
    body[0] = rank_id
    struct.pack_into('>I', body, 17, stars)
    return bytes(body)


class RankReaderTests(unittest.TestCase):
    def test_exact_mapping_and_formats(self):
        self.assertEqual(set(RANKS), set(range(1, 33)))
        self.assertEqual(decode_rank(packet())['rank_text'], 'Đồng III 0/3★')
        self.assertEqual(decode_rank(packet(17, 2))['rank_text'], 'Vàng IV 2/4★')
        self.assertEqual(decode_rank(packet(16, 8))['rank_text'], 'Cao Thủ 8★')
        self.assertEqual(decode_rank(packet(32, 120))['rank_text'], 'Chiến Thần 120★')
        self.assertEqual(decode_rank(packet(0))['rank_status'], 'unranked')
        for rid, (name, cap, uncapped) in RANKS.items():
            with self.subTest(rank_id=rid):
                result = decode_rank(packet(rid, 0))
                self.assertEqual(result['rank_name'], name)
                self.assertEqual(result['rank_star_cap'], None if uncapped else cap)
                self.assertEqual(result['rank_stars'], 0)

    def test_truncated_unknown_and_extra_bytes(self):
        for length in range(52):
            with self.assertRaises(ValueError):
                decode_rank(packet()[:length])
        for rid in (33, 127, 255):
            with self.assertRaises(ValueError):
                decode_rank(packet(rid))
        self.assertEqual(decode_rank(packet(1, 0x01020304) + b'extra')['rank_stars'], 0x01020304)
        for rid, stars in ((True, 0), (1, True), (1, -1), (1, 2**32)):
            with self.assertRaises(ValueError):
                rank_values(rid, stars)

    def test_public_values_rebuild_display_and_keep_unknown_blank(self):
        known = decode_rank(packet())
        row = api.public_batch_row({**known, 'rank_text': 'SECRET', 'rank_name': 'SECRET',
                                    'password': 'SECRET', 'check_mode': 'ban_rank'})
        self.assertEqual(row['rank_text'], 'Đồng III 0/3★')
        self.assertEqual(row['rank_stars'], '0')
        self.assertNotIn('SECRET', str(row))
        for value in (None, True, -1, 'token=SECRET', 33):
            result = public_rank({'rank_id': value, 'rank_stars': 0, 'rank_status': 'ok'})
            self.assertEqual(result['rank_status'], 'unavailable')
            self.assertTrue(all(result[key] == '' for key in RANK_FIELDS))
        self.assertEqual(public_rank({})['rank_status'], '')
        self.assertEqual(public_rank(decode_rank(packet(0)))['rank_id'], '0')

    def session(self, error=None, result=None):
        return SimpleNamespace(rank_result=result, authenticate=Mock(side_effect=error),
            connect=Mock(), receive_game=Mock(side_effect=TimeoutError), close=Mock(),
            identity='PRIVATE', cipher='PRIVATE')

    def test_passive_observation_and_guards_no_bag_query(self):
        from inventory_runtime.core_reconstruction.lobby_session import LobbySession
        from inventory_runtime.core_reconstruction.game_session import GameSession
        session = rank_reader.make_rank_session(threading.Event())
        with patch.object(LobbySession, 'receive_game', return_value=(1802, packet(), 1)):
            session.receive_game(10)
        self.assertIsNone(session.rank_result)
        with patch.object(LobbySession, 'receive_game', return_value=(2601, packet(), 1)):
            session.receive_game(10)
        self.assertEqual(session.rank_result['rank_text'], 'Đồng III 0/3★')
        with patch.object(LobbySession, 'receive_game', return_value=(1109, b'not-read', 1)):
            session.receive_game(10)
        self.assertFalse(session.bag_known)
        with patch.object(GameSession, 'send_game') as send:
            for command in (1008, 1103, 1107, 1108, 1149, 1153, 2600, 6201, 6212):
                with self.assertRaises(RuntimeError):
                    session.send_game(command)
            send.assert_not_called()

    def test_timeout_then_success_and_25_attempt_limit(self):
        with patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), patch('satellite_log_view.trace_event') as trace:
            sessions = [self.session(ConnectionError('PRIVATE')), self.session(result=decode_rank(packet()))]
            factory = Mock(side_effect=sessions)
            result = rank_reader.read_rank('offline', 'PRIVATE', session_factory=factory)
            self.assertEqual(result['rank_status'], 'ok')
            self.assertEqual(result['rank_stars'], '0')
            self.assertEqual(factory.call_count, 2)
            self.assertNotIn('PRIVATE', str(trace.call_args_list))
            for session in sessions:
                session.close.assert_called_once()
                self.assertIsNone(session.identity)
                self.assertIsNone(session.cipher)
                session.receive_game.assert_not_called()
            factory = Mock(side_effect=lambda _: self.session(TimeoutError()))
            result = rank_reader.read_rank('offline', 'PRIVATE', session_factory=factory)
            self.assertEqual(factory.call_count, 25)
            self.assertEqual(result['rank_status'], 'unavailable')
            self.assertIsNone(result['rank_id'])

    def test_stop_during_receive_closes_and_does_not_reopen(self):
        stop, closed = threading.Event(), threading.Event()
        session = self.session()
        session.close.side_effect = closed.set
        def receive(deadline):
            stop.set()
            self.assertTrue(closed.wait(2))
            raise ConnectionError('PRIVATE')
        session.receive_game = receive
        factory = Mock(return_value=session)
        with patch('satellite_log_view.trace_event'):
            result = rank_reader.read_rank('offline', 'PRIVATE', stop, session_factory=factory)
        self.assertEqual(result['rank_status'], 'stopped')
        factory.assert_called_once()

    def test_no_aggregate_deadline_and_25th_attempt_succeeds(self):
        clock, deadlines = [0], []
        unknown = {**dict.fromkeys(RANK_FIELDS), 'rank_status': 'unavailable'}
        def attempt(account, password, stop, deadline, factory):
            deadlines.append(deadline)
            clock[0] += 30
            return (decode_rank(packet()), False) if len(deadlines) == 25 else (unknown, True)
        with patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), \
                patch.object(rank_reader.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(rank_reader, '_attempt', side_effect=attempt), patch('satellite_log_view.trace_event'):
            result = rank_reader.read_rank('offline', 'PRIVATE')
        self.assertEqual(deadlines, list(range(30, 751, 30)))
        self.assertEqual(result['rank_status'], 'ok')

    def test_stop_preserves_observed_zero_and_close_failure_preserves_rank(self):
        stop = threading.Event()
        session = self.session()
        def receive(deadline):
            session.rank_result = decode_rank(packet())
            stop.set()
        session.receive_game = receive
        session.close.side_effect = OSError('PRIVATE')
        with patch('satellite_log_view.trace_event'):
            result = rank_reader.read_rank('offline', 'PRIVATE', stop, session_factory=lambda _: session)
        self.assertEqual(result['rank_status'], 'stopped')
        self.assertEqual(result['rank_stars'], '0')
        self.assertEqual(public_rank(result)['rank_text'], 'Đồng III 0/3★')

    def test_stopped_denied_schema_and_unranked(self):
        from inventory_runtime.account_session import AuthenticationError
        stop = threading.Event()
        stop.set()
        factory = Mock()
        self.assertEqual(rank_reader.read_rank('offline', 'PRIVATE', stop, session_factory=factory)['rank_status'], 'stopped')
        factory.assert_not_called()
        for error in (AuthenticationError('rejected', code=3), ValueError('PRIVATE')):
            factory = Mock(return_value=self.session(error))
            with patch('satellite_log_view.trace_event'):
                result = rank_reader.read_rank('offline', 'PRIVATE', session_factory=factory)
            self.assertEqual(result['rank_status'], 'unavailable')
            factory.assert_called_once()
        result = rank_reader.read_rank('offline', 'PRIVATE', session_factory=lambda _: self.session(result=decode_rank(packet(0))))
        self.assertEqual(result['rank_status'], 'unranked')
        self.assertEqual(result['rank_text'], 'Chưa XH')

    def test_enrichment_does_not_change_ban_or_read_inventory(self):
        credential = api.BatchAccount(1, 'offline', 'PRIVATE', check_mode='ban_rank')
        with patch.object(rank_reader, 'read_rank', return_value=decode_rank(packet())) as rank, \
                patch.object(inventory, 'read_inventory') as bag:
            row = {'status': 'OK', 'player_status': 'Bình thường'}
            inventory.enrich_row(row, credential, threading.Event())
            self.assertEqual(row['status'], 'OK')
            self.assertEqual(row['rank_status'], 'ok')
            rank.assert_called_once()
            bag.assert_not_called()
        for status, player in [('OK', 'Bị khóa'), ('OK', 'Chưa tạo nhân vật'), ('FAIL', '')]:
            row = dict(status=status, player_status=player)
            with patch.object(rank_reader, 'read_rank') as rank:
                inventory.enrich_row(row, credential, threading.Event())
            rank.assert_not_called()
            self.assertEqual(row['rank_status'], 'skipped')

    def test_batch_retries_rank_not_ban_and_erases_password(self):
        credential = api.BatchAccount(1, 'offline', 'PRIVATE', check_mode='ban_rank')
        success = {'tcp': {'ok': True, 'uid': '123'}, 'apis': {'kientuong_player': {
            'ok': True, 'body': {'player': {'level': 20}}}}}
        with patch.object(api, 'run_api_tests', return_value=success) as ban, \
                patch.object(inventory, 'runtime_available', return_value=True), \
                patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), \
                patch.object(rank_reader, 'make_rank_session', side_effect=[self.session(TimeoutError()), self.session(result=decode_rank(packet()))]) as factory, \
                patch('builtins.print'):
            row = api.batch_check_one(credential, None, 8, SimpleNamespace(wait=lambda _: True), threading.Event())
        ban.assert_called_once()
        self.assertEqual(factory.call_count, 2)
        self.assertEqual(row['rank_status'], 'ok')
        self.assertEqual(credential.password, '')

    def test_rank_error_retry_policy_matches_inventory(self):
        import ssl
        from requests.exceptions import SSLError
        from inventory_runtime.account_session import AuthenticationError
        from inventory_runtime.core_reconstruction.lobby_session import LoginRejected
        cases = [(TimeoutError(), 25), (ConnectionError(), 25),
                 (AuthenticationError('unknown'), 25),
                 (AuthenticationError('timeout', retryable=True), 25),
                 (AuthenticationError('connection', retryable=True), 25),
                 (AuthenticationError('timeout', retryable=False), 1),
                 (AuthenticationError('rejected', stage='prepare', code=174), 1),
                 (AuthenticationError('rejected', code=3), 1),
                 (AuthenticationError('tls'), 1), (AuthenticationError('schema'), 1),
                 (LoginRejected('PRIVATE', 91121, retryable=False), 1),
                 (ValueError('PRIVATE'), 1), (ssl.SSLError('PRIVATE'), 1), (SSLError('PRIVATE'), 1)]
        with patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), patch('satellite_log_view.trace_event'):
            for error, attempts in cases:
                with self.subTest(error=type(error).__name__, attempts=attempts):
                    factory = Mock(side_effect=lambda _: self.session(error))
                    result = rank_reader.read_rank('offline', 'PRIVATE', session_factory=factory)
                    self.assertEqual(factory.call_count, attempts)
                    self.assertEqual(result['rank_status'], 'unavailable')
                    self.assertTrue(all(result[key] is None for key in RANK_FIELDS))

    def test_rank_backoff_matches_inventory_and_timeout_is_per_session(self):
        unknown = {**dict.fromkeys(RANK_FIELDS), 'rank_status': 'unavailable'}
        stop = threading.Event()
        with patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (2, 4)), \
                patch.object(stop, 'wait', return_value=False) as wait, \
                patch.object(rank_reader.time, 'monotonic', return_value=1000), \
                patch.object(rank_reader, '_attempt', return_value=(unknown, True)) as attempt, \
                patch('satellite_log_view.trace_event'):
            rank_reader.read_rank('offline', 'PRIVATE', stop, timeout=1)
        self.assertEqual(attempt.call_count, 25)
        self.assertTrue(all(call.args[3] == 1001 for call in attempt.call_args_list))
        self.assertEqual([call.args[0] for call in wait.call_args_list], [2] + [4] * 23)

    def test_rank_session_deadline_closes_before_fresh_retry(self):
        closed = threading.Event()
        first = self.session()
        def authenticate(*args):
            self.assertTrue(closed.wait(2), 'watchdog did not close session')
            raise ConnectionError('PRIVATE')
        first.authenticate = authenticate
        first.close.side_effect = closed.set
        factory = Mock(side_effect=[first, self.session(result=decode_rank(packet()))])
        with patch.object(inventory, 'INVENTORY_ATTEMPT_SECONDS', 0.02), \
                patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), patch('satellite_log_view.trace_event'):
            result = rank_reader.read_rank('offline', 'PRIVATE', session_factory=factory)
        self.assertTrue(closed.is_set())
        self.assertEqual(factory.call_count, 2)
        self.assertIsNot(factory.call_args_list[0].args[0], factory.call_args_list[1].args[0])
        self.assertEqual(result['rank_status'], 'ok')

    def test_stop_during_rank_backoff_does_not_reopen(self):
        stop = threading.Event()
        factory = Mock(side_effect=lambda _: self.session(TimeoutError()))
        def wait(delay):
            stop.set()
            return True
        with patch.object(stop, 'wait', side_effect=wait), patch('satellite_log_view.trace_event'):
            result = rank_reader.read_rank('offline', 'PRIVATE', stop, session_factory=factory)
        self.assertEqual(result['rank_status'], 'stopped')
        factory.assert_called_once()

    def test_rank_lobby_91113_91117_retry_with_fresh_session_and_backoff(self):
        from inventory_runtime.core_reconstruction.lobby_session import LoginRejected
        for code in (91113, 91117):
            for stage in ('connect', 'receive_game'):
                with self.subTest(code=code, stage=stage):
                    stop = threading.Event()
                    first = self.session()
                    getattr(first, stage).side_effect = LoginRejected('PRIVATE', code, retryable=False)
                    second = self.session(result=decode_rank(packet()))
                    def factory(local_stop):
                        if not first.close.called:
                            return first
                        self.assertIsNone(first.identity)
                        self.assertIsNone(first.cipher)
                        return second
                    with patch.object(stop, 'wait', return_value=False) as wait, \
                            patch('satellite_log_view.trace_event'):
                        result = rank_reader.read_rank('offline', 'PRIVATE', stop, session_factory=factory)
                    self.assertEqual(result['rank_status'], 'ok')
                    self.assertEqual(result['rank_stars'], '0')
                    wait.assert_called_once_with(2)
                    first.close.assert_called_once()
                    second.close.assert_called_once()

    def test_rank_lobby_exception_codes_do_not_change_auth_or_inventory(self):
        from inventory_runtime.account_session import AuthenticationError
        from inventory_runtime.core_reconstruction.lobby_session import LoginRejected
        for code in (91113, 91117):
            error = LoginRejected('PRIVATE', code, retryable=False)
            self.assertFalse(inventory._retryable_inventory_error(error))
            for stage in ('rank_runtime', 'rank_authenticate'):
                self.assertFalse(rank_reader._retryable_rank_error(error, stage))
            auth_error = AuthenticationError('rejected', stage='prepare', code=code)
            self.assertFalse(rank_reader._retryable_rank_error(auth_error, 'rank_lobby'))
        for code in (91121, 91126, 174, 3, None, '91113', True):
            self.assertFalse(rank_reader._retryable_rank_error(
                LoginRejected('PRIVATE', code, retryable=False), 'rank_lobby'))

    def test_rank_lobby_exception_codes_exhaust_25_attempts_without_repeating_ban(self):
        from inventory_runtime.core_reconstruction.lobby_session import LoginRejected
        for code in (91113, 91117):
            with self.subTest(code=code):
                credential = api.BatchAccount(1, 'offline', 'PRIVATE', check_mode='ban_rank')
                success = {'tcp': {'ok': True, 'uid': '123'}, 'apis': {'kientuong_player': {
                    'ok': True, 'body': {'player': {'level': 20}}}}}
                sessions = []
                def factory(local_stop):
                    if sessions:
                        self.assertTrue(sessions[-1].close.called)
                    session = self.session()
                    session.connect.side_effect = LoginRejected('PRIVATE', code, retryable=False)
                    sessions.append(session)
                    return session
                with patch.object(api, 'run_api_tests', return_value=success) as ban, \
                        patch.object(inventory, 'runtime_available', return_value=True), \
                        patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), \
                        patch.object(rank_reader, 'make_rank_session', side_effect=factory), \
                        patch.object(inventory, 'read_inventory') as bag, patch('builtins.print'):
                    row = api.batch_check_one(credential, None, 8, SimpleNamespace(wait=lambda _: True), threading.Event())
                ban.assert_called_once()
                bag.assert_not_called()
                self.assertEqual(len(sessions), 25)
                self.assertTrue(all(s.close.call_count == 1 for s in sessions))
                self.assertEqual(row['status'], 'OK')
                self.assertEqual(row['rank_status'], 'unavailable')
                self.assertIsNone(row['rank_id'])
                self.assertEqual(credential.password, '')

    def test_stop_during_rank_lobby_code_backoff_prevents_relogin(self):
        from inventory_runtime.core_reconstruction.lobby_session import LoginRejected
        for code in (91113, 91117):
            with self.subTest(code=code):
                stop = threading.Event()
                session = self.session()
                session.connect.side_effect = LoginRejected('PRIVATE', code, retryable=False)
                factory = Mock(return_value=session)
                def wait(delay):
                    stop.set()
                    return True
                with patch.object(stop, 'wait', side_effect=wait), patch('satellite_log_view.trace_event'):
                    result = rank_reader.read_rank('offline', 'PRIVATE', stop, session_factory=factory)
                factory.assert_called_once()
                session.close.assert_called_once()
                self.assertEqual(result['rank_status'], 'stopped')

    def test_exhausted_rank_retries_preserve_successful_ban_and_clear_password(self):
        credential = api.BatchAccount(1, 'offline', 'PRIVATE', check_mode='ban_rank')
        success = {'tcp': {'ok': True, 'uid': '123'}, 'apis': {'kientuong_player': {
            'ok': True, 'body': {'player': {'level': 20}}}}}
        with patch.object(api, 'run_api_tests', return_value=success) as ban, \
                patch.object(inventory, 'runtime_available', return_value=True), \
                patch.object(inventory, 'INVENTORY_RETRY_DELAYS', (0, 0)), \
                patch.object(inventory, 'read_inventory') as bag, \
                patch.object(rank_reader, 'make_rank_session', side_effect=lambda _: self.session(TimeoutError())) as factory, \
                patch('builtins.print'):
            row = api.batch_check_one(credential, None, 8, SimpleNamespace(wait=lambda _: True), threading.Event())
        ban.assert_called_once()
        bag.assert_not_called()
        self.assertEqual(factory.call_count, 25)
        self.assertEqual(row['status'], 'OK')
        self.assertEqual(row['player_status'], 'Bình thường')
        self.assertEqual(row['check_attempts'], '1')
        self.assertEqual(row['rank_status'], 'unavailable')
        self.assertIsNone(row['rank_stars'])
        self.assertEqual(credential.password, '')


class RankCoordinatorTests(unittest.TestCase):
    setUp = fixtures.InventoryCoordinatorTests.setUp
    invoke = fixtures.InventoryCoordinatorTests.invoke
    create = fixtures.InventoryCoordinatorTests.create

    def test_rank_unavailable_does_not_requeue_successful_ban_row(self):
        job = self.create('ban_rank')
        claim = self.invoke('_handle_claim', {'satellite_id': 'rank-worker', 'check_modes': ['ban_rank']})['claim']
        row = {'stt': '1', 'account': 'offlineuser', 'status': 'OK', 'player_status': 'Bình thường',
               'level': '20', 'check_mode': 'ban_rank', 'rank_status': 'unavailable'}
        self.store.exec('INSERT INTO results(job_id,chunk_id,account,reported_at,row_json) VALUES(?,?,?,1,?)',
                        (job, claim['chunk_id'], 'offlineuser', json.dumps(row)))
        self.store.exec("UPDATE chunks SET status='done' WHERE id=?", (claim['chunk_id'],))
        handler = object.__new__(master.MasterHandler)
        handler.server = self.server
        requeued = handler._requeue_uncheckable_rows(chunk_id=claim['chunk_id'], job_id=job,
            account_data=json.dumps(claim['accounts']), retry_round=0, avoid_satellite_id='rank-worker')
        self.assertEqual(requeued, 0)
        self.assertEqual(self.store.fetchone('SELECT COUNT(*) FROM chunks WHERE job_id=?', (job,))[0], 1)

    def test_rank_capabilities_survive_http_batcher(self):
        job = self.create('ban_rank')
        cid, raw = self.store.fetchone('SELECT id,account FROM chunks WHERE job_id=?', (job,))
        def batch(requests):
            chosen = master._assign_claim_batch([(cid, job, 0, '', 'normal', 0, 'ban_rank')], requests)
            return [((cid, job, raw) if row else None, 100) for row in chosen]
        store = SimpleNamespace(claim_chunks_batch=Mock(side_effect=batch))
        self.server.claim_batcher = master.ClaimBatcher(store, self.server.claim_lock)
        self.assertIsNone(self.invoke('_handle_claim', {'satellite_id': 'old', 'check_modes': ['ban_inventory']})['claim'])
        claim = self.invoke('_handle_claim', {'satellite_id': 'new', 'check_modes': ['ban_rank']})['claim']
        self.assertEqual((claim['job_id'], claim['check_mode']), (job, 'ban_rank'))
        self.assertEqual(store.claim_chunks_batch.call_args.args[0][0][3], ('ban', 'ban_rank'))

    def test_rank_boundaries_both_pools(self):
        from test_inventory_chunk_limit import InventoryChunkLimitTests
        for queue in ('quantity', 'vvip'):
            for count in (1, 5, 6, 16):
                with self.subTest(queue=queue, count=count):
                    response = InventoryChunkLimitTests.create_many(self, count, 'ban_rank', queue)
                    sizes = [len(json.loads(row[0])) for row in self.store.fetch(
                        'SELECT account FROM chunks WHERE job_id=? ORDER BY idx', (response['job_id'],))]
                    self.assertEqual(sizes, [5] * (count // 5) + ([count % 5] if count % 5 else []))
    def test_rank_job_chunk_capability_and_stopped_placeholder(self):
        job = self.create('ban_rank')
        self.assertEqual(self.store.fetchone('SELECT chunk_size FROM jobs WHERE id=?', (job,))[0], 5)
        for modes in (None, ['ban'], ['ban', 'ban_inventory']):
            self.assertIsNone(self.invoke('_handle_claim', {'satellite_id': 'old', 'check_modes': modes})['claim'])
        claim = self.invoke('_handle_claim', {'satellite_id': 'new', 'check_modes': ['ban_rank']})['claim']
        self.assertEqual(claim['check_mode'], 'ban_rank')
        master._finalize_unresolved_job_accounts(self.store, job, 100)
        row = json.loads(self.store.fetchone('SELECT row_json FROM results WHERE job_id=?', (job,))[0])
        self.assertEqual(row['rank_status'], 'stopped')
        self.assertNotIn('rank_id', row)

    def test_rank_batch_and_single_claim_filters(self):
        candidates = [(1, 1, 0, '', 'normal', 0, 'ban_rank'),
                      (2, 2, 0, '', 'normal', 0, 'ban_inventory'),
                      (3, 3, 0, '', 'normal', 0, 'ban')]
        assigned = master._assign_claim_batch(candidates, [('old', 'normal', 180, True),
            ('rank', 'normal', 180, ('ban', 'ban_rank')), ('legacy', 'normal', 180)])
        self.assertEqual([row[0] for row in assigned], [2, 1, 3])
        job = self.create('ban_rank', 'vvip')
        for pool, overflow in (('vvip', False), ('normal', True)):
            self.assertIsNone(master.select_fair_claim_candidate(self.store, 100, 'old', pool, overflow, True))
            row = master.select_fair_claim_candidate(self.store, 100, 'new', pool, overflow, ('ban', 'ban_rank'))
            self.assertEqual(row[1], job)
        from test_master_claim_fastpath import ClaimFastPathTest
        helper = ClaimFastPathTest()
        helper.store = self.store
        pg, _ = helper.postgres_bridge()
        with patch.object(master, '_now', return_value=100):
            self.assertIsNone(pg.claim_chunk('old', 'vvip', 180, True)[0])
            self.assertEqual(pg.claim_chunk('new', 'vvip', 180, ('ban_rank',))[0][1], job)

    def test_rank_excel_and_txt_zero_and_unknown(self):
        import openpyxl
        from job_excel_export import build_excel
        job = self.create('ban_rank')
        cid = self.store.fetchone('SELECT id FROM chunks WHERE job_id=?', (job,))[0]
        row = {'stt': '1', 'account': 'offlineuser', 'status': 'OK', 'level': '20',
               'check_mode': 'ban_rank', **decode_rank(packet())}
        self.store.exec('INSERT INTO results(job_id,chunk_id,account,reported_at,row_json) VALUES(?,?,?,1,?)',
                        (job, cid, 'offlineuser', json.dumps(row)))
        with build_excel(self.store, job, 12, 'OK') as output:
            book = openpyxl.load_workbook(output, read_only=True)
            rows = list(book.active.values)
            self.assertEqual(rows[0][8:], ('Rank', 'Số sao', 'Đọc rank'))
            self.assertEqual(rows[1][8:], ('Đồng III 0/3★', '0', 'ok'))
            book.close()
        handler = object.__new__(master.MasterHandler)
        handler.server, handler.path, handler.wfile = self.server, '/', io.BytesIO()
        handler.send_response = handler.send_header = handler.end_headers = handler._security_headers = Mock()
        handler._handle_job_export(job, {'is_admin': True})
        self.assertIn('rank=Đồng III 0/3★', handler.wfile.getvalue().decode('utf-8-sig'))
        unknown = {**row, **dict.fromkeys(RANK_FIELDS), 'rank_status': 'unavailable'}
        self.store.exec('UPDATE results SET row_json=? WHERE job_id=?', (json.dumps(unknown), job))
        handler.wfile = io.BytesIO()
        handler._handle_job_export(job, {'is_admin': True})
        self.assertIn('rank=?', handler.wfile.getvalue().decode('utf-8-sig'))
        self.assertNotIn('Chưa XH', handler.wfile.getvalue().decode('utf-8-sig'))


if __name__ == '__main__':
    unittest.main()

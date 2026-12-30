"""Offline inventory contract, read-only guards and mixed-mode scheduling tests."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import garena_api_test_chrome1 as api
import inventory_reader as inventory
import master_server as master
import satellite_worker as satellite


class InventoryReaderTests(unittest.TestCase):
    def test_python_start_entrypoints_use_shared_worker_without_docker(self):
        source = Path(__file__).parent
        for filename, service_type in (('service-litesel.py', 'normal'),
                                       ('service-liteselVVIP.py', 'vvip')):
            with self.subTest(entrypoint=filename), patch.dict(os.environ), \
                    patch.object(satellite, 'main', return_value=0) as main:
                with self.assertRaises(SystemExit) as exited:
                    runpy.run_path(str(source / filename), run_name='__main__')
                self.assertEqual(exited.exception.code, 0)
                main.assert_called_once_with()
                self.assertEqual(os.environ['SATELLITE_SERVICE_TYPE'], service_type)

    @unittest.skipUnless(sys.version_info[:2] == (3, 14), 'Vendor runtime requires CPython 3.14')
    def test_isolated_docker_copy_set_imports_and_validates_runtime(self):
        files = ['garena_api_test_chrome1.py', 'garena_api_test_chrome.py',
                 'garena_tcp_login_chrome.py', 'garena_tcp.py',
                 'garena_tcp_rate_limit_probe.py', 'export_dates.py', 'db.py',
                 'kientuong_auth.py', 'garena_http_gate.py', 'satellite_worker.py',
                  'satellite_log_view.py', 'service-litesel.py', 'inventory_reader.py',
                  'satellite_runtime_bootstrap.py']
        source = Path(__file__).parent
        with tempfile.TemporaryDirectory(prefix='inventory-package-') as tmp:
            root = Path(tmp)
            for filename in files:
                shutil.copy2(source / filename, root / filename)
            shutil.copytree(source / 'inventory_runtime', root / 'inventory_runtime',
                            ignore=shutil.ignore_patterns('__pycache__'))
            result = subprocess.run([sys.executable, '-X', 'utf8', '-B', '-c',
                'import inventory_reader, satellite_worker; assert inventory_reader.runtime_available()'],
                cwd=root, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_ban_only_never_loads_inventory(self):
        credential = api.BatchAccount(1, 'offline', 'not-live')
        row = {'status': 'OK', 'player_status': 'Bình thường'}
        with patch.object(inventory, 'read_inventory') as read:
            inventory.enrich_row(row, credential, threading.Event())
        read.assert_not_called()
        self.assertNotIn('inventory_status', row)

    def test_mixed_concurrent_modes_are_per_credential(self):
        def run(mode):
            credential = api.BatchAccount(1, 'offline', 'not-live', check_mode=mode)
            row = {'status': 'OK', 'player_status': 'Bình thường'}
            inventory.enrich_row(row, credential, threading.Event())
            return row

        with patch.object(inventory, 'read_inventory', return_value={
                'gts': 0, 'gs': 12, 'gold': 23, 'ruby': 34, 'inventory_status': 'ok'}) as read:
            with ThreadPoolExecutor(max_workers=12) as pool:
                rows = list(pool.map(run, ['ban', 'ban_inventory'] * 30))
        self.assertEqual(read.call_count, 30)
        for index, row in enumerate(rows):
            self.assertEqual('gts' in row, bool(index % 2))
            self.assertEqual(row['status'], 'OK')

    def test_ban_ctnv_and_fail_do_not_open_lobby(self):
        credential = api.BatchAccount(1, 'offline', 'not-live', check_mode='ban_inventory')
        with patch.object(inventory, 'read_inventory') as read:
            for status, player in [('OK', 'Bị khóa'), ('OK', 'Chưa tạo nhân vật'),
                                   ('OK', 'Lỗi CTNV'), ('FAIL', ''), ('CHƯA THỂ CHECK', '')]:
                row = {'status': status, 'player_status': player}
                inventory.enrich_row(row, credential, threading.Event())
                self.assertEqual(row['status'], status)
                self.assertEqual(row['inventory_status'], 'skipped')
        read.assert_not_called()

    def test_inventory_exception_preserves_ban_and_does_not_leak(self):
        row = {'status': 'OK', 'player_status': 'Bình thường', 'level': '20'}
        credential = api.BatchAccount(1, 'offline', 'not-live', check_mode='ban_inventory')
        with patch.object(inventory, 'read_inventory', side_effect=ValueError('SECRET token')):
            inventory.enrich_row(row, credential, threading.Event())
        self.assertEqual(row['inventory_status'], 'unavailable')
        self.assertEqual(row['status'], 'OK')
        self.assertNotIn('SECRET', str(row))

    def test_public_row_retains_zero_and_rejects_bad_values(self):
        public = api.public_batch_row({'gts': 0, 'gs': '0', 'gold': None, 'ruby': 42,
                                       'inventory_status': 'partial', 'check_mode': 'ban_inventory',
                                       'password': 'SECRET', 'token': 'SECRET'})
        self.assertEqual([public[key] for key in inventory.INVENTORY_FIELDS], ['0', '0', '', '42'])
        self.assertNotIn('SECRET', str(public))
        for value in (-1, True, 'NaN', 'token=secret', 1.5):
            self.assertEqual(api.public_batch_row({'gts': value})['gts'], '')

    def test_guard_blocks_every_non_read_command(self):
        session = inventory.make_session(threading.Event())
        from inventory_runtime.core_reconstruction.game_session import GameSession
        with patch.object(GameSession, 'send_game') as send:
            for command in (1008, 1103, 1107, 1149, 1153, 6201, 6212):
                with self.assertRaisesRegex(RuntimeError, 'blocked'):
                    session.send_game(command)
            with self.assertRaisesRegex(RuntimeError, 'blocked'):
                session.send_game(1108, b'\1')
            send.assert_not_called()
            session.send_game(1108, b'\0')
            send.assert_called_once_with(1108, b'\0', ack=None)

    def packet(self, rows):
        return (struct.pack('>BH', 0, len(rows)) + b''.join(
            struct.pack('>QHIIiI', uid, 2, item, 0, count, 0) for uid, item, count in rows)
            + bytes(8))

    def deliver(self, session, command, body):
        from inventory_runtime.core_reconstruction.lobby_session import LobbySession
        with patch.object(LobbySession, 'receive_game', return_value=(command, body, 1)):
            return session.receive_game(10)

    def test_only_valid_full_bag_establishes_zero_and_sums_stacks(self):
        session = inventory.make_session(threading.Event())
        self.deliver(session, 1102, b'not-a-full-snapshot')
        self.assertFalse(session.bag_known)
        self.assertIsNone(session.values['gts'])
        self.deliver(session, 1109, self.packet([(1, 11005180, 2), (2, 11005180, 3)]))
        self.assertTrue(session.bag_known)
        self.assertEqual(session.values['gts'], 5)
        self.assertEqual(session.values['gs'], 0)
        empty = inventory.make_session(threading.Event())
        self.deliver(empty, 1109, self.packet([]))
        self.assertEqual(empty.values['gts'], 0)
        self.assertEqual(empty.values['gs'], 0)

    def test_corrupt_or_duplicate_bag_does_not_create_counts(self):
        for body in (self.packet([])[:-1], self.packet([(1, 11005180, 1), (1, 11005180, 2)])):
            session = inventory.make_session(threading.Event())
            with self.assertRaises(ValueError):
                self.deliver(session, 1109, body)
            self.assertFalse(session.bag_known)
            self.assertIsNone(session.values['gts'])
        session = inventory.make_session(threading.Event())
        self.deliver(session, 1109, self.packet([]))
        with self.assertRaises(ValueError):
            self.deliver(session, 1109, b'broken')
        self.assertFalse(session.bag_known)
        self.assertIsNone(session.values['gts'])

    def test_balances_legacy_and_ambiguous(self):
        session = inventory.make_session(threading.Event())
        avatar = b'@665\0'
        packet = (bytes(17) + struct.pack('>I10II', 10, 0, 29599, 0, 0, 0,
                                        1475020, 67337, 0, 93200, 4000, len(avatar))
                  + avatar + b'\1\3' + bytes(400) + struct.pack('>IH', 1594469005, 0))
        self.deliver(session, 1003, packet)
        self.assertEqual((session.values['gold'], session.values['ruby']), (29599, 67337))
        unknown = inventory.make_session(threading.Event())
        self.deliver(unknown, 1003, packet + packet)
        self.assertIsNone(unknown.values['gold'])
        self.assertIsNone(unknown.values['ruby'])

    def test_partial_read_closes_and_keeps_unknowns(self):
        session = SimpleNamespace(values={'gold': 0, 'ruby': 23}, bag_known=False,
                                  authenticate=Mock(), connect=Mock(), close=Mock(),
                                  send_game=Mock(), receive_game=Mock(side_effect=TimeoutError))
        with patch.object(inventory, 'INVENTORY_MAX_ATTEMPTS', 1):
            result = inventory.read_inventory('offline', 'not-live', session_factory=lambda stop: session)
        self.assertEqual(result['inventory_status'], 'partial')
        self.assertEqual(result['gold'], 0)
        self.assertIsNone(result['gts'])
        session.send_game.assert_called_once_with(1108, b'\0')
        session.close.assert_called()

    def test_stopped_never_authenticates(self):
        stop = threading.Event()
        stop.set()
        factory = Mock()
        result = inventory.read_inventory('offline', 'not-live', stop, session_factory=factory)
        self.assertEqual(result['inventory_status'], 'stopped')
        factory.assert_not_called()

    def test_stop_during_read_closes_socket_and_returns_partial(self):
        stop = threading.Event()
        closed = threading.Event()
        def factory(local_stop):
            def receive(deadline):
                stop.set()
                if not closed.wait(2):
                    raise AssertionError('Stop watcher did not close session')
                raise ConnectionError('closed')
            return SimpleNamespace(values={'gold': 0}, bag_known=False, authenticate=Mock(),
                                   connect=Mock(), send_game=Mock(), receive_game=receive,
                                   close=closed.set)
        result = inventory.read_inventory('offline', 'not-live', stop, session_factory=factory)
        self.assertTrue(closed.is_set())
        self.assertEqual(result['inventory_status'], 'stopped')
        self.assertEqual(result['gold'], 0)

    def test_satellite_advertises_only_available_runtime(self):
        client = satellite._Client('http://offline.invalid', 'not-live')
        for available in (True, False):
            with patch.object(inventory, 'runtime_available', return_value=available), \
                    patch.object(client, '_request', return_value={}) as request:
                client.claim()
            modes = request.call_args.args[1]['check_modes']
            self.assertEqual('ban_inventory' in modes, available)

    def test_batch_reads_before_erasing_password_and_keeps_existing_retry_rule(self):
        credential = api.BatchAccount(1, 'offline', 'not-live', check_mode='ban_inventory')
        gate, stop = Mock(), threading.Event()
        gate.wait.return_value = True
        success = {'tcp': {'ok': True, 'uid': '123'}, 'apis': {'kientuong_player': {
            'ok': True, 'body': {'player': {'level': 20}}}}}
        def read(account, password, event):
            self.assertEqual(password, 'not-live')
            return {'inventory_status': 'ok', 'gts': 0, 'gs': 1, 'gold': 2, 'ruby': 3}
        with patch.object(api, 'run_api_tests', return_value=success), \
                patch.object(inventory, 'read_inventory', side_effect=read), patch('builtins.print'):
            row = api.batch_check_one(credential, None, 8, gate, stop)
        self.assertEqual(row['status'], 'OK')
        self.assertEqual(row['gts'], 0)
        self.assertEqual(credential.password, '')


class InventoryCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = master.LocalStore(Path(self.tmp.name) / 'inventory.db')
        self.addCleanup(self.store._conn.close)
        self.server = master.CoordinatorServer(('127.0.0.1', 0), master.MasterHandler,
                                              self.store, 'offline-secret')
        self.addCleanup(self.server.server_close)

    def invoke(self, method, body=None, *args):
        handler = object.__new__(master.MasterHandler)
        handler.server = self.server
        handler._read_json = lambda: body
        response = {}
        handler._json = lambda status, payload: response.update({'status': status, **payload})
        getattr(handler, method)(*args)
        return response

    def create(self, mode='ban', queue='quantity'):
        with patch.object(master, '_maintenance_window', return_value={}), \
                patch.object(master, '_aovshop_configured', return_value=False):
            response = self.invoke('_handle_create_job', {
                'text': 'offlineuser|NotLive123!', 'billing_mode': queue, 'check_mode': mode})
        self.assertTrue(response['ok'], response)
        return response['job_id']

    def test_create_defaults_validation_summary_and_list(self):
        job = self.create('ban_inventory')
        self.assertEqual(self.store.fetchone('SELECT check_mode FROM jobs WHERE id=?', (job,))[0], 'ban_inventory')
        auth = {'is_admin': True}
        summary = self.invoke('_handle_job_summary', None, job, auth)
        self.assertEqual(summary['check_mode'], 'ban_inventory')
        listed = self.invoke('_handle_jobs_list', None, auth)
        self.assertEqual(listed['jobs'][0]['check_mode'], 'ban_inventory')
        with patch.object(master, '_maintenance_window', return_value={}):
            for mode in (None, False, 'unknown', [], {}):
                response = self.invoke('_handle_create_job', {'text': 'offlineuser|NotLive123!', 'check_mode': mode})
                self.assertEqual(response['status'], 400)
        default = self.store.exec('INSERT INTO jobs(created_at,total,chunk_size) VALUES(1,1,1)')
        self.assertEqual(self.store.fetchone('SELECT check_mode FROM jobs WHERE id=?', (default,))[0], 'ban')

    def test_old_worker_skips_inventory_new_worker_gets_correct_mode(self):
        inv = self.create('ban_inventory')
        ban = self.create('ban')
        old = self.invoke('_handle_claim', {'satellite_id': 'old'})['claim']
        self.assertEqual((old['job_id'], old['check_mode']), (ban, 'ban'))
        new = self.invoke('_handle_claim', {'satellite_id': 'new', 'check_modes': ['ban', 'ban_inventory']})['claim']
        self.assertEqual((new['job_id'], new['check_mode']), (inv, 'ban_inventory'))

    def test_vvip_preferred_and_overflow_require_capability(self):
        job = self.create('ban_inventory', 'vvip')
        self.assertIsNone(master.select_fair_claim_candidate(self.store, 100, 'old', 'vvip'))
        self.assertIsNone(master.select_fair_claim_candidate(self.store, 100, 'old', 'normal', True))
        for queue, overflow in [('vvip', False), ('normal', True)]:
            row = master.select_fair_claim_candidate(self.store, 100, 'new', queue, overflow, True)
            self.assertEqual(row[1], job)

    def test_batch_mixed_capabilities_and_queues(self):
        candidates = [(1, 1, 0, '', 'normal', 0, 'ban_inventory'),
                      (2, 2, 0, '', 'normal', 0, 'ban'),
                      (3, 3, 0, '', 'vvip', 0, 'ban_inventory')]
        requests = [('old', 'normal', 180), ('new', 'normal', 180, True),
                    ('vvip-old', 'vvip', 180), ('vvip-new', 'vvip', 180, True)]
        assigned = master._assign_claim_batch(candidates, requests)
        self.assertEqual([row[0] if row else None for row in assigned], [2, 1, None, 3])

    def test_requeue_claim_retains_inventory_mode(self):
        job = self.create('ban_inventory')
        claim = self.invoke('_handle_claim', {'satellite_id': 'new', 'check_modes': ['ban_inventory']})['claim']
        self.store.exec('INSERT INTO results(job_id,chunk_id,account,reported_at,row_json) VALUES(?,?,?,1,?)',
                        (job, claim['chunk_id'], 'offlineuser', json.dumps({
                            'stt': '1', 'account': 'offlineuser', 'status': 'CHƯA THỂ CHECK'})))
        with patch('builtins.print'):
            self.server.store.exec("UPDATE chunks SET status='done' WHERE id=?", (claim['chunk_id'],))
            handler = object.__new__(master.MasterHandler)
            handler.server = self.server
            requeued = handler._requeue_uncheckable_rows(chunk_id=claim['chunk_id'], job_id=job,
                account_data=json.dumps(claim['accounts']), retry_round=0, avoid_satellite_id='new')
        self.assertEqual(requeued, 1)
        self.assertIsNone(self.invoke('_handle_claim', {'satellite_id': 'old'})['claim'])
        retry = self.invoke('_handle_claim', {'satellite_id': 'other', 'check_modes': ['ban_inventory']})['claim']
        self.assertEqual(retry['check_mode'], 'ban_inventory')

    def test_satellite_reads_chunk_mode_without_global_switch(self):
        claims = [{'chunk_id': index, 'accounts': ['offlineuser|NotLive123!'], 'check_mode': mode}
                  for index, mode in enumerate(('ban', 'ban_inventory'), 1)]
        seen = []
        def run(credentials, *args, **kwargs):
            seen.append((credentials[0].chunk_id, credentials[0].check_mode))
        with patch.object(api, 'run_batch_core', side_effect=run), \
                patch.object(satellite, '_release_unused_memory'), patch('builtins.print'):
            for claim in claims:
                satellite._process_chunk(Mock(), None, claim, threading.Event())
        self.assertEqual(seen, [('1', 'ban'), ('2', 'ban_inventory')])

    def test_excel_appends_fields_without_losing_zero(self):
        import openpyxl
        from job_excel_export import build_excel
        job = self.create('ban_inventory')
        cid = self.store.fetchone('SELECT id FROM chunks WHERE job_id=?', (job,))[0]
        row = {'stt': '1', 'account': 'offlineuser', 'status': 'OK', 'level': '20',
               'gts': 0, 'gs': 9, 'gold': None, 'ruby': 12, 'inventory_status': 'partial'}
        self.store.exec('INSERT INTO results(job_id,chunk_id,account,reported_at,row_json) VALUES(?,?,?,1,?)',
                        (job, cid, 'offlineuser', json.dumps(row)))
        with build_excel(self.store, job, 12, 'OK') as output:
            book = openpyxl.load_workbook(output, read_only=True)
            rows = list(book.active.values)
            self.assertEqual(rows[0][8:13], ('GTS', 'GS', 'Vàng', 'Rubi', 'Đọc vật phẩm'))
            self.assertEqual(rows[1][8:13], ('0', '9', None, '12', 'partial'))
            book.close()

    def test_inventory_excel_keeps_ban_columns_at_end(self):
        import openpyxl
        from job_excel_export import build_excel
        job = self.create('ban_inventory')
        cid = self.store.fetchone('SELECT id FROM chunks WHERE job_id=?', (job,))[0]
        row = {'stt': '1', 'account': 'offlineuser', 'status': 'OK', 'level': '20',
               'player_status': 'Bị khóa', 'banTime': '15/09/2026', 'unbanTime': '14/09/2029',
               'inventory_status': 'skipped'}
        self.store.exec('INSERT INTO results(job_id,chunk_id,account,reported_at,row_json) VALUES(?,?,?,1,?)',
                        (job, cid, 'offlineuser', json.dumps(row)))
        with build_excel(self.store, job, 12, 'LOCKED') as output:
            book = openpyxl.load_workbook(output, read_only=True)
            rows = list(book.active.values)
            self.assertEqual(rows[0][-2:], ('Thời gian ban', 'Thời gian mở ban'))
            self.assertEqual(rows[1][-2:], ('15/09/2026', '14/09/2029'))
            book.close()

    def test_txt_preserves_zero_and_marks_unknown(self):
        job = self.create('ban_inventory')
        cid = self.store.fetchone('SELECT id FROM chunks WHERE job_id=?', (job,))[0]
        row = {'stt': '1', 'account': 'offlineuser', 'status': 'OK', 'level': '20',
               'check_mode': 'ban_inventory', 'gts': 0, 'gs': 9, 'gold': None,
               'ruby': 12, 'inventory_status': 'partial'}
        self.store.exec('INSERT INTO results(job_id,chunk_id,account,reported_at,row_json) VALUES(?,?,?,1,?)',
                        (job, cid, 'offlineuser', json.dumps(row)))
        handler = object.__new__(master.MasterHandler)
        handler.server, handler.path, handler.wfile = self.server, '/', io.BytesIO()
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler._security_headers = Mock()
        handler._handle_job_export(job, {'is_admin': True})
        output = handler.wfile.getvalue().decode('utf-8-sig')
        self.assertIn('gts=0', output)
        self.assertIn('gold=?', output)
        self.assertIn('inventory_status=partial', output)

    def test_existing_sqlite_database_migrates_to_ban_default(self):
        import sqlite3
        path = Path(self.tmp.name) / 'legacy.db'
        old_schema = master._SCHEMA.replace("    check_mode TEXT NOT NULL DEFAULT 'ban',\n", '')
        with contextlib.closing(sqlite3.connect(path)) as conn:
            conn.executescript(old_schema)
            conn.execute('INSERT INTO jobs(created_at,total,chunk_size) VALUES(1,1,1)')
            conn.commit()
        store = master.LocalStore(path)
        try:
            self.assertEqual(store.fetchone('SELECT check_mode FROM jobs')[0], 'ban')
        finally:
            store._conn.close()

    def test_postgres_batch_query_and_update_keep_mixed_capabilities(self):
        pg = object.__new__(master.PostgreSQLStore)
        calls = []
        class Cursor:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def execute(self, sql, args):
                calls.append((sql, args))
                if 'WITH active' in sql:
                    self.rows = [(1, 1, 0, '', 'normal', 0, 'ban_inventory'),
                                 (2, 2, 0, '', 'normal', 0, 'ban')]
                else:
                    self.rows = [(0, 2, 2, '[]'), (1, 1, 1, '[]')]
            def fetchall(self): return self.rows
        conn = SimpleNamespace(transaction=contextlib.nullcontext, cursor=Cursor)
        pg._write_connection = lambda: contextlib.nullcontext(conn)
        results = pg.claim_chunks_batch([('old', 'normal', 180), ('new', 'normal', 180, True)])
        self.assertEqual([row[0][0] for row in results], [2, 1])
        self.assertIn("COALESCE(j.check_mode,'ban') AS check_mode", calls[0][0])
        self.assertEqual(calls[1][1][1:4], [0, 2, 'old'])
        self.assertEqual(calls[1][1][5:8], [1, 1, 'new'])

    def test_postgres_single_claim_filters_before_leasing(self):
        # Execute production UPDATE/FROM via the existing SQLite bridge.
        from test_master_claim_fastpath import ClaimFastPathTest
        helper = ClaimFastPathTest()
        helper.store = self.store
        pg, calls = helper.postgres_bridge()
        job = self.create('ban_inventory')
        with patch.object(master, '_now', return_value=100):
            self.assertIsNone(pg.claim_chunk('old', 'normal', 180)[0])
            row, _ = pg.claim_chunk('new', 'normal', 180, True)
        self.assertEqual(row[1], job)
        self.assertEqual(len(calls), 3)

    def test_stop_placeholder_retains_mode_and_unknown_values(self):
        job = self.create('ban_inventory')
        self.assertEqual(master._finalize_unresolved_job_accounts(self.store, job, 100), 1)
        row = json.loads(self.store.fetchone('SELECT row_json FROM results WHERE job_id=?', (job,))[0])
        self.assertEqual(row['check_mode'], 'ban_inventory')
        self.assertEqual(row['inventory_status'], 'stopped')
        self.assertNotIn('gts', row)


if __name__ == '__main__':
    unittest.main()

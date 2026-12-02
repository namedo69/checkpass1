"""Offline regressions from the AOV artifact comparison; no account traffic."""
import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

import garena_api_test_chrome1 as api
import kientuong_auth as auth


class CtnvRegressionTests(unittest.TestCase):
    def test_local_page_renders_safe_diagnostics(self):
        script = api.PAGE_TEMPLATE.split('<script>', 1)[1].split('</script>', 1)[0]
        checked = subprocess.run(['node', '--check'], input=script.replace('__TOKEN__', '"synthetic"'),
                                 text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        helper = script.split('function playerStatusText', 1)[1].split('async function postJson', 1)[0]
        fixture = {'status': 'CHƯA THỂ CHECK', 'kientuong_failure_reason': 'AUTH_DENIED',
                   'kientuong_failure_stage': 'OAUTH_LOGIN', 'kientuong_http_status': '403'}
        checked = subprocess.run(['node', '-e', 'function playerStatusText' + helper
            + ';console.log(playerStatusText(' + json.dumps(fixture) + '));'],
            text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn('Đăng nhập OAuth · HTTP 403', checked.stdout)

    def check(self, result):
        gate, stop = Mock(), Mock()
        gate.wait.return_value = True
        stop.wait.return_value = False
        with patch.object(api, 'run_api_tests', return_value=result) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            row = api.batch_check_one(api.BatchAccount(1, 'synthetic', 'unused'),
                                      None, 1, gate, stop)
        return row, run.call_count

    def test_role_level_is_read_and_exported(self):
        result = {'tcp': {'ok': True}, 'apis': {'kientuong_player': {
            'ok': True, 'body': {'data': {'player': {'role_level': 12, 'name': 'Test'}}}}}}
        row, count = self.check(result)
        self.assertEqual(count, 1)
        self.assertEqual((row['status'], row['level'], row['player_status']),
                         ('OK', '12', 'Bình thường'))
        self.assertEqual(row['result_type'], '')
        self.assertIn('Cấp độ: 12', api.format_user_output(result))

    def test_role_level_validation_does_not_invent_level(self):
        for level in (None, '', 0, -1, 31, True, 'unknown'):
            with self.subTest(level=level):
                self.assertEqual(api.kientuong_player_level({'role_level': level}), '')
        self.assertEqual(api.kientuong_player_level({'level': 0, 'role_level': '15'}), '15')

    def test_complete_probe_wins_over_empty_success_and_stale_grant(self):
        row, _ = self.check({'tcp': {'ok': True},
            'apis': {'kientuong_player': {'ok': True, 'body': {}}},
            'web_auth': {'kientuong': {'error': 'error_require_grant'}},
            'tcp_to_web_probe': {'account_to_kientuong_oauth': {'player_api': {
                'ok': True, 'body': {'player': {'level': 20}}}}}})
        self.assertEqual((row['status'], row['level'], row['player_status']),
                         ('OK', '20', 'Bình thường'))
        self.assertEqual(row['result_type'], '')

    def test_complete_player_wins_over_stale_tcp141(self):
        row, count = self.check({
            'tcp': {'ok': True, 'auth_flow': 'tcp439', 'tcp_oauth_rejection_result': 141},
            'apis': {'kientuong_player': {'ok': True, 'body': {'player': {'level': 20}}}},
        })
        self.assertEqual(count, 1)
        self.assertEqual((row['status'], row['result_type'], row['level'], row['player_status']),
                         ('OK', '', '20', 'Bình thường'))

    def test_network_and_incomplete_player_are_not_final_ctnv(self):
        for player in ({'ok': False, 'status': 0, 'error': 'timeout'},
                       {'ok': False, 'status': 503}, {'ok': False, 'status': 429},
                       {'ok': False, 'status': 422, 'body': {}},
                       {'ok': True, 'body': {}},
                       {'ok': True, 'body': {'player': {'level': 0}}}):
            with self.subTest(player=player):
                row, count = self.check({'tcp': {'ok': True},
                                        'apis': {'kientuong_player': player}})
                self.assertEqual((row['status'], row['result_type'], row['level']),
                                 ('CHƯA THỂ CHECK', 'Chưa thể check', ''))
                self.assertLessEqual(count, api.BATCH_MAX_ATTEMPTS)

    def test_existing_oauth_callback_does_not_login_or_grant_again(self):
        session = api.WebSession(1)
        callback = auth.CALLBACK + '?code=SYNTHETIC'
        session.request = Mock(side_effect=[
            (200, auth.CALLBACK, 'application/json', {'redirect_uri': callback}),
            (200, auth.CALLBACK, 'text/html', {})])
        with patch.object(session, '_credential_login') as login, \
                patch.object(api, 'code_grant') as grant:
            result, _ = session.oauth_callback('synthetic', 'unused', {
                'client_id': '100054', 'redirect_uri': auth.CALLBACK}, ensure_login=False)
        self.assertTrue(result['ok'])
        login.assert_not_called()
        grant.assert_not_called()
        self.assertEqual(session.request.call_count, 2)
        self.assertEqual(session.request.call_args.args[0], callback)

    def test_pending_reasons_do_not_mislabel_transport_as_auth_denial(self):
        cases = [
            ({'tcp_to_web_probe': {'status': 0, 'terminal_authorization': True,
                                  'error': 'sso_bridge_transport_failed'}},
             'SSO_BRIDGE', '', 'TRANSPORT', 'lỗi kết nối'),
            ({'apis': {'kientuong_player': {'ok': False, 'status': 403}}},
             'PLAYER', '403', 'AUTH_DENIED', 'phiên/quyền bị từ chối'),
            ({'apis': {'kientuong_player': {'ok': False, 'status': 429}}},
             'PLAYER', '429', 'RATE_LIMIT', ''),
            ({'apis': {'kientuong_player': {'ok': True, 'status': 200, 'body': {}}},
              'web_auth': {'kientuong': {'terminal_authorization': True}}},
             'PLAYER', '200', 'INCOMPLETE_PLAYER', 'chưa trả đủ'),
            ({'tcp_to_web_probe': {'account_to_kientuong_oauth': {
                'credential_login_called': True, 'credential_login_status': 403,
                'terminal_authorization': True}}},
             'OAUTH_LOGIN', '403', 'AUTH_DENIED', 'phiên/quyền bị từ chối'),
        ]
        for data, stage, status, reason, label in cases:
            with self.subTest(reason=reason, stage=stage):
                row, _ = self.check({'tcp': {'ok': True}, **data})
                public = api.public_batch_row(row)
                self.assertEqual(public['status'], 'CHƯA THỂ CHECK')
                self.assertEqual(public['kientuong_failure_stage'], stage)
                self.assertEqual(public['kientuong_http_status'], status)
                self.assertEqual(public['kientuong_failure_reason'], reason)
                if label:
                    self.assertIn(label, public['player_status'])

    def test_failure_diagnostics_never_copy_server_error_text(self):
        diagnostics = api.kientuong_failure_diagnostics({
            'web_auth': {'kientuong': {'error': 'SECRET_TOKEN', 'stage': 'SECRET_STAGE'}},
            'apis': {'kientuong_player': {'status': 503, 'body': {'error': 'SECRET_PASSWORD'}}}})
        self.assertNotIn('SECRET', str(diagnostics))
        self.assertEqual(diagnostics['kientuong_failure_reason'], 'HTTP_ERROR')

    def test_invalid_existing_callback_is_not_followed_or_replaced(self):
        for callback in ('https://evil.example/?code=x', auth.CALLBACK + '?code=x&code=y'):
            with self.subTest(callback=callback):
                session = api.WebSession(1)
                session.request = Mock(return_value=(200, auth.CALLBACK, 'application/json',
                                                     {'redirect_uri': callback}))
                with patch.object(session, '_credential_login') as login, \
                        patch.object(api, 'code_grant') as grant:
                    result, _ = session.oauth_callback('synthetic', 'unused', {
                        'client_id': '100054', 'redirect_uri': auth.CALLBACK}, ensure_login=False)
                self.assertFalse(result['ok'])
                self.assertEqual(session.request.call_count, 1)
                login.assert_not_called()
                grant.assert_not_called()


if __name__ == '__main__':
    unittest.main()

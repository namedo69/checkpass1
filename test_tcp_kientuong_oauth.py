"""Synthetic TCP 439/cookie flow only; no real accounts or network."""
import contextlib
import io
import json
import os
import threading
import unittest
import urllib.request
from unittest.mock import Mock, patch

import garena_api_test_chrome1 as api
import garena_tcp as tcp
from kientuong_auth import CALLBACK, OAuthRedirectGuard


CODE = 'SYNTHETIC-CODE-' + 'x' * 32


class TcpKientuongTests(unittest.TestCase):
    def client(self, reply=None):
        client = api.resilient_tcp_client_type(tcp)(timeout=1)
        client.uid, client.session_key = 123, b'k' * 16
        client._request = Mock(return_value=tcp._field_string(1, CODE) if reply is None else reply)
        return client

    def test_request_uses_current_session_and_exact_web_target_once(self):
        client = self.client(tcp._field_string(1, CODE) + tcp._field_string(2, CALLBACK))
        self.assertEqual(client.get_kientuong_code(), CODE)
        command, payload, key = client._request.call_args.args
        fields = tcp._parse_message(payload)
        self.assertEqual(command, 439)
        self.assertEqual(key, client.session_key)
        self.assertEqual(tcp._first_int(fields, 1), 100054)
        self.assertEqual(tcp._first_bytes(fields, 2).decode(), CALLBACK)
        self.assertEqual(tcp._first_int(fields, 3), 1)
        self.assertEqual(tcp._first_int(fields, 6), tcp.CLIENT_PLATFORM_ANDROID)
        with self.assertRaises(tcp.GarenaError):
            client.get_kientuong_code()
        self.assertEqual(client._request.call_count, 1)

    def test_denial_is_not_retried_and_never_echoed(self):
        for response in (tcp._field_string(5, 'PRIVATE_ERROR'),
                         tcp._field_string(1, '{"access_token":"PRIVATE"}'),
                         tcp._field_string(1, 'short'),
                         tcp._field_string(1, CODE) + tcp._field_string(1, CODE),
                         tcp._field_string(1, CODE) + tcp._field_string(2, 'https://evil.example/')):
            with self.subTest(response_length=len(response)):
                client = self.client(response)
                with self.assertRaises(tcp.GarenaError) as error:
                    client.get_kientuong_code()
                self.assertNotIn('PRIVATE', str(error.exception))
                with self.assertRaises(tcp.GarenaError):
                    client.get_kientuong_code()
                self.assertEqual(client._request.call_count, 1)

    def test_code_requires_tcp_login(self):
        client = self.client()
        client.session_key = None
        with self.assertRaises(tcp.GarenaError):
            client.get_kientuong_code()
        client._request.assert_not_called()

    def test_callback_redirect_chain_cannot_escape_service(self):
        guard = OAuthRedirectGuard()
        for source in (CALLBACK + '?code=' + CODE,
                       'https://kientuong.lienquan.garena.vn/intermediate'):
            for target in ('https://evil.example/', 'http://kientuong.lienquan.garena.vn/'):
                self.assertIsNone(guard.redirect_request(
                    urllib.request.Request(source), None, 302, '', {}, target))

    def test_transport_failure_cannot_repeat_command(self):
        client = self.client()
        client._request.side_effect = TimeoutError('PRIVATE')
        with self.assertRaises(TimeoutError):
            client.get_kientuong_code()
        with self.assertRaises(tcp.GarenaError):
            client.get_kientuong_code()
        self.assertEqual(client._request.call_count, 1)

    def run_flow(self, *, failure=None, reply=None, callback_status=200, player=None, stop=None):
        client = self.client(reply)
        if failure:
            client._request.side_effect = failure
        session = api.WebSession(1)
        session.request = Mock(return_value=(callback_status, CALLBACK, 'text/html', {}))
        session.api_result = Mock(return_value=player or {
            'ok': True, 'status': 200, 'body': {'player': {'level': 12}}})
        with patch.dict(os.environ, {'GARENA_KIENTUONG_AUTH_FLOW': 'tcp439'}), \
                patch.object(api, 'login_with_proxy_fallback', return_value=contextlib.nullcontext((client, 123))), \
                patch.object(api, 'WebSession', return_value=session) as web, \
                patch.object(api, 'legacy_account_sso_probe', side_effect=AssertionError('No SSO fallback')), \
                patch.object(api.time, 'sleep'), patch.object(api, 'trace_event'):
            result = api.run_api_tests(tcp, 'synthetic', 'PRIVATE_PASSWORD', 1, stop_event=stop)
        return result, client, session, web

    def test_validation_details_are_fixed_and_never_expose_response(self):
        cases = (
            (b'', 'CODE_FIELD_INVALID'),
            (b'\x0a\x7f', 'MALFORMED_RESPONSE'),
            (tcp._field_varint(1, 123), 'CODE_FIELD_INVALID'),
            (tcp._field_string(1, CODE) * 2, 'CODE_FIELD_INVALID'),
            (tcp._field_string(1, 'PRIVATE'), 'CODE_LENGTH_INVALID'),
            (tcp._field_bytes(1, b'\xffPRIVATE'), 'CODE_NON_ASCII'),
            (tcp._field_string(1, '{"access_token":"PRIVATE"}'), 'JSON_RESPONSE_NOT_CODE'),
            (tcp._field_string(1, 'https://example.invalid/PRIVATE'), 'URL_RESPONSE_NOT_CODE'),
            (tcp._field_string(1, CODE + ':PRIVATE'), 'CODE_CHARACTERS_INVALID'),
            (tcp._field_string(1, CODE) + tcp._field_bytes(2, b'\xffPRIVATE'), 'REDIRECT_NON_ASCII'),
            (tcp._field_string(1, CODE) + tcp._field_string(2, 'https://PRIVATE.invalid/'), 'REDIRECT_ORIGIN_MISMATCH'),
            (tcp._field_string(5, 'PRIVATE'), 'BODY_ERROR'),
        )
        for reply, expected in cases:
            with self.subTest(expected=expected):
                result, client, session, web = self.run_flow(reply=reply)
                self.assertEqual(result['tcp']['tcp_oauth_failure_detail'], expected)
                self.assertNotIn('PRIVATE', json.dumps(result))
                client._request.assert_called_once()
                web.assert_not_called()
                session.api_result.assert_not_called()

    def test_redirect_accepts_only_exact_callback_or_same_code_query(self):
        from kientuong_auth import tcp_code_redirect_failure
        # A server may return the registered URI or the completed callback URI.
        for redirect in ('', CALLBACK, CALLBACK + '?' + urllib.parse.urlencode({'code': CODE}),
                         CALLBACK + '?' + urllib.parse.urlencode({'code': 'a+' * 20})):
            code = 'a+' * 20 if 'a%2B' in redirect else CODE
            self.assertEqual(tcp_code_redirect_failure(redirect, code), '')
        for redirect, expected in (
                (CALLBACK + '?code=PRIVATE', 'REDIRECT_CODE_MISMATCH'),
                (CALLBACK + '?code=' + CODE + '&code=' + CODE, 'REDIRECT_QUERY_INVALID'),
                (CALLBACK + '?code=' + CODE + '&error=PRIVATE', 'REDIRECT_QUERY_INVALID'),
                (CALLBACK + '?code=' + CODE + '&state=PRIVATE', 'REDIRECT_QUERY_INVALID'),
                (CALLBACK + '?', 'REDIRECT_QUERY_INVALID'),
                (CALLBACK + '/', 'REDIRECT_PATH_MISMATCH'),
                (CALLBACK + '#PRIVATE', 'REDIRECT_FRAGMENT'),
                (CALLBACK + '#', 'REDIRECT_FRAGMENT'),
                (CALLBACK.replace('https:', 'http:'), 'REDIRECT_SCHEME_MISMATCH'),
                ('gop100054://auth/', 'REDIRECT_SCHEME_MISMATCH'),
                (CALLBACK.replace('.vn/', '.vn.evil.invalid/'), 'REDIRECT_ORIGIN_MISMATCH'),
                (CALLBACK.replace('https://', 'https://PRIVATE@'), 'REDIRECT_ORIGIN_MISMATCH'),
                (CALLBACK + '\n', 'REDIRECT_INVALID_URL'),
                (CALLBACK + '\\PRIVATE', 'REDIRECT_INVALID_URL')):
            with self.subTest(expected=expected):
                self.assertEqual(tcp_code_redirect_failure(redirect, CODE), expected)

    def test_full_callback_redirect_reaches_web_but_mismatches_never_do(self):
        callback = CALLBACK + '?' + urllib.parse.urlencode({'code': CODE})
        result, client, session, web = self.run_flow(
            reply=tcp._field_string(1, CODE) + tcp._field_string(2, callback))
        self.assertTrue(result['web_auth']['kientuong']['ok'])
        self.assertEqual(session.request.call_args.args[0], callback)
        web.assert_called_once()
        client._request.assert_called_once()
        for redirects, expected in (
                (tcp._field_string(2, CALLBACK) * 2, 'REDIRECT_FIELD_INVALID'),
                (tcp._field_varint(2, 1), 'REDIRECT_FIELD_INVALID'),
                (tcp._field_string(2, CALLBACK + '?code=PRIVATE'), 'REDIRECT_CODE_MISMATCH'),
                (tcp._field_string(2, 'gop100054://auth/'), 'REDIRECT_SCHEME_MISMATCH')):
            with self.subTest(expected=expected):
                result, client, session, web = self.run_flow(reply=tcp._field_string(1, CODE) + redirects)
                self.assertEqual(result['tcp']['tcp_oauth_failure_detail'], expected)
                web.assert_not_called()
                session.request.assert_not_called()
                client._request.assert_called_once()
                self.assertNotIn('PRIVATE', json.dumps(result))

    def test_header_success_with_invalid_body_using_real_packet_helpers(self):
        # Exercise real encrypt/decrypt, frame handling and protobuf parsing without sockets.
        module = api.tcp_ui.load_verified_tcp_module()
        for reply, expected in ((module._field_string(1, CODE), None),
                                (module._field_string(1, 'short'), 'CODE_LENGTH_INVALID'),
                                (b'\x0a\x7f', 'MALFORMED_RESPONSE')):
            with self.subTest(expected=expected):
                client = api.resilient_tcp_client_type(module)(timeout=1)
                client.uid, client.session_key = 123, b'k' * 16
                client.socket = Mock()
                client.socket.getpeername.return_value = ('127.0.0.1', 19000)
                packet = module._encode_packet(1, 439, reply, client.session_key)
                client._receive_exact = Mock(side_effect=(packet[:4], packet[4:]))
                with patch.object(api, 'trace_event') as trace:
                    if expected:
                        with self.assertRaises(module.GarenaError) as error:
                            client.get_kientuong_code()
                        self.assertEqual(error.exception.tcp_oauth_failure_detail, expected)
                    else:
                        self.assertEqual(client.get_kientuong_code(), CODE)
                response = [c.kwargs for c in trace.call_args_list if c.args == ('tcp_response',)]
                self.assertEqual(response[0]['code'], 0)
                client.socket.sendall.assert_called_once()

    def test_failure_detail_survives_batch_and_unknown_text_is_not_exposed(self):
        for injected, expected in (('CODE_LENGTH_INVALID', 'CODE_LENGTH_INVALID'),
                                   ('PRIVATE_SERVER_TEXT', 'REQUEST_FAILED')):
            failure = tcp.GarenaError('PRIVATE')
            failure.tcp_oauth_failure_detail = injected
            result, _, _, _ = self.run_flow(failure=failure)
            gate, stop = Mock(), Mock()
            gate.wait.return_value, stop.wait.return_value = True, False
            with patch.object(api, 'run_api_tests', return_value=result) as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                row = api.batch_check_one(api.BatchAccount(1, 'synthetic', 'PRIVATE'), tcp, 1, gate, stop)
            public = api.public_batch_row(row)
            self.assertEqual(public['tcp_oauth_failure_detail'], expected)
            self.assertEqual(public['status'], 'CHƯA THỂ CHECK')
            self.assertNotIn('PRIVATE', json.dumps(public))
            run.assert_called_once()

    def test_success_without_sso_or_web_password_login(self):
        result, client, session, web = self.run_flow()
        self.assertTrue(result['tcp']['ok'])
        self.assertTrue(result['tcp']['tcp_oauth_ok'])
        self.assertTrue(result['web_auth']['kientuong']['ok'])
        self.assertTrue(api.kientuong_player_has_level(result['apis']['kientuong_player']))
        self.assertEqual(session.request.call_count, 1)
        self.assertTrue(session.request.call_args.args[0].startswith(CALLBACK + '?code='))
        self.assertEqual(session.api_result.call_count, 1)
        self.assertNotIn(CODE, json.dumps(result))
        self.assertNotIn('PRIVATE_PASSWORD', json.dumps(result))
        self.assertEqual(client._request.call_count, 1)
        web.assert_called_once()

    def test_tcp_grant_denial_or_timeout_never_opens_web(self):
        denied = tcp.GarenaError('PRIVATE_SERVER_TEXT')
        denied.garena_rejected, denied.garena_command, denied.garena_result = True, 439, 3
        for failure in (denied, TimeoutError('PRIVATE_TIMEOUT')):
            result, client, session, web = self.run_flow(failure=failure)
            self.assertTrue(result['tcp']['ok'])
            self.assertTrue(result['web_auth']['kientuong']['terminal_authorization'])
            self.assertNotIn('PRIVATE', json.dumps(result))
            self.assertEqual(client._request.call_count, 1)
            web.assert_not_called()
            session.request.assert_not_called()
            stage = api.kientuong_failure_diagnostics(result)['kientuong_failure_stage']
            self.assertEqual(stage, 'TCP_OAUTH')

    def test_callback_rejection_never_reads_player(self):
        for status in (302, 401, 403, 429, 500):
            result, _, session, _ = self.run_flow(callback_status=status)
            self.assertFalse(result['web_auth']['kientuong']['ok'])
            session.api_result.assert_not_called()
            self.assertEqual(api.kientuong_failure_diagnostics(result)['kientuong_failure_stage'], 'CALLBACK')

    def test_player_challenge_stops_but_incomplete_player_is_bounded(self):
        for player, attempts in (({'ok': False, 'status': 403}, 1),
                                 ({'ok': False, 'status': 429}, 1),
                                 ({'ok': False, 'status': 200, 'body': {'error': 'error_captcha'}}, 1),
                                 ({'ok': True, 'status': 200, 'body': {}}, api.KIENTUONG_MAX_ATTEMPTS),
                                 ({'ok': False, 'status': 422, 'body': {}}, api.KIENTUONG_MAX_ATTEMPTS)):
            with self.subTest(player=player):
                result, client, session, _ = self.run_flow(player=player)
                self.assertEqual(session.api_result.call_count, attempts)
                self.assertEqual(client._request.call_count, 1)
                self.assertTrue(result['web_auth']['kientuong']['terminal_authorization'])
                self.assertFalse(result['web_auth']['kientuong'].get('no_character_confirmed'))

    def test_stopped_account_never_requests_code(self):
        stop = threading.Event()
        stop.set()
        result, client, _, web = self.run_flow(stop=stop)
        client._request.assert_not_called()
        web.assert_not_called()

    def test_login_failure_preserves_confirmation_rules_without_http(self):
        denied = tcp.GarenaError('PRIVATE_SERVER_TEXT')
        denied.garena_rejected, denied.garena_command, denied.garena_result = True, 0x101, 3
        with patch.dict(os.environ, {'GARENA_KIENTUONG_AUTH_FLOW': 'tcp439'}), \
                patch.object(api, 'login_with_proxy_fallback', side_effect=denied) as login, \
                patch.object(api, 'WebSession') as web:
            result = api.run_api_tests(tcp, 'synthetic', 'PRIVATE_PASSWORD', 1)
        self.assertFalse(result['tcp']['ok'])
        self.assertTrue(result['tcp']['credential_rejected'])
        self.assertEqual(result['tcp']['rejection_command'], 0x101)
        self.assertEqual(result['tcp']['rejection_result'], 3)
        self.assertNotIn('PRIVATE', json.dumps(result))
        web.assert_not_called()
        login.assert_called_once()

    def test_default_flow_routes_to_tcp439(self):
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(api, 'run_tcp_kientuong_tests', return_value={}) as run:
            api.run_api_tests(tcp, 'synthetic', 'unused', 1)
        run.assert_called_once_with(tcp, 'synthetic', 'unused', 1, stop_event=None)

    def test_batch_does_not_login_again_after_tcp_oauth_denial(self):
        denied = tcp.GarenaError('PRIVATE')
        denied.garena_rejected, denied.garena_result = True, 3
        result, _, _, _ = self.run_flow(failure=denied)
        gate, stop = Mock(), Mock()
        gate.wait.return_value, stop.wait.return_value = True, False
        with patch.object(api, 'run_api_tests', return_value=result) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            row = api.batch_check_one(api.BatchAccount(1, 'synthetic', 'PRIVATE'), tcp, 1, gate, stop)
        self.assertEqual(run.call_count, 1)
        public = api.public_batch_row(row)
        self.assertEqual(public['status'], 'CHƯA THỂ CHECK')
        self.assertEqual(public['auth_flow'], 'tcp439')
        self.assertEqual(public['tcp_oauth_rejection_result'], '3')
        self.assertNotIn('PRIVATE', json.dumps(public))

    def test_unknown_flow_fails_before_network(self):
        with patch.dict(os.environ, {'GARENA_KIENTUONG_AUTH_FLOW': 'typo'}), \
                patch.object(api, 'login_with_proxy_fallback') as login:
            with self.assertRaises(ValueError):
                api.run_api_tests(tcp, 'synthetic', 'unused', 1)
            login.assert_not_called()

    def test_tcp439_result141_is_final_ctnv_error_without_retry(self):
        denied = tcp.GarenaError('PRIVATE')
        denied.garena_rejected, denied.garena_command, denied.garena_result = True, 439, 141
        result, client, session, web = self.run_flow(failure=denied)
        gate, stop = Mock(), Mock()
        gate.wait.return_value, stop.wait.return_value = True, False
        credential = api.BatchAccount(1, 'synthetic', 'PRIVATE_PASSWORD')
        with patch.object(api, 'run_api_tests', return_value=result) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            row = api.batch_check_one(credential, tcp, 1, gate, stop)
        public = api.public_batch_row(row)
        run.assert_called_once()
        stop.wait.assert_not_called()
        client._request.assert_called_once()
        web.assert_not_called()
        session.api_result.assert_not_called()
        self.assertEqual((public['status'], public['result_type'], public['player_status']),
                         ('OK', 'Lỗi CTNV', 'Lỗi CTNV'))
        self.assertEqual(public['level'], '')
        self.assertEqual(public['check_attempts'], '1')
        self.assertEqual(public['tcp_login_ok'], '1')
        self.assertEqual(public['auth_flow'], 'tcp439')
        self.assertEqual(public['tcp_oauth_rejection_result'], '141')
        self.assertNotIn('PRIVATE', json.dumps(public))
        self.assertEqual(credential.password, '')

    def test_tcp141_rule_does_not_match_other_flows_or_failures(self):
        tcp_info = {'ok': True, 'auth_flow': 'tcp439', 'tcp_oauth_rejection_result': 141}
        self.assertTrue(api.kientuong_tcp141_ctnv_error({'tcp': tcp_info}))
        for changes in ({'ok': False}, {'auth_flow': 'web_sso'},
                        {'tcp_oauth_rejection_result': 3}, {'tcp_oauth_rejection_result': 0},
                        {'tcp_oauth_ok': True}, {'rate_limit_suspected': True}):
            with self.subTest(changes=changes):
                self.assertFalse(api.kientuong_tcp141_ctnv_error({'tcp': {**tcp_info, **changes}}))
        self.assertFalse(api.kientuong_tcp141_ctnv_error({
            'tcp': tcp_info, 'apis': {'kientuong_player': {'status': 429}}}))


if __name__ == '__main__':
    unittest.main()

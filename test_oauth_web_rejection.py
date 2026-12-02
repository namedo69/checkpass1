"""Offline evidence handling for web-worker OAuth denials; no account traffic."""
import json
import unittest
from unittest.mock import Mock, patch

import garena_api_test_chrome1 as api
import kientuong_auth as auth
import satellite_log_view as logs


class OAuthWebRejectionTests(unittest.TestCase):
    def test_response_categories_never_expose_arbitrary_server_values(self):
        for body, mime, kind, code in (
            ({'error': 'error_security'}, 'application/json', 'JSON', 'error_security'),
            ({'error': 'error_params'}, 'application/json; charset=utf-8', 'JSON', 'error_params'),
            ({'text_preview': '<html>PRIVATE_TOKEN</html>'}, 'text/html', 'HTML', 'UNKNOWN'),
            ({'error': 'PRIVATE_PASSWORD'}, 'text/plain', 'TEXT', 'UNKNOWN'),
            ({'error': ['PRIVATE_PASSWORD']}, 'application/json', 'JSON', 'UNKNOWN'),
        ):
            with self.subTest(kind=kind, code=code):
                result = auth.rejection_diagnostics(body, mime)
                self.assertEqual(result, {'response_kind': kind, 'upstream_code': code})
                self.assertNotIn('PRIVATE', json.dumps(result))

    def test_http_rejection_trace_is_safe_and_survives_buffer(self):
        session = api.WebSession(1)
        url = 'https://auth.garena.com/api/login?account=PRIVATE_USER&password=PRIVATE_PASS'
        session._request_once = Mock(return_value=(403, url, 'application/json',
                                                  {'error': 'error_security', 'token': 'PRIVATE_TOKEN'}))
        with patch('builtins.print'):
            session.request(url)
        entries = [e['data'] for e in logs._logs if e['data'].get('event') == 'http_rejected']
        self.assertTrue(entries)
        self.assertEqual(entries[-1]['stage'], 'OAUTH_LOGIN')
        self.assertEqual(entries[-1]['upstream_code'], 'error_security')
        self.assertEqual(entries[-1]['response_kind'], 'JSON')
        self.assertNotIn('PRIVATE', json.dumps(entries))

    def test_explicit_security_challenge_wins_over_generic_403(self):
        result = {'tcp_to_web_probe': {'account_to_kientuong_oauth': {
            'credential_login_called': True, 'credential_login_status': 403,
            'challenge_required': True, 'error': 'oauth_login_failed'}}}
        self.assertEqual(api.kientuong_failure_diagnostics(result)['kientuong_failure_reason'], 'CHALLENGE')

    def test_prelogin_denial_is_not_reported_as_credential_login(self):
        result = {'tcp_to_web_probe': {'account_to_kientuong_oauth': {
            'credential_login_called': True, 'credential_login_status': 403,
            'credential_login_stage': 'prelogin'}}}
        self.assertEqual(api.kientuong_failure_diagnostics(result)['kientuong_failure_stage'], 'OAUTH_PRELOGIN')


if __name__ == '__main__':
    unittest.main()

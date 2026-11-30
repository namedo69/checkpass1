"""Offline proxy control/transport tests. No provider keys or game logins."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT/'uplv_runtime/pve_backend'))
from uplv_auth_proxy import (AuthProxyBroker, KiotProvider, ProxyUnavailable,
                             ProxyNotAllocated, ProviderWait, timestamp, validate_route)
from uplv_auth_proxy_transport import AuthProxyClient, AuthProxyTransport


ROUTE = dict(host='8.8.8.8', port=1080, username='fixture', password='not-a-key')


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.now = 1000
        self.path = Path(self.directory.name)/'private/state.json'
        self.provider = Mock()
        self.provider.fetch.side_effect = lambda *args: dict(route=dict(ROUTE), next_at=0, expires_at=99999)
        self.broker = AuthProxyBroker(self.provider, self.path, ['key-id'], clock=lambda:self.now)

    def test_disabled_by_default_and_provider_requires_explicit_domain_confirmation(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(AuthProxyBroker.from_environment())
            os.environ['UPLV_AUTH_PROXY_ENABLED'] = '1'
            with self.assertRaises(ProxyUnavailable):
                AuthProxyBroker.from_environment()

    def test_only_master_has_key_and_replay_is_idempotent(self):
        reply = self.broker.acquire('owner', 'request')
        self.assertEqual(reply['proxy'], ROUTE)
        self.assertNotIn('key-id', json.dumps(reply))
        self.assertEqual(self.broker.acquire('owner', 'request'), reply)
        self.provider.fetch.assert_called_once_with(0, False)
        with self.assertRaises(ValueError):
            self.broker.acquire('wrong-owner', 'request')

    def test_rotation_waits_for_explicit_release_even_after_restart_or_timeout(self):
        self.broker.acquire('owner', 'request')
        self.now += 1000
        restored = AuthProxyBroker(self.provider, self.path, ['key-id'], clock=lambda:self.now)
        self.assertEqual(restored.acquire('peer', 'new')['reason'], 'auth_proxy_busy')
        self.provider.fetch.assert_called_once()
        restored.release('owner', 'request')
        self.now += 3
        self.assertNotIn('proxy', restored.acquire('peer', 'new'))
        self.assertEqual(self.provider.fetch.call_args.args, (0, True))
        self.now += 3
        self.assertIn('proxy', restored.acquire('peer', 'new'))
        self.assertEqual(self.provider.fetch.call_args.args, (0, False))

    def test_120seconds_and_provider_next_request_are_both_honored(self):
        self.provider.fetch.side_effect = lambda *args: dict(route=dict(ROUTE), next_at=1300, expires_at=99999)
        self.broker.acquire('owner', 'a')
        self.broker.release('owner', 'a')
        self.now = 1200
        self.broker.acquire('owner', 'b')
        self.provider.fetch.assert_called_once()
        self.broker.release('owner', 'b')
        self.now = 1300
        self.broker.acquire('owner', 'c')
        self.assertEqual(self.provider.fetch.call_args.args, (0, True))

    def test_denial_cooldown_not_cleared_by_scheduled_rotation(self):
        self.broker.acquire('owner', 'a')
        self.broker.release('owner', 'a', wait=1800)
        self.now = 2000
        self.assertNotIn('proxy', self.broker.acquire('peer', 'b'))
        self.provider.fetch.assert_called_once()
        self.now = 2800
        self.assertNotIn('proxy', self.broker.acquire('peer', 'b'))
        self.now += 3
        self.assertIn('proxy', self.broker.acquire('peer', 'b'))

    def test_start_spacing_can_use_second_key_immediately(self):
        broker = AuthProxyBroker(self.provider, self.path, ['a', 'b'], clock=lambda:self.now)
        self.assertIn('proxy', broker.acquire('one', 'a'))
        self.assertIn('proxy', broker.acquire('two', 'b'))
        self.assertNotIn('proxy', broker.acquire('three', 'c'))

    def test_many_auths_share_one_ip_without_120second_wait(self):
        replies = []
        for i in range(4):
            replies.append(self.broker.acquire('owner'+str(i), str(i)))
            self.assertIn('proxy', replies[-1])
            self.now += 2.5
        self.assertEqual(len(self.broker.slots[0]['permits']),4)
        self.provider.fetch.assert_called_once_with(0,False)
        self.assertNotIn('proxy',self.broker.acquire('fifth','5'))
        self.broker.release('owner0','0')
        self.assertIn('proxy',self.broker.acquire('fifth','5'))
        self.provider.fetch.assert_called_once()

    def test_rotation_drains_all_parallel_auths_and_blocks_new_starts(self):
        self.broker.acquire('one','a')
        self.now += 2.5
        self.broker.acquire('two','b')
        self.now = 1120
        self.assertNotIn('proxy',self.broker.acquire('three','c'))
        self.broker.release('one','a')
        self.assertNotIn('proxy',self.broker.acquire('three','c'))
        self.broker.release('two','b')
        self.assertNotIn('proxy',self.broker.acquire('three','c'))
        self.assertEqual(self.provider.fetch.call_args.args,(0,True))
        self.now += 3
        self.assertIn('proxy',self.broker.acquire('three','c'))

    def test_parallel_key_cooldown_blocks_admission_without_revoking_active_peer(self):
        self.broker.acquire('one','a')
        self.now += 2.5
        self.broker.acquire('two','b')
        self.broker.release('one','a',wait=300)
        self.now += 5
        self.assertNotIn('proxy',self.broker.acquire('three','c'))
        self.assertIn('b',self.broker.slots[0]['permits'])

    def test_parallel_limit_validation(self):
        for value in (0,17,True,'4'):
            with self.subTest(value=value), self.assertRaises(ProxyUnavailable):
                AuthProxyBroker(self.provider,self.path,['a'],max_parallel=value)

    def test_failed_provider_does_not_issue_direct_route_or_repeat_until_cooldown(self):
        self.provider.fetch.side_effect = ProxyUnavailable()
        self.assertNotIn('proxy', self.broker.acquire('owner', 'a'))
        self.assertNotIn('proxy', self.broker.acquire('owner', 'a'))
        self.provider.fetch.assert_called_once()

    def test_empty_key_allocates_only_after_documented_error_and_three_seconds(self):
        self.provider.fetch.side_effect = [ProxyNotAllocated(),
            dict(route=dict(ROUTE), next_at=1300, expires_at=99999),
            dict(route=dict(ROUTE), next_at=1300, expires_at=99999)]
        self.assertNotIn('proxy', self.broker.acquire('owner', 'a'))
        self.assertTrue(self.broker.slots[0]['needs_allocation'])
        restored = AuthProxyBroker(self.provider, self.path, ['key-id'], clock=lambda:self.now)
        self.now += 2.9
        self.assertNotIn('proxy', restored.acquire('owner', 'a'))
        self.provider.fetch.assert_called_once_with(0, False)
        self.now += .1
        self.assertNotIn('proxy', restored.acquire('owner', 'a'))
        self.assertEqual(self.provider.fetch.call_args.args, (0, True))
        self.assertFalse(restored.slots[0]['needs_allocation'])
        self.assertTrue(restored.slots[0]['reconcile_current'])
        self.now += 3
        self.assertIn('proxy',restored.acquire('owner','a'))
        self.assertFalse(restored.slots[0]['reconcile_current'])

    def test_provider_retry_after_blocks_allocation_and_rotation(self):
        self.provider.fetch.side_effect = ProviderWait(1800)
        self.assertNotIn('proxy', self.broker.acquire('owner', 'a'))
        self.now += 1799
        self.assertNotIn('proxy', self.broker.acquire('owner', 'a'))
        self.provider.fetch.assert_called_once_with(0, False)
        self.assertFalse(self.broker.slots[0]['needs_allocation'])

    def test_expired_saved_route_no_current_can_reallocate_after_provider_gap(self):
        self.broker.acquire('owner','a')
        self.broker.release('owner','a')
        slot=self.broker.slots[0]
        slot['reconcile_current']=True
        self.now += 200
        self.provider.fetch.side_effect=[ProxyNotAllocated(),
            dict(route=dict(ROUTE),next_at=1500,expires_at=99999),
            dict(route=dict(ROUTE),next_at=1500,expires_at=99999)]
        self.assertNotIn('proxy',self.broker.acquire('owner','b'))
        self.assertIsNone(slot['route'])
        self.assertTrue(slot['needs_allocation'])
        restored=AuthProxyBroker(self.provider,self.path,['key-id'],clock=lambda:self.now)
        self.now += 3
        self.assertNotIn('proxy',restored.acquire('owner','b'))
        self.assertEqual(self.provider.fetch.call_args.args,(0,True))
        self.now += 3
        self.assertIn('proxy',restored.acquire('owner','b'))

    def test_prepare_uses_durable_initial_allocation_without_issuing_permits(self):
        self.provider.fetch.side_effect = [ProxyNotAllocated(),
            dict(route=dict(ROUTE),next_at=1300,expires_at=99999)]
        self.assertTrue(self.broker.prepare()[0]['needs_allocation'])
        self.assertNotIn('fixture',str(self.broker.prepare()))
        self.provider.fetch.assert_called_once_with(0,False)
        self.now += 3
        restored=AuthProxyBroker(self.provider,self.path,['key-id'],clock=lambda:self.now)
        self.assertTrue(restored.prepare()[0]['password_socks5'])
        self.assertEqual(restored.slots[0]['permits'],{})
        self.assertEqual(self.provider.fetch.call_args.args,(0,True))

    def test_failed_provider_call_spacing_survives_restart_and_latency(self):
        def fail(*args):
            self.now += 15
            raise ProxyUnavailable()
        self.provider.fetch.side_effect=fail
        self.broker.acquire('owner','a')
        restored=AuthProxyBroker(self.provider,self.path,['key-id'],clock=lambda:self.now)
        restored.acquire('owner','b')
        self.provider.fetch.assert_called_once()
        self.assertGreaterEqual(restored.slots[0]['cooldown_until'],1025)

    def test_prepare_never_rotates_an_active_permit(self):
        self.broker.acquire('owner','a')
        self.now += 1000
        self.assertEqual(self.broker.prepare()[0]['active_permits'],1)
        self.provider.fetch.assert_called_once_with(0,False)

    def test_uncertain_allocation_reconciles_current_instead_of_rotating_again(self):
        self.provider.fetch.side_effect=[ProxyNotAllocated(),ProxyUnavailable(),
            dict(route=dict(ROUTE),next_at=1500,expires_at=99999)]
        self.broker.prepare()
        self.now += 3
        self.broker.prepare()
        self.assertEqual(self.provider.fetch.call_args.args,(0,True))
        self.now += 10
        restored=AuthProxyBroker(self.provider,self.path,['key-id'],clock=lambda:self.now)
        self.assertTrue(restored.prepare()[0]['password_socks5'])
        self.assertEqual(self.provider.fetch.call_args.args,(0,False))

    def test_successful_rotation_never_exposes_transitional_endpoint(self):
        temporary=dict(ROUTE,host='1.1.1.1')
        self.provider.fetch.side_effect=[dict(route=dict(ROUTE),next_at=0,expires_at=99999),
            dict(route=temporary,next_at=0,expires_at=99999),
            dict(route=dict(ROUTE),next_at=0,expires_at=99999)]
        self.broker.acquire('owner','a')
        self.broker.release('owner','a')
        self.now += 120
        self.assertNotIn('proxy',self.broker.acquire('owner','b'))
        self.assertEqual(self.broker.slots[0]['permits'],{})
        restored=AuthProxyBroker(self.provider,self.path,['key-id'],clock=lambda:self.now)
        self.now += 3
        self.assertEqual(restored.acquire('owner','b')['proxy'],ROUTE)
        self.assertEqual([c.args for c in self.provider.fetch.call_args_list],[(0,False),(0,True),(0,False)])

    def test_release_wrong_owner_rejected_and_duplicate_safe(self):
        self.broker.acquire('owner', 'a')
        with self.assertRaises(ValueError):
            self.broker.release('other', 'a')
        self.broker.release('owner', 'a')
        self.assertTrue(self.broker.release('owner', 'a')['duplicate'])

    def test_release_before_delayed_acquire_is_tombstoned_across_restart(self):
        self.broker.release('owner', 'late-request')
        restored = AuthProxyBroker(self.provider, self.path, ['key-id'], clock=lambda:self.now)
        self.assertEqual(restored.acquire('owner', 'late-request')['reason'],'auth_proxy_released')
        self.provider.fetch.assert_not_called()

    def test_private_state_write_precedes_reply_and_key_edits_fail_closed(self):
        self.broker.acquire('owner', 'a')
        self.assertIn('a', json.loads(self.path.read_text())[0]['permits'])
        with self.assertRaises(ProxyUnavailable):
            AuthProxyBroker(self.provider, self.path, ['different-key'])
        with patch.object(self.broker, 'save', side_effect=OSError('disk-full')):
            with self.assertRaises(OSError):
                self.broker.release('owner', 'a')

    def test_failed_permit_write_blocks_replay_and_later_rotation(self):
        self.broker.acquire('owner', 'a')
        self.now += 3
        with patch('uplv_auth_proxy.os.replace', side_effect=OSError('disk-full')):
            with self.assertRaises(ProxyUnavailable):
                self.broker.acquire('peer', 'b')
        for operation in (lambda:self.broker.acquire('peer','b'),
                          lambda:self.broker.release('owner','a')):
            with self.assertRaises(ProxyUnavailable):
                operation()
        self.now += 1000
        with self.assertRaises(ProxyUnavailable):
            self.broker.acquire('third','c')
        self.provider.fetch.assert_called_once()

    def test_failed_release_write_cannot_ack_retry_or_rotate(self):
        self.broker.acquire('owner','a')
        with patch('uplv_auth_proxy.os.replace', side_effect=OSError('disk-full')):
            with self.assertRaises(ProxyUnavailable):
                self.broker.release('owner','a',1800)
        with self.assertRaises(ProxyUnavailable):
            self.broker.release('owner','a',1800)
        saved = json.loads(self.path.read_text())
        self.assertIn('a',saved[0]['permits'])


class ProviderTests(unittest.TestCase):
    def test_post_body_not_query_and_password_mode(self):
        provider = KiotProvider(['synthetic-secret'])
        response = Mock(status=200)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps(dict(success=True, data=dict(host='8.8.8.8',
            socks5Port=1080, proxyUser='fixture', proxyPass='unused',
            expirationAt=1900000000000, ttc=120, ttl=900))).encode()
        opener = Mock()
        opener.open.return_value = response
        with patch('uplv_auth_proxy.urllib.request.build_opener', return_value=opener):
            self.assertEqual(provider.fetch(0, False)['route']['port'],1080)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, KiotProvider.BASE+'get-current')
        self.assertNotIn('synthetic-secret', request.full_url)
        self.assertEqual(json.loads(request.data)['authMode'], 'password')
        self.assertEqual(request.get_header('User-agent'), KiotProvider.USER_AGENT)
        self.assertNotIn('Mozilla', request.get_header('User-agent'))

    def fetch_payload(self, payload, rotate=False, status=200, headers=None):
        response = Mock(status=status, headers=headers or {})
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps(payload).encode()
        opener = Mock()
        opener.open.return_value = response
        with patch('uplv_auth_proxy.urllib.request.build_opener', return_value=opener), \
                patch('uplv_auth_proxy.time.time', return_value=1800000000):
            return KiotProvider(['synthetic-secret']).fetch(0, rotate)

    def payload(self, **changes):
        return dict(success=True, data=dict(host='8.8.8.8', socks5Port=1080,
            proxyUser='fixture', proxyPass='unused', expirationAt=1900000000000,
            ttc=120, **changes))

    def test_timestamps_accept_milliseconds_seconds_and_timezone_iso_only(self):
        self.assertEqual(timestamp(1800000000000),1800000000)
        self.assertEqual(timestamp(1800000000),1800000000)
        self.assertEqual(timestamp('2027-01-15T08:00:00Z'),1800000000)
        for value in (True, False, -1, 10**400, float('nan'), float('inf'), '2026-01-01', None):
            self.assertEqual(timestamp(value),0)

    def test_ttc_and_absolute_next_request_choose_later_deadline(self):
        data=self.fetch_payload(self.payload(nextRequestAt=1800000300000))
        self.assertEqual(data['expires_at'],1900000000)
        self.assertEqual(data['next_at'],1800000300)
        self.assertEqual(self.fetch_payload(self.payload())['next_at'],1800000120)

    def test_current_ttl_is_not_remaining_lifetime_and_unknown_rotation_time_rejected(self):
        payload=self.payload(ttl=900)
        del payload['data']['expirationAt']
        with self.assertRaises(ProxyUnavailable):self.fetch_payload(payload)
        self.assertEqual(self.fetch_payload(payload,rotate=True)['expires_at'],1800000900)
        payload=self.payload()
        del payload['data']['ttc']
        with self.assertRaises(ProxyUnavailable):self.fetch_payload(payload)

    def test_only_explicit_current_not_found_allows_initial_allocation(self):
        payload=dict(success=False,code=40001050,message='synthetic-secret')
        with self.assertRaises(ProxyNotAllocated):self.fetch_payload(payload)
        for code in (40400006,40001031,40001082,40001191):
            with self.assertRaises(ProxyUnavailable) as caught:
                self.fetch_payload(dict(success=False,code=code))
            self.assertNotIsInstance(caught.exception,ProxyNotAllocated)
        with self.assertRaises(ProxyUnavailable) as caught:self.fetch_payload(payload,status=403)
        self.assertNotIsInstance(caught.exception,ProxyNotAllocated)

    def test_provider_wait_preserves_retry_after_and_no_secret_exception(self):
        with self.assertRaises(ProviderWait) as caught:
            self.fetch_payload({},status=429,headers={'Retry-After':'1800'})
        self.assertEqual(caught.exception.seconds,1800)
        self.assertEqual(str(caught.exception),'Auth proxy unavailable')
        for code in (40001129,40001130,40001197):
            with self.assertRaises(ProviderWait) as caught:
                self.fetch_payload(dict(success=False,code=code))
            self.assertGreaterEqual(caught.exception.seconds,3)

    def test_http_error_retry_after_date_and_non_json_body(self):
        import io
        import urllib.error
        error=urllib.error.HTTPError(KiotProvider.BASE+'get-current',503,'unavailable',
            {'Retry-After':'Fri, 15 Jan 2027 08:30:00 GMT'},io.BytesIO(b'not JSON'))
        opener=Mock()
        opener.open.side_effect=error
        with patch('uplv_auth_proxy.urllib.request.build_opener',return_value=opener), \
                patch('uplv_auth_proxy.time.time',return_value=1800000000):
            with self.assertRaises(ProviderWait) as caught:
                KiotProvider(['synthetic-secret']).fetch(0,False)
        self.assertEqual(caught.exception.seconds,1800)

    def test_missing_proxy_error_from_new_does_not_authorize_more_allocation(self):
        with self.assertRaises(ProxyUnavailable) as caught:
            self.fetch_payload(dict(success=False,code=40001050),rotate=True,status=400)
        self.assertNotIsInstance(caught.exception,ProxyNotAllocated)

    def test_malformed_json_and_oversized_responses_are_redacted(self):
        for raw in (b'synthetic-secret',b'[]',b'x'*65537):
            response=Mock(status=200,headers={})
            response.__enter__=Mock(return_value=response)
            response.__exit__=Mock(return_value=False)
            response.read.return_value=raw
            opener=Mock()
            opener.open.return_value=response
            with patch('uplv_auth_proxy.urllib.request.build_opener',return_value=opener):
                with self.assertRaisesRegex(ProxyUnavailable,'^Auth proxy unavailable$'):
                    KiotProvider(['synthetic-secret']).fetch(0,False)

    def test_provider_error_never_leaks_key_or_body(self):
        with patch('uplv_auth_proxy.urllib.request.build_opener', side_effect=RuntimeError('secret raw body')):
            with self.assertRaisesRegex(ProxyUnavailable, '^Auth proxy unavailable$'):
                KiotProvider(['synthetic-secret']).fetch(0, True)

    def test_route_rejects_private_destinations_missing_password_and_url_injection(self):
        for changes in (dict(host='127.0.0.1'), dict(host='10.0.0.1'), dict(host='localhost'),
                        dict(host='https://external/'), dict(port=0), dict(password=''),
                        dict(username='bad\r\nheader')):
            with self.subTest(changes=changes), self.assertRaises(ProxyUnavailable):
                validate_route(dict(ROUTE, **changes))


class ControlPlaneTransportTests(unittest.TestCase):
    def test_worker_advertises_proxy_capability_for_rollout_audit(self):
        from uplv_satellite import Metrics
        self.assertEqual(Metrics().snapshot()['auth_proxy_protocol'],1)

    def test_proxy_api_uses_no_redirect_and_no_environment_proxy(self):
        import urllib.request
        from uplv_satellite import Client
        from uplv_auth_proxy import NoRedirect
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = response
        with patch('uplv_control_tls.urllib.request.build_opener',return_value=opener) as build, \
                patch('uplv_satellite.json.load',return_value=dict(ok=True)), \
                patch('uplv_satellite.urllib.request.urlopen') as direct:
            Client('https://master.example','fixture').post('auth-proxy/release',{})
        handlers = build.call_args.args
        self.assertTrue(any(isinstance(h,NoRedirect) for h in handlers))
        self.assertTrue(any(isinstance(h,urllib.request.ProxyHandler) and h.proxies == {} for h in handlers))
        self.assertIsNone(next(h for h in handlers if isinstance(h,NoRedirect)).redirect_request())
        direct.assert_not_called()

    def test_proxy_api_rejects_plaintext_or_embedded_credentials(self):
        from uplv_satellite import Client
        for url in ('http://master.example','https://user:password@master.example',
                    'https://master.example?token=unused','https://master.example#fragment'):
            with self.subTest(url=url),patch('uplv_satellite.urllib.request.urlopen') as io, \
                    self.assertRaises(ProxyUnavailable):
                Client(url,'fixture').post('auth-proxy/acquire',{})
            io.assert_not_called()

    def test_origin_socket_keeps_hostname_verification_and_does_not_patch_dns(self):
        import socket
        import ssl
        from uplv_control_tls import OriginHTTPSConnection
        original = socket.socket
        context = ssl.create_default_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
        context = Mock(wrap_socket=Mock(return_value=Mock()))
        raw = Mock()
        conn = OriginHTTPSConnection('check.sp1s.shop',origin_ip='160.236.192.49',context=context)
        with patch('uplv_control_tls.socket.create_connection',return_value=raw) as connect:
            conn.connect()
        self.assertEqual(connect.call_args.args[0],('160.236.192.49',443))
        context.wrap_socket.assert_called_once_with(raw,server_hostname='check.sp1s.shop')
        self.assertIs(socket.socket,original)

    def test_origin_certificate_failure_closes_socket_without_direct_fallback(self):
        import ssl
        from uplv_control_tls import OriginHTTPSConnection
        context = Mock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError('fixture')
        raw = Mock()
        conn = OriginHTTPSConnection('check.sp1s.shop',origin_ip='160.236.192.49',context=context)
        with patch('uplv_control_tls.socket.create_connection',return_value=raw) as connect:
            with self.assertRaises(ssl.SSLCertVerificationError):
                conn.connect()
        raw.close.assert_called_once()
        connect.assert_called_once()

    def test_origin_route_rejects_other_host_and_non_ip_override(self):
        import urllib.request
        from uplv_control_tls import OriginHTTPSHandler
        handler = OriginHTTPSHandler('check.sp1s.shop','160.236.192.49')
        with self.assertRaises(ProxyUnavailable):
            handler.https_open(urllib.request.Request('https://other.example/'))
        with self.assertRaises(ValueError):
            OriginHTTPSHandler('check.sp1s.shop','invalid-origin')

    def test_defaults_apply_only_to_known_master_and_preserve_overrides(self):
        from uplv_control_tls import proxy_control_settings
        self.assertEqual(proxy_control_settings('http://160.236.192.49:8761/',{}),
                         ('https://check.sp1s.shop','160.236.192.49'))
        self.assertEqual(proxy_control_settings('https://custom.example',{}),
                         ('https://custom.example',''))
        self.assertEqual(proxy_control_settings('http://160.236.192.49:8761/',
            {'UPLV_AUTH_PROXY_MASTER_URL':'https://other.example'}),('https://other.example',''))
        self.assertEqual(proxy_control_settings('https://check.sp1s.shop',
            {'UPLV_AUTH_PROXY_MASTER_ORIGIN_IP':''}),('https://check.sp1s.shop',''))

    def test_proxy_control_does_not_change_legacy_room_api_url(self):
        from uplv_satellite import Client
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        client = Client('http://legacy.example:8761','fixture',
                        auth_proxy_url='https://check.sp1s.shop',auth_proxy_origin='160.236.192.49')
        with patch('uplv_control_tls.open_control',return_value=response) as control, \
                patch('uplv_satellite.urllib.request.urlopen',return_value=response) as legacy, \
                patch('uplv_satellite.json.load',return_value=dict(ok=True)):
            client.post('auth-proxy/release',{})
            self.assertEqual(control.call_args.args[0].full_url,
                             'https://check.sp1s.shop/api/uplv/auth-proxy/release')
            self.assertEqual(control.call_args.kwargs['origin_ip'],'160.236.192.49')
            legacy.assert_not_called()
            client.post('heartbeat',{})
            self.assertEqual(legacy.call_args.args[0].full_url,'http://legacy.example:8761/api/uplv/heartbeat')


class ProxyClientTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.client = Mock()
        self.client.url = 'https://master.example'
        self.proxy = AuthProxyClient(self.client, self.directory.name)
        self.owner = dict(satellite_id='fixture', room_id='room', lease_token='unused')

    def test_acquire_durable_before_send_and_successful_release_removes_outbox(self):
        def post(action, body):
            self.assertEqual(len(list(Path(self.directory.name).glob('pending_proxy_*.json'))), 1)
            if action.endswith('acquire'):
                return dict(enabled=True, permit_id=body['request_id'], proxy=ROUTE, max_auth_seconds=90)
            return dict(ok=True)
        self.client.post.side_effect = post
        permit = self.proxy.acquire(self.owner, threading.Event(), Mock())
        self.proxy.flush()
        self.assertEqual(self.client.post.call_count,1, 'active auth cannot be released by spool')
        self.proxy.release(permit, 123)
        self.assertFalse(list(Path(self.directory.name).glob('pending_proxy_*.json')))
        self.assertEqual(self.client.post.call_args.args[1]['retry_after'],123)

    def test_disabled_master_cannot_cause_direct_fallback(self):
        self.client.post.return_value = dict(ok=True, enabled=False)
        with self.assertRaises(ProxyUnavailable):
            self.proxy.acquire(self.owner, threading.Event(), Mock())

    def test_public_plaintext_master_cannot_receive_proxy_credentials(self):
        self.client.url = 'http://master.example'
        with self.assertRaises(ProxyUnavailable):
            self.proxy.acquire(self.owner, threading.Event(), Mock())
        self.client.post.assert_not_called()

    def test_restart_flushes_uncertain_acquire_or_failed_release_without_auth_retry(self):
        self.client.post.return_value = dict(ok=True)
        path = Path(self.directory.name)/'pending_proxy_fixture.json'
        self.proxy.write(path, dict(self.owner, request_id='a'*32))
        restored = AuthProxyClient(self.client,self.directory.name)
        restored.flush()
        self.assertEqual(self.client.post.call_args.args[0], 'auth-proxy/release')
        self.assertFalse(path.exists())

    def test_restart_does_not_erase_unknown_cooldown_from_interrupted_auth(self):
        self.client.post.side_effect = lambda action,body: dict(ok=True,enabled=True,
            permit_id=body['request_id'],proxy=ROUTE,max_auth_seconds=90)
        permit = self.proxy.acquire(self.owner,threading.Event(),Mock())
        restored = AuthProxyClient(self.client,self.directory.name)
        self.client.post.reset_mock()
        restored.flush()
        self.client.post.assert_not_called()
        self.assertTrue(permit['path'].exists())

    def test_release_requires_positive_ack_and_keeps_wait_durable(self):
        path = Path(self.directory.name)/'pending_proxy_fixture.json'
        permit = dict(path=path,body=dict(self.owner,request_id='a'*32,auth_started=True))
        self.proxy.write(path,permit['body'])
        self.client.post.return_value = dict(ok=False)
        self.proxy.release(permit,1800)
        self.assertEqual(json.loads(path.read_text())['retry_after'],1800)
        self.proxy.flush()
        self.assertTrue(path.exists())
        self.client.post.return_value = dict(ok=True)
        self.proxy.flush()
        self.assertFalse(path.exists())

    def test_revoked_lease_does_not_poll_obsolete_acquire(self):
        from uplv_satellite import RevokedLease
        self.client.post.side_effect = [RevokedLease('Lease revoked'),dict(ok=True)]
        with self.assertRaises(RevokedLease):
            self.proxy.acquire(self.owner,threading.Event(),Mock())
        self.assertEqual([c.args[0] for c in self.client.post.call_args_list],
                         ['auth-proxy/acquire','auth-proxy/release'])

    def test_interrupted_auth_files_do_not_starve_ready_releases(self):
        root = Path(self.directory.name)
        for i in range(6):
            self.proxy.write(root/f'pending_proxy_0{i}.json',
                             dict(self.owner,request_id=str(i),auth_started=True))
        ready = root/'pending_proxy_z.json'
        self.proxy.write(ready,dict(self.owner,request_id='ready',release_ready=True,retry_after=10))
        self.client.post.return_value = dict(ok=True)
        self.proxy.flush()
        self.assertFalse(ready.exists())
        self.client.post.assert_called_once()


class TransportTests(unittest.TestCase):
    def test_all_three_auth_transports_share_one_route_without_global_patching(self):
        import requests
        import socket
        import socks
        original = socket.socket
        stop = threading.Event()
        with AuthProxyTransport(ROUTE, stop) as transport:
            session = transport.session()
            self.assertFalse(session.trust_env)
            self.assertEqual(session.proxies['http'], session.proxies['https'])
            self.assertTrue(session.proxies['https'].startswith('socks5h://'))
            fake_socket = Mock()
            with patch('socks.socksocket', return_value=fake_socket):
                client = transport.tcp_client()
                client.connect()
            self.assertEqual(fake_socket.set_proxy.call_args.args[:3], (socks.SOCKS5,'8.8.8.8',1080))
            self.assertTrue(fake_socket.set_proxy.call_args.kwargs['rdns'])
            self.assertIs(socket.socket, original)
            self.assertIn('web_session_factory', transport.login_options())
            self.assertIn('opener', transport.login_options())

    def test_session_rejects_redirect_tls_disable_and_non_auth_destinations(self):
        with AuthProxyTransport(ROUTE, threading.Event()) as transport:
            session = transport.session()
            for url, options in [('https://example.com',{}), ('https://100055.connect.garena.com',dict(verify=False)),
                                 ('https://100055.connect.garena.com',dict(allow_redirects=True))]:
                with self.assertRaises(ProxyUnavailable):
                    session.get(url, **options)

    def test_proxy_failure_redacted_no_direct_retry(self):
        with AuthProxyTransport(ROUTE, threading.Event()) as transport:
            session = transport.session()
            with patch('requests.Session.request', side_effect=OSError('proxy_password')) as request:
                with self.assertRaisesRegex(ProxyUnavailable, '^Auth proxy unavailable$'):
                    session.request('GET','https://100055.connect.garena.com',allow_redirects=False)
                request.assert_called_once()

    def test_stop_prevents_any_transport_io(self):
        from bridge.core._core_data.garena_tcp import AuthStopped
        stop = threading.Event();stop.set()
        with AuthProxyTransport(ROUTE,stop) as transport, patch('socks.socksocket') as socket:
            with self.assertRaises(AuthStopped):
                transport.tcp_client().connect()
            socket.assert_not_called()


class CoordinatorProxyTests(unittest.TestCase):
    def setUp(self):
        from test_uplv_screening_handoff import Store
        from uplv_coordinator import UpLvCoordinator
        self.store = Store()
        self.addCleanup(self.store.db.close)
        self.store.exec('CREATE TABLE app_settings (setting_key TEXT PRIMARY KEY,setting_value TEXT)')
        self.pool = UpLvCoordinator(self.store)
        self.pool.pool_create({'accounts':'\n'.join(f'proxy_fixture_{i}|unused' for i in range(10))})
        self.pool.auth_proxy = Mock()
        self.body = dict(satellite_id='offline',capacity=4,direct_game_protocol=1,
                         verify_protocol=1,auth_proxy_protocol=1)
        self.room = self.pool.claim(self.body)['room']
        self.request = dict(satellite_id='offline',room_id=self.room['id'],
            lease_token=self.room['lease_token'],request_id='a'*32)

    def test_activation_blocks_old_workers_and_marks_claim(self):
        self.assertTrue(self.room['auth_proxy_required'])
        self.assertEqual(self.pool.claim(dict(self.body,auth_proxy_protocol=0))['reason'],
                         'worker_upgrade_required')

    def test_wrong_owner_stop_expiry_and_old_versions_cannot_acquire(self):
        for changes in (dict(satellite_id='other'), dict(lease_token='wrong'),dict(versions=[1]*5)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.pool.auth_proxy_acquire(dict(self.request,**changes))
        self.store.exec('UPDATE uplv_rooms SET stop_requested=1 WHERE id=?',(self.room['id'],))
        with self.assertRaises(ValueError):
            self.pool.auth_proxy_acquire(self.request)
        self.pool.auth_proxy.acquire.assert_not_called()

    def test_provider_io_does_not_hold_coordinator_lock(self):
        released = []
        def acquire(*args):
            def contender():
                if self.pool.lock.acquire(False):
                    released.append(True)
                    self.pool.lock.release()
            thread = threading.Thread(target=contender)
            thread.start();thread.join(2)
            return dict(ok=True,enabled=True)
        self.pool.auth_proxy.acquire.side_effect = acquire
        self.pool.auth_proxy_acquire(self.request)
        self.assertEqual(released,[True])

    def test_release_after_room_reuse_still_reaches_owner_checked_broker(self):
        self.store.exec("UPDATE uplv_rooms SET lease_token='new-token' WHERE id=?",(self.room['id'],))
        self.pool.auth_proxy_release(dict(self.request,retry_after=1800))
        self.assertEqual(self.pool.auth_proxy.release.call_args.args[1:],('a'*32,1800))

    def test_stop_or_lease_reuse_during_provider_io_withholds_route(self):
        for sql in ("UPDATE uplv_rooms SET stop_requested=1 WHERE id=?",
                    "UPDATE uplv_rooms SET lease_token='replacement' WHERE id=?"):
            self.store.exec('UPDATE uplv_rooms SET stop_requested=0,lease_token=? WHERE id=?',
                            (self.request['lease_token'],self.room['id']))
            def acquire(*args):
                self.store.exec(sql,(self.room['id'],))
                return dict(ok=True,enabled=True,proxy=ROUTE,permit_id='a'*32)
            self.pool.auth_proxy.acquire.side_effect = acquire
            with self.subTest(sql=sql),self.assertRaises(ValueError):
                self.pool.auth_proxy_acquire(self.request)
            self.pool.auth_proxy.release.assert_not_called()


class EngineProxyTests(unittest.TestCase):
    def test_proxy_options_only_apply_to_auth_and_release_preserves_server_wait(self):
        from test_uplv_auth_gate import AuthEngineTests
        fixture = AuthEngineTests(methodName='test_stop_after_auth_prevents_game_and_discards_cache')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        proxy_client = Mock()
        permit = dict(reply=dict(proxy=ROUTE,max_auth_seconds=90))
        proxy_client.acquire.return_value = permit
        fixture.room.update(auth_proxy_required=True,_auth_proxy_client=proxy_client,
                            _auth_proxy_owner=dict(satellite_id='fixture',room_id='room',lease_token='unused'))
        fake_transport = Mock()
        fake_transport.__enter__ = Mock(return_value=fake_transport)
        fake_transport.__exit__ = Mock(return_value=False)
        fake_transport.login_options.return_value = dict(tcp_client_factory='proxy-tcp',
            opener='proxy-http',web_session_factory='proxy-web',stop_event=fixture.stop)
        error = RuntimeError('sensitive body')
        error.http_status,error.retry_after = 429,1800
        fixture.login.side_effect = error
        with patch('uplv_auth_proxy_transport.AuthProxyTransport',return_value=fake_transport):
            row = fixture.run_auth(lambda prepare,authenticate:prepare(0,'fixture0','unused'))
        self.assertTrue(row[3].startswith('terminal_rate_limit:'))
        self.assertEqual(fixture.login.call_args.kwargs['tcp_client_factory'],'proxy-tcp')
        self.assertGreater(proxy_client.release.call_args.args[1],1790)
        fixture.run_cs.assert_not_called()

    def test_missing_proxy_client_never_calls_direct_login(self):
        from test_uplv_auth_gate import AuthEngineTests
        fixture = AuthEngineTests(methodName='test_stop_after_auth_prevents_game_and_discards_cache')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.room['auth_proxy_required'] = True
        row = fixture.run_auth(lambda prepare,authenticate:prepare(0,'fixture0','unused'))
        fixture.login.assert_not_called()
        self.assertTrue(row[3].startswith('terminal_login:'))


if __name__ == '__main__':
    unittest.main()

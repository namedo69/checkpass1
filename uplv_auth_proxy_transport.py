"""Per-auth SOCKS5 transport. No global socket patch or game routing changes."""
import threading
import time
from urllib.parse import quote, urlsplit

from uplv_auth_proxy import ProxyUnavailable, validate_route


class AuthBudget:
    def __init__(self, stop, seconds=90):
        self.stop = stop
        self.deadline = time.monotonic() + min(90, max(1, seconds))

    def is_set(self):
        return self.stop.is_set() or time.monotonic() >= self.deadline


class GrantResponse:
    def __init__(self, response):
        self.response, self.headers = response, response.headers

    def getcode(self):
        return self.response.status_code

    def read(self, size):
        return self.response.raw.read(size, decode_content=False)

    def close(self):
        self.response.close()


class AuthProxyTransport:
    def __init__(self, route, stop, seconds=90):
        self.route = validate_route(route)
        self.stop = AuthBudget(stop, seconds)
        self.sessions = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        for session in self.sessions:
            session.close()
        self.sessions.clear()

    def check(self):
        from bridge.core._core_data.garena_tcp import check_auth_stop
        check_auth_stop(self.stop)

    def tcp_client(self, timeout=20):
        from bridge.core._core_data.garena_tcp import GarenaTcpClient, GARENA_HOST, GARENA_PORT
        transport = self

        class ProxiedGarenaClient(GarenaTcpClient):
            def connect(self):
                self.close()
                transport.check()
                try:
                    import socks
                    r = transport.route
                    self.socket = socks.socksocket()
                    self.socket.set_proxy(socks.SOCKS5, r['host'], r['port'], rdns=True,
                                          username=r['username'], password=r['password'])
                    self.socket.settimeout(min(timeout, 10))
                    self.socket.connect((GARENA_HOST, GARENA_PORT))
                    self.socket.settimeout(timeout)
                    transport.check()
                except Exception:
                    self.close()
                    transport.check()
                    raise ProxyUnavailable() from None
        return ProxiedGarenaClient(timeout=timeout)

    def session(self):
        import requests
        transport = self

        class AuthSession(requests.Session):
            def request(self, method, url, **kwargs):
                transport.check()
                target = urlsplit(url)
                if (target.scheme != 'https' or target.hostname != '100055.connect.garena.com'
                        or target.port not in (None, 443) or target.username or target.password):
                    raise ProxyUnavailable()
                if kwargs.get('allow_redirects', False) or kwargs.get('verify') is False:
                    raise ProxyUnavailable()
                kwargs.update(allow_redirects=False, verify=True)
                kwargs['proxies'] = dict(self.proxies)  # Caller cannot override route.
                kwargs['timeout'] = min(10, max(.1, transport.stop.deadline - time.monotonic()))
                try:
                    result = super().request(method, url, **kwargs)
                    transport.check()
                    return result
                except Exception:
                    transport.check()
                    raise ProxyUnavailable() from None
        r = self.route
        proxy = 'socks5h://{}:{}@{}:{}'.format(quote(r['username'], safe=''),
            quote(r['password'], safe=''), r['host'], r['port'])
        session = AuthSession()
        session.trust_env = False
        session.proxies = dict(http=proxy, https=proxy)
        # requests adapters default to no retries; maintain that explicitly.
        session.mount('https://', requests.adapters.HTTPAdapter(max_retries=0))
        self.sessions.append(session)
        return session

    def open_grant(self, request, timeout=10):
        session = self.session()
        response = session.request(request.get_method(), request.full_url,
            data=request.data, headers=dict(request.header_items()),
            timeout=timeout, stream=True, allow_redirects=False, verify=True)
        return GrantResponse(response)

    def login_options(self):
        return dict(tcp_client_factory=self.tcp_client, opener=self.open_grant,
                    web_session_factory=self.session, stop_event=self.stop)


class AuthProxyClient:
    """Durable acquire/release outbox; a lost response must not orphan rotation."""
    def __init__(self, client, state_dir):
        from pathlib import Path
        self.client, self.root = client, Path(state_dir)
        self.lock = threading.Lock()
        self.active = set()

    def acquire(self, room, stop, progress):
        import uuid
        # Proxy credentials must not cross the public plaintext master URL.
        # Activation requires a TLS control plane, even though legacy room
        # claims still support the existing HTTP deployment when proxy is off.
        control_url = getattr(self.client, 'auth_proxy_url', None)
        if not isinstance(control_url, str):
            control_url = getattr(self.client, 'url', None)
        if not isinstance(control_url, str) or urlsplit(control_url).scheme != 'https':
            raise ProxyUnavailable()
        request_id = uuid.uuid4().hex
        body = {k: room[k] for k in ('satellite_id', 'room_id', 'lease_token')}
        body.update(request_id=request_id, versions=list(room.get('versions', [0] * 5)))
        path = self.root / ('pending_proxy_' + request_id + '.json')
        with self.lock:
            self.write(path, body)
            self.active.add(path.name)
        try:
            while not stop.is_set():
                try:
                    reply = self.client.post('auth-proxy/acquire', body)
                except (OSError, ValueError, RuntimeError) as exc:
                    # Invalid ownership/version cannot become valid by polling
                    # the same obsolete lease. Keep release durable as usual.
                    from uplv_satellite import RevokedLease
                    if isinstance(exc, RevokedLease):
                        raise
                    if stop.wait(2):
                        break
                    continue
                if reply.get('enabled') is not True:
                    raise ProxyUnavailable()  # Never silently go direct.
                if reply.get('reason') == 'auth_proxy_released':
                    raise ProxyUnavailable()
                if reply.get('proxy') and reply.get('permit_id') == request_id:
                    # A restart cannot know the server wait from an interrupted
                    # auth. Do not auto-release that permit with an invented 0.
                    body['auth_started'] = True
                    self.write(path, body)
                    return dict(path=path, body=body, reply=reply)
                progress('[AUTH_WAIT] reason=proxy_queue; chờ master cấp proxy auth')
                if stop.wait(2):
                    break
            raise RuntimeError('Stopped')
        except BaseException:
            self.release(dict(path=path, body=body), 0)
            raise

    @staticmethod
    def write(path, body):
        import json
        import os
        temporary = path.with_suffix('.tmp')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf8') as stream:
            json.dump(body, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == 'posix':
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

    def release(self, permit, wait):
        path, body = permit['path'], dict(permit['body'], retry_after=wait, release_ready=True)
        with self.lock:
            self.write(path, body)
            try:
                if self.client.post('auth-proxy/release', body).get('ok') is not True:
                    raise ProxyUnavailable()
                path.unlink(missing_ok=True)
            except (OSError, ValueError, RuntimeError):
                pass
            finally:
                self.active.discard(path.name)

    def flush(self):
        import json
        with self.lock:
            attempted = 0
            for path in sorted(self.root.glob('pending_proxy_*.json')):
                if path.name in self.active:
                    continue
                try:
                    body = json.loads(path.read_text(encoding='utf8'))
                    if body.get('auth_started') and not body.get('release_ready'):
                        # Interrupted active auth needs operator-verified
                        # recovery, including any unknown upstream cooldown.
                        continue
                    if attempted >= 5:
                        break
                    attempted += 1
                    if self.client.post('auth-proxy/release', body).get('ok') is not True:
                        raise ProxyUnavailable()
                    path.unlink()
                except (OSError, ValueError, RuntimeError):
                    continue

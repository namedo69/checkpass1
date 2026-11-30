"""Master-only proxy keys and durable auth permits. Disabled unless configured.

Rotation is time-based, never an automatic response to an upstream denial.
Outstanding permits survive master restart and block rotation until released.
"""
from datetime import datetime
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import threading
import time
import urllib.request
import urllib.error
from email.utils import parsedate_to_datetime


class ProxyUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('Auth proxy unavailable')


class ProxyNotAllocated(ProxyUnavailable):
    """Only the documented current-proxy-not-found code permits initial allocation."""


class ProviderWait(ProxyUnavailable):
    def __init__(self, seconds):
        super().__init__()
        self.seconds = seconds


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def validate_route(route):
    """Only SOCKS5 TCP endpoints; never accept provider-supplied URLs/code."""
    if not isinstance(route, dict):
        raise ProxyUnavailable()
    host, port = route.get('host'), route.get('port')
    if (not isinstance(host, str) or len(host) > 253
            or not re.fullmatch(r'[A-Za-z0-9.-]+', host)
            or type(port) is not int or not 0 < port < 65536):
        raise ProxyUnavailable()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if '.' not in host or host.endswith(('.local', '.localhost')):
            raise ProxyUnavailable() from None
    else:
        if not address.is_global:
            raise ProxyUnavailable()
    result = dict(host=host, port=port)
    for field in ('username', 'password'):
        value = route.get(field, '')
        if not isinstance(value, str) or len(value) > 512 or any(c in value for c in '\r\n\0'):
            raise ProxyUnavailable()
        result[field] = value
    if not result['username'] or not result['password']:
        # Multi-worker access must not fight over a provider IP whitelist.
        raise ProxyUnavailable()
    return result


def timestamp(value):
    if type(value) in (int, float):
        try:
            valid = math.isfinite(value) and value > 0
        except OverflowError:
            valid = False
        if not valid:
            return 0
        return value / 1000 if value >= 100000000000 else float(value)
    if not isinstance(value, str):
        return 0
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return max(0, parsed.timestamp()) if parsed.tzinfo is not None else 0
    except (ValueError, OverflowError, OSError):
        return 0


class KiotProvider:
    BASE = 'https://api.kiotproxy.com/api/public/proxies/'
    USER_AGENT = 'CheckPass-UpLv/0.6.21 (+https://check.sp1s.shop; master API client)'

    def __init__(self, keys):
        self.keys = keys

    def fetch(self, index, rotate):
        started = time.time()
        request = urllib.request.Request(self.BASE + ('get-new' if rotate else 'get-current'),
            json.dumps(dict(keyValue=self.keys[index], authMode='password')).encode(),
            {'Content-Type': 'application/json', 'Accept': 'application/json',
             'User-Agent': self.USER_AGENT}, method='POST')
        try:
            # Never forward a key to a redirect; never read keys from query URLs.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            try:
                response = opener.open(request, timeout=10)
            except urllib.error.HTTPError as exc:
                response = exc
            with response:
                status = response.status
                if type(status) is not int:
                    status = response.code
                headers = response.headers
                raw = response.read(65537)
            if len(raw) > 65536:
                raise ProxyUnavailable()
            if status == 429 or status == 503:
                wait = headers.get('Retry-After', '')
                try:
                    seconds = float(wait)
                except (ValueError, TypeError):
                    try:
                        seconds = parsedate_to_datetime(wait).timestamp() - time.time()
                    except (ValueError, TypeError, OverflowError):
                        seconds = 10
                raise ProviderWait(max(3, seconds) if math.isfinite(seconds) else 10)
            # Never change methods/endpoints or allocate on an access denial.
            if status not in (200, 400, 404):
                raise ProxyUnavailable()
            payload = json.loads(raw)
            if payload.get('success') is not True:
                code = payload.get('code')
                if type(code) is int and code == 40001050 and not rotate:
                    raise ProxyNotAllocated()
                if type(code) is int and code in (40001129, 40001130, 40001197):
                    raise ProviderWait(3)
                raise ProxyUnavailable()
            if status != 200:
                raise ProxyUnavailable()
            data = payload['data']
            route = dict(host=data.get('host'), port=data.get('socks5Port'),
                         username=data.get('proxyUser', ''), password=data.get('proxyPass', ''))
            # Some packages return credentials only in host:port:user:password.
            if isinstance(data.get('socks5'), str):
                fields = data['socks5'].split(':', 3)
                if len(fields) == 4 and fields[1].isdigit():
                    route = dict(host=fields[0], port=int(fields[1]), username=fields[2], password=fields[3])
            route = validate_route(route)
            expires = timestamp(data.get('expirationAt'))
            # ttl is a maximum lifetime, not remaining lifetime of a current route.
            if not expires and rotate and type(data.get('ttl')) is int and data['ttl'] > 0:
                expires = started + data['ttl']
            if not expires:
                raise ProxyUnavailable()
            next_at = timestamp(data.get('nextRequestAt'))
            ttc = data.get('ttc')
            if type(ttc) in (int, float) and math.isfinite(ttc) and ttc >= 0:
                next_at = max(next_at, time.time() + ttc)
            if not next_at:
                raise ProxyUnavailable()
            return dict(route=route, next_at=next_at,
                        expires_at=expires)
        except ProxyUnavailable:
            raise
        except Exception:
            # Provider failures may embed keys/credentials in exception bodies.
            raise ProxyUnavailable() from None


class AuthProxyBroker:
    INTERVAL = 120
    MAX_AUTH_SECONDS = 90

    def __init__(self, provider, state_path, key_ids, clock=time.time, max_parallel=4):
        if type(max_parallel) is not int or not 1 <= max_parallel <= 16:
            raise ProxyUnavailable()
        self.provider, self.path, self.clock = provider, Path(state_path), clock
        self.max_parallel = max_parallel
        self.lock = threading.Lock()
        self.storage_failed = False
        self.slots = [dict(key_id=k, route=None, rotate_at=0, next_at=0, expires_at=0,
                            cooldown_until=0, next_auth_at=0, last_provider_at=0, needs_allocation=False,
                            reconcile_current=False,
                            permits={}, released={}) for k in key_ids]
        if self.path.exists():
            saved = json.loads(self.path.read_text(encoding='utf8'))
            if [s['key_id'] for s in saved] != list(key_ids):
                raise ProxyUnavailable()  # Never forget active permits on key edit.
            self.slots = saved
            for slot in self.slots:
                slot.setdefault('released', {})
                slot.setdefault('next_auth_at', 0)
                slot.setdefault('needs_allocation', False)
                slot.setdefault('last_provider_at', 0)
                slot.setdefault('reconcile_current', False)

    @classmethod
    def from_environment(cls):
        if os.environ.get('UPLV_AUTH_PROXY_ENABLED') != '1':
            return None
        if os.environ.get('UPLV_KIOTPROXY_CONFIRMED') != 'kiotproxy.com':
            raise ProxyUnavailable()
        try:
            keys = json.loads(Path(os.environ['UPLV_KIOTPROXY_KEYS_FILE']).read_text(encoding='utf8'))
            if (not isinstance(keys, list) or not keys or len(keys) > 100
                    or any(not isinstance(k, str) or not re.fullmatch(r'K[A-Za-z0-9]{16,128}', k) for k in keys)
                    or len(keys) != len(set(keys))):
                raise ProxyUnavailable()
            return cls(KiotProvider(keys), os.environ['UPLV_AUTH_PROXY_STATE_FILE'],
                       [hashlib.sha256(k.encode()).hexdigest() for k in keys],
                       max_parallel=int(os.environ.get('UPLV_AUTH_PROXY_MAX_PARALLEL', '4')))
        except Exception:
            raise ProxyUnavailable() from None

    def save(self):
        # A failed write leaves in-memory state uncertain. Do not acknowledge
        # retries or rotate using it, even if the disk later becomes writable.
        try:
            self._save()
        except Exception:
            self.storage_failed = True
            raise ProxyUnavailable() from None

    def _save(self):
        # Credentials/permit owners are private state, never app_settings/UI.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + '.tmp')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf8') as stream:
            json.dump(self.slots, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.path)
        if os.name == 'posix':
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

    def _refresh(self, index, slot):
        """Persist call spacing before I/O, including failed/uncertain requests."""
        now = self.clock()
        if (not slot['reconcile_current'] and slot['route'] is not None
                and now < max(slot['rotate_at'], slot['next_at'])):
            return
        if slot['permits'] or now < slot['last_provider_at'] + 3:
            raise ProviderWait(max(3, slot['last_provider_at'] + 3 - now))
        rotate = not slot['reconcile_current'] and (slot['route'] is not None or slot['needs_allocation'])
        slot['last_provider_at'] = now
        # An interrupted get-new may already have changed the provider route.
        # Reconcile through get-current on retry, never rotate again blindly.
        slot['reconcile_current'] = True
        slot['needs_allocation'] = False
        self.save()
        data = self.provider.fetch(index, rotate)
        slot.update(data, rotate_at=self.clock() + self.INTERVAL,
                    needs_allocation=False, reconcile_current=rotate)
        if rotate:
            # The live provider can return a transitional host from get-new.
            # Confirm the resulting endpoint with current after the API gap.
            slot['cooldown_until'] = max(slot['cooldown_until'], self.clock() + 3)
        self.save()
        if rotate:
            raise ProviderWait(3)

    def _provider_failure(self, slot, exc):
        if self.storage_failed:
            raise ProxyUnavailable()
        if isinstance(exc, ProxyNotAllocated):
            if not slot['permits']:
                # The provider can expire a previously allocated route while
                # master is disabled. Its explicit no-current response also
                # authorizes reallocation; never keep serving the stale route.
                slot.update(route=None, expires_at=0, rotate_at=0, next_at=0)
                slot['needs_allocation'] = True
                slot['reconcile_current'] = False
            wait = 3
        else:
            wait = exc.seconds if isinstance(exc, ProviderWait) else 10
        slot['cooldown_until'] = max(slot['cooldown_until'], self.clock() + wait)
        self.save()

    def prepare(self):
        """Operator preflight without permits/auth. Uses the same durable state.

        One provider call/key/invocation: an unallocated key can only be allocated
        by a later invocation after its documented current-not-found response.
        This must never run alongside a service owning this state/key set.
        """
        with self.lock:
            if self.storage_failed:
                raise ProxyUnavailable()
            result = []
            for index, slot in enumerate(self.slots):
                if self.clock() >= slot['cooldown_until'] and not slot['permits']:
                    try:
                        self._refresh(index, slot)
                    except ProxyUnavailable as exc:
                        self._provider_failure(slot, exc)
                result.append(dict(key_index=index + 1,
                    password_socks5=slot['route'] is not None,
                    awaiting_current_confirmation=slot['reconcile_current'],
                    admission_lifetime_ok=(not slot['reconcile_current'] and
                        slot['expires_at'] - self.clock() > self.MAX_AUTH_SECONDS + 10),
                    needs_allocation=slot['needs_allocation'], active_permits=len(slot['permits'])))
            return result

    def acquire(self, owner, request_id):
        # Provider network calls use this separate lock, never coordinator lock.
        with self.lock:
            if self.storage_failed:
                raise ProxyUnavailable()
            now = self.clock()
            for slot in self.slots:
                if request_id in slot['released']:
                    if slot['released'][request_id] != owner:
                        raise ValueError('Proxy request belongs to another lease')
                    return dict(ok=True, enabled=True, reason='auth_proxy_released', retry_after=2)
                permit = slot['permits'].get(request_id)
                if permit:
                    if permit['owner'] != owner:
                        raise ValueError('Proxy request belongs to another lease')
                    return self.reply(slot, request_id)
            for index, slot in enumerate(self.slots):
                if (len(slot['permits']) >= self.max_parallel
                        or now < max(slot['cooldown_until'], slot['next_auth_at'])):
                    continue
                # Rotation drains only when actually allowed/due. Until then,
                # many sequential/concurrent accounts can use the same IP.
                # Stop admitting new flows once due so a busy key can drain.
                if slot['permits'] and now >= max(slot['rotate_at'], slot['next_at']):
                    continue
                try:
                    self._refresh(index, slot)
                    if slot['expires_at'] - self.clock() <= self.MAX_AUTH_SECONDS + 10:
                        continue
                    slot['permits'][request_id] = dict(owner=owner, started_at=self.clock())
                    slot['next_auth_at'] = self.clock() + 2.5
                    self.save()  # Persist before giving any worker the endpoint.
                    return self.reply(slot, request_id)
                except ProxyUnavailable as exc:
                    self._provider_failure(slot, exc)
            return dict(ok=True, enabled=True, reason='auth_proxy_busy', retry_after=2)

    @staticmethod
    def reply(slot, request_id):
        return dict(ok=True, enabled=True, permit_id=request_id,
                    proxy=dict(slot['route']), max_auth_seconds=90)

    def release(self, owner, request_id, wait=0):
        with self.lock:
            if self.storage_failed:
                raise ProxyUnavailable()
            for slot in self.slots:
                permit = slot['permits'].get(request_id)
                if not permit:
                    continue
                if permit['owner'] != owner:
                    raise ValueError('Proxy request belongs to another lease')
                # Cooldowns survive rotation, so switching IP never clears a
                # server rejection wait shared by workers using this key.
                slot['cooldown_until'] = max(slot['cooldown_until'], self.clock() + wait,
                                              permit['started_at'] + 2.5)
                del slot['permits'][request_id]
                slot['released'][request_id] = owner
                self.save()
                return dict(ok=True)
            # Tombstone even an uncertain acquire: a delayed HTTP request must
            # not receive a fresh permit after its worker already released it.
            existing = next((s for s in self.slots if request_id in s['released']), None)
            if existing and existing['released'][request_id] != owner:
                raise ValueError('Proxy request belongs to another lease')
            if not existing:
                self.slots[0]['released'][request_id] = owner
                self.save()
            return dict(ok=True, duplicate=True)


def permit_owner(body):
    fields = [str(body.get(k, '')) for k in ('satellite_id', 'room_id', 'lease_token')]
    if not all(fields) or any(len(f) > 200 for f in fields):
        raise ValueError('Invalid proxy lease')
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


class AuthProxyCoordinator:
    def _validate_auth_proxy_lease(self, body):
        row = self.owned(body)
        self.check_versions(body)
        lease = self.store.fetchone('SELECT lease_until FROM uplv_rooms WHERE id=?', (body['room_id'],))
        job = self.store.fetchone('SELECT j.status FROM uplv_jobs j JOIN uplv_rooms r ON r.job_id=j.id WHERE r.id=?', (body['room_id'],))
        if row[2] != 'running' or row[3] or lease[0] <= time.time() or job[0] != 'open':
            raise ValueError('Lease không hợp lệ cho proxy auth')

    def auth_proxy_acquire(self, body):
        request_id = str(body.get('request_id', ''))
        if not re.fullmatch(r'[a-f0-9]{32}', request_id):
            raise ValueError('Invalid proxy request')
        with self.lock:
            self._validate_auth_proxy_lease(body)
        if self.auth_proxy is None:
            return dict(ok=True, enabled=False)
        try:
            reply = self.auth_proxy.acquire(permit_owner(body), request_id)
            try:
                # Provider I/O must not pin the coordinator lock, but STOP or
                # lease reuse during that I/O must not disclose a new route.
                with self.lock:
                    self._validate_auth_proxy_lease(body)
            except ValueError:
                # A replay may already have delivered this permit before STOP.
                # Only the worker can prove auth has ended and supply its wait;
                # keep the permit until its durable release reaches the broker.
                raise
            return reply
        except ProxyUnavailable:
            return dict(ok=True, enabled=True, reason='auth_proxy_unavailable', retry_after=10)

    def auth_proxy_release(self, body):
        request_id = str(body.get('request_id', ''))
        if not re.fullmatch(r'[a-f0-9]{32}', request_id):
            raise ValueError('Invalid proxy request')
        # Release must still work after room STOP/expiry/reuse; broker checks
        # original owner digest, not mutable current room ownership.
        if self.auth_proxy is None:
            return dict(ok=True)
        from uplv_auth_policy import nonnegative_number
        wait = nonnegative_number(body.get('retry_after', 0))
        return self.auth_proxy.release(permit_owner(body), request_id, wait)

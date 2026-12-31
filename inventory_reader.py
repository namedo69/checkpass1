"""Optional read-only inventory; no Windows executable or UpLv runner."""
from functools import lru_cache
import threading
import time

CHECK_MODES = ('ban', 'ban_inventory', 'ban_rank')
INVENTORY_FIELDS = ('gts', 'gs', 'gold', 'ruby')
INVENTORY_STATUSES = ('ok', 'partial', 'unavailable', 'skipped', 'stopped')
ITEM_IDS = {'gts': 11005180, 'gs': 11001396}
INVENTORY_MAX_ATTEMPTS = 25
INVENTORY_ATTEMPT_SECONDS = 30
INVENTORY_RETRY_DELAYS = (2, 4)


def _trace_failure(stage, error=None):
    """Only bounded categories/numeric codes; never vendor text or identities."""
    from satellite_log_view import trace_event
    fields = {'stage': stage}
    if error is not None:
        known = {'AuthenticationError', 'LoginRejected', 'GameLoginRestricted',
                 'TimeoutError', 'ConnectionError', 'OSError', 'ValueError',
                 'RuntimeError', 'Stopped', 'SSLError'}
        name = type(error).__name__
        fields['error_class'] = name if name in known else 'OtherError'
        code = getattr(error, 'code', None)
        if type(code) is int and -(2**31) <= code < 2**32:
            fields['code'] = code
        auth_stage = getattr(error, 'auth_stage', None)
        if auth_stage in ('resolve', 'connect', 'prepare', 'login', 'oauth', 'sale', 'msdk', 'game_login'):
            fields['stage'] = stage + ':' + auth_stage
        category = getattr(error, 'category', None)
        if category in ('tls', 'timeout', 'connection', 'rejected', 'unknown', 'schema'):
            fields['response_kind'] = category
    trace_event('inventory_failure', **fields)


def _retryable_inventory_error(error):
    """Retry transport failures, not invalid templates, TLS or explicit denials."""
    import ssl
    from requests.exceptions import SSLError
    if isinstance(error, (ssl.SSLError, SSLError)):
        return False
    category = getattr(error, 'category', None)
    if category in ('tls', 'rejected', 'schema'):
        return False
    if type(getattr(error, 'code', None)) is int:
        return False
    retryable = getattr(error, 'retryable', None)
    if category in ('timeout', 'connection'):
        return retryable is not False
    # Vendor sometimes returns an untyped failure without a stage/code. The
    # bounded retry is intentional; never infer invalid credentials from it.
    if category == 'unknown':
        return True
    if retryable is False:
        return False
    return isinstance(error, (TimeoutError, ConnectionError, OSError))


@lru_cache(maxsize=1)
def runtime_available():
    """Validate imports/vendor hashes without an account or a network call."""
    try:
        import hashlib
        from inventory_runtime.account_runtime.loader import load
        from inventory_runtime.account_runtime import loader
        from inventory_runtime.account_session import AccountSession
        from inventory_runtime.rank import decode_rank
        from inventory_runtime.rank_reader import make_rank_session
        for name in ('proxy_support', 'garena_auth', 'msdk_auth'):
            load(name)
        raw_config = (loader.ROOT / 'protocol_config.json').read_bytes()
        if hashlib.sha256(raw_config).hexdigest() != loader._MANIFEST['files']['protocol_config.json']:
            return False
        return True
    except Exception:
        return False


def make_session(stop, *, include_inventory=True):
    from inventory_runtime.account_session import AccountSession
    from inventory_runtime.balances import decode_balances
    from inventory_runtime.core_reconstruction.reward_codec import read_inventory
    from inventory_runtime.login_profile import inventory_login_config

    class ReadOnlySession(AccountSession):
        ALLOWED = frozenset({1002, 1041, 1108, 1261, 5307})

        def __init__(self):
            super().__init__(stop)
            self.config = inventory_login_config(self.config)
            self.values = {key: None for key in INVENTORY_FIELDS}
            self.bag_known = False
            self.received_count = 0

        def send_game(self, msg, body=b'', ack=None):
            if msg not in self.ALLOWED or (msg == 1108 and body != b'\0'):
                raise RuntimeError('Read-only inventory command blocked')
            return super().send_game(msg, body, ack=ack)

        def receive_game(self, *args, **kwargs):
            msg, body, seq = super().receive_game(*args, **kwargs)
            self.received_count += 1
            if self.received_count > 4096:
                raise ValueError('Inventory receive limit exceeded')
            if include_inventory and msg == 1003:
                try:
                    balances = decode_balances(body)
                    self.values.update({key: balances[key] for key in ('gold', 'ruby')})
                except ValueError:
                    pass
            elif include_inventory and msg == 1109:
                self.bag_known = False
                self.values.update(gts=None, gs=None)
                # Additions (1102) do not establish a complete bag snapshot.
                rows = read_inventory(body)
                if len({row['unique_id'] for row in rows}) != len(rows):
                    raise ValueError('Ambiguous inventory snapshot')
                self.values.update({key: sum(row['count'] for row in rows
                                            if row['item_id'] == item)
                                    for key, item in ITEM_IDS.items()})
                self.bag_known = True
            return msg, body, seq

    return ReadOnlySession()


def _read_inventory_attempt(account, password, stop_event, deadline, session_factory):
    """One fresh session; return only validated values and a private retry flag."""
    values = {key: None for key in INVENTORY_FIELDS}
    local_stop = threading.Event()
    finished = threading.Event()
    session = None
    stage = 'runtime'
    retryable = False
    watcher = None

    def watch():
        while not finished.wait(0.1):
            if (stop_event is not None and stop_event.is_set()) or time.monotonic() >= deadline:
                local_stop.set()
                try:
                    session.close()
                except Exception:
                    pass
                return

    try:
        if stop_event is not None and stop_event.is_set():
            return {**values, 'inventory_status': 'stopped'}, False
        if session_factory is None and not runtime_available():
            _trace_failure(stage)
            return {**values, 'inventory_status': 'unavailable'}, False
        stage = 'session'
        session = (session_factory or make_session)(local_stop)
        watcher = threading.Thread(target=watch, name='inventory-deadline', daemon=True)
        watcher.start()
        stage = 'authenticate'
        session.authenticate(account, password)
        if not local_stop.is_set():
            stage = 'lobby'
            session.connect()
        if not local_stop.is_set() and not session.bag_known:
            stage = 'bag_query'
            # Verified read-only bag query from the handoff reference.
            session.send_game(1108, b'\0')
        while not local_stop.is_set() and not session.bag_known and time.monotonic() < deadline:
            stage = 'bag_receive'
            session.receive_game(deadline)
        if local_stop.is_set() and not (stop_event is not None and stop_event.is_set()):
            retryable = True
    except Exception as error:
        # Vendor/server messages can contain credentials or tokens.
        _trace_failure(stage, error)
        retryable = _retryable_inventory_error(error) or (
            local_stop.is_set() and time.monotonic() >= deadline)
    finally:
        finished.set()
        if session is not None:
            for key, value in session.values.items():
                if key in values and type(value) is int and value >= 0:
                    values[key] = value
            try:
                session.close()
            except Exception:
                # Cleanup failure cannot erase already validated inventory.
                _trace_failure('close')
            session.identity = None
            session.cipher = None
        if watcher is not None:
            watcher.join(timeout=0.5)
    status = ('stopped' if stop_event is not None and stop_event.is_set() else
              'ok' if all(value is not None for value in values.values()) else
              'partial' if any(value is not None for value in values.values()) else 'unavailable')
    return {**values, 'inventory_status': status}, retryable


def read_inventory(account, password, stop_event=None, timeout=None, *, session_factory=None):
    """At most 25 read-only attempts, with no overall elapsed-time deadline.

    Keep the best single snapshot (including verified zeros), never add counts
    across sessions or change the independently established ban conclusion.
    timeout, if supplied, limits each session, not the complete retry sequence.
    """
    from satellite_log_view import trace_event
    attempt_seconds = (INVENTORY_ATTEMPT_SECONDS if timeout is None else
                       min(INVENTORY_ATTEMPT_SECONDS, max(1, timeout)))
    best = {**{key: None for key in INVENTORY_FIELDS}, 'inventory_status': 'unavailable'}
    wait_event = stop_event if stop_event is not None else threading.Event()
    for attempt in range(1, INVENTORY_MAX_ATTEMPTS + 1):
        if wait_event.is_set():
            best['inventory_status'] = 'stopped'
            break
        result, retryable = _read_inventory_attempt(account, password, stop_event,
            time.monotonic() + attempt_seconds, session_factory)
        known = lambda row: sum(row[key] is not None for key in INVENTORY_FIELDS)
        if known(result) >= known(best):
            best = result
        trace_event('inventory_attempt_result', attempt=attempt, status=result['inventory_status'])
        if result['inventory_status'] == 'stopped' or wait_event.is_set():
            best['inventory_status'] = 'stopped'
            break
        if result['inventory_status'] == 'ok' or not retryable or attempt >= INVENTORY_MAX_ATTEMPTS:
            break
        delay = INVENTORY_RETRY_DELAYS[min(attempt - 1, len(INVENTORY_RETRY_DELAYS) - 1)]
        trace_event('inventory_retry', attempt=attempt + 1, retry_seconds=delay)
        if wait_event.wait(delay):
            best['inventory_status'] = 'stopped'
            break
    return best


def enrich_row(row, credential, stop_event):
    """Retry the selected optional read only; preserve the ban conclusion.

    Both inventory and rank use this same successful-normal-account gate.
    Optional failure/status cannot turn a successful ban row into a retry job.
    """
    mode = getattr(credential, 'check_mode', 'ban')
    if mode not in ('ban_inventory', 'ban_rank'):
        return
    status_key = 'rank_status' if mode == 'ban_rank' else 'inventory_status'
    row.update(check_mode=mode, **{status_key: 'skipped'})
    if row.get('status') != 'OK' or row.get('player_status') != 'Bình thường':
        return
    try:
        if mode == 'ban_rank':
            from inventory_runtime.rank_reader import read_rank
            row.update(read_rank(credential.account, credential.password, stop_event))
        else:
            row.update(read_inventory(credential.account, credential.password, stop_event))
    except Exception:
        row[status_key] = 'unavailable'

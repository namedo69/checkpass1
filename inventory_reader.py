"""Optional read-only inventory; no Windows executable or UpLv runner."""
from functools import lru_cache
import threading
import time

CHECK_MODES = ('ban', 'ban_inventory')
INVENTORY_FIELDS = ('gts', 'gs', 'gold', 'ruby')
INVENTORY_STATUSES = ('ok', 'partial', 'unavailable', 'skipped', 'stopped')
ITEM_IDS = {'gts': 11005180, 'gs': 11001396}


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
    trace_event('inventory_failure', **fields)


@lru_cache(maxsize=1)
def runtime_available():
    """Validate imports/vendor hashes without an account or a network call."""
    try:
        import hashlib
        from inventory_runtime.account_runtime.loader import load
        from inventory_runtime.account_runtime import loader
        from inventory_runtime.account_session import AccountSession
        for name in ('proxy_support', 'garena_auth', 'msdk_auth'):
            load(name)
        raw_config = (loader.ROOT / 'protocol_config.json').read_bytes()
        if hashlib.sha256(raw_config).hexdigest() != loader._MANIFEST['files']['protocol_config.json']:
            return False
        return True
    except Exception:
        return False


def make_session(stop):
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
            if msg == 1003:
                try:
                    balances = decode_balances(body)
                    self.values.update({key: balances[key] for key in ('gold', 'ruby')})
                except ValueError:
                    pass
            elif msg == 1109:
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


def read_inventory(account, password, stop_event=None, timeout=100, *, session_factory=None):
    """Bounded sequential session exposing only fixed statuses and integer values."""
    values = {key: None for key in INVENTORY_FIELDS}
    local_stop = threading.Event()
    finished = threading.Event()
    session = None
    stage = 'runtime'
    deadline = time.monotonic() + min(100, max(1, timeout))

    def watch():
        while not finished.wait(0.1):
            if (stop_event is not None and stop_event.is_set()) or time.monotonic() >= deadline:
                local_stop.set()
                session.close()
                return

    try:
        if stop_event is not None and stop_event.is_set():
            return {**values, 'inventory_status': 'stopped'}
        if session_factory is None and not runtime_available():
            _trace_failure(stage)
            return {**values, 'inventory_status': 'unavailable'}
        stage = 'session'
        session = (session_factory or make_session)(local_stop)
        threading.Thread(target=watch, name='inventory-deadline', daemon=True).start()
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
    except Exception as error:
        # Vendor/server messages can contain credentials or tokens.
        _trace_failure(stage, error)
    finally:
        finished.set()
        if session is not None:
            for key, value in session.values.items():
                if key in values and type(value) is int and value >= 0:
                    values[key] = value
            session.close()
            session.identity = None
            session.cipher = None
    status = ('stopped' if stop_event is not None and stop_event.is_set() else
              'ok' if all(value is not None for value in values.values()) else
              'partial' if any(value is not None for value in values.values()) else 'unavailable')
    return {**values, 'inventory_status': status}


def enrich_row(row, credential, stop_event):
    """Inventory failure must never overwrite a ban conclusion."""
    if getattr(credential, 'check_mode', 'ban') != 'ban_inventory':
        return
    row.update(check_mode='ban_inventory', inventory_status='skipped')
    if row.get('status') != 'OK' or row.get('player_status') != 'Bình thường':
        return
    try:
        row.update(read_inventory(credential.account, credential.password, stop_event))
    except Exception:
        row['inventory_status'] = 'unavailable'

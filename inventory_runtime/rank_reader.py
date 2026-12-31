"""Optional passive rank read; reuse existing authentication and read-only guard."""
import threading
import time

from .rank import RANK_FIELDS, decode_rank, public_rank


def make_rank_session(stop):
    from inventory_reader import make_session
    session = make_session(stop, include_inventory=False)
    session.ALLOWED = session.ALLOWED - {1108}
    session.rank_result = None
    receive = session.receive_game

    def receive_rank(*args, **kwargs):
        msg, body, seq = receive(*args, **kwargs)
        if msg == 2601:
            session.rank_result = decode_rank(body)
        return msg, body, seq

    session.receive_game = receive_rank
    return session


def _attempt(account, password, stop_event, deadline, session_factory):
    from inventory_reader import runtime_available, _retryable_inventory_error, _trace_failure
    local_stop, finished = threading.Event(), threading.Event()
    session, watcher = None, None
    result = {**dict.fromkeys(RANK_FIELDS), 'rank_status': 'unavailable'}
    retryable, stage = False, 'rank_runtime'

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
            result['rank_status'] = 'stopped'
            return result, False
        if session_factory is None and not runtime_available():
            return result, False
        session = (session_factory or make_rank_session)(local_stop)
        watcher = threading.Thread(target=watch, name='rank-deadline', daemon=True)
        watcher.start()
        stage = 'rank_authenticate'
        session.authenticate(account, password)
        if not local_stop.is_set():
            stage = 'rank_lobby'
            session.connect()
        # 2601 is consumed from the login/reconnect stream. No speculative
        # 2600 query, tutorial bypass, profile mutation or bag query is sent.
        while not local_stop.is_set() and session.rank_result is None and time.monotonic() < deadline:
            stage = 'rank_receive'
            session.receive_game(deadline)
        retryable = session.rank_result is None
    except Exception as error:
        _trace_failure(stage, error)
        retryable = _retryable_inventory_error(error) or (
            local_stop.is_set() and time.monotonic() >= deadline)
    finally:
        finished.set()
        if session is not None:
            validated = public_rank(session.rank_result or {})
            if validated['rank_status'] in ('ok', 'unranked'):
                result.update(validated)
            try:
                session.close()
            except Exception:
                _trace_failure('rank_close')
            session.identity = None
            session.cipher = None
            session.rank_result = None
        if watcher is not None:
            watcher.join(timeout=0.5)
    if stop_event is not None and stop_event.is_set():
        result['rank_status'] = 'stopped'
    return result, retryable


def read_rank(account, password, stop_event=None, timeout=None, *, session_factory=None):
    """Use inventory's retry policy for rank only, never rerun a ban check.

    The shared settings and error classifier intentionally match inventory:
    25 total attempts (not 25 retries), 30s per session, 2/4s backoff,
    no aggregate deadline, and interruptible Stop. A verified unranked result
    is complete too. Exhaustion leaves rank unknown, not the ban result failed.
    """
    from inventory_reader import INVENTORY_MAX_ATTEMPTS, INVENTORY_ATTEMPT_SECONDS, INVENTORY_RETRY_DELAYS
    from satellite_log_view import trace_event
    seconds = INVENTORY_ATTEMPT_SECONDS if timeout is None else min(INVENTORY_ATTEMPT_SECONDS, max(1, timeout))
    wait = stop_event if stop_event is not None else threading.Event()
    best = {**dict.fromkeys(RANK_FIELDS), 'rank_status': 'unavailable'}
    for attempt in range(1, INVENTORY_MAX_ATTEMPTS + 1):
        if wait.is_set():
            best['rank_status'] = 'stopped'
            break
        result, retryable = _attempt(account, password, stop_event, time.monotonic() + seconds, session_factory)
        if result.get('rank_id') not in (None, '') or best.get('rank_id') in (None, ''):
            best = result
        trace_event('rank_attempt_result', attempt=attempt, status=result['rank_status'])
        if wait.is_set() or result['rank_status'] == 'stopped':
            best['rank_status'] = 'stopped'
            break
        if best['rank_status'] in ('ok', 'unranked') or not retryable or attempt == INVENTORY_MAX_ATTEMPTS:
            break
        delay = INVENTORY_RETRY_DELAYS[min(attempt - 1, len(INVENTORY_RETRY_DELAYS) - 1)]
        trace_event('rank_retry', attempt=attempt + 1, retry_seconds=delay)
        if wait.wait(delay):
            best['rank_status'] = 'stopped'
            break
    return best

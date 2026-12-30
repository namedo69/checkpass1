"""Read login balances only. No leveling, reward claims, purchases or item use.

Credentials are accepted as a JSON list on stdin and are never saved.
"""
import json
from pathlib import Path
import struct
import sys
import threading

from .account_session import AccountSession
from .core_reconstruction.resource_decoder import decode_login_resources
from .core_reconstruction.reward_codec import read_login_resources, RewardPacketError



def decode_balances(body):
    """Use the existing resource validator for every candidate, not value matching."""
    try:
        validated_ruby = decode_login_resources(body)["ruby"]
    except RewardPacketError:
        # Live legacy account profile carries @<digits> rather than an avatar
        # URL. Validate the following flags, timestamp and buff structure too;
        # never select a balance merely because its value looks plausible.
        import time
        from .core_reconstruction.reward_codec import read_multipliers
        matches = []
        for at in range(max(0, len(body)-48)):
            if body[at:at+4] != struct.pack('>I', 10):
                continue
            size = struct.unpack_from('>I', body, at+44)[0]
            tail = at+48+size
            if not 3 <= size <= 32 or tail+408 > len(body):
                continue
            avatar = body[at+48:tail]
            if not (avatar[:1] == b'@' and avatar[-1:] == b'\0' and avatar[1:-1].isdigit()):
                continue
            if body[tail] not in (0, 1) or body[tail+1] > 10:
                continue
            first = struct.unpack_from('>I', body, tail+402)[0]
            count = struct.unpack_from('>H', body, tail+406)[0]
            if first and not 1200000000 <= first <= time.time()+86400:
                continue
            if count > 4:
                continue
            try:
                read_multipliers(body[tail+406:tail+408+count*10])
            except RewardPacketError:
                continue
            coins = struct.unpack_from('>10I', body, at+4)
            matches.append(dict(gold=coins[1], ruby=coins[6], resource_offset=at))
        if len(matches) != 1:
            raise ValueError('Resource block is missing or ambiguous')
        return matches[0]
    candidates = []
    for at in range(max(0, len(body) - 48)):
        if body[at:at+4] != struct.pack(">I", 10):
            continue
        size = struct.unpack_from(">I", body, at+44)[0]
        tail = at + 48 + size
        if not 1 <= size <= 1024 or tail + 2 > len(body):
            continue
        url = body[at+48:tail]
        if (url[-1:] != b"\0" or
                (size != 1 and not url.startswith((b"http://", b"https://"))) or
                body[tail] not in (0, 1) or body[tail+1] > 10):
            continue
        coins = struct.unpack_from(">10I", body, at+4)
        if coins[6] != validated_ruby:
            continue
        candidates.append({"gold": coins[1], "ruby": validated_ruby,
                           "resource_offset": at})
    if len(candidates) != 1:
        raise ValueError("Resource block is missing or ambiguous")
    return candidates[0]


class BalanceSession(AccountSession):
    ALLOWED = {1002, 1041, 1261, 5307}

    def __init__(self):
        super().__init__(threading.Event())
        self.balances = {}
        self.sent_commands = []

    def send_game(self, msg, body=b"", ack=None):
        if msg not in self.ALLOWED:
            raise RuntimeError(f"Read-only guard blocked command {msg}")
        self.sent_commands.append(msg)
        return super().send_game(msg, body, ack=ack)

    def receive_game(self, *args, **kwargs):
        msg, body, seq = super().receive_game(*args, **kwargs)
        if msg == 1003:
            self.balances["login_packet_bytes"] = len(body)
            try:
                self.balances.update(decode_balances(body))
            except ValueError:
                self.balances["balance_decode_error"] = "missing_or_ambiguous_block"
            try:
                self.balances["ruby"] = decode_login_resources(body)["ruby"]
            except (ValueError, RuntimeError) as exc:
                self.balances["ruby_decode_error"] = type(exc).__name__
        return msg, body, seq


def read(account, password):
    session = BalanceSession()
    timer = threading.Timer(100, lambda: (session.stop.set(), session.close()))
    timer.daemon = True
    result = {"account": account}
    try:
        timer.start()
        session.authenticate(account, password)
        session.connect()
        result.update(session.balances)
        result["success"] = True
    except Exception as exc:
        result.update(success=False, error_type=type(exc).__name__)
    finally:
        timer.cancel()
        session.close()
    result["sent_game_commands"] = session.sent_commands
    return result


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    credentials = json.load(sys.stdin)
    for account, password in credentials:
        print(json.dumps(read(account, password), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()

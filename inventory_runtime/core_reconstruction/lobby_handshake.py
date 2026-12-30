"""Hello negotiation only; does not obtain an account authentication token."""
from dataclasses import dataclass
from .lobby_wire import Packet

OPTIONS = bytes.fromhex('02030000271000000065803103')
RESERVED = bytes.fromhex('000000000000000000000300000000')


@dataclass(frozen=True)
class ServerHello:
    key: bytes
    challenge: bytes


def client_hello(player_uid):
    if type(player_uid) is not int or not 0 < player_uid < 2**64:
        raise ValueError('Expected positive UInt64 player UID')
    text = str(player_uid).encode('ascii') + b'\0'
    extra = OPTIONS + len(text).to_bytes(4, 'big') + text + RESERVED
    return Packet(4097, 0, 1, extra, b'')


def read_server_hello(packet):
    if packet.kind != 4098 or packet.direction != 1 or packet.sequence != 1:
        raise ValueError('Unexpected server hello')
    if len(packet.extra) < 18 or packet.extra[0] != 2 or packet.extra[1] != 16:
        raise ValueError('Unsupported key negotiation')
    key = packet.extra[2:18]
    if len(packet.payload) != 16:
        raise ValueError('Unexpected hello challenge size')
    return ServerHello(key, packet.payload)

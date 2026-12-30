"""Lobby packet framing reconstructed from shipped Python 3.14 bytecode.

The reader deliberately retains incomplete input and rejects bad prefixes;
it does not silently resynchronize. Encode/reader limits differ in the
original and are preserved here for behavioral compatibility.
"""
from dataclasses import dataclass
import struct

PREFIX = bytes.fromhex("336600080008")
MIN_HEADER = 21
MAX_FRAME = 16777216


@dataclass(frozen=True)
class Packet:
    kind: int
    direction: int
    sequence: int
    extra: bytes
    payload: bytes

    def encode(self):
        if not 0 <= self.kind <= 65535 or self.direction not in (0, 1) or not 0 <= self.sequence < 4294967296:
            raise ValueError("Invalid packet fields")
        size = MIN_HEADER + len(self.extra)
        if size + len(self.payload) > MAX_FRAME:
            raise ValueError("Packet too large")
        return (PREFIX + struct.pack(">HBIII", self.kind, self.direction,
                                     self.sequence, size, len(self.payload))
                + self.extra + self.payload)


class PacketReader:
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        self.buffer.extend(data)
        packets = []
        while len(self.buffer) >= MIN_HEADER:
            if self.buffer[:6] != PREFIX:
                raise ValueError("Unsupported protocol/version")
            kind, direction, seq, header, size = struct.unpack_from(">HBIII", self.buffer, 6)
            if not MIN_HEADER <= header <= 65536 or header + size > MAX_FRAME or direction not in (0, 1):
                raise ValueError("Invalid packet header")
            total = header + size
            if len(self.buffer) < total:
                return packets
            packets.append(Packet(kind, direction, seq,
                                  bytes(self.buffer[21:header]),
                                  bytes(self.buffer[header:total])))
            del self.buffer[:total]
        return packets

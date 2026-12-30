"""Minimal packet send/stop/close boundary extracted from GameSession.

Authentication and profile registration are separate milestones.
No vendor imports or implicit loading of credentials/configuration.
"""
from collections import deque
import socket
import struct
import time
import zlib
import lz4.block
from .lobby_wire import PacketReader, Packet


class Stopped(RuntimeError):
    pass


class GameLoginRestricted(RuntimeError):
    def __init__(self, code, reason, until):
        self.reason = reason
        self.until = until
        self.public_message = 'Tài khoản game bị khóa / hạn chế: ' + reason
        self.code = code
        self.retryable = False
        self.source = 'game'
        self.auth_stage = 'game_login'
        super().__init__(self.public_message)


def decode_game_login_limit(body):
    pos = 0

    def take(fmt):
        nonlocal pos
        size = struct.calcsize('>' + fmt)
        if pos + size > len(body):
            raise ValueError('Truncated Moments response')
        values = struct.unpack_from('>' + fmt, body, pos)
        pos += size
        return values[0] if len(values) == 1 else values

    code, args = take('IB')
    if args != 0:
        raise ValueError('Thông báo hạn chế đăng nhập có tham số chưa hỗ trợ')
    until = take('I')
    size = take('I')
    if not 1 <= size <= 1048576 or pos + size > len(body):
        raise ValueError('Invalid Moments string size')
    raw = body[pos:pos+size]
    pos += size
    if raw[-1] != 0:
        raise ValueError('Unterminated Moments string')
    reason = raw[:-1].decode('utf8', errors='replace')
    if pos != len(body):
        raise ValueError('Thông báo hạn chế đăng nhập có dữ liệu thừa')
    return code, reason, until


class GameSession:
    def __init__(self, stop, config=None, proxy=None):
        self.stop = stop
        self.proxy = proxy
        self.config = config
        self.sock = None
        self.reader = PacketReader()
        self.pending = deque()
        self.cipher = None
        self.server_seq = 0
        self.logical_seq = 0
        self.client_seq = 2

    def check_stop(self):
        if self.stop.is_set():
            raise Stopped('Đã dừng')

    def close(self):
        sock = self.sock
        self.sock = None
        if sock is not None:
            try:
                shutdown = getattr(sock, 'shutdown', None)
                if callable(shutdown):
                    try:
                        shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            finally:
                sock.close()

    def send_game(self, msg, body=b'', ack=None):
        self.check_stop()
        sock = self.sock
        if sock is None:
            raise ConnectionError('Phiên bị máy chủ đóng')
        self.client_seq += 1
        self.logical_seq += 1
        clear = struct.pack('>5I', self.client_seq, msg, 5510,
                            self.server_seq if ack is None else ack, self.logical_seq) + body
        sock.sendall(Packet(16403, 0, self.client_seq, b'\0', self.cipher.encrypt(clear)).encode())

    def receive_packet(self, deadline):
        while not self.pending:
            self.check_stop()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Máy chủ chưa phản hồi trong thời hạn')
            sock = self.sock
            if sock is None:
                raise ConnectionError('Phiên bị máy chủ đóng')
            sock.settimeout(min(1, remaining))
            try:
                raw = sock.recv(65536)
            except socket.timeout:
                continue
            if not raw:
                raise ConnectionError('Máy chủ đóng kết nối')
            self.pending.extend(self.reader.feed(raw))
        return self.pending.popleft()

    def receive_game(self, deadline):
        while True:
            self.check_stop()
            packet = self.receive_packet(deadline)
            if packet.kind == 20482:
                raise ConnectionError('Phiên bị máy chủ đóng')
            if packet.kind != 16403:
                continue
            clear = self.cipher.decrypt(packet.payload)
            if packet.extra and packet.extra[0] & 2:
                clear = zlib.decompress(clear)
            if packet.extra and packet.extra[0] & 1:
                clear = lz4.block.decompress(clear, uncompressed_size=8388608)
            if len(clear) < 16:
                raise ValueError('Thiếu đầu gói tin game')
            msg, version, server_sequence, reserve = struct.unpack_from('>4I', clear)
            if not getattr(self, 'last_packet_fast', False):
                self.server_seq = server_sequence
            if msg == 5306:
                if len(clear) != 17:
                    raise ValueError('Thiếu dữ liệu ping từ server trận')
                if not getattr(self.sock, 'closed', False):
                    self.send_game(5307, clear[16:])
                continue
            if msg == 1042:
                code, reason, until = decode_game_login_limit(clear[16:])
                if code:
                    raise GameLoginRestricted(code, reason, until)
            return msg, clear[16:], reserve

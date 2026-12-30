"""Lobby connection and role bootstrap using caller-supplied auth/config.

This separates transport/session reconstruction from Garena token acquisition.
Only the tested profile prefix is decoded; reward state observes independently.
"""
from collections import deque
import socket
import struct
import time

from .game_session import GameSession
from .lobby_wire import Packet, PacketReader
from .lobby_handshake import client_hello, read_server_hello
from .lobby_crypto import LobbyCipher
from .lobby_payloads import login_request, restart_request
from .lever_protocol import result_code
from .server_progress import progress
from .reward_state import RewardState
from .hero_inventory import owned_skin_masks, owned_hero_candidates
from .resource_decoder import decode_login_resources


class LoginRejected(RuntimeError):
    def __init__(self, message, code=None, retryable=None):
        self.public_message=message
        self.code=code
        self.retryable=retryable
        super().__init__(message)


def connect_socket(endpoint, timeout=8, proxy=None):
    if proxy is not None:
        raise NotImplementedError('Proxy connector has not been reconstructed')
    return socket.create_connection(endpoint,timeout)


class LobbySession(GameSession):
    def __init__(self,stop,config,proxy=None,notify=lambda *a,**k:None):
        super().__init__(stop,config,proxy)
        self.notify=notify
        self.level=None
        self.experience=None
        self.character_uid=None
        self.character_name=''
        self.character_created=False
        self.tutorial_skipped=False
        self.planned_name=None
        self.lobby_ready=False
        self.pending_battle=None
        self.owned_heroes=set()
        self.owned_skin_masks=None
        self.reward_state=RewardState(login_decoder=decode_login_resources)
        self.battle_context={}
        self.last_settlement=None

    def _login_request(self):
        return login_request(self.config,self.garena_openid,self.identity,self.uid,self.planned_name)

    def _restart_request(self):
        return restart_request(self.config)

    def observe_progress(self,level,experience,source):
        self.server_progress=progress(level,experience)
        self.level=level
        self.experience=experience
        self.notify('level',level=level,experience=experience)

    def receive_game(self,deadline):
        msg,body,reserve=super().receive_game(deadline)
        self.reward_state.observe(msg,body)
        if msg==1013:
            self.lobby_ready=True
        if msg in (1078,1089):
            self.pending_battle=body
        if msg==1802:
            self.owned_skin_masks=owned_skin_masks(body)
            self.owned_heroes=owned_hero_candidates(body)
        if msg==1190:
            code,args=result_code(body)
            if code:
                raise LoginRejected('Game trả lỗi '+str(code),code,retryable=False)
        if msg==1015:
            if len(body)<10:
                raise ValueError('Thiếu dữ liệu thông báo cấp độ')
            level,experience=struct.unpack_from('>II',body)
            self.observe_progress(level,experience,1015)
        return msg,body,reserve

    def connect(self):
        self.stage='Kết nối game'
        return self._connect_once()

    def _connect_once(self):
        self.lobby_ready=False
        self.owned_heroes=set()
        self.pending_battle=None
        endpoint=('148.222.93.36',6670)
        for hop in range(3):
            self.close()
            self.check_stop()
            self.sock=connect_socket(endpoint,timeout=8,proxy=self.proxy)
            self.reader=PacketReader()
            self.pending=deque()
            self.client_seq,self.logical_seq,self.server_seq=2,0,0
            deadline=time.monotonic()+60
            self.sock.sendall(client_hello(self.uid).encode())
            hello=read_server_hello(self.receive_packet(deadline))
            self.cipher=LobbyCipher(hello.key)
            token=b'J'+self.identity['token'].encode()
            auth=b'\xff\xff\x00\x041137\x00?\x01'+len(token).to_bytes(2,'big')+token+bytes(19)
            self.sock.sendall(Packet(8193,0,2,b'',self.cipher.encrypt(auth)).encode())
            registered=False
            while True:
                msg,body,reserve=self.receive_game(deadline)
                if msg==997:
                    length=int.from_bytes(body[:4],'big')
                    if not 2<=length<=64 or len(body)<6+length:
                        raise ValueError('Địa chỉ chuyển máy chủ không hợp lệ')
                    host=body[4:4+length].rstrip(b'\0').decode('ascii')
                    socket.inet_aton(host)
                    port=int.from_bytes(body[4+length:6+length],'big')
                    if not port:
                        raise ValueError('Cổng máy chủ không hợp lệ')
                    endpoint=(host,port)
                    break
                if msg==1014:
                    self.send_game(1002,self._login_request())
                elif msg==1040:
                    self.logical_seq=reserve
                    self.send_game(1261,struct.pack('>Q',31),ack=max(0,self.server_seq-1))
                    self.send_game(1041,self._restart_request(),ack=max(0,self.server_seq-1))
                elif msg==1007:
                    raise LoginRejected('Ch? ??c: t?i kho?n ch?a c? nh?n v?t')
                elif msg==1009:
                    if len(body)<4:
                        raise ValueError('Thiếu phản hồi tạo nhân vật')
                    code=int.from_bytes(body[:4],'big',signed=True)
                    if code:
                        raise LoginRejected('Tạo nhân vật bị từ chối, mã '+str(code),code,retryable=False)
                    self.character_created=True
                    self.notify('status',text='Server đã xác nhận tạo nhân vật')
                elif msg==1003:
                    if len(body)<32:
                        raise ValueError('Thiếu thông tin nhân vật trong phản hồi đăng nhập')
                    code,objid,self.character_uid,pve_level,pve_exp,level,experience=struct.unpack_from('>iIQIIII',body)
                    self.object_id=objid
                    if code:
                        raise LoginRejected('Game từ chối đăng nhập, mã '+str(code),code,retryable=False)
                    self.observe_progress(level,experience,1003)
                    if registered:
                        self.character_created=True
                    if len(body)>=56:
                        length=int.from_bytes(body[52:56],'big')
                        if 1<=length<=64 and len(body)>=56+length:
                            self.character_name=body[56:56+length].rstrip(b'\0').decode('utf-8','replace')
                            self.notify('profile',character_name=self.character_name)
                    self.notify('status',text='Đã nhận dữ liệu nhân vật')
                    return self
        raise ConnectionError('Máy chủ chuyển hướng quá nhiều lần')

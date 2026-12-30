"""Explicit live-compatible resource scan narrowing, separate from oracle clone.

Applies the reviewed workaround used by the successful stack2 live probes.
Unknown/ambiguous formats remain errors; this does not guess a ruby balance.
"""
import struct
from .reward_codec import read_login_resources,RewardPacketError


def decode_login_resources(body,epoch=None):
    try:
        return read_login_resources(body,epoch)
    except RewardPacketError:
        candidates=[]
        for at in range(max(0,len(body)-48)):
            if body[at:at+4]!=struct.pack('>I',10): continue
            size=struct.unpack_from('>I',body,at+44)[0]
            tail=at+48+size
            if not 2<=size<=1024 or tail+408>len(body): continue
            url=body[at+48:tail]
            if not url.startswith((b'http://',b'https://')) or url[-1:]!=b'\0': continue
            count=struct.unpack_from('>H',body,tail+406)[0]
            end=tail+408+count*10
            if count>4 or end>len(body): continue
            try:
                candidates.append(read_login_resources(body[at:end],epoch))
            except RewardPacketError: continue
        if len(candidates)!=1:
            raise RewardPacketError('Không xác định duy nhất số dư ruby/buff đăng nhập')
        return candidates[0]

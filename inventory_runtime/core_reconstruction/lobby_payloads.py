"""Source login template patching from LeverSession, with explicit inputs.

Account auth and socket state-machine are not implemented in this module.
Templates are supplied by the caller; no dependency on vendor files.
"""
import base64
from .lever_protocol import tdr_string


def login_request(config, garena_openid, identity, uid, planned_name=None):
    data = bytearray(base64.b64decode(config['login_body']))
    garena = garena_openid.encode()
    msdk = identity['uid'].encode()
    if len(garena) != 32 or len(msdk) != 32:
        raise ValueError('Định danh MSDK không hợp lệ')
    data[411:443] = garena
    data[457:489] = msdk
    data[552:560] = uid.to_bytes(8,'big')
    original = tdr_string('anhpha5562')
    if not data.endswith(original):
        raise ValueError('Mẫu đăng nhập đã thay đổi; cần kiểm tra lại cấu trúc')
    return bytes(data[:-len(original)]) + tdr_string(planned_name or 'lv' + str(uid)[-8:])


def restart_request(config):
    data = bytearray(base64.b64decode(config['reconnect_body']))
    length = int.from_bytes(data[12:16],'big')
    flag = 16 + length + 1
    if length < 1 or flag >= len(data):
        raise ValueError('Mẫu nối lại phiên không hợp lệ')
    data[flag] = 1
    return bytes(data)

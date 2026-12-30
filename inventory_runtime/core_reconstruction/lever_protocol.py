"""Character/tutorial/hero request encodings reconstructed from bytecode."""
import struct

REGISTER_REQUIRED = 1007
REGISTER_REQUEST = 1008
REGISTER_RESPONSE = 1009
LOGIN_RESPONSE = 1003
LOGIN_FINISHED = 1013
ERROR_NOTIFICATION = 1190
SKIP_TUTORIAL_REQUEST = 22352
SKIP_TUTORIAL_RESPONSE = 22351
LEVEL_NOTIFICATION = 1015


def tdr_string(value, maximum=1024):
    raw = value.encode('utf-8')
    if b'\0' in raw or len(raw) + 1 > maximum:
        raise ValueError('Chuỗi giao thức không hợp lệ')
    return struct.pack('>I', len(raw)+1) + raw + b'\0'


def register_character(name, garena_openid):
    if len(garena_openid) != 32:
        raise ValueError('Định danh Garena không hợp lệ')
    text = lambda value: tdr_string(value, 64)
    return (struct.pack('>I',1) + text(name) + text('') + struct.pack('>iI',10,1)
            + text(garena_openid) + text('') + text('') + struct.pack('>i',0)
            + text('') + text('') + b'\x03' + text('0000') + struct.pack('>i',0))


def skip_tutorial():
    return b'\x01'


def solo_match_request():
    return struct.pack('>BIBBBB',1,20001,0,1,2,0)


def select_hero(hero_id, position=0):
    if type(hero_id) is not int or not 0 < hero_id < 2**32:
        raise ValueError('Mã tướng không hợp lệ')
    if type(position) is not int or not 0 <= position <= 255:
        raise ValueError('Vị trí tướng không hợp lệ')
    return struct.pack('>BIB',0,hero_id,position)


def surrender():
    return b'\x01\x00\x00'


def result_code(body):
    if len(body) < 5:
        raise ValueError('Thiếu mã phản hồi game')
    code,count = struct.unpack_from('>iB',body)
    return code,count

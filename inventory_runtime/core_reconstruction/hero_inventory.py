"""Hero ownership prefix of 1802; free heroes are not ownership evidence."""
import struct


def owned_skin_masks(body):
    if len(body) < 11:
        raise ValueError('Thiếu danh sách tướng server')
    count=struct.unpack_from('>H',body,4)[0]
    if count > 16:
        raise ValueError('Danh sách tướng đấu trường chưa được hỗ trợ')
    offset=6+count*4
    if offset >= len(body):
        raise ValueError('Thiếu danh sách tướng server')
    free_count=body[offset]
    offset+=1
    if free_count > 128:
        raise ValueError('Danh sách tướng miễn phí không hợp lệ')
    for _ in range(free_count):
        if offset+32 > len(body):
            raise ValueError('Thiếu dữ liệu tướng miễn phí')
        map_count=struct.unpack_from('>i',body,offset+23)[0]
        if not 0 <= map_count <= 32:
            raise ValueError('Danh sách phép bổ trợ chưa được hỗ trợ')
        offset+=32+map_count*8
    if offset+4 > len(body):
        raise ValueError('Thiếu dữ liệu sở hữu tướng')
    owned_count=struct.unpack_from('>I',body,offset)[0]
    offset+=4
    if owned_count > 1024 or offset+owned_count*12 > len(body):
        raise ValueError('Danh sách sở hữu tướng không hợp lệ')
    masks={}
    for _ in range(owned_count):
        hero,bits=struct.unpack_from('>IQ',body,offset)
        offset+=12
        if hero:
            masks[hero]=bits
    return masks


def owned_hero_candidates(body):
    heroes={hero for hero,bits in owned_skin_masks(body).items() if bits & 1}
    if not heroes:
        raise ValueError('Server chưa trả tướng sở hữu có thể chọn')
    return heroes

"""Reward requests and bounded inventory/currency/buff decoders.

Reconstructed request and decoder layer. High-level reward orchestration and
live-login ambiguity adapter remain separate work, with no vendor delegation.
"""
import struct
import time


class RewardPacketError(ValueError):
    pass


class Reader:
    def __init__(self, body):
        self.body = body
        self.pos = 0

    def take(self, fmt):
        size = struct.calcsize('>' + fmt)
        if self.pos + size > len(self.body):
            raise RewardPacketError('Thiếu dữ liệu thưởng')
        result = struct.unpack_from('>' + fmt, self.body, self.pos)
        self.pos += size
        return result[0] if len(result) == 1 else result

    def skip(self, size):
        if size < 0 or self.pos + size > len(self.body):
            raise RewardPacketError('Độ dài thưởng không hợp lệ')
        self.pos += size

    def end(self):
        if self.pos != len(self.body):
            raise RewardPacketError('Dữ liệu thưởng thừa')


def use_prop(unique_id, count=1):
    if type(unique_id) is not int or not 0 < unique_id < 2**64:
        raise ValueError('Thiếu ID vật phẩm server')
    if type(count) is not int or not 1 <= count <= 65535:
        raise ValueError('Số lượng dùng không hợp lệ')
    return struct.pack('>IQHI', 0, unique_id, count, 0)


def use_choice_prop(unique_id, index):
    if type(index) is not int or not 0 <= index < 20:
        raise ValueError('Vị trí phần thưởng không hợp lệ')
    return use_prop(unique_id)[:-4] + struct.pack('>II', 1, index)


def collect_mail(mail_type):
    if type(mail_type) is not int or mail_type not in (1, 2, 3, 4):
        raise ValueError('Loại hòm thư không hợp lệ')
    return bytes((mail_type,))


def collect_conditions(weal_id):
    if type(weal_id) is not int or not 0 < weal_id < 2**32:
        raise ValueError('ID hoạt động không hợp lệ')
    return struct.pack('>BIIIBI', 3, weal_id, 0, 0, 5, 0)


def collect_starter_checkin():
    return struct.pack('>BIIIBI', 0, 161116001, 0, 0, 0, 0)


def collect_free_checkin(weal_id):
    if type(weal_id) is not int or not 0 < weal_id < 2**32:
        raise ValueError('ID quà đăng nhập không hợp lệ')
    return struct.pack('>BIIIBI', 0, weal_id, 0, 0, 0, 0)


def buy_exp_day():
    return struct.pack('>4I', 52, 1, 0, 0)


def buy_exp_wins():
    return struct.pack('>4I', 4, 1, 0, 0)


def purchase_result(body, product_id=52):
    r = Reader(body)
    code, args = r.take('iB')
    if code:
        return code
    if args or r.take('II') != (product_id, 1):
        raise RewardPacketError('Phản hồi mua thẻ khác yêu cầu')
    r.end()
    return 0


def response_result(body, prop_id=None):
    r = Reader(body)
    code, args = r.take('iB')
    if code or args:
        return code or None
    if prop_id is not None and (r.take('I') != prop_id or r.pos != len(body)):
        raise RewardPacketError('Phản hồi dùng vật phẩm khác yêu cầu')
    return 0


def read_inventory(body, added=False):
    r = Reader(body)
    r.take('B')
    count = r.take('H')
    if count > 3000:
        raise RewardPacketError('Túi đồ vượt giới hạn')
    rows = []
    for _ in range(count):
        if added:
            kind, item, uid = r.take('HIQ')
        else:
            uid, kind, item = r.take('QHI')
            r.take('I')
        if kind in (2, 3, 5):
            quantity = r.take('i')
        elif kind == 6:
            quantity = r.take('i')
            r.take('I')
        elif kind in (0, 1, 4, 7):
            r.take('B')
            quantity = 0
        else:
            raise RewardPacketError('Loại đồ chưa xác minh')
        if not added:
            r.take('I')
        if quantity < 0:
            raise RewardPacketError('Số lượng đồ âm')
        if kind == 2 and uid and item:
            rows.append(dict(unique_id=uid, item_id=item, count=quantity))
    if not added:
        r.take('II')
    r.end()
    return rows


def read_multipliers(body):
    r = Reader(body)
    count = r.take('H')
    if count > 4:
        raise RewardPacketError('Số thẻ nhân Exp không hợp lệ')
    rows = []
    for _ in range(count):
        kind, ratio, time_type, value = r.take('BIBI')
        if kind not in (1, 2) or time_type not in (1, 2) or ratio > 40000:
            raise RewardPacketError('Hiệu lực thẻ chưa xác minh')
        rows.append(dict(kind=kind, ratio=ratio, time_type=time_type, value=value))
    r.end()
    return rows


def read_currency_update(body, current=None):
    r = Reader(body)
    count = r.take('i')
    if not 0 <= count <= 100:
        raise RewardPacketError('Số cập nhật số dư không hợp lệ')
    ruby = None
    for _ in range(count):
        kind, change, source, size = r.take('BiBI')
        if not 1 <= size <= 64:
            raise RewardPacketError('Chuỗi số dư không hợp lệ')
        raw = body[r.pos:r.pos+size]
        r.skip(size)
        if raw[-1] != 0:
            raise RewardPacketError('Thiếu kết thúc số dư')
        if kind != 6:
            continue
        value = raw[:-1]
        if value:
            if not value.isdigit():
                raise RewardPacketError('Số dư ruby không phải số')
            ruby = int(value)
        else:
            baseline = ruby if ruby is not None else current
            if type(baseline) is int and 0 <= baseline + change < 2**32:
                ruby = baseline + change
            else:
                raise RewardPacketError('Thiếu số dư gốc để áp dụng ruby thay đổi')
    r.end()
    return ruby


def read_login_resources(body, epoch=None):
    now = time.time() if epoch is None else epoch
    candidates = []
    at = 0
    marker = struct.pack('>I', 10)
    while True:
        at = body.find(marker, at)
        if at < 0:
            break
        start = at
        at += 1
        try:
            r = Reader(body)
            r.pos = start
            r.take('I')
            coins = r.take('10I')
            size = r.take('I')
            if not 1 <= size <= 1024:
                continue
            raw = body[r.pos:r.pos+size]
            r.skip(size)
            if not raw or raw[-1] != 0:
                continue
            url = raw[:-1]
            if url and (not url.startswith((b'http://', b'https://'))
                        or not all(32 <= byte < 127 for byte in url)):
                continue
            visitor, newbie = r.take('BB')
            if visitor not in (0, 1) or newbie > 10:
                continue
            r.skip(400)
            first_login = r.take('I')
            if first_login and not 1200000000 <= first_login <= now + 86400:
                continue
            count = r.take('H')
            if count > 4:
                continue
            end = r.pos + 10 * count
            multipliers = read_multipliers(body[r.pos-2:end])
            candidates.append(dict(ruby=coins[6], multipliers=multipliers))
        except (RewardPacketError, struct.error):
            continue
    if len(candidates) != 1:
        raise RewardPacketError('Chưa xác định duy nhất số dư ruby và thẻ Exp')
    return candidates[0]


def read_weal_state(body, full=False):
    r = Reader(body)
    count = r.take('H')
    if count > 300:
        raise RewardPacketError('Danh sách hoạt động vượt giới hạn')
    available, checkins, exchanges = [], [], []
    for _ in range(count):
        kind, weal_id = r.take('BI')
        if kind == 3:
            rewarded, reached, limit, refreshed = r.take('4I')
            if reached & ~rewarded and weal_id:
                available.append(weal_id)
        elif kind == 0:
            rewarded, vip_rewarded, fill_index, last_check = r.take('QQBI')
            checkins.append(dict(weal_id=weal_id, rewarded=rewarded, last_check=last_check))
        elif kind in (1, 2, 5, 8, 13):
            r.skip({1:12, 2:12, 5:20, 8:28, 13:20}[kind])
        elif kind == 4:
            refreshed = r.take('I')
            n = r.take('B')
            rows = [dict(index=r.take('B'), count=r.take('I')) for _ in range(n)]
            exchanges.append(dict(weal_id=weal_id, rows=rows, refreshed=refreshed))
        elif kind == 9:
            r.take('Q')
            n = r.take('I')
            if n:
                raise RewardPacketError('Thưởng chọn tân thủ chưa xác minh')
            r.skip(4)
        elif kind not in (6, 7, 10, 11, 12, 14, 15, 16, 17):
            raise RewardPacketError('Hoạt động chưa xác minh')
        r.take('I')
    r.take('B')
    if full:
        n = r.take('H')
        if n > 300:
            raise RewardPacketError('Dữ liệu hoạt động vượt giới hạn')
        for _ in range(n):
            weal_id, rewarded, reached, limit, refreshed = r.take('5I')
            sub = r.take('H')
            if sub > 300:
                raise RewardPacketError('Điều kiện hoạt động vượt giới hạn')
            r.skip(sub * 9)
            r.take('I')
            if reached & ~rewarded and weal_id:
                available.append(weal_id)
        r.take('I')
    r.end()
    return dict(conditions=list(dict.fromkeys(available)), checkins=checkins, exchanges=exchanges)


def read_weal_list(body, full=False):
    return read_weal_state(body, full=full)['conditions']

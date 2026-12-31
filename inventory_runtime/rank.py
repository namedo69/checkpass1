"""Read-only 2601 rank prefix and display table from the selected TLT reference.

Static evidence: APQT_CaiThien.exe SHA-256
a59996627c2eb9b47fae433f0aec593948712b5fb8041b71aa84e6dbcfd9edac,
ReceiveGame 0x1402deabe, RankText 0x1402df2c0, map.init.0 0x1402b70a0.
No packet means unknown, not unranked. No queries or gameplay actions here.
"""
import struct


# ID order is not tier order (for example, Vàng IV is 17, not 7).
RANKS = {
    1: ('Đồng III', 3, False), 2: ('Đồng II', 3, False), 3: ('Đồng I', 3, False),
    4: ('Bạc III', 4, False), 5: ('Bạc II', 4, False), 6: ('Bạc I', 4, False),
    17: ('Vàng IV', 4, False), 7: ('Vàng III', 4, False),
    8: ('Vàng II', 4, False), 9: ('Vàng I', 4, False),
    18: ('B.Kim V', 5, False), 19: ('B.Kim IV', 5, False),
    10: ('B.Kim III', 5, False), 11: ('B.Kim II', 5, False), 12: ('B.Kim I', 5, False),
    20: ('K.Cương V', 5, False), 21: ('K.Cương IV', 5, False),
    13: ('K.Cương III', 5, False), 14: ('K.Cương II', 5, False), 15: ('K.Cương I', 5, False),
    22: ('T.Anh V', 5, False), 23: ('T.Anh IV', 5, False), 24: ('T.Anh III', 5, False),
    25: ('T.Anh II', 5, False), 26: ('T.Anh I', 5, False),
    16: ('Cao Thủ', 9, True), 28: ('Đ.Cao Thủ IV', 19, True),
    29: ('Đ.Cao Thủ III', 29, True), 30: ('Đ.Cao Thủ II', 39, True),
    31: ('Đ.Cao Thủ I', 49, True), 27: ('Chiến Tướng', 99, True),
    32: ('Chiến Thần', 9999, True),
}
RANK_FIELDS = ('rank_id', 'rank_name', 'rank_stars', 'rank_star_cap', 'rank_text')
RANK_STATUSES = ('ok', 'unranked', 'unavailable', 'skipped', 'stopped')


def rank_values(rank_id, stars):
    """Format only verified IDs/uint32 stars; never clamp or guess unknown tiers."""
    if type(rank_id) is not int or type(stars) is not int or not 0 <= stars < 2**32:
        raise ValueError('Invalid rank values')
    if rank_id == 0:
        return dict(rank_id=0, rank_name='Chưa XH', rank_stars=stars,
                    rank_star_cap=None, rank_text='Chưa XH', rank_status='unranked')
    if rank_id not in RANKS:
        raise ValueError('Unknown rank ID')
    name, cap, uncapped = RANKS[rank_id]
    text = f'{name} {stars}★' if uncapped else f'{name} {stars}/{cap}★'
    return dict(rank_id=rank_id, rank_name=name, rank_stars=stars,
                rank_star_cap=None if uncapped else cap, rank_text=text, rank_status='ok')


def decode_rank(body):
    """Decode the observed 52-byte minimum prefix; allow future trailing fields."""
    if not isinstance(body, (bytes, bytearray, memoryview)) or len(body) < 52:
        raise ValueError('Truncated rank prefix')
    return rank_values(body[0], struct.unpack_from('>I', body, 17)[0])


def public_rank(row):
    """Whitelist and rebuild text, rather than trusting arbitrary result strings."""
    result = {key: '' for key in RANK_FIELDS}
    status = row.get('rank_status')
    result['rank_status'] = status if status in RANK_STATUSES else ''
    try:
        numbers = []
        for key in ('rank_id', 'rank_stars'):
            value = row.get(key)
            if type(value) is int:
                numbers.append(value)
            elif isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 10:
                numbers.append(int(value))
            else:
                raise ValueError('Invalid public rank')
        known = rank_values(*numbers)
        if status not in (known['rank_status'], 'stopped'):
            return result
        result.update({key: str(known[key]) if known[key] is not None else '' for key in RANK_FIELDS})
    except ValueError:
        if status in ('ok', 'unranked'):
            result['rank_status'] = 'unavailable'
    return result

"""Compare server-confirmed level/EXP; no reward-to-profile inference."""


def progress(level, experience):
    if type(level) is not int or level < 1 or type(experience) is not int or experience < 0:
        raise ValueError('Thiếu cấp/Exp hợp lệ từ server')
    return {'level': level, 'experience': experience}


def valid_progress(value):
    return (isinstance(value, dict) and type(value.get('level')) is int and value['level'] > 0
            and type(value.get('experience')) is int and value['experience'] >= 0)


def compare_progress(before, after):
    if not valid_progress(after):
        raise ValueError('Thiếu trạng thái profile mới từ server')
    if not valid_progress(before):
        return dict(before_level=None, before_experience=None, level=after['level'],
                    experience=after['experience'], experience_delta=None,
                    increased=False, baseline_known=False)
    delta = after['experience'] - before['experience'] if before['level'] == after['level'] else None
    return dict(before_level=before['level'], before_experience=before['experience'],
                level=after['level'], experience=after['experience'], experience_delta=delta,
                increased=(after['level'], after['experience']) > (before['level'], before['experience']),
                baseline_known=True)


def describe_progress(change):
    current = f"cấp {change['level']}, {change['experience']} Exp"
    if not change['baseline_known']:
        return 'Profile server hiện tại: ' + current
    previous = f"cấp {change['before_level']}, {change['before_experience']} Exp"
    if change['experience_delta'] is not None:
        delta = change['experience_delta']
        suffix = f'+{delta} Exp thực tế' if delta > 0 else 'Exp chưa tăng' if delta == 0 else f'{delta} Exp theo server'
    else:
        suffix = ('đã lên cấp • chưa quy đổi tổng Exp qua cấp' if change['increased']
                  else 'đối chiếu lại trạng thái profile server')
    return f'Profile server: {previous} → {current} • {suffix}'

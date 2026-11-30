"""Admin-session-only initial proxy key provisioning. No activation or rotation."""
from http import HTTPStatus
import json
import os
from pathlib import Path
import threading
from urllib.parse import urlsplit

from uplv_proxy_setup import read_keys, write_keys

PATH = '/api/admin/uplv/auth-proxy'
LOCK = threading.Lock()
BODY_LIMIT = 16384


def key_root():
    # Web provisioning must use the same keys/state pair the broker will use.
    root = Path.home()/'.local/state/checkpass-auth-proxy'
    keys = os.environ.get('UPLV_KIOTPROXY_KEYS_FILE')
    state = os.environ.get('UPLV_AUTH_PROXY_STATE_FILE')
    if keys or state:
        if (not keys or not state or Path(keys).name != 'kiotproxy-keys.json'
                or Path(state).name != 'auth-proxy-state.json'
                or Path(keys).parent != Path(state).parent):
            raise ValueError('Custom paths require operator provisioning')
        root = Path(keys).parent
    if not root.is_absolute():
        raise ValueError('Absolute private path required')
    return root


def snapshot(handler):
    root = key_root()
    path = root/'kiotproxy-keys.json'
    keys = read_keys(path) if path.exists() else []
    enabled = getattr(handler.server.uplv, 'auth_proxy', None) is not None
    return dict(ok=True, configured_keys=len(keys), enabled=enabled,
                state_present=(root/'auth-proxy-state.json').exists(),
                can_save=not keys and not enabled and not (root/'auth-proxy-state.json').exists(),
                activation_requires_maintenance=True)


def handle(handler, *, save=False):
    """No raw exceptions, request bodies, key values or paths in replies/logs."""
    if handler._require_admin() is None:
        return
    try:
        expected = urlsplit(handler._public_base_url())
        if expected.scheme != 'https':
            handler._json(HTTPStatus.FORBIDDEN, dict(ok=False, error='Chỉ nhập key qua HTTPS.'))
            return
        if not save:
            with LOCK:
                reply = snapshot(handler)
            handler._json(HTTPStatus.OK, reply)
            return
        origin = urlsplit(handler.headers.get('Origin', ''))
        if ((origin.scheme, origin.netloc) != (expected.scheme, expected.netloc)
                or handler.headers.get_content_type() != 'application/json'
                or handler.headers.get('Sec-Fetch-Site', 'same-origin') != 'same-origin'
                or handler.headers.get('Transfer-Encoding')):
            handler._json(HTTPStatus.FORBIDDEN, dict(ok=False, error='Yêu cầu HTTPS cùng nguồn bắt buộc.'))
            return
        length = int(handler.headers.get('Content-Length', '0'))
        if not 0 < length <= BODY_LIMIT:
            handler._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, dict(ok=False, error='Dữ liệu nhập không hợp lệ.'))
            return
        raw = handler.rfile.read(length)
        if len(raw) != length:
            raise ValueError('Incomplete body')
        body = json.loads(raw)
        if not isinstance(body, dict) or set(body) != {'keys'} or os.name != 'posix':
            raise ValueError('Invalid body/platform')
        with LOCK:
            if not snapshot(handler)['can_save']:
                handler._json(HTTPStatus.CONFLICT, dict(ok=False,
                    error='Key hoặc state đã tồn tại; không ghi đè. Cần bảo trì để thay key.'))
                return
            write_keys(key_root(), body['keys'])
            reply = snapshot(handler)
        reply['saved'] = True
        handler._json(HTTPStatus.OK, reply)
    except Exception:
        handler._json(HTTPStatus.BAD_REQUEST, dict(ok=False,
            error='Không thể lưu/đọc cấu hình proxy. Kiểm tra định dạng key và quyền lưu trữ trên master.'))

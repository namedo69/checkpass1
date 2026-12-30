"""Login-only session. No reward, leveling or battle workflow."""
import json
from pathlib import Path
import sys
import time
import uuid
import requests
import certifi
from .core_reconstruction.lobby_session import LobbySession
from .account_runtime.loader import load


class AuthenticationError(ValueError):
    """Credential-free category and bounded metadata, never vendor error text."""
    def __init__(self, category, *, stage=None, code=None, retryable=False):
        super().__init__('Account authentication failed: ' + category)
        self.category = category
        self.auth_stage = stage if stage in ('resolve', 'connect', 'prepare', 'login', 'oauth', 'sale', 'msdk') else None
        self.code = code if type(code) is int and -(2**31) <= code < 2**32 else None
        self.retryable = retryable is True


def authentication_error(error):
    """Vendor failures may be strings with attributes or returned exceptions."""
    stage = getattr(error, 'auth_stage', None) or getattr(error, 'stage', None)
    code = getattr(error, 'code', None)
    retryable = getattr(error, 'retryable', None)
    if isinstance(error, requests.exceptions.SSLError):
        category, default_retry = 'tls', False
    elif isinstance(error, (TimeoutError, requests.exceptions.Timeout)):
        category, default_retry = 'timeout', True
    elif isinstance(error, (OSError, requests.exceptions.ConnectionError)):
        category, default_retry = 'connection', True
    elif type(code) is int:
        category, default_retry = 'rejected', False
    else:
        category, default_retry = 'unknown', False
    return AuthenticationError(category, stage=stage, code=code,
                               retryable=retryable if type(retryable) is bool else default_retry)


class AccountSession(LobbySession):
    def __init__(self, stop):
        root=Path(getattr(sys,'_MEIPASS',Path(__file__).resolve().parent))
        config=json.loads((root/'account_runtime/vendor/protocol_config.json').read_text())
        super().__init__(stop,config)

    def authenticate(self,account,password):
        token,openid,error=load('garena_auth').tcp_get_token(account,password,4,stop=self.stop,route_context={})
        if not token:raise authentication_error(error) from None
        self.check_stop()
        device=dict(uuid=str(uuid.uuid4()),device_language='vi',app_version='1.64.1.7.176857764',
                    screen_dpi='1.5',resolution='960*540',trade_mark='disable',manufacturer='disable',
                    model='disable',apn='disable',ram_info='1566527488',rom_info='28995375104',cpu_info='-1',
                    imei='',qimei='',oaid='',xid='',qimei36='')
        payload=dict(device_info=device,channel_dis='00000000',scenes=1,scenes_version=2,
                     region=['','',''],channel_info=dict(token=token,uid=openid,login_type=0,cgToken=''))
        url,body=load('msdk_auth').login_request(self.config['sdk_url'],self.config['sdk_key'],payload,int(time.time()))
        try:
            with requests.Session() as session:
                session.trust_env=False
                response=session.post(url,data=body,headers={'Content-Type':'application/json'},timeout=20,
                                      verify=certifi.where(),allow_redirects=False)
                response.raise_for_status();data=response.json()
        except requests.exceptions.RequestException as error:
            failure=authentication_error(error)
            failure.auth_stage='msdk'
            raise failure from None
        except ValueError:
            raise AuthenticationError('schema', stage='msdk') from None
        if not isinstance(data,dict):raise AuthenticationError('schema', stage='msdk')
        if data.get('ret')!=0:raise AuthenticationError('rejected', stage='msdk', code=data.get('ret'))
        self.identity=data;self.uid=int(data['openid']);self.garena_openid=openid
        return self

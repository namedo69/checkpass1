"""Scoped master HTTPS origin routing; no global DNS/socket overrides."""
import http.client
import ipaddress
import socket
import ssl
import urllib.request
from urllib.parse import urlsplit

from uplv_auth_proxy import NoRedirect, ProxyUnavailable


class OriginHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, *, origin_ip, **kwargs):
        self.origin_ip = str(ipaddress.ip_address(origin_ip))
        super().__init__(host, **kwargs)

    def connect(self):
        if self._tunnel_host:
            raise ProxyUnavailable()
        raw = socket.create_connection((self.origin_ip, self.port), self.timeout,
                                       self.source_address)
        try:
            # self.host remains the URL hostname, not the origin IP. This
            # verifies both the public CA chain and the intended master name.
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class OriginHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, hostname, origin_ip):
        self.hostname = hostname
        self.origin_ip = str(ipaddress.ip_address(origin_ip))
        super().__init__(context=ssl.create_default_context())

    def https_open(self, request):
        if urlsplit(request.full_url).hostname != self.hostname:
            raise ProxyUnavailable()

        def connection(host, **kwargs):
            return OriginHTTPSConnection(host, origin_ip=self.origin_ip, **kwargs)

        return self.do_open(connection, request, context=self._context)


def open_control(request, *, origin_ip='', timeout=10):
    target = urlsplit(request.full_url)
    if (target.scheme != 'https' or not target.hostname or target.username
            or target.password or target.query or target.fragment):
        raise ProxyUnavailable()
    handlers = [urllib.request.ProxyHandler({}), NoRedirect()]
    if origin_ip:
        handlers.append(OriginHTTPSHandler(target.hostname, origin_ip))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def proxy_control_settings(master_url, environment):
    """Keep custom master URLs authoritative unless explicitly overridden."""
    known = master_url.rstrip('/') in ('http://160.236.192.49:8761',
                                      'https://check.sp1s.shop')
    url = environment.get('UPLV_AUTH_PROXY_MASTER_URL',
                          'https://check.sp1s.shop' if known else master_url)
    default_origin = '160.236.192.49' if known and url.rstrip('/') == 'https://check.sp1s.shop' else ''
    origin = environment.get('UPLV_AUTH_PROXY_MASTER_ORIGIN_IP', default_origin)
    return url, origin

"""Inventory-only resource profile, verified by ADB and a live read on 2026-12-31.

Only change known login/reconnect resource words in memory. Never guess or retry
versions; leave shared vendor config, app word and protocol unchanged.
"""
import base64

APP_WORD = bytes.fromhex('03000087')
RESOURCE_WORD = bytes.fromhex('03000090')
PREVIOUS_RESOURCE_WORD = bytes.fromhex('0300008f')
VENDOR_RESOURCE_WORD = bytes.fromhex('0300008e')


def inventory_login_config(config):
    result = dict(config)
    for key, app_offset, resource_offset in (('login_body', 0, 4), ('reconnect_body', 4, 8)):
        data = bytearray(base64.b64decode(config[key], validate=True))
        if (data[app_offset:app_offset + 4] != APP_WORD or
                data[resource_offset:resource_offset + 4] not in
                (VENDOR_RESOURCE_WORD, PREVIOUS_RESOURCE_WORD, RESOURCE_WORD)):
            raise ValueError('Unsupported inventory login template; no version guessing')
        data[resource_offset:resource_offset + 4] = RESOURCE_WORD
        result[key] = base64.b64encode(data).decode('ascii')
    metadata = dict(config.get('verified_runtime', {}))
    metadata.update(resource_version='1.64.1.16',
                    resource_packed_version=int.from_bytes(RESOURCE_WORD, 'big'),
                    resource_version_source='2026-12-31 ADB version.txt/filelist.json and live read-only bag verification')
    result['verified_runtime'] = metadata
    return result

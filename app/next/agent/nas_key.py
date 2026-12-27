"""This gateway gets a key of its own from the Controller, instead of the one that all gateways share.

The Controller sends it with the answer to a sign-in, encrypted with the shared key. The shared key is kept until
a sign-in with the new one worked, and comes back when the Controller refuses the new one.
"""
import re

import pairing_crypto
import store

NAME = 'key_change'  # {'shared': the earlier key}. Kept like the settings, because it is a secret.


def use(agent, key):
    config = store.setting('config')
    store.put('config', dict(config, registration=dict(config['registration'], key=key)))
    agent.cfg['registration'] = dict(agent.cfg['registration'], key=key)
    agent.SESSION.update(id=None, key=None, expires=0)


def signed_in(agent, answer, nonce, log):
    """After a sign-in that worked."""
    if store.setting(NAME):
        store.put(NAME, None)
        log('THÀNH CÔNG: máy này đã dùng khóa riêng, không còn giữ khóa đăng ký chung')
    sealed = answer.get('own_key')
    if not isinstance(sealed, str):
        return
    shared = agent.cfg['registration']['key']
    try:
        key = pairing_crypto.unwrap(shared, 'own-key:' + nonce, sealed).decode()
        if not re.fullmatch('[0-9a-f]{64}', key):
            raise ValueError('key')
    except ValueError:
        return log('LỖI: không đọc được khóa riêng mà Controller gửi, vẫn dùng khóa chung')
    store.put(NAME, {'shared': shared})  # First: a crash then leads back.
    use(agent, key)
    log('Controller đã cấp khóa riêng cho máy này, đang đăng nhập lại')


def refused(agent, message, log):
    """After a sign-in that the Controller answered with an error."""
    record = store.setting(NAME)
    if record and message == 'invalid registration signature':
        store.put(NAME, None)
        use(agent, record['shared'])
        log('LỖI: Controller không nhận khóa riêng, đã quay về khóa chung')

"""Six-digit codes of an authenticator app for the sign-in (RFC 6238: SHA-1, 30 seconds)."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code(secret, step):
    digest = hmac.new(base64.b32decode(secret), struct.pack('>Q', step), hashlib.sha1).digest()
    start = digest[-1] & 15
    return '%06d' % ((struct.unpack('>I', digest[start:start + 4])[0] & 0x7fffffff) % 10 ** 6)


def matching(secret, given, after=0, now=time.time):
    """The step of a right code, or 0. The clock of a phone may be half a minute off. A code counts once: only
    steps later than `after` are accepted."""
    given, step = ''.join(str(given or '').split()), int(now()) // STEP
    if len(given) != 6 or not given.isascii() or not given.isdigit():
        return 0
    return next((s for s in (step, step - 1, step + 1) if s > after and hmac.compare_digest(code(secret, s), given)), 0)


def address(secret, account, place, page='WG Controller'):
    """What the app reads from the QR code."""
    return 'otpauth://totp/%s?secret=%s&issuer=%s' % (quote('%s:%s@%s' % (page, account, place)), secret, quote(page))

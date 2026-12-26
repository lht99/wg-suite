"""Shown on both web pages; agents send it to the Controller when they register."""
from datetime import datetime, timedelta, timezone
import re

VERSION = '106-win'


def clean(value):
    """A version received from another machine, or None."""
    return value if isinstance(value, str) and re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]{0,15}', value) else None


def number(value):
    found = re.match(r'[0-9]+', value or '')
    return int(found[0]) if found else 0


def newer(offered, than=VERSION):
    return number(offered) > number(than)


def now():
    """The time in every log line, the same on the VPS, the NAS and Windows whatever their own clock shows."""
    return datetime.now(timezone(timedelta(hours=7))).strftime('%Y-%m-%d %H:%M:%S GMT+7')

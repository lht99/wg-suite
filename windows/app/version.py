"""Shown on both web pages; agents send it to the Controller when they register."""
from datetime import datetime, timedelta, timezone
import re

VERSION = 'beta149.3-win'
BETA_BASE = '148'


def clean(value):
    """A version received from another machine, or None."""
    return value if isinstance(value, str) and re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]{0,15}', value) else None


def number(value):
    found = re.match(r'(?:beta)?([0-9]+)', value or '')
    return int(found[1]) if found else 0


def prerelease(value):
    """Beta versions are deliberately invisible to older stable updaters."""
    return bool(re.fullmatch(r'beta[0-9]+\.[0-9]+(?:-win)?', value or ''))


def sync_version(agent_version=None, beta=False):
    """Expose beta updates to Windows beta agents, which can install them."""
    agent = clean(agent_version)
    if prerelease(VERSION) and not beta and not (prerelease(agent) and agent.endswith('-win')):
        return BETA_BASE
    return VERSION


def order(value):
    match = re.fullmatch(r'beta([0-9]+)\.([0-9]+)(?:-win)?', value or '')
    return (int(match[1]), 0, int(match[2])) if match else (number(value), 1, 0)


def newer(offered, than=VERSION):
    if prerelease(offered) and not prerelease(than):
        return False  # Stable agents must never automatically install a beta.
    return order(offered) > order(than)


def now():
    """The time in every log line, the same on the VPS, the NAS and Windows whatever their own clock shows."""
    return datetime.now(timezone(timedelta(hours=7))).strftime('%Y-%m-%d %H:%M:%S GMT+7')

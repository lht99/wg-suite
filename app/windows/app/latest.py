"""Is there a newer version? Asks GitHub and Docker Hub for the version numbers and nothing else.

Nothing is downloaded or installed here: the administrator changes the image; Windows has its own button (nas_update).
The requests carry nothing about this installation.
"""
import json
import re
import threading
import time
import urllib.request

from version import VERSION, newer, prerelease

NAME = 'lht99/wg-suite'
GITHUB = 'https://api.github.com/repos/%s/releases/latest' % NAME
DOCKER = 'https://hub.docker.com/v2/repositories/%s/tags?page_size=100' % NAME
PAGE = 'https://github.com/%s/releases' % NAME
AGAIN, AFTER_TROUBLE, SOONEST = 6 * 3600, 900, 20
_LOCK, _LAST = threading.Lock(), {}


def ask(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'wg-suite', 'Accept': 'application/json'})
    with urllib.request.urlopen(request, timeout=10) as answer:
        return json.loads(answer.read(2 * 1024 * 1024))


def of_github(answer):
    return str(int(re.fullmatch(r'v([0-9]{1,6})', answer['tag_name'])[1]))


def of_docker(answer):
    return str(max(int(t['name']) for t in answer['results'] if re.fullmatch('[0-9]{1,6}', t['name'])))


def look(fresh=False, ask=ask, now=time.monotonic):
    """{'github', 'docker', 'problem'}: the newest version at both places, '' where that is not known."""
    with _LOCK:
        if _LAST and now() - _LAST['at'] < (SOONEST if fresh else AFTER_TROUBLE if _LAST['found']['problem'] else AGAIN):
            return _LAST['found']
        found, silent = {}, []
        for key, name, url, read in (('github', 'GitHub', GITHUB, of_github), ('docker', 'Docker Hub', DOCKER, of_docker)):
            try:
                found[key] = read(ask(url))
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                found[key] = ''
                silent.append(name)
        found['problem'] = 'Không hỏi được %s. Máy này có ra Internet không? Trang tự thử lại sau.' % ' và '.join(silent) if silent else ''
        _LAST.update(at=now(), found=found)
        return found


def known():
    """The same without waiting: what was found last, asked again beside the caller when it is old."""
    if not _LOCK.locked():
        threading.Thread(target=look, daemon=True).start()
    return _LAST.get('found') or {'github': '', 'docker': '', 'problem': ''}


def image(version):
    return '%s:%s' % (NAME, version)


def offer(controller, found=None):
    """For an agent: a newer version that its Controller runs or that has an image, or None."""
    found = found or known()
    stable_controller = '' if prerelease(controller) else controller
    version = max((stable_controller or '', found['docker'] or ''), key=lambda v: int(v) if v.isdigit() else 0)
    if not newer(version):
        return None
    return {'version': version, 'image': image(version), 'windows': VERSION.endswith('-win'), 'vps_first': newer(version, controller)}

"""Look for a newer package in the releases of a public GitHub repository chosen by the administrator.

Without a repository nothing is asked. The request carries nothing about this installation.
"""
import hashlib
import json
import re
import time
import urllib.error
import urllib.request

import release
from settings import Invalid

API, AGAIN = 'https://api.github.com/repos/%s/releases/latest', 6 * 3600
HOSTS = r'https://(github\.com|[a-z0-9-]+\.githubusercontent\.com)/'
_LAST = {}


def repository(text):
    text = re.sub(r'^https://github\.com/|(\.git)?/?$', '', str(text or '').strip())
    if text and not re.fullmatch(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}', text):
        raise Invalid('Repo GitHub phải có dạng tên-tài-khoản/tên-repo.')
    return text


def download(url, limit):
    request = urllib.request.Request(url, headers={'User-Agent': 'wg-suite', 'Accept': 'application/vnd.github+json, application/octet-stream'})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            if not re.match(r'https://api\.github\.com/|' + HOSTS, answer.geturl()):
                raise Invalid('GitHub chuyển tới một địa chỉ lạ nên đã dừng.')
            content = answer.read(limit + 1)
    except urllib.error.HTTPError as exc:
        raise Invalid('Không thấy bản phát hành trong repo này. Repo phải công khai và có Release.' if exc.code == 404 else 'GitHub trả lời lỗi %d. Hãy thử lại sau.' % exc.code) from None
    except OSError:
        raise Invalid('VPS không tới được GitHub.') from None
    if len(content) > limit:
        raise Invalid('File trên GitHub quá lớn.')
    return content


def latest(repo, fresh=False, get=download, now=time.time):
    """{'version', 'url', 'digest'} of the newest release with a package."""
    moment, found = _LAST.get(repo, (0, None))
    if fresh or found is None or now() - moment > AGAIN:
        try:
            assets = json.loads(get(API % repo, 1024 * 1024))['assets']
        except (ValueError, KeyError, TypeError) as exc:
            raise exc if isinstance(exc, Invalid) else Invalid('GitHub trả về dữ liệu lạ.') from None
        offers = [(int(m[1]), a) for a in assets if (m := re.fullmatch(r'wg-suite-(?:phase|v)([0-9]{1,6})\.zip', str(a.get('name'))))]
        if not offers:
            raise Invalid('Bản phát hành mới nhất không có file wg-suite-phaseNN.zip.')
        version, asset = max(offers, key=lambda o: o[0])
        found = {'version': str(version), 'url': str(asset.get('browser_download_url')), 'digest': str(asset.get('digest') or '')}
        _LAST[repo] = now(), found
    return found


def fetch(repo, get=download):
    """(version, build context) of the newest release, compared with the checksum that GitHub names."""
    offer = latest(repo, True, get)
    if not release.newer(offer['version']):
        raise Invalid('Bản mới nhất trên GitHub là %s, không mới hơn bản đang chạy.' % offer['version'])
    if not re.match(HOSTS, offer['url']):
        raise Invalid('Địa chỉ tải không thuộc GitHub.')
    content = get(offer['url'], release.LIMIT)
    if offer['digest'].startswith('sha256:') and hashlib.sha256(content).hexdigest() != offer['digest'][7:]:
        raise Invalid('File tải về không khớp mã kiểm tra của GitHub.')
    return release.from_zip(content)

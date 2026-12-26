"""A NAS may run a version that it fetched from its Controller, without a new image.

The image always starts first (launch.py). When a newer version lies in <state>/program it hands over to that
one; an image that is as new or newer wins, so both ways to update work side by side. A new version is on trial
until it has run well for a minute. If it stops or does not come up, the version before it runs again.

Docker is not touched and nothing outside the state folder changes. A version whose Dockerfile installs other
programs than this image has cannot run this way and is refused.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import threading

import release
import suite

TRIES, STEADY, PATIENCE = 2, 60, 240
IMAGE = 'WG_SUITE_IMAGE'  # In the environment of a fetched version: launch.py of the image.


class Refused(ValueError):
    pass


def place():
    return suite.ROOT / 'program'


def read():
    try:
        data = json.loads((place() / 'active.json').read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(data):
    place().mkdir(mode=0o700, exist_ok=True)
    temporary = place() / '.active'
    temporary.write_text(json.dumps(data), encoding='utf-8')
    os.replace(temporary, place() / 'active.json')


def recipe(text):
    """What an image installs: the lines of a Dockerfile that need a build."""
    return [' '.join(l.split()) for l in text.replace('\\\n', ' ').splitlines() if re.match(r'\s*(FROM|RUN (apt|pip|apk))', l)]


def image_app():
    """The program folder of the image, also when a fetched version is running."""
    return Path(os.environ[IMAGE]).parent if os.environ.get(IMAGE) else release.APP


def possible():
    """'' or why this machine needs a new image."""
    if (image_app() / 'config.json').is_file():
        return 'Stack này còn gắn config.json theo kiểu cũ nên chỉ cập nhật bằng image.'
    if not any((image_app() / n / 'Dockerfile').is_file() for n in ('release', '..')):
        return 'Image này không ghi cách build nên chỉ cập nhật bằng image.'
    return ''


def stage(version, content):
    """Unpack a verified package beside the running one and mark it for the next start."""
    if possible():
        raise Refused(possible())
    if not re.fullmatch(r'[0-9A-Za-z._-]{1,16}', version) or version.startswith('.'):
        raise Refused('Phiên bản không hợp lệ.')
    own = next(p for p in (image_app() / 'release' / 'Dockerfile', image_app().parent / 'Dockerfile') if p.is_file()).read_text(encoding='utf-8')
    new, files = place() / '.new', {}
    shutil.rmtree(new, ignore_errors=True)
    new.mkdir(parents=True, mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(content), mode='r:gz') as package:
        for item in package:
            parts = item.name.split('/')
            if not item.isfile() or any(p in ('', '.', '..') for p in parts) or '\\' in item.name or not (parts[0] == 'app' or item.name in release.ROOT_FILES):
                raise Refused('Gói cập nhật có tên file không hợp lệ.')
            data = package.extractfile(item).read()
            target = new.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            files[item.name] = hashlib.sha256(data).hexdigest()
            if item.name.endswith('.py'):
                compile(data, item.name, 'exec')
    found = re.search(r"^VERSION = '(.+)'", (new / 'app/common/version.py').read_text(encoding='utf-8'), re.M) if 'app/common/version.py' in files else None
    if not found or found[1] != version or 'app/launch.py' not in files or 'app/common/program.py' not in files:
        raise Refused('Gói cập nhật không đúng phiên bản.')
    if recipe((new / 'Dockerfile').read_text(encoding='utf-8') if 'Dockerfile' in files else '') != recipe(own):
        raise Refused('Bản %s cần thêm thành phần trong image. Hãy cập nhật bằng cách build image.' % version)
    manifest = json.dumps(files, sort_keys=True)
    (new / 'manifest.json').write_text(manifest, encoding='utf-8')
    before = read()
    target = place() / ('v' + version)
    shutil.rmtree(target, ignore_errors=True)
    new.rename(target)
    write({'version': version, 'digest': hashlib.sha256(manifest.encode()).hexdigest(), 'trial': TRIES,
           'previous': {k: before[k] for k in ('version', 'digest')} if before.get('version') and before['version'] != version and 'trial' not in before else None})


def intact(entry):
    """Every file of a fetched version is as it was fetched."""
    try:
        folder = place() / ('v' + entry['version'])
        manifest = (folder / 'manifest.json').read_text(encoding='utf-8')
        return hashlib.sha256(manifest.encode()).hexdigest() == entry['digest'] and all(
            hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest for name, digest in json.loads(manifest).items())
    except (OSError, ValueError, KeyError, TypeError):
        return False


def clean(keep=()):
    for path in place().glob('v*') if place().is_dir() else ():
        if path.name[1:] not in keep:
            shutil.rmtree(path, ignore_errors=True)


def enter():
    """Called by the image first. Does not return when a fetched version takes over."""
    if os.environ.get(IMAGE):
        return
    for _ in range(3):
        data = read()
        if not data.get('version'):
            return
        version = data['version']
        if not release.newer(version):
            print('Image bản %s không cũ hơn bản đã tải %s nên chạy bản trong image.' % (release.VERSION, version), flush=True)
            write({'failed': data['failed']} if data.get('failed') else {})
            return clean()
        if data.get('trial') == 0 or not intact(data):
            reason = 'không chạy được' if data.get('trial') == 0 else 'bị thiếu hoặc hỏng file'
            back = data.get('previous') if data.get('previous') and release.newer(data['previous'].get('version')) else None
            text = 'Bản %s %s nên đã tự quay về bản %s.' % (version, reason, back['version'] if back else release.VERSION + ' trong image')
            print('LỖI: ' + text, flush=True)
            write({**(back or {}), 'failed': {'version': version, 'text': text}})
            clean([back['version']] if back else [])
            continue
        if 'trial' in data:
            write(dict(data, trial=data['trial'] - 1))
        app = place() / ('v' + version) / 'app'
        own = {str(release.APP / 'common')}
        paths = [p for p in os.environ.get('PYTHONPATH', '').split(os.pathsep) if p and p not in own and str(place()) not in p]
        env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
        env.update({IMAGE: str(release.APP / 'launch.py'), 'WG_SUITE_IMAGE_VERSION': release.VERSION}, **({'PYTHONPATH': os.pathsep.join(paths)} if paths else {}))
        sys.stdout.flush()
        os.execve(sys.executable, [sys.executable, '-B', '-u', str(app / 'launch.py')], env)


def confirm():
    data = read()
    if 'trial' in data:
        write({k: data[k] for k in ('version', 'digest')})
        clean([data['version']])
        print('THÀNH CÔNG: bản %s tải từ Controller chạy ổn định' % data['version'], flush=True)


def restart():
    """Ask the page that started first to start everything again."""
    (place() / 'restart').touch()


def asked():
    try:
        (place() / 'restart').unlink()
        return True
    except OSError:
        return False


def to_image():
    """Back to the version of the image, by hand."""
    write({})
    restart()


def watch(healthy, stopping):
    """On trial: confirmed after a good minute, given up when that does not come."""
    if not os.environ.get(IMAGE) or 'trial' not in read():
        return

    def run():
        good = waited = 0
        while good < STEADY and waited < PATIENCE:
            if stopping.wait(1):
                return
            waited += 1
            try:
                good = good + 1 if healthy() else 0
            except Exception:
                good = 0
        if good >= STEADY:
            return confirm()
        print('LỖI: bản mới không chạy ổn định, đang quay về bản trước', flush=True)
        write(dict(read(), trial=0))
        restart()
    threading.Thread(target=run, daemon=True).start()


def view():
    """{'image': version of the image} while a fetched version runs, else None."""
    return {'image': os.environ.get('WG_SUITE_IMAGE_VERSION', '')} if os.environ.get(IMAGE) else None


def failure(version):
    failed = read().get('failed') or {}
    return failed.get('text', '') if failed.get('version') == version else ''

"""The program as a package: made from the running image, or taken from an uploaded zip.

The result is a build context for `docker build -`. Nothing here talks to Docker: that would give the web
page control of the whole machine, so the last command stays with the administrator.
"""
import gzip
import io
from pathlib import Path
import re
import tarfile
import zipfile

from version import VERSION

APP = Path(__file__).resolve().parents[1]
ROOT_FILES = ('Dockerfile', 'compose.yml')
LIMIT, UNPACKED, ENTRIES = 32 * 1024 * 1024, 128 * 1024 * 1024, 5000


class Refused(ValueError):
    """A message for the person at the web page."""


def number(version):
    found = re.match(r'[0-9]+', version or '')
    return int(found[0]) if found else 0


def newer(offered, than=VERSION):
    return number(offered) > number(than)


def pack(files):
    """[(name, bytes)] as .tgz, the same bytes for the same files."""
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode='wb', mtime=0) as zipped, tarfile.open(fileobj=zipped, mode='w') as tar:
        for name, content in files:
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(content), 0o644
            tar.addfile(item, io.BytesIO(content))
    return out.getvalue()


def own():
    """This program as a build context."""
    files = []
    for name in ROOT_FILES:
        path = next((p for p in (APP / 'release' / name, APP.parent / name) if p.is_file()), None)
        if path is None:
            raise Refused('Image này không kèm đủ file để build.')
        files.append((name, path.read_bytes()))
    for path in sorted(APP.rglob('*')):
        inside = path.relative_to(APP)
        if path.is_file() and not path.is_symlink() and '__pycache__' not in inside.parts and inside.parts[0] != 'release':
            files.append(('app/' + inside.as_posix(), path.read_bytes()))
    return pack(files)


def from_zip(content):
    """(version, build context) of an uploaded wg-suite package."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as package:
            entries = [i for i in package.infolist() if not i.is_dir()]
            if len(entries) > ENTRIES or sum(i.file_size for i in entries) > UNPACKED:
                raise Refused('Gói quá lớn.')
            tops = [i.filename[:-len('Dockerfile')] for i in entries if re.fullmatch(r'([^/\\]+/)?Dockerfile', i.filename)]
            names = {i.filename for i in entries}
            top = next((t for t in tops if t + 'app/common/version.py' in names and t + 'app/launch.py' in names), None)
            if top is None:
                raise Refused('Đây không phải gói wg-suite. Chọn file wg-suite-phaseNN.zip.')
            files = []
            for item in entries:
                name = item.filename[len(top):] if item.filename.startswith(top) else ''
                if name in ROOT_FILES or name.startswith('app/') and '..' not in name.split('/'):
                    files.append((name, package.read(item)))
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError):
        raise Refused('File zip bị hỏng. Hãy tải lại gói.') from None
    found = re.search(rb"^VERSION = '([0-9A-Za-z._-]{1,16})'", dict(files)['app/common/version.py'], re.M)
    if not found:
        raise Refused('Gói không ghi phiên bản.')
    return found[1].decode(), pack(files)


def folder(state):
    return Path(state) / 'source'


def keep(state, version, content):
    """Store it as the only prepared version."""
    place = folder(state)
    place.mkdir(mode=0o700, exist_ok=True)
    target, new = place / ('wg-suite-v%s.tgz' % version), place / '.new'
    new.write_bytes(content)
    new.replace(target)
    for other in place.glob('wg-suite-v*.tgz'):
        if other != target:
            other.unlink()
    return target


def prepared(state):
    """{'version', 'image', 'command'} of a stored version that is newer than this one, else None."""
    for path in folder(state).glob('wg-suite-v*.tgz'):
        version = path.name[len('wg-suite-v'):-len('.tgz')]
        if newer(version):
            image = 'wg-suite:v' + version
            return {'version': version, 'image': image, 'command': 'sudo docker exec %s cat %s | sudo docker build --network host -t %s -' % (container(), path.as_posix(), image)}
    return None


def container():
    """The short id of the container this runs in. Docker mounts some files from a folder with that name."""
    try:
        found = re.search(r'/containers/([0-9a-f]{12})[0-9a-f]{52}/', Path('/proc/self/mountinfo').read_text())
    except OSError:
        found = None
    return found[1] if found else 'TEN-CONTAINER'

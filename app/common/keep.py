"""How secrets lie on the disk. Here: files that only their owner can read.

The Windows package has its own version of this module, which also encrypts them for that computer.
"""
import os
import tempfile

import suite


class Foreign(ValueError):
    """Encrypted on another machine."""


def seal(text):
    return text


def unseal(text):
    return text


def pack(data):
    return data


def unpack(data):
    return data


def tunnels(folder):
    return sorted(folder.glob('*.conf'))


def read_tunnel(path):
    return suite.read_text(path)


def write_tunnel(path, content):
    write_file(path, content.encode())


def remove_tunnel(path):
    path.unlink()


def write_file(path, content):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.new')  # Created with mode 0600: it holds a private key.
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        suite.put_in_place(name, path)
    except BaseException:
        os.unlink(name)
        raise

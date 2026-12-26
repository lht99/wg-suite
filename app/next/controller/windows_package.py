"""The Windows agent as one zip, with the address of this Controller filled in.

It holds no key: a machine that runs it still has to ask, and is let in only after the approval here.
"""
import io
import json
from pathlib import Path
import zipfile

SOURCE = Path(__file__).resolve().parents[2] / 'windows'
FOLDER = 'WG-Agent-Windows/'


def build(host='', port=0, mode='', source=SOURCE):
    files = sorted(p for p in source.rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    if not files:
        raise ValueError('Image này không kèm agent Windows. Hãy build lại từ gói đầy đủ.')
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as package:
        for path in files:
            package.write(path, FOLDER + path.relative_to(source).as_posix())
        if host:
            package.writestr(FOLDER + 'controller.json', json.dumps({'controller': host, 'port': port, **({'mode': mode} if mode else {})}))
    return out.getvalue()

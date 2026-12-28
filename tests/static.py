"""Mistakes that can be seen without running the program. Usage: python -X utf8 tests/static.py (needs pyflakes and Node.js)

- a name that is not defined, or an import that is not used;
- `module.name` where that module has no such name, for example after something was removed;
- a script of a page that does not parse;
- a Windows part that was not made again after a change of the agent.
"""
import ast
from pathlib import Path
import re
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
SIDES = (('app/common', 'app/next/controller', 'app/next/controller/modules'), ('app/common', 'app/next/agent', 'app/next/agent/modules'), ('windows/app', 'windows/app/agent', 'windows/app/agent/modules'))
KNOWN = ('windows/app/service.py win.JOB',)  # Set from outside.


def defined(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names |= {(a.asname or a.name).split('.')[0] for a in node.names}
    return names


def names_between_modules():
    for folders in SIDES:
        trees = {p.stem: (p.relative_to(REPO).as_posix(), ast.parse(p.read_text(encoding='utf-8'))) for f in folders for p in (REPO / f).glob('*.py')}
        there = {name: defined(tree) for name, (_, tree) in trees.items()}
        for path, tree in trees.values():
            modules = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules.update({a.asname or a.name.split('.')[-1]: a.name.split('.')[-1] for a in node.names if a.name.split('.')[-1] in there})
                elif isinstance(node, ast.ImportFrom):
                    source = (node.module or '').split('.')[-1]
                    for a in node.names:
                        if source == 'modules' and a.name in there:
                            modules[a.asname or a.name] = a.name
                        elif source in there and a.name not in there[source]:
                            yield '%s:%d %s không có %s' % (path, node.lineno, source, a.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules and node.attr not in there[modules[node.value.id]] and not node.attr.startswith('__'):
                    if '%s %s.%s' % (path, node.value.id, node.attr) not in KNOWN:
                        yield '%s:%d %s không có %s' % (path, node.lineno, node.value.id, node.attr)


def flakes():
    out = subprocess.run([sys.executable, '-m', 'pyflakes', 'app/common', 'app/next', 'app/launch.py', 'tests/system'], cwd=REPO, capture_output=True, encoding='utf-8', errors='replace')
    if 'No module named' in out.stderr:
        raise SystemExit('Cần pyflakes: pip install pyflakes')
    return [l for l in (out.stdout + out.stderr).splitlines() if "local variable 'guard'" not in l]  # Held until the process ends.


def scripts():
    for path in [*(REPO / 'app/common').glob('*.js'), *(REPO / 'app/next').rglob('*.js'), *(REPO / 'app/common').glob('*.html'), *(REPO / 'app/next').rglob('*.html')]:
        text = path.read_text(encoding='utf-8')
        for code in [text] if path.suffix == '.js' else re.findall(r'<script[^>]*>(.*?)</script>', text, re.S):
            done = subprocess.run(['node', '--check', '-'], input=code, capture_output=True, encoding='utf-8')
            if done.returncode:
                yield '%s: %s' % (path.relative_to(REPO), done.stderr[:300])


def readings():
    """On Windows a file may be held by another program just while it is read. suite.read_text tries again; a plain reading
    ended a move to another VPS. Files of the program itself and of Linux are left alone."""
    allowed = r'suite\.read_text|settings\.read_text|__file__|HERE|/proc/|/run/|version\.py|str\(path\), .exec|\.log|IMPORT'
    for path in [*(REPO / 'app/next/agent').glob('*.py'), *(REPO / 'windows/app').glob('*.py'), REPO / 'app/next/controller/mover.py']:
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if re.search(r'\.read_(text|bytes)\(', line) and not re.search(allowed, line) and path.name not in ('keep.py', 'suite.py', 'nas_telemetry.py'):
                yield '%s:%d đọc file không thử lại, hãy dùng suite.read_text: %s' % (path.relative_to(REPO), number, line.strip()[:90])


def places():
    """A browser scrolls to the element that is named like the address. A part of the page is shown by its address
    already, so an element of that name made the page jump and hid the menu, first of all on phones."""
    for page, script in (('ui.html', 'ui.js'), ('setup.html', 'setup.html')):
        folder = REPO / 'app/next/controller'
        names = re.findall(r'"(\w+)"', re.search(r'const VIEWS = \[(.*?)\]', (folder / script).read_text(encoding='utf-8'))[1])
        yield from ('%s: id="%s" trùng tên một mục nên trang tự cuộn' % (page, n) for n in names if 'id="%s"' % n in (folder / page).read_text(encoding='utf-8'))


def generated():
    folders = ('windows/app', 'app/windows')
    look = lambda: {p: p.read_bytes() for f in folders for p in (REPO / f).rglob('*') if p.is_file() and '__pycache__' not in p.parts}
    before = look()
    subprocess.run([sys.executable, '-X', 'utf8', '-B', 'tools/build_windows.py'], cwd=REPO, check=True, capture_output=True)
    if look() != before:
        yield 'Phần Windows chưa được tạo lại. Chạy tools/build_windows.py rồi commit.'


if __name__ == '__main__':
    wrong = [*generated(), *names_between_modules(), *flakes(), *scripts(), *places(), *readings()]
    print('\n'.join(wrong) or 'Không thấy lỗi')
    raise SystemExit(1 if wrong else 0)

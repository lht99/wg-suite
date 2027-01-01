"""Loaded by every Python process of a pretended Linux computer. Also runs on Windows, where some parts of Linux are missing."""
import os
import runpy
import subprocess
import sys

sys.path.insert(1, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pretend
import process

pretend.probe_tools()

process.sign(os.environ['PIDS'])
if os.name == 'nt':  # The programs for Linux run on Windows here. Only what they write themselves again and again.
    pretend.busy_files(('read_text',), ('.json', '.conf'))

subprocess.run = pretend.run
if os.name == 'posix':
    import socket
    import zlib

    class Own(socket.socket):
        """Names that programs of one computer share. Several pretended computers run at the same time."""
        def bind(self, address):
            return super().bind('%s-%08x' % (address, zlib.crc32(pretend.FILE.encode())) if isinstance(address, str) and address.startswith('\0') else address)
    socket.socket = Own
if os.name == 'nt':
    import socket
    import types

    def execve(program, arguments, environment):
        child = subprocess.Popen(arguments, env=environment)
        sys.stdout.flush()
        os._exit(child.wait())

    def execv(program, arguments):
        if arguments[-1].endswith('main.py'):
            os._exit(0)  # The page starts it again.
        sys.argv = [arguments[-1]]
        runpy.run_path(arguments[-1], run_name='__main__')
        sys.exit(0)
    os.execve = execve
    if os.environ.get('WG_MODE') == 'agent':
        os.execv = execv
        sys.modules['fcntl'] = types.SimpleNamespace(LOCK_EX=0, LOCK_NB=0, flock=lambda *a: None)
        socket.AF_UNIX = getattr(socket, 'AF_UNIX', 1)

        class Socket(socket.socket):
            """An abstract Unix socket only says that a name is taken."""
            def __init__(self, family=-1, *more, **options):
                self.pretended = family == socket.AF_UNIX
                super().__init__(socket.AF_INET if self.pretended else family, *more, **options)

            def bind(self, address):
                if self.pretended:
                    return None
                try:
                    return super().bind(address)
                except OSError as exc:
                    if getattr(exc, 'winerror', None) == 10048:
                        try:
                            port = str(address[1])
                            output = pretend.REAL(['netstat.exe', '-ano', '-p', 'tcp'],
                                                  capture_output=True, text=True, timeout=5).stdout
                            pids = sorted({parts[-1] for line in output.splitlines()
                                           if len(parts := line.split()) >= 5
                                           and parts[1].endswith(':' + port) and parts[-1].isdigit()})
                            print('Test bind conflict: port %s, PIDs %s' % (port, ','.join(pids) or 'unknown'),
                                  file=sys.stderr, flush=True)
                        except (OSError, subprocess.SubprocessError):
                            pass
                    raise
        socket.socket = Socket
import socket as _socket
_socket.socket = pretend.on_lan(_socket.socket)

"""Which process a number means. The system gives the number of one that has ended to another, on Windows very soon: whoever
ends processes by number alone may end a stranger, for example the test beside this one."""
import os
from pathlib import Path


def born(number):
    """When the process with this number began, as text, or '' without such a process."""
    if os.name == 'posix':
        try:
            return Path('/proc/%d/stat' % number).read_text().rpartition(')')[2].split()[19]
        except (OSError, IndexError):
            return ''
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.OpenProcess.argtypes = wintypes.DWORD, wintypes.BOOL, wintypes.DWORD
    kernel.GetProcessTimes.argtypes = wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel.GetExitCodeProcess.argtypes = wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)
    kernel.CloseHandle.argtypes = wintypes.HANDLE,
    handle = kernel.OpenProcess(0x1000, False, number)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ''
    try:
        times, code = [wintypes.FILETIME() for _ in range(4)], wintypes.DWORD()
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != 259 or not kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):
            return ''  # 259: it still runs.
        return str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)
    finally:
        kernel.CloseHandle(handle)


def sign(folder):
    """A process of the test names itself, so that the test can end what it started, and nothing else."""
    Path(folder, str(os.getpid())).write_text(born(os.getpid()))


def end(file):
    """The process that signed this file, if it still runs."""
    number, when = int(file.name), file.read_text()
    if not when:
        raise ValueError('not signed yet')
    if born(number) == when:
        try:
            os.kill(number, 9)
        except OSError:
            pass

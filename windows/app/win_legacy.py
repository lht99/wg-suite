"""The earlier Windows agent (win_gateway_agent.py, a scheduled task such as WG00-Gateway-Agent).

Two agents must not control one tunnel. This finds the old one, reads its settings so that no new
approval is needed, and can switch it off. Nothing of it is deleted: enabling the task brings it back.
"""
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import re
import subprocess
import time

import suite

# Get-ScheduledTask without a name fails on some computers, so the Task Scheduler is asked folder by folder.
FIND = r'''$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$service=New-Object -ComObject Schedule.Service; $service.Connect()
$found=New-Object Collections.ArrayList; $folders=New-Object Collections.Queue; $folders.Enqueue($service.GetFolder('\'))
while ($folders.Count) {
  $folder=$folders.Dequeue()
  try { foreach ($f in $folder.GetFolders(0)) { if ($f.Path -ne '\Microsoft') { $folders.Enqueue($f) } } } catch { }
  try { $tasks=@($folder.GetTasks(1)) } catch { $tasks=@() }
  foreach ($t in $tasks) { try { if ($t.Xml -notmatch 'win_gateway_agent\.py') { continue }; foreach ($a in $t.Definition.Actions) { if ("$($a.Arguments)" -match 'win_gateway_agent\.py') {
    [void]$found.Add([pscustomobject]@{ task=$t.Path; state=$(if ($t.Enabled) { 'Enabled' } else { 'Disabled' }); arguments="$($a.Arguments)" }) } } } catch { } }
}
ConvertTo-Json -Compress -InputObject @($found)
'''
STOP = r'''$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$service=New-Object -ComObject Schedule.Service; $service.Connect()
$task=$service.GetFolder('%s').GetTask('%s')
$task.Enabled=$false
$task.Stop(0)
ConvertTo-Json -Compress -InputObject @{ stopped=$true }
'''
START = r'''$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$service=New-Object -ComObject Schedule.Service; $service.Connect()
$task=$service.GetFolder('%s').GetTask('%s'); $task.Enabled=$true; [void]$task.Run($null)
ConvertTo-Json -Compress -InputObject @{ started=$true }
'''
UNKNOWN = {'task': '', 'active': False, 'unknown': True}


def powershell(script):
    shown = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60, check=True).stdout
    return json.loads(shown.strip().splitlines()[-1])


def config_path(arguments):
    """The settings file that the task names, else the one beside the old program."""
    given = re.search(r'--config[ =]+(?:"([^"]+)"|(\S+))', arguments)
    if given:
        return Path(given[1] or given[2])
    script = re.search(r'"([^"]*win_gateway_agent\.py)"|(\S*win_gateway_agent\.py)', arguments)
    return Path(script[1] or script[2]).parent.parent / 'config.json'


class Text(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ushort), ('maximum', ctypes.c_ushort), ('buffer', ctypes.c_void_p)]


def command_lines():
    """Command lines of running programs that may be read. Asking WMI instead can take many seconds."""
    kernel, ntdll, result = ctypes.WinDLL('kernel32'), ctypes.WinDLL('ntdll'), []
    kernel.OpenProcess.restype = ctypes.c_void_p
    ids, used = (wintypes.DWORD * 8192)(), wintypes.DWORD()
    if not kernel.K32EnumProcesses(ids, ctypes.sizeof(ids), ctypes.byref(used)):
        return []
    for number in ids[:used.value // 4]:
        handle = kernel.OpenProcess(0x1000, False, number) if number else None  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            continue
        try:
            buffer, size = ctypes.create_string_buffer(66000), wintypes.ULONG()
            if ntdll.NtQueryInformationProcess(ctypes.c_void_p(handle), 60, buffer, len(buffer), ctypes.byref(size)) == 0:  # ProcessCommandLineInformation
                text = Text.from_buffer(buffer)
                result.append(ctypes.wstring_at(text.buffer, text.length // 2) if text.buffer else '')
        finally:
            kernel.CloseHandle(ctypes.c_void_p(handle))
    return result


def running():
    return [line for line in command_lines() if 'win_gateway_agent.py' in line and 'powershell' not in line.lower()]


def find():
    result, by_hand = [], [{'task': '', 'state': 'Running', 'arguments': line} for line in running()]
    for item in powershell(FIND) + by_hand:
        path = config_path(item['arguments'])
        try:
            config = json.loads(suite.read_text(path, 'utf-8-sig'))
        except (OSError, ValueError):
            continue
        if isinstance(config, dict) and isinstance(config.get('interface'), str):
            result.append({'task': item['task'], 'active': item['state'] != 'Disabled', 'interface': config['interface'], 'path': str(path), 'config': config})
    return result


def for_interface(name):
    """The old agent of this tunnel, None, or UNKNOWN when Windows does not answer."""
    try:
        found = [i for i in find() if i['interface'].lower() == name.lower()]
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError):
        return UNKNOWN
    # The task explains a running process; a process alone was started by hand.
    return max(found, key=lambda i: (i['active'], bool(i['task'])), default=None)


def draft(old):
    """Its settings in the form that the installer page imports."""
    config = old['config']
    registration = config.get('registration')
    registration = registration if isinstance(registration, dict) and registration.get('role') in ('gateway', 'dual') else {}
    return {k: config[k] for k in ('controller', 'port', 'interface', 'wg_ip') if k in config} | {'registration': {k: registration[k] for k in ('key', 'role') if k in registration}}


def parts(task):
    path, _, name = task.rpartition('\\')
    return [v.replace("'", "''") for v in (path or '\\', name)]


def stop(old):
    """Switch the task off, then make sure that its program has ended."""
    powershell(STOP % tuple(parts(old['task'])))
    for _ in range(30):
        if not any(str(config_path(line)).lower() == old['path'].lower() for line in running()):
            return True
        time.sleep(0.5)
    return False


def start(task):
    return bool(powershell(START % tuple(parts(task))).get('started'))

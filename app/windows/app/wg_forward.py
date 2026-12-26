"""Internet and LAN through this Windows computer, for the interfaces made by wg_tunnel.

Forwarding is switched on for the tunnel and for the adapter with the default route. NAT uses one
NetNat object named after the interface. Windows keeps both over a reboot. NetNat is part of
Windows but missing on some editions until Hyper-V or Containers is enabled; then the devices
still reach this computer, only not the network behind it.
"""
import ipaddress
import json
import subprocess
import time

EVERY = 300  # Seconds between real checks: starting PowerShell is slow.
MISSING = 'Windows này chưa có NetNat. Bật tính năng Hyper-V hoặc Containers rồi khởi động lại máy.'
RELAY = False  # NetNat cannot send a packet back into the tunnel that it came from.
_STATE = {}  # name -> (time, complete, reason)

COMMON = '''$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$name='%s'; $net='%s'; $nat='wg-agent-%s'; $out=@{complete=$false; reason=''}
try {
  $wan=(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object InterfaceAlias -ne $name | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).InterfaceAlias
  $both=@($name) + @($wan | Where-Object { $_ })
'''
CHECK = '''  $off=@($both | Where-Object { (Get-NetIPInterface -InterfaceAlias $_ -AddressFamily IPv4).Forwarding -ne 'Enabled' })
  try { $have=@(Get-NetNat | Where-Object Name -eq $nat) } catch { $have=$null; $out.reason='missing' }
  $out.complete=(-not $off.Count) -and [bool]($have | Where-Object InternalIPInterfaceAddressPrefix -eq $net)
'''
ADD = '''  foreach ($i in $both) { if ((Get-NetIPInterface -InterfaceAlias $i -AddressFamily IPv4).Forwarding -ne 'Enabled') { Set-NetIPInterface -InterfaceAlias $i -AddressFamily IPv4 -Forwarding Enabled } }
  try { $have=@(Get-NetNat | Where-Object Name -eq $nat) } catch { $out.reason='missing' }
  if ($out.reason -ne 'missing') {
    foreach ($n in $have) { if ($n.InternalIPInterfaceAddressPrefix -ne $net) { Remove-NetNat -Name $nat -Confirm:$false; $have=@() } }
    if (-not $have.Count) {
      try { [void](New-NetNat -Name $nat -InternalIPInterfaceAddressPrefix $net) }
      catch { $others=@(Get-NetNat | ForEach-Object { $_.Name + ' ' + $_.InternalIPInterfaceAddressPrefix }) -join ', '
        if ($others) { throw "Windows đang có NAT khác ($others) nên chưa tạo thêm được." } else { throw } }
    }
  }
'''
REMOVE = '''  try { Get-NetNat | Where-Object Name -eq $nat | Remove-NetNat -Confirm:$false } catch { }
'''
END = '''} catch { $out.reason=$_.Exception.Message }
$out | ConvertTo-Json -Compress
'''


def powershell(name, network, *parts):
    if not name.replace('-', '').replace('_', '').isalnum() or not name.isascii():
        raise ValueError('interface')
    script = COMMON % (name, ipaddress.ip_network(str(network)), name) + ''.join(parts) + END
    shown = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60, check=True).stdout
    return json.loads(shown.strip().splitlines()[-1])


def remember(name, found):
    reason = MISSING if found.get('reason') == 'missing' else str(found.get('reason') or '')[:200]
    before, complete = _STATE.get(name), bool(found.get('complete'))
    if before is None or before[1:] != (complete, reason):
        print('THÀNH CÔNG: %s đang chia sẻ Internet cho thiết bị (forwarding và NAT của Windows).' % name if complete else
              'LỖI: %s chưa chia sẻ Internet được, thiết bị bắt tay được nhưng không có Internet. %s' % (name, reason or 'Forwarding hoặc NAT của Windows đang tắt, agent sẽ bật lại.'), flush=True)
    _STATE[name] = (time.monotonic(), complete, reason)
    return _STATE[name]


def status(name, network, fresh=False):
    """(complete, reason)"""
    known = _STATE.get(name)
    if fresh or known is None or time.monotonic() - known[0] > EVERY:
        try:
            known = remember(name, powershell(name, network, CHECK))
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            known = remember(name, {'reason': 'Không đọc được cấu hình mạng của Windows.'})
    return known[1], known[2]


def ensure(name, network, relay=False):
    known = _STATE.get(name)
    if known and time.monotonic() - known[0] <= EVERY:
        return False
    if status(name, network)[0]:
        return False
    if _STATE[name][2] != MISSING or known is None:
        try:
            remember(name, powershell(name, network, ADD, CHECK))
        except (ValueError, IndexError):
            raise OSError('powershell') from None
    return _STATE[name][1]


def remove(name, network):
    _STATE.pop(name, None)
    powershell(name, network, REMOVE)
    import win
    win.close_port(name)


def forget(name):
    _STATE.pop(name, None)


def complete(name, network, relay=False):
    return status(name, network)[0]


def reason(name):
    return _STATE.get(name, (0, False, ''))[2]


def enabled():
    return None  # Part of complete() here.


def refused(name, network):
    return None  # Windows Firewall does not filter forwarded packets.

#Requires -Version 5.1
<# Gỡ WG Agent. Tunnel cài bằng ứng dụng WireGuard không bị đụng tới. #>
param([switch]$RemoveData)
$ErrorActionPreference = 'Stop'

# --- Vietnamese text in this window: UTF-8, and a font that has the letters. The old raster font and Lucida Console do not.
function Set-ConsoleText {
    try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }  # No console, for example when output goes to a file.
    try {
        Add-Type -Namespace WgAgent -Name ConsoleFont -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct Info { public uint Size; public uint Index; public short X; public short Y; public int Family; public int Weight; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Face; }
[DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int which);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool GetCurrentConsoleFontEx(IntPtr console, bool maximum, ref Info info);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool SetCurrentConsoleFontEx(IntPtr console, bool maximum, ref Info info);
public static string Get() { Info i = new Info(); i.Size = (uint)Marshal.SizeOf(i); return GetCurrentConsoleFontEx(GetStdHandle(-11), false, ref i) ? i.Face + "|" + i.Y : ""; }
public static bool Use(string face, short height) { Info i = new Info(); i.Size = (uint)Marshal.SizeOf(i); i.Y = height; i.Family = 54; i.Weight = 400; i.Face = face; return SetCurrentConsoleFontEx(GetStdHandle(-11), false, ref i); }
'@
        $face, $height = [WgAgent.ConsoleFont]::Get() -split '\|'
        if ($face -and $face -notmatch '^(Consolas|Cascadia|Courier New)') {
            foreach ($font in @('Consolas', 'consola.ttf'), @('Courier New', 'cour.ttf')) {
                if (Test-Path -LiteralPath (Join-Path $env:SystemRoot "Fonts\$($font[1])")) { [void][WgAgent.ConsoleFont]::Use($font[0], [Math]::Max([int]$height, 16)); break }
            }
        }
    } catch { }  # Only the look of the text.
}
Set-ConsoleText
trap { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
$Program = Join-Path $env:ProgramFiles 'WG Agent'
$Data = Join-Path $env:ProgramData 'WG-Agent'
function Get-AgentTask([string]$name) {  # Get-ScheduledTask fails on some computers.
    $service = New-Object -ComObject Schedule.Service; $service.Connect()
    try { $service.GetFolder('\').GetTask($name) } catch { $null }
}
$me = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Hãy bấm chuột phải vào Uninstall.cmd rồi chọn Run as administrator.' }
$names = @(Get-ChildItem -LiteralPath (Join-Path $Data 'wireguard') -ErrorAction SilentlyContinue | Where-Object Name -match '\.conf(\.dpapi)?$' | ForEach-Object { $_.Name -replace '\.conf(\.dpapi)?$' } | Sort-Object -Unique | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$' })
Write-Host 'Sẽ gỡ: tác vụ WG-Agent, chương trình trong Program Files' $(if ($names) { 'và tunnel do agent tạo: ' + ($names -join ', ') })
if ($RemoveData) { Write-Host "Sẽ XÓA HẲN khóa và cài đặt trong $Data" -ForegroundColor Yellow }
if ((Read-Host 'Gõ GO để tiếp tục') -cne 'GO') { return }
$old = Get-AgentTask 'WG-Agent'
if ($old) {
    $old.Stop(0)
    Start-Sleep -Seconds 3
    $service = New-Object -ComObject Schedule.Service; $service.Connect()
    $service.GetFolder('\').DeleteTask('WG-Agent', 0)
}
$remote = Join-Path $Program 'app\win_rdp.py'
if ((Test-Path -LiteralPath (Join-Path $Data 'rdp.json')) -and (Test-Path -LiteralPath $remote)) { & (Join-Path $Program 'python\python.exe') -X utf8 -B $remote }  # Remote Desktop as it was before.
foreach ($name in $names) {
    & (Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe') /uninstalltunnelservice $name | Out-Null
    try { Get-NetNat | Where-Object Name -eq "wg-agent-$name" | Remove-NetNat -Confirm:$false } catch { }
    Get-NetFirewallRule -DisplayName "WG Agent $name", "WG Agent $name VPN" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'WG Agent.url') -Force -ErrorAction SilentlyContinue
Set-Location $env:SystemRoot
foreach ($part in 'app', 'python') { $path = Join-Path $Program $part; if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force } }
if ($RemoveData -and (Test-Path -LiteralPath $Data)) { Remove-Item -LiteralPath $Data -Recurse -Force }
elseif (Test-Path -LiteralPath $Data) { Write-Host "Khóa và cài đặt còn trong $Data. Xóa bằng: Uninstall.cmd -RemoveData" }
Write-Host 'Đã gỡ.' -ForegroundColor Green

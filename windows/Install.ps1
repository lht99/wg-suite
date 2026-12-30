#Requires -Version 5.1
<#
  Cài hoặc nâng cấp WG Agent cho Windows. Chạy bằng Install.cmd (bấm chuột phải, Run as administrator).
  Chạy lại lên bản đang có sẽ giữ nguyên cài đặt và khóa trong C:\ProgramData\WG-Agent.
#>
param(
    [ValidateRange(1024, 65000)][int]$Port = 44350,
    [string]$Python
)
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
$Task = 'WG-Agent'
$Program = Join-Path $env:ProgramFiles 'WG Agent'
$Data = Join-Path $env:ProgramData 'WG-Agent'
$WireGuard = Join-Path $env:ProgramFiles 'WireGuard'

$Step = 'kiểm tra máy'
function Say([string]$text) { $script:Step = $text; Write-Host $text -ForegroundColor Cyan }
$InstallLog = Join-Path $PSScriptRoot 'install-log.txt'
try { Start-Transcript -LiteralPath $InstallLog -Force | Out-Null } catch { $InstallLog = Join-Path $env:TEMP 'wg-agent-install.log'; try { Start-Transcript -LiteralPath $InstallLog -Force | Out-Null } catch { } }
trap {
    Write-Host ''
    Write-Host "CHƯA CÀI XONG, dừng ở bước: $Step" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host "Chi tiết: $InstallLog"
    try { Stop-Transcript | Out-Null } catch { }
    exit 1
}

$me = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Hãy bấm chuột phải vào Install.cmd rồi chọn Run as administrator.' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Cần Windows 64-bit.' }
$missing = @()
if (@('wg.exe', 'wireguard.exe') | Where-Object { -not (Test-Path -LiteralPath (Join-Path $WireGuard $_)) }) { $missing += 'WireGuard: https://www.wireguard.com/install/' }

# --- A private copy of Python: the agent runs as SYSTEM, so nobody else may be able to change it.
function Get-AgentTask([string]$name) {  # Get-ScheduledTask fails on some computers.
    $service = New-Object -ComObject Schedule.Service; $service.Connect()
    try { $service.GetFolder('\').GetTask($name) } catch { $null }
}

function Find-Python {
    $candidates = @($Python) + @(Get-ItemProperty 'HKLM:\SOFTWARE\Python\PythonCore\*\InstallPath', 'HKCU:\SOFTWARE\Python\PythonCore\*\InstallPath' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.ExecutablePath }) + @(Get-Command python.exe -All -ErrorAction SilentlyContinue | ForEach-Object Source)
    foreach ($exe in $candidates) {
        if (-not $exe -or $exe -like '*\WindowsApps\*' -or -not (Test-Path -LiteralPath $exe)) { continue }
        $base = & $exe -I -X utf8 -c "import sys; print(sys.base_prefix if sys.version_info >= (3, 10) and sys.maxsize > 2**32 else '')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $base -and $base -notlike '*\WindowsApps\*' -and (Test-Path -LiteralPath (Join-Path $base 'python.exe'))) { return $base }
    }
}
Say 'Đang tìm Python…'
$exe = Join-Path $Program 'python\python.exe'
if ($Python -or -not (Test-Path -LiteralPath $exe)) {
    $base = Find-Python
    if (-not $base) { $missing += 'Python 3.10 trở lên, bản 64-bit, không dùng bản Microsoft Store: https://www.python.org/downloads/windows/' }
}
if ($missing) { throw ("Máy này còn thiếu:`n  - " + ($missing -join "`n  - ") + "`nCài xong rồi chạy lại Install.cmd.") }

# --- Stop the version that runs now. Tunnels stay up.
$old = Get-AgentTask $Task
if ($old) {
    Say 'Đang dừng bản đang chạy…'
    $old.Stop(0)
    for ($i = 0; $i -lt 20 -and @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object ExecutablePath -eq $exe).Count; $i++) { Start-Sleep -Milliseconds 500 }
    if (@(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object ExecutablePath -eq $exe).Count) { throw 'Bản cũ chưa dừng. Khởi động lại máy rồi chạy lại.' }
    if (-not $PSBoundParameters.ContainsKey('Port') -and "$($old.Definition.Actions.Item(1).Arguments)" -match '--port (\d+)') { $Port = [int]$Matches[1] }
}
if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) { throw "Port $Port đang có chương trình khác dùng. Chạy lại với: Install.cmd -Port 44380" }

Say 'Đang chép chương trình…'
New-Item -ItemType Directory -Force $Program | Out-Null
if ($base) {
    robocopy $base (Join-Path $Program 'python') /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS /NP /XD (Join-Path $base 'Lib\site-packages') (Join-Path $base 'Lib\test') (Join-Path $base 'Doc') (Join-Path $base 'Tools') (Join-Path $base 'tcl') (Join-Path $base 'include') (Join-Path $base 'libs') (Join-Path $base 'Scripts') __pycache__ | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'Không chép được Python.' }
}
robocopy (Join-Path $PSScriptRoot 'app') (Join-Path $Program 'app') /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw 'Không chép được chương trình.' }
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Uninstall.ps1'), (Join-Path $PSScriptRoot 'Uninstall.cmd') -Destination $Program -Force

Say 'Đang đặt quyền cho thư mục dữ liệu…'
# --- Settings and private keys: SYSTEM and administrators only.
New-Item -ItemType Directory -Force $Data | Out-Null
icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'Không đặt được quyền cho thư mục dữ liệu.' }

# From a package made on the Controller: its address, so that the page has it filled in. No key is inside.
$from = Join-Path $PSScriptRoot 'controller.json'
if (Test-Path -LiteralPath $from) { Copy-Item -LiteralPath $from -Destination $Data -Force }

Say 'Đang đăng ký tác vụ WG-Agent…'
$action = New-ScheduledTaskAction -Execute $exe -Argument ('-I -X utf8 -B "{0}" --port {1}' -f (Join-Path $Program 'app\service.py'), $Port) -WorkingDirectory $Program
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $Task -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) -Description 'Đồng bộ WireGuard với WG Controller' -Force | Out-Null
$log = Join-Path $Data 'logs\agent.log'
[void](Get-AgentTask $Task).Run($null)

Say 'Đang khởi động…'
$url = "http://127.0.0.1:$Port/"
$shown = 0
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    if (Test-Path -LiteralPath $log) { $lines = @(Get-Content -LiteralPath $log -Encoding UTF8 -ErrorAction SilentlyContinue); if ($lines.Count -gt $shown) { $lines[$shown..($lines.Count - 1)] | ForEach-Object { Write-Host ('    ' + $_) -ForegroundColor DarkGray }; $shown = $lines.Count } }
    try { if ((Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 ($url + 'ready')).StatusCode -eq 200) { $ready = $true; break } } catch { }
}
if (-not $ready) {
    $now = Get-AgentTask $Task
    Write-Host ("Tác vụ: trạng thái {0}, kết quả lần chạy cuối 0x{1:X}" -f $now.State, $now.LastTaskResult)
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Encoding UTF8 -Tail 15 } else { Write-Host 'Chưa có file log: chương trình chưa chạy được dòng nào.' }
    throw "Agent chưa trả lời ở $url"
}
# A way back to the page. It holds only the address, not the code.
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'WG Agent.url'
try { Set-Content -LiteralPath $shortcut -Encoding ASCII -Value '[InternetShortcut]', "URL=$url", "IconFile=$WireGuard\wireguard.exe", 'IconIndex=0' } catch { $shortcut = '' }
$link = Get-Content -LiteralPath $log -Encoding UTF8 | Select-String -Pattern 'http://\S+/#ma=(\d{8})' | Select-Object -Last 1
$new = -not (Test-Path -LiteralPath (Join-Path $Data 'manager.json')) -and $link
if ($new) { $url = $link.Matches[0].Value }
Write-Host ''
Write-Host 'ĐÃ CÀI XONG.' -ForegroundColor Green
# Show any note the agent wrote about the WireGuard UDP port, so a reclaimed/moved port is visible here.
try {
    $portNotes = Get-Content -LiteralPath $log -Encoding UTF8 -Tail 40 -ErrorAction Stop | Select-String -Pattern 'cổng UDP|WireGuard|winnat' | Select-Object -Last 3
    if ($portNotes) { Write-Host ''; Write-Host 'Về cổng WireGuard:' -ForegroundColor Cyan; $portNotes | ForEach-Object { Write-Host ('    ' + $_.Line) } }
} catch { }
Write-Host ''
Write-Host 'Mở trang quản trị trên chính máy này:'
Write-Host "    $url" -ForegroundColor Yellow
if ($new) {
    Write-Host ''
    Write-Host 'Mã cài đặt:'
    Write-Host "    $($link.Matches[0].Groups[1].Value)" -ForegroundColor Yellow
    Write-Host 'Chép mã trước khi đóng cửa sổ này. Mã hết hiệu lực khi tạo xong tài khoản.'
} else { Write-Host 'Đăng nhập bằng tài khoản đã tạo trên máy này.' }
if ($shortcut) { Write-Host 'Những lần sau, bấm biểu tượng WG Agent trên desktop.' }
Write-Host ''
Write-Host "Log cài đặt: $InstallLog"
try { Stop-Transcript | Out-Null } catch { }
foreach ($open in { Start-Process explorer.exe "`"$url`"" }, { Start-Process $url }) { try { & $open; break } catch { } }

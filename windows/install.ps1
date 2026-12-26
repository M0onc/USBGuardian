# 用管理员 PowerShell 运行。需要已经编好的 c\usbguardian.exe。
# 本机有 gcc 时会先尝试编译。不需要 Python。
#Requires -Version 5.0
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "请用管理员身份打开 PowerShell，再运行 .\install.ps1"
}
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root "c"
$built = Join-Path $src "usbguardian.exe"
if (Get-Command gcc -ErrorAction SilentlyContinue) {
    Push-Location $src
    $sources = Get-ChildItem -Path (Join-Path $src "src\*.c") | ForEach-Object { $_.FullName }
    & gcc -std=c11 -O2 -Wall -o usbguardian.exe @sources -lsetupapi -lcfgmgr32 -lgdi32 -luser32 -ladvapi32 -liphlpapi -lnetapi32
    if ($LASTEXITCODE -ne 0) { Pop-Location; Write-Error "gcc 编译失败" }
    Pop-Location
}
if (-not (Test-Path $built)) {
    Write-Error "没有 c\usbguardian.exe。在装了 MinGW 或 MSVC 的 Windows 上，进入 c 目录编译后再运行。"
}
$dest = Join-Path $env:ProgramFiles "USBGuardian"
New-Item -ItemType Directory -Force -Path (Join-Path $dest "config"), (Join-Path $dest "logs"), (Join-Path $dest "data") | Out-Null
Copy-Item $built (Join-Path $dest "usbguardian.exe") -Force
foreach ($name in @("rules.json", "mac_whitelist.txt", "control.json", "agent.json")) {
    Copy-Item (Join-Path $root "config\$name") (Join-Path $dest "config") -Force
}
$exe = Join-Path $dest "usbguardian.exe"
$action = New-ScheduledTaskAction -Execute $exe -Argument "watch" -WorkingDirectory $dest
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "USBGuardian" -Action $action -Trigger $trigger -RunLevel Highest -Force | Out-Null
$env:UG_ROOT = $dest
$pass = -join ((1..8) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
$pass | & $exe set-admin
if ($LASTEXITCODE -ne 0) { Write-Error "没能写入 root 口令" }
Write-Output "已安装到 $dest"
Write-Output "开机任务名：USBGuardian。日志：$dest\logs\detection.log"
Write-Output "root 管理员口令（只显示这一次）：$pass"
Write-Output "开始基线检查"
& $exe baseline
if ($LASTEXITCODE -ne 0) { Write-Error "基线检查没有跑完" }
Write-Output "基线结果：$dest\logs\baseline.txt"
Write-Output "有发现也不会取消安装。把结果交给管理员即可。"

# 用管理员 PowerShell 运行。需要本机已安装 Python 3 并在 PATH 里。
#Requires -Version 5.0
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "请用管理员身份打开 PowerShell，再运行 .\install.ps1"
}
$python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $python) {
    Write-Error "没有找到 python。先安装 Python 3，勾选 Add python.exe to PATH，然后重开终端。"
}
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $env:ProgramFiles "USBGuardian"
$same = $false
if (Test-Path $dest) {
    $same = ((Resolve-Path $root).Path -eq (Resolve-Path $dest).Path)
}
if (-not $same) {
    New-Item -ItemType Directory -Force -Path (Join-Path $dest "core"), (Join-Path $dest "config"), (Join-Path $dest "logs") | Out-Null
    Copy-Item (Join-Path $root "main.py") $dest -Force
    Copy-Item (Join-Path $root "core\*.py") (Join-Path $dest "core") -Force
    Copy-Item (Join-Path $root "config\rules.json") (Join-Path $dest "config") -Force
    Copy-Item (Join-Path $root "config\settings.yaml") (Join-Path $dest "config") -Force
    Copy-Item (Join-Path $root "config\mac_whitelist.txt") (Join-Path $dest "config") -Force
}
$action = New-ScheduledTaskAction -Execute $python -Argument "main.py --watch" -WorkingDirectory $dest
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "USBGuardian" -Action $action -Trigger $trigger -RunLevel Highest -Force | Out-Null
Write-Output "已安装到 $dest"
Write-Output "开机任务名：USBGuardian。日志：$dest\logs\detection.log"
Write-Output "立刻跑一次自测：& '$python' '$dest\main.py' --self-test"

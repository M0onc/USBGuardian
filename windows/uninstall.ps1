# 卸载控制端必须提供 root 口令。口令不对就停止，不删文件。
#Requires -Version 5.0
param([Parameter(Mandatory = $true)][string]$AdminPassword)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "请用管理员身份运行。" }
$dest = Join-Path $env:ProgramFiles "USBGuardian"
if (-not (Test-Path (Join-Path $dest "control\guard.py"))) {
    $dest = Split-Path -Parent $PSScriptRoot
}
$python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $python) { Write-Error "需要 Python 才能校验 root 口令。" }
$AdminPassword | & $python (Join-Path $dest "control\guard.py") --unlock
if ($LASTEXITCODE -ne 0) { Write-Error "root 口令不对。控制端没有卸载。" }
Unregister-ScheduledTask -TaskName "USBGuardian" -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "USBGuardianControl" -Confirm:$false -ErrorAction SilentlyContinue
if ((Split-Path $dest -Leaf) -eq "USBGuardian" -and (Test-Path $dest)) {
    Remove-Item -Recurse -Force $dest
}
Write-Output "控制端已卸载"

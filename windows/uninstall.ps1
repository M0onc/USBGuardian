#Requires -Version 5.0
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "请用管理员身份运行。" }
Unregister-ScheduledTask -TaskName "USBGuardian" -Confirm:$false -ErrorAction SilentlyContinue
$dest = Join-Path $env:ProgramFiles "USBGuardian"
if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
Write-Output "已删除 USBGuardian"

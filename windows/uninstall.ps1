# 卸载必须提供 root 口令。口令不对就停止，不删文件。不需要 Python。
#Requires -Version 5.0
param([string]$AdminPassword)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "请用管理员身份运行。" }
$dest = Join-Path $env:ProgramFiles "USBGuardian"
$exe = Join-Path $dest "usbguardian.exe"
if (-not (Test-Path $exe)) {
    $dest = Split-Path -Parent $PSScriptRoot
    $exe = Join-Path $dest "c\usbguardian.exe"
}
if (-not (Test-Path $exe)) { Write-Error "没有找到 usbguardian.exe" }
if (-not $AdminPassword) {
    $secure = Read-Host "root 管理员口令" -AsSecureString
    $AdminPassword = [Runtime.InteropServices.Marshal]::PtrToStringUni([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}
$env:UG_ROOT = $dest
$AdminPassword | & $exe guard --unlock
if ($LASTEXITCODE -ne 0) { Write-Error "root 口令不对。控制端没有卸载。" }
Unregister-ScheduledTask -TaskName "USBGuardian" -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "USBGuardianControl" -Confirm:$false -ErrorAction SilentlyContinue
$installed = Join-Path $env:ProgramFiles "USBGuardian"
if (Test-Path $installed) {
    Remove-Item -Recurse -Force $installed
}
Write-Output "控制端已卸载"

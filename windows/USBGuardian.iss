; 在 Windows 上安装 Inno Setup 6 后编译。先在 c 目录编出 usbguardian.exe。
; 这里不附带已经编译好的 exe。卸载时会弹出 PowerShell 要 root 口令。

#define AppName "USBGuardian"
#define AppVersion "1.0.0"

[Setup]
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\USBGuardian
PrivilegesRequired=admin
OutputBaseFilename=USBGuardian-{#AppVersion}-setup
ArchitecturesInstallIn64BitMode=x64
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\usbguardian.exe

[Files]
Source: "..\c\usbguardian.exe"; DestDir: "{app}"
Source: "..\config\rules.json"; DestDir: "{app}\config"
Source: "..\config\mac_whitelist.txt"; DestDir: "{app}\config"
Source: "..\config\control.json"; DestDir: "{app}\config"
Source: "..\config\agent.json"; DestDir: "{app}\config"
Source: "install.ps1"; DestDir: "{app}\windows"
Source: "uninstall.ps1"; DestDir: "{app}\windows"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows\install.ps1"""; Flags: waituntilterminated

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows\uninstall.ps1"""; Flags: waituntilterminated

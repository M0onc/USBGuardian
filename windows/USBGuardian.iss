; 在 Windows 上安装 Inno Setup 6 后，打开本文件再点 Compile，得到 setup.exe。
; 这里不附带已经编译好的 exe，因为这台打包环境是 Linux，签不了 Windows 安装包。

#define AppName "USBGuardian"
#define AppVersion "1.3.0"

[Setup]
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\USBGuardian
PrivilegesRequired=admin
OutputBaseFilename=USBGuardian-{#AppVersion}-setup
ArchitecturesInstallIn64BitMode=x64
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\main.py

[Files]
Source: "..\main.py"; DestDir: "{app}"
Source: "..\core\*.py"; DestDir: "{app}\core"
Source: "..\config\rules.json"; DestDir: "{app}\config"
Source: "..\config\settings.yaml"; DestDir: "{app}\config"
Source: "..\config\mac_whitelist.txt"; DestDir: "{app}\config"
Source: "install.ps1"; DestDir: "{app}\windows"
Source: "uninstall.ps1"; DestDir: "{app}\windows"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows\install.ps1"""; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows\uninstall.ps1"""; Flags: runhidden waituntilterminated

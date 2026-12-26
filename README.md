# USBGuardian

USB 接入审计。安装后在后台看着新插上的设备，按规则把告警写进日志。不抓键盘报文，也不自动把设备卸掉。

## Linux 安装包

在仓库根目录：

```bash
bash packaging/build-deb.sh
sudo dpkg -i dist/usbguardian_1.3.0_all.deb
```

装好以后服务名是 `usbguardian`。日志在 `/opt/usbguardian/logs/detection.log`。

卸掉：

```bash
sudo dpkg -r usbguardian
```

不想打 deb，也可以：

```bash
sudo ./install.sh
sudo ./uninstall.sh
```

依赖只有系统里的 `python3`。

## Windows

这台打包环境是 Linux，不能在这里编出一个签过名的 `setup.exe`。Windows 上的安装是下面两个之一。

已经装了 Python 3 时，用管理员 PowerShell：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\windows\install.ps1
```

要做成安装包：安装 [Inno Setup 6](https://jrsoftware.org/isinfo.php)，打开 `windows/USBGuardian.iss`，点 Compile。得到的 `setup.exe` 会把文件拷进 `C:\Program Files\USBGuardian`，并注册开机任务。

卸掉：管理员运行 `windows\uninstall.ps1`，或在「应用和功能」里卸载。

## 装好之后怎么确认

```bash
python3 main.py --self-test
python3 main.py
```

`--self-test` 用三条固定样本检查规则，不代表这台机器正被攻击。`python3 main.py` 只列出当前真实插着的设备。

## 规则

| 编号 | 做什么 |
| --- | --- |
| R001 | 键盘输入速率超过 30，或报文大于 64 字节 |
| R002 | 存储设备厂商不在允许名单，或扇区大小不是 512 |
| R003 | USB 网卡 MAC 不在白名单 |
| R004 | 出现键盘接口。普通键盘也会记一条低危 |
| R005 | 同一设备同时是键盘和存储 |

允许的存储厂商在 `config/settings.yaml`。网卡白名单在 `config/mac_whitelist.txt`。

## 还没有

- 没有内核驱动，没有 eBPF。
- 不读取键盘按键内容。输入速率只有样本或外部采集才有。
- Windows 的 `setup.exe` 要在 Windows 上用 Inno Setup 编译，仓库里是脚本，不是编好的安装包。

联系：them0on@163.com

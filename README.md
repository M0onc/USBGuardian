# USBGuardian

USB 接入审计，程序是 C。一台控制端管多台终端，看 BadUSB，也可以下发三项防护动作：复查、漏洞基线、截图。没有任意远程命令。不抓键盘内容，也不自动把设备卸掉。

## 编译

```bash
make -C c
./c/usbguardian self-test
./c/usbguardian scan
```

Windows 上用 MinGW 或 MSVC，在 `c` 目录执行 `make`。截图在 Windows 上用 GDI 保存 BMP。这台 Linux 打包机不能编出签过名的 exe。

## Linux 安装

```bash
sudo ./install.sh
```

安装时会编译 C 程序，生成 root 口令，只显示一次。服务跑的是 `usbguardian watch`。

卸掉必须先通过这组口令：

```bash
sudo ./uninstall.sh
```

## 控制端和终端

控制端：

```bash
./c/usbguardian control
```

终端：

```bash
./c/usbguardian agent
```

root 登录后只能下发 `rescan`、`vuln-scan`、`screenshot`。终端上的 C 程序执行这三项。没有图形会话时，截图会说明原因，不会造一张假图。

控制通道是内网 HTTP，不要暴露到公网。

## 规则

| 编号 | 做什么 |
| --- | --- |
| R001 | 键盘输入速率超过 30 |
| R005 | 同一设备同时是键盘和存储 |
| R006 | 名字像 U 盘，却有键盘接口 |
| B001 | 同一设备先是存储，随后变成键盘 |

样本只在 `self-test` 和页面的回放里，不是本机正被攻击。

## 还没有

- 没有内核驱动，没有 eBPF。
- 不读取键盘按键内容。
- Windows 安装包要在 Windows 上编译，仓库里没有签过名的 exe。

联系：them0on@163.com

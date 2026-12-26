# USBGuardian

USB 接入审计。程序是 C。一台控制端管多台终端，看 BadUSB，也可以下发检测规则和四项防护动作：复查、漏洞基线、防火墙审计、截图。没有任意远程命令，也不自动把设备卸掉。

规则有 50 条以上，写在程序里。`usbguardian scan` 的 `rules` 字段会列出。控制端登录后可以下发：高危速率、报文上限、允许的 USB 厂商，以及要关闭的规则号。终端每次轮询都会拉取这份规则。关闭规则只是不再告警，不能借这个通道执行命令，也不能下发防火墙指令。防火墙审计只报告本机状态。

键盘内容不是一直读。开机时已经插着的键盘不监视。之后新插入的键盘，内核里先暂存最多 4 个启动协议报文（约 3 秒）。只有两种情况才留下这段报文：

- 设备像 BadUSB：键盘同时是存储、名字像 U 盘，或有多个键盘接口
- 这 3 秒里的报文超过每秒 30 个

普通新键盘的暂存会丢掉，只留一个速率数字。`/proc/usbguardian` 只有 root 能读。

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

## 内核模块

需要当前内核的头文件。加载之后才会看见新设备，模块本身出现在 `lsmod` 里。

```bash
sudo make -C kernel
sudo insmod kernel/usbguardian.ko
sudo cat /proc/usbguardian
sudo rmmod usbguardian
```

`watch` 会读这个 proc。有 `keys` 行时，扫描结果里会出现规则 R008。

## eBPF

和内核模块二选一，不要两个一起挂 `hid_input_report`。需要 clang、libbpf，以及带 BTF 的内核。加载器第一轮只记基线，不读已经在的键盘。

```bash
make -C ebpf
sudo ./ebpf/ug-ebpf ebpf/usb_guard.bpf.o
```

## Windows

`windows/hid_watch.c` 是用户态程序，不是内核驱动。没有签名的驱动在 Windows 上加载不了。它只打开「键盘并且是存储」或「名字像 U 盘」的 HID，普通键盘不打开。

```text
cl hid_watch.c setupapi.lib hid.lib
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

浏览器打开控制端后用 root 口令进入。页面上可以改速率、报文上限、允许厂商和要关闭的规则号，然后点「下发规则」。终端下一次轮询会保存到 `config/policy.json`。控制端自己马上按新规则判断终端上报的 USB 设备。

远程动作只有 `rescan`、`vuln-scan`、`fw-audit`、`screenshot`。防火墙审计只读状态，不改规则。没有图形会话时，截图会说明原因，不会造一张假图。

控制通道是内网 HTTP，不要暴露到公网。

## 规则

内置规则超过 50 条，覆盖 USB、主机检查和防火墙监听。完整列表在 `usbguardian scan` 的输出里。下面是几条会直接标高危的：

| 编号 | 做什么 |
| --- | --- |
| R001 | 键盘输入速率超过下发的高危阈值，默认每秒 30 个 |
| R005 | 同一设备同时是键盘和存储 |
| R006 | 名字像 U 盘，却有键盘接口 |
| R008 | 可疑新键盘留下的报文。普通键盘没有这条 |
| B001 | 同一设备先是存储，随后变成键盘 |
| H001 | 主机防火墙没有启用 |

样本只在 `self-test` 和页面的回放里，不是本机正被攻击。

## 还没有

- 内核模块和 eBPF 要在目标机上编译。这台环境没有内核头文件，仓库里是源码，不是已经加载过的 `.ko`。
- Windows 没有可加载的内核驱动，也没有签过名的 exe。
- 控制通道没有 TLS。

联系：them0on@163.com

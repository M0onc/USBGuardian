# USBGuardian

USB 接入审计。程序是 C，一个文件同时当控制端和终端。一台控制端管多台终端，看 BadUSB，也可以下发检测规则。远程动作只有四项：复查、漏洞基线、防火墙审计、截图。没有任意远程命令，也不自动把设备卸掉。

规则有 80 条以上，写在程序里。控制端可以改高危速率、报文上限、允许的 USB 厂商，以及要关闭的规则号。关闭规则只是不再告警，不能借这个通道执行命令，也不能下发防火墙指令。防火墙审计只报告本机状态。

键盘内容不是一直读。开机时已经插着的键盘不监视。之后新插入的键盘，内核里先暂存最多 4 个启动协议报文（约 3 秒）。只有两种情况才留下这段报文：

- 设备像 BadUSB：键盘同时是存储、名字像 U 盘，或有多个键盘接口
- 这 3 秒里的报文超过每秒 30 个

普通新键盘的暂存会丢掉，只留一个速率数字。`/proc/usbguardian` 只有 root 能读。

控制通道是内网 HTTP，没有 TLS。不要把 8787 暴露到公网。

## 安装

需要 gcc、make。控制端和终端都用同一个 `usbguardian`。

```bash
git clone https://github.com/M0onc/USBGuardian.git
cd USBGuardian
make -C c
./c/usbguardian self-test
```

`self-test` 通过后再安装。默认装到 `/opt/usbguardian`，会生成一组 root 口令，只在终端里显示一次，请抄下来。

```bash
sudo ./install.sh
```

这只启动本机监视 `usbguardian watch`，不会监听控制端口，也不会把本机登记成终端。控制端和终端要按下面的教程另外开。

卸掉必须先通过这组口令：

```bash
sudo ./uninstall.sh
```

也可以写成 `sudo USBG_ADMIN_PASSWORD='口令' ./uninstall.sh`。口令不对，文件不会删。

Windows 上用 MinGW 或 MSVC，在 `c` 目录执行 `make`，得到 `usbguardian.exe`。再用管理员 PowerShell 运行 `windows\install.ps1`。这台 Linux 打包机不能编出签过名的 exe。截图在 Windows 上用 GDI 保存 BMP。

## 加壳

发布前可以用 UPX 加压缩壳。壳会在程序启动时自己解开，命令和自测不变。这不是虚拟机保护，`upx -d` 可以还原，也不能靠它躲过杀毒软件。有的杀毒软件会把 UPX 壳标成可疑，给别人用之前先在目标机器上扫一次。

```bash
sudo apt install upx-ucl
bash packaging/pack.sh
```

成功的话，加壳后的文件在 `dist/usbguardian`，并且已经跑过 `self-test`。`sudo ./install.sh` 会优先安装这个较新的加壳文件。

Windows 上对编好的 exe 同样处理：

```text
upx --best usbguardian.exe
usbguardian.exe self-test
```

## 配置

程序用 `UG_ROOT` 找配置。不设置时，它从程序所在目录往上找含有 `config/rules.json` 的目录。安装后的根目录是 `/opt/usbguardian`。

先把登记钥匙改成两边一样的长随机串，不要留 `change-me`。

`config/control.json` 放在控制端：

| 字段 | 作用 |
| --- | --- |
| enrollKey | 终端登记用的钥匙，要和终端的 `agent.json` 相同 |
| adminUser | 固定是 `root`。页面登录用这个名字 |
| adminSalt / adminHash | `set-admin` 写入口令哈希，不要手改 |
| listen / port | 仅作记录。真正的监听地址在启动命令 `--listen` 里 |

`config/agent.json` 放在每台终端：

| 字段 | 作用 |
| --- | --- |
| control | 控制端地址，只能写 `http://`。写成 `https://` 会连回本机 |
| enrollKey | 和控制端相同 |
| interval | 上报间隔，单位秒。小于 2 时实际也是 2 秒 |

`config/mac_whitelist.txt` 每行一个允许的 USB 网卡 MAC。不在名单里会触发 R003。

`config/rules.json` 只是说明，程序不解析它。要改阈值，用控制端页面下发，或改终端上的 `config/policy.json`。

下发后的策略在控制端是 `data/policy.json`，终端拉下来后是 `config/policy.json`。可以改的只有速率、报文上限、允许厂商、要关闭的规则号，以及设备黑白名单：

```json
{
  "rateHigh": 30,
  "rateMedium": 16,
  "packetMax": 64,
  "allowVendors": ["0x0781", "0x090c"],
  "disabled": ["R004"],
  "denyDevices": ["0x1234:0x5678:BAD-1"],
  "allowDevices": ["0x0781:0x5581"],
  "enforceAllow": false
}
```

设备号是 `厂商`、`厂商:产品` 或 `厂商:产品:序列号`。厂商和产品必须是 4 位十六进制。序列号只能是字母、数字、点、下划线和减号。带空格、路径或命令会被拒绝。

`enforceAllow` 默认是 `false`。这时白名单不拦设备，只有黑名单会拦。要拒绝白名单以外的设备，必须同时给出至少一个白名单项。空名单不能打开强制拒绝，避免把机器上的设备全停掉。

监视和终端会按这份名单处理。Linux 上把对应 USB 口的 `authorized` 写成 0。Windows 上禁用这块设备，没有签名驱动时做不到内核拦截，管理员权限不够就会只留下告警。集线器和名字里带 hub 的设备不会动。`scan` 只报告，不执行拒绝。

`rateHigh` 必须是 1 到 500。`disabled` 里只能写已有规则号。

单独改口令：

```bash
printf '%s\n' '至少8位的口令' | UG_ROOT=/opt/usbguardian /opt/usbguardian/usbguardian set-admin
```

## 实用教程

下面用一台控制端 `10.0.0.10` 和一台终端 `10.0.0.21`。两台都先完成上面的编译和 `self-test`。

### 1. 控制端

```bash
cd USBGuardian
python3 - <<'PY'
import json
p="config/control.json"
d=json.load(open(p))
d["enrollKey"]="换成一组足够长的随机串"
json.dump(d, open(p,"w"), indent=2)
open(p,"a").write("\n")
PY
printf '%s\n' '至少8位的口令' | UG_ROOT="$PWD" ./c/usbguardian set-admin
UG_ROOT="$PWD" ./c/usbguardian control --listen 10.0.0.10:8787
```

只在这台机器上看页面时，可以写成 `--listen 127.0.0.1:8787`。要让别的终端连进来，必须绑内网地址。防火墙只放行管理网段。

浏览器打开 `http://10.0.0.10:8787`，用户名是 `root`，口令是刚才设置的那组。页面每 5 秒拉一次总览，不会自己刷新出新的任务结果时，等下一轮即可。

### 2. 终端

```bash
cd USBGuardian
cat > config/agent.json <<'EOF'
{
  "control": "http://10.0.0.10:8787",
  "enrollKey": "换成和控制端相同的钥匙",
  "interval": 5
}
EOF
UG_ROOT="$PWD" ./c/usbguardian agent
```

第一次会登记，令牌写在 `data/agent-token.txt`。之后每 5 秒上报当前 USB 设备，并取走控制端下发的任务。控制端页面的总览里能看到这台终端的 ID。

要开机就跑，安装脚本已经写好两个服务，默认不启动。先改 `/opt/usbguardian/config/agent.json`，再执行：

```bash
sudo systemctl enable --now usbguardian-control
sudo systemctl enable --now usbguardian-agent
```

`usbguardian-control` 监听 `0.0.0.0:8787`。只想给本机用时，改服务里的 `--listen`。终端连不上控制端时会等下一轮再试，不会直接退出。登记被拒绝时会清掉旧令牌再登记。

`watch` 只写本机 `logs/detection.log`。`agent` 才连控制端。

### 3. 下发规则

在控制端页面里：

1. 高危速率填 `20`，报文上限填 `64`。
2. 允许厂商保持 `0x0781,0x090c`，这是闪迪和一份常见 U 盘厂商号。
3. 不想把普通键盘报出来，关闭规则填 `R004`。
4. 点「下发规则」。

控制端马上按新阈值判断之后的上报。终端下一轮轮询把规则存到自己的 `config/policy.json`。本机 `watch` 也会读这个文件。

也可以直接改控制端的 `data/policy.json` 再重启 `control`。程序启动时会读它。

### 4. 查一台终端

把页面上的终端 ID 填进去，然后：

| 按钮 | 终端上发生的事 |
| --- | --- |
| 复查 | 再扫一次当前 USB 设备 |
| 基线 | 做主机和防火墙检查，结果回到控制端 |
| 防火墙 | 只报告防火墙和对外监听，不改规则 |
| 截图 | 有图形会话才保存图片。没有就返回原因，不会造假图 |

### 5. 看本机告警

```bash
UG_ROOT="$PWD" ./c/usbguardian scan
UG_ROOT="$PWD" ./c/usbguardian watch
```

`scan` 打出 JSON，里面的 `rules` 是全部规则，`policy` 是当前阈值。`watch` 把中危和高危写到屏幕和 `logs/detection.log`。样本回放不是本机正被攻击。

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

`windows/hid_watch.c` 是用户态程序，不是内核驱动。没有签名的驱动在 Windows 上加载不了。它只打开「键盘并且是存储」或「名字像 U 盘」的 HID，普通键盘不打开。安装结束会自动跑一次 `usbguardian baseline`，把主机状态和当前 USB 告警写到 `logs\baseline.txt`，并打在安装窗口里。有发现也不会取消安装。以后可以再执行：

```text
usbguardian.exe baseline
```

```text
cl hid_watch.c setupapi.lib hid.lib
```

安装和卸载：

```text
powershell -ExecutionPolicy Bypass -File windows\install.ps1
powershell -ExecutionPolicy Bypass -File windows\uninstall.ps1
```

卸载会询问 root 口令。Inno Setup 脚本是 `windows/USBGuardian.iss`，要先有 `c\usbguardian.exe`。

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

样本只在 `self-test` 和扫描结果的回放里，不是本机正被攻击。

## 还没有

- 内核模块和 eBPF 要在目标机上编译。仓库里是源码，不是已经加载过的 `.ko`。
- Windows 没有可加载的内核驱动，也没有签过名的 exe。
- 控制通道没有 TLS。
- UPX 只是压缩壳，不是强保护。

联系：them0on@163.com

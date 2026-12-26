# 变更

## v1.0

- 运行时改为 C 单文件程序：`scan`、`self-test`、`watch`、`control`、`agent`、`guard`、`set-admin`。
- 删除 Python 实现。
- Linux 内核模块 `kernel/usbguardian.ko`：记录插拔。新键盘先暂存最多 4 个报文，只有 BadUSB 形态或每秒超过 30 个报文才写入 `/proc/usbguardian`，否则丢掉。
- eBPF `ebpf/usb_guard.bpf.c`：同样的规则。映射里没有的键盘不读报文。
- Windows 仍是用户态。未签名驱动不能加载。`windows/hid_watch.c` 只打开键盘加存储，或名字像 U 盘的 HID。
- 控制端仍只能下发复查、漏洞基线、截图。

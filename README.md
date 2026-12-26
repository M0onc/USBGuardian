# USBGuardian

USB 设备接入检测。读本机 `/sys/bus/usb/devices`，用规则库判断键盘、存储、USB 网卡，以及「键盘 + 存储」复合设备。

## 现在能做什么

- 扫描本机 USB 设备，没有设备时列表为空，不会编造一台。
- 按 `config/rules.json` 出告警。缺字段的条件不命中。
- `python3 main.py --self-test` 用三条固定样本验证规则。
- `python3 main.py` 打印一份 JSON。
- 默认只审计。程序不会自动卸载 USB，避免把正在使用的键盘卸掉。

## 怎么运行

```bash
python3 main.py --self-test
python3 main.py
```

不需要先装第三方包。装了 PyYAML 时用它读配置，否则用内置解析。

## 以前为什么跑不起来

- 入口引用 `core.device_monitor`，文件却写在 `Core/cevice_monitoe.py`，而且用了没导入的 `time`、`datetime`。
- 规则是条件数组，分析器却去读不存在的 `rule["field"]`。
- 告警被当成字符串，告警模块却按字典取 `rule_id`。
- 中心服务引用了仓库里没有的数据库、鉴权模块。
- `edge_agent` 里的 eBPF 把 tracepoint 参数当成 `pt_regs`，不能安全加载，所以现在不加载它。

## 还没做

- 不抓键盘报文。输入速率只出现在样本或外部采集里。
- 不做内核模块，也不从网页上拔设备。

This is a userspace USB attach detector. It audits devices and replays three samples. It does not claim a keyboard interface and does not unload devices.

联系：them0on@163.com

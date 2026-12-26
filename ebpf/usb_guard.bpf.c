// SPDX-License-Identifier: GPL-2.0
/*
 * USBGuardian eBPF。挂在 hid_input_report 上。
 * 映射表由加载器填写，只放「模块或加载器启动之后新出现的键盘」。
 * 报文先写在映射值里，不进环形缓冲。加载器在 3 秒后决定：
 * 形态像 BadUSB，或速率超过每秒 30，才把暂存读出来；否则丢掉。
 * 映射里没有的设备，探针读到厂商号就返回，不碰报文。
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct hid_device {
	unsigned int vendor;
	unsigned int product;
} __attribute__((preserve_access_index));

struct watch_cfg {
	__u64 start_ns;
	__u32 reports;
	__u8 hold[32];
	__u8 hold_len;
	__u8 shape;
	__u8 armed;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, struct watch_cfg);
} watch SEC(".maps");

static __always_inline __u64 key_of(__u32 vendor, __u32 product)
{
	return ((__u64)vendor << 32) | product;
}

SEC("kprobe/hid_input_report")
int BPF_KPROBE(on_hid, struct hid_device *hid, int type, __u8 *data, __u32 size)
{
	__u32 vendor = 0, product = 0;
	__u64 key;
	struct watch_cfg *w;
	__u8 tmp[8];

	(void)type;
	if (!hid || !data || size < 8 || size > 64)
		return 0;
	if (bpf_core_read(&vendor, sizeof(vendor), &hid->vendor))
		return 0;
	if (bpf_core_read(&product, sizeof(product), &hid->product))
		return 0;
	key = key_of(vendor, product);
	w = bpf_map_lookup_elem(&watch, &key);
	if (!w || !w->armed)
		return 0;
	if (w->reports < 0xffffffff)
		w->reports++;
	if (w->hold_len > 24)
		return 0;
	if (bpf_probe_read_kernel(tmp, 8, data))
		return 0;
	if (w->hold_len == 0) {
		__builtin_memcpy(&w->hold[0], tmp, 8);
		w->hold_len = 8;
	} else if (w->hold_len == 8) {
		__builtin_memcpy(&w->hold[8], tmp, 8);
		w->hold_len = 16;
	} else if (w->hold_len == 16) {
		__builtin_memcpy(&w->hold[16], tmp, 8);
		w->hold_len = 24;
	} else if (w->hold_len == 24) {
		__builtin_memcpy(&w->hold[24], tmp, 8);
		w->hold_len = 32;
	}
	return 0;
}

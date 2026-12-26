// SPDX-License-Identifier: GPL-2.0
/*
 * USBGuardian 内核通知模块。
 *
 * 记录 USB 设备插入和拔出。键盘报文只在「需要」时留下：
 * 模块加载之后新出现的键盘，先在内核里暂存最多 4 个启动协议报文。
 * 3 秒窗口结束时，只有下面两种情况才写到 /proc/usbguardian：
 *   1. 设备形态像 BadUSB（键盘+存储、名字像 U 盘、多个键盘接口）
 *   2. 这 3 秒里的报文速率超过每秒 30 个
 * 普通新键盘的暂存直接丢掉，只留下速率数字。开机时已经在的键盘不会进入监视。
 * 模块出现在 lsmod 里，不隐藏。不卸设备，不读非键盘的传输数据。
 */
#include <linux/ctype.h>
#include <linux/hid.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/timer.h>
#include <linux/usb.h>

#define UG_RING 32
#define UG_HOLD 32
#define UG_WINDOW (3 * HZ)

MODULE_LICENSE("GPL");
MODULE_AUTHOR("USBGuardian");
MODULE_DESCRIPTION("USB device audit, key bytes only for suspicious new keyboards");
MODULE_VERSION("1.0");

struct ug_ev {
	u8 kind; /* 1 add, 2 remove, 3 keys, 4 rate */
	u16 vid;
	u16 pid;
	u8 dev_class;
	u8 kbd;
	u8 stor;
	u8 net;
	u8 kbd_count;
	u16 reports;
	u16 window_ms;
	u8 keylen;
	u8 keys[UG_HOLD];
	char name[48];
};

static struct ug_ev ring[UG_RING];
static unsigned int ring_pos;
static DEFINE_SPINLOCK(ug_lock);

static struct {
	u16 vid;
	u16 pid;
	unsigned long expires;
	unsigned long start;
	u32 reports;
	u8 active;
	u8 shape;
	u8 keylen;
	u8 keys[UG_HOLD];
	char name[48];
} watch;

static struct timer_list watch_timer;
static struct kprobe hid_kp;
static int hid_hooked;
static struct proc_dir_entry *proc_ent;
static struct notifier_block usb_nb;

static void push_ev(struct ug_ev *ev)
{
	ring[ring_pos % UG_RING] = *ev;
	ring_pos++;
}

static int storage_name(const char *name)
{
	static const char *words[] = {
		"sandisk", "kingston", "datatraveler", "cruzer", "udisk",
		"flash drive", "flashdisk", "mass storage", "usb disk",
		"闪迪", "金士顿", "u盘", NULL
	};
	char buf[48];
	unsigned int i, n;

	if (!name || !name[0])
		return 0;
	n = strscpy(buf, name, sizeof(buf));
	if (n < 0)
		buf[sizeof(buf) - 1] = 0;
	for (i = 0; buf[i]; i++)
		buf[i] = (char)tolower(buf[i]);
	for (i = 0; words[i]; i++) {
		if (strstr(buf, words[i]))
			return 1;
	}
	return 0;
}

static void classify(struct usb_device *udev, struct ug_ev *ev)
{
	unsigned int i;

	ev->vid = le16_to_cpu(udev->descriptor.idVendor);
	ev->pid = le16_to_cpu(udev->descriptor.idProduct);
	ev->dev_class = udev->descriptor.bDeviceClass;
	if (udev->product)
		strscpy(ev->name, udev->product, sizeof(ev->name));
	if (!udev->actconfig)
		return;
	for (i = 0; i < udev->actconfig->desc.bNumInterfaces && i < 16; i++) {
		struct usb_interface *intf = udev->actconfig->interface[i];
		struct usb_host_interface *alt;
		u8 cls, proto;

		if (!intf)
			continue;
		alt = intf->cur_altsetting;
		if (!alt)
			continue;
		cls = alt->desc.bInterfaceClass;
		proto = alt->desc.bInterfaceProtocol;
		if (cls == USB_CLASS_HID && proto == USB_INTERFACE_PROTOCOL_KEYBOARD) {
			ev->kbd = 1;
			if (ev->kbd_count < 255)
				ev->kbd_count++;
		}
		if (cls == USB_CLASS_MASS_STORAGE)
			ev->stor = 1;
		if (cls == USB_CLASS_COMM || cls == USB_CLASS_WIRELESS_CONTROLLER)
			ev->net = 1;
	}
}

static void flush_watch_locked(void)
{
	struct ug_ev ev;
	unsigned long end;
	unsigned long span;
	unsigned int rate = 0;
	int publish;

	if (!watch.active)
		return;
	memset(&ev, 0, sizeof(ev));
	end = jiffies;
	if (time_before(end, watch.start))
		end = watch.start;
	span = end - watch.start;
	if (span < 1)
		span = 1;
	if (watch.reports)
		rate = (watch.reports * HZ) / span;
	ev.kind = 4;
	ev.vid = watch.vid;
	ev.pid = watch.pid;
	ev.reports = watch.reports > 65535 ? 65535 : (u16)watch.reports;
	ev.window_ms = jiffies_to_msecs(span);
	strscpy(ev.name, watch.name, sizeof(ev.name));
	push_ev(&ev);

	publish = watch.shape || rate > 30;
	if (publish && watch.keylen) {
		memset(&ev, 0, sizeof(ev));
		ev.kind = 3;
		ev.vid = watch.vid;
		ev.pid = watch.pid;
		ev.keylen = watch.keylen;
		memcpy(ev.keys, watch.keys, watch.keylen);
		strscpy(ev.name, watch.name, sizeof(ev.name));
		push_ev(&ev);
		pr_info("usbguardian: keep %u key bytes vid=%04x pid=%04x rate=%u\n",
			watch.keylen, watch.vid, watch.pid, rate);
	} else if (watch.keylen) {
		pr_info("usbguardian: drop key bytes vid=%04x pid=%04x rate=%u\n",
			watch.vid, watch.pid, rate);
	}
	memset(&watch, 0, sizeof(watch));
}

static void watch_timer_fn(struct timer_list *timer)
{
	unsigned long flags;

	(void)timer;
	spin_lock_irqsave(&ug_lock, flags);
	flush_watch_locked();
	spin_unlock_irqrestore(&ug_lock, flags);
}

static void arm_watch(struct ug_ev *ev)
{
	int shape;

	if (!ev->kbd)
		return;
	shape = ev->stor || ev->kbd_count > 1 || storage_name(ev->name);
	flush_watch_locked();
	watch.vid = ev->vid;
	watch.pid = ev->pid;
	watch.start = jiffies;
	watch.expires = jiffies + UG_WINDOW;
	watch.active = 1;
	watch.shape = shape ? 1 : 0;
	strscpy(watch.name, ev->name, sizeof(watch.name));
	mod_timer(&watch_timer, watch.expires);
	pr_info("usbguardian: new keyboard vid=%04x pid=%04x shape=%d, hold 3s\n",
		ev->vid, ev->pid, watch.shape);
}

static int hid_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct hid_device *hid;
	u8 *data;
	u32 size;
	unsigned int vendor, product;
	unsigned long flags;
	u8 tmp[8];
	u32 take;

	(void)kp;
#if defined(CONFIG_X86_64)
	hid = (struct hid_device *)regs->di;
	data = (u8 *)regs->dx;
	size = (u32)regs->cx;
#elif defined(CONFIG_ARM64)
	hid = (struct hid_device *)regs->regs[0];
	data = (u8 *)regs->regs[2];
	size = (u32)regs->regs[3];
#else
	return 0;
#endif
	if (!hid || !data || size < 8 || size > 64)
		return 0;
	if (copy_from_kernel_nofault(&vendor, &hid->vendor, sizeof(vendor)))
		return 0;
	if (copy_from_kernel_nofault(&product, &hid->product, sizeof(product)))
		return 0;

	spin_lock_irqsave(&ug_lock, flags);
	if (!watch.active || vendor != watch.vid || product != watch.pid)
		goto out;
	if (time_after(jiffies, watch.expires)) {
		flush_watch_locked();
		goto out;
	}
	watch.reports++;
	if (watch.keylen + 8 <= UG_HOLD) {
		take = 8;
		if (copy_from_kernel_nofault(tmp, data, take))
			goto out;
		memcpy(watch.keys + watch.keylen, tmp, take);
		watch.keylen = (u8)(watch.keylen + take);
	}
out:
	spin_unlock_irqrestore(&ug_lock, flags);
	return 0;
}

static int usb_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	struct usb_device *udev = data;
	struct ug_ev ev;
	unsigned long flags;

	(void)nb;
	if (!udev)
		return NOTIFY_DONE;
	if (action != USB_DEVICE_ADD && action != USB_DEVICE_REMOVE)
		return NOTIFY_DONE;
	memset(&ev, 0, sizeof(ev));
	ev.kind = action == USB_DEVICE_ADD ? 1 : 2;
	classify(udev, &ev);
	spin_lock_irqsave(&ug_lock, flags);
	push_ev(&ev);
	if (action == USB_DEVICE_ADD)
		arm_watch(&ev);
	else if (watch.active && watch.vid == ev.vid && watch.pid == ev.pid)
		flush_watch_locked();
	spin_unlock_irqrestore(&ug_lock, flags);
	return NOTIFY_OK;
}

static void show_hex(struct seq_file *m, const u8 *p, u8 n)
{
	u8 i;

	for (i = 0; i < n; i++)
		seq_printf(m, "%02x", p[i]);
}

static int proc_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int i, n, start;

	(void)v;
	spin_lock_irqsave(&ug_lock, flags);
	n = ring_pos < UG_RING ? ring_pos : UG_RING;
	start = ring_pos < UG_RING ? 0 : ring_pos;
	for (i = 0; i < n; i++) {
		struct ug_ev *ev = &ring[(start + i) % UG_RING];

		if (ev->kind == 1 || ev->kind == 2) {
			seq_printf(m, "%s vid=%04x pid=%04x class=%02x kbd=%u stor=%u net=%u kbd_count=%u name=%s\n",
				   ev->kind == 1 ? "add" : "del", ev->vid, ev->pid, ev->dev_class,
				   ev->kbd, ev->stor, ev->net, ev->kbd_count, ev->name);
		} else if (ev->kind == 4) {
			seq_printf(m, "rate vid=%04x pid=%04x reports=%u window_ms=%u\n",
				   ev->vid, ev->pid, ev->reports, ev->window_ms);
		} else if (ev->kind == 3) {
			seq_printf(m, "keys vid=%04x pid=%04x hex=", ev->vid, ev->pid);
			show_hex(m, ev->keys, ev->keylen);
			seq_puts(m, "\n");
		}
	}
	spin_unlock_irqrestore(&ug_lock, flags);
	return 0;
}

static int proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, proc_show, NULL);
}

static const struct proc_ops proc_ops = {
	.proc_open = proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int __init ug_init(void)
{
	int err;

	usb_nb.notifier_call = usb_notify;
	timer_setup(&watch_timer, watch_timer_fn, 0);
	proc_ent = proc_create("usbguardian", 0400, NULL, &proc_ops);
	if (!proc_ent)
		return -ENOMEM;
	err = usb_register_notify(&usb_nb);
	if (err) {
		proc_remove(proc_ent);
		return err;
	}
	memset(&hid_kp, 0, sizeof(hid_kp));
	hid_kp.symbol_name = "hid_input_report";
	hid_kp.pre_handler = hid_pre;
	err = register_kprobe(&hid_kp);
	if (err) {
		pr_warn("usbguardian: no hid_input_report hook (%d), descriptors only\n", err);
	} else {
		hid_hooked = 1;
	}
	pr_info("usbguardian: loaded\n");
	return 0;
}

static void __exit ug_exit(void)
{
	unsigned long flags;

	if (hid_hooked)
		unregister_kprobe(&hid_kp);
	usb_unregister_notify(&usb_nb);
	del_timer_sync(&watch_timer);
	spin_lock_irqsave(&ug_lock, flags);
	memset(&watch, 0, sizeof(watch));
	spin_unlock_irqrestore(&ug_lock, flags);
	proc_remove(proc_ent);
	pr_info("usbguardian: unloaded\n");
}

module_init(ug_init);
module_exit(ug_exit);

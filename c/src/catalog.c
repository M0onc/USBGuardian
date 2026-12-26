#include "ug.h"

#include <string.h>

typedef struct UgCat {
    const char *id;
    const char *name;
    const char *type;
    const char *risk;
    const char *description;
} UgCat;

static const UgCat CATALOG[] = {
    {"R001", "键盘宏注入", "USB", "高危", "键盘输入速率超过每秒 30 个。"},
    {"R002", "陌生存储厂商", "USB", "低危", "大容量存储的厂商不在允许名单。"},
    {"R003", "未登记的 USB 网卡", "USB", "高危", "USB 网卡的 MAC 不在白名单。"},
    {"R004", "键盘接口接入", "USB", "低危", "出现键盘接口。普通键盘也会命中。"},
    {"R005", "键盘与存储复合", "USB", "高危", "同一设备同时是键盘和存储。"},
    {"R006", "U 盘名字却是键盘", "USB", "高危", "名字像闪存盘，却有键盘接口。"},
    {"R007", "多个键盘接口", "USB", "高危", "同一设备有多个键盘接口。"},
    {"R008", "可疑键盘报文", "USB", "高危", "只在 BadUSB 形态或输入过快时留下报文。"},
    {"R009", "键盘报文过长", "USB", "中危", "HID 报文大于 64 字节。"},
    {"R010", "扇区大小异常", "USB", "中危", "存储扇区不是 512 字节。"},
    {"R011", "厂商自定义类", "USB", "中危", "设备或接口类是 255。"},
    {"R012", "键盘兼网卡", "USB", "高危", "同一设备同时提供键盘和网络。"},
    {"R013", "无线或 RNDIS", "USB", "中危", "出现无线控制器或 RNDIS 类 224。"},
    {"R014", "厂商号非法", "USB", "高危", "厂商号是 0000 或 ffff。"},
    {"R015", "存储没有序列号", "USB", "低危", "存储设备没有序列号。"},
    {"R016", "没有产品名", "USB", "低危", "设备没有产品字符串。"},
    {"R017", "接口过多", "USB", "中危", "接口数量超过 4 个。"},
    {"R018", "多个配置", "USB", "中危", "设备带有多个配置描述符。"},
    {"R019", "存储子类异常", "USB", "中危", "大容量存储子类不是 SCSI。"},
    {"R020", "存储协议异常", "USB", "中危", "存储协议不是 Bulk-Only 或 UASP。"},
    {"R021", "鼠标兼存储", "USB", "高危", "同一设备同时是鼠标和存储。"},
    {"R022", "音频兼存储", "USB", "中危", "同一设备同时是音频和存储。"},
    {"R023", "USB 打印机", "USB", "低危", "出现打印机类。"},
    {"R024", "智能卡", "USB", "低危", "出现智能卡类。"},
    {"R025", "视频兼键盘", "USB", "中危", "同一设备同时是视频和键盘。"},
    {"R026", "诊断设备", "USB", "高危", "出现诊断设备类。"},
    {"R027", "Billboard", "USB", "低危", "出现 Billboard 类。"},
    {"R028", "集线器兼存储", "USB", "中危", "集线器类同时带存储。"},
    {"R029", "重复的厂商和产品", "USB", "中危", "两台设备的厂商号和产品号相同。"},
    {"R032", "CDC 数据缺少通信接口", "USB", "中危", "有数据类接口，却没有通信类。"},
    {"R034", "存储没有厂商名", "USB", "低危", "存储设备没有厂商字符串。"},
    {"R035", "超高速键盘", "USB", "中危", "键盘走 USB 3 超高速，少见。"},
    {"R038", "接口数量极多", "USB", "高危", "接口不少于 8 个。"},
    {"R039", "非启动协议 HID 兼存储", "USB", "中危", "HID 不是启动协议，又带存储。"},
    {"R040", "产品号非法", "USB", "中危", "产品号是 0000 或 ffff。"},
    {"R044", "名字像攻击工具", "USB", "高危", "名称里出现 ducky、rubber 或 badusb。"},
    {"R046", "多个网络接口", "USB", "中危", "同一设备有多个网络类接口。"},
    {"R047", "键盘输入偏快", "USB", "中危", "键盘速率在每秒 16 到 30 之间。"},
    {"R048", "键盘报文过短", "USB", "中危", "键盘报文短于 8 字节启动协议。"},
    {"R051", "扇区不是 512 的倍数", "USB", "中危", "扇区大小不能被 512 整除。"},
    {"R053", "存储协议是厂商自定义", "USB", "高危", "设备类是存储，协议是 255。"},
    {"B001", "存储改成键盘", "USB", "高危", "同一设备先是存储，随后变成键盘。"},
    {"H001", "主机防火墙未启用", "FW", "高危", "没有启用的主机防火墙。"},
    {"H002", "防火墙默认放行", "FW", "中危", "INPUT 链默认是接受。"},
    {"H021", "暴露的 FTP", "FW", "高危", "21 端口在所有地址上监听。"},
    {"H022", "暴露的 Telnet", "FW", "高危", "23 端口在所有地址上监听。"},
    {"H023", "暴露的 RPC", "FW", "中危", "111 端口在所有地址上监听。"},
    {"H024", "暴露的 RPC 终结点", "FW", "中危", "135 端口在所有地址上监听。"},
    {"H025", "暴露的 NetBIOS", "FW", "高危", "139 端口在所有地址上监听。"},
    {"H026", "暴露的 SMB", "FW", "高危", "445 端口在所有地址上监听。"},
    {"H027", "暴露的 rexec", "FW", "高危", "512 端口在所有地址上监听。"},
    {"H028", "暴露的 rlogin", "FW", "高危", "513 端口在所有地址上监听。"},
    {"H029", "暴露的 rsh", "FW", "高危", "514 端口在所有地址上监听。"},
    {"H030", "暴露的 MSSQL", "FW", "高危", "1433 端口在所有地址上监听。"},
    {"H031", "暴露的 Docker API", "FW", "高危", "2375 端口在所有地址上监听。"},
    {"H032", "暴露的 MySQL", "FW", "中危", "3306 端口在所有地址上监听。"},
    {"H033", "暴露的 RDP", "FW", "高危", "3389 端口在所有地址上监听。"},
    {"H034", "暴露的 Postgres", "FW", "中危", "5432 端口在所有地址上监听。"},
    {"H035", "暴露的 VNC", "FW", "高危", "5900 端口在所有地址上监听。"},
    {"H036", "暴露的 Redis", "FW", "高危", "6379 端口在所有地址上监听。"},
    {"H037", "暴露的 Elasticsearch", "FW", "高危", "9200 端口在所有地址上监听。"},
    {"H038", "暴露的 MongoDB", "FW", "高危", "27017 端口在所有地址上监听。"},
    {"H041", "预加载库", "EDR", "高危", "存在 ld.so.preload。"},
    {"H042", "多余的 uid 0", "EDR", "高危", "除 root 外还有 uid 0 账号。"},
    {"H043", "空密码账号", "EDR", "高危", "shadow 里有空密码字段。"},
    {"H044", "SSH 允许口令", "EDR", "中危", "sshd 允许口令登录。"},
    {"H045", "SSH 允许空口令", "EDR", "高危", "sshd 允许空口令。"},
    {"H046", "SSH 允许 root", "EDR", "中危", "sshd 允许 root 直接登录。"},
    {"H047", "ASLR 未完全打开", "EDR", "高危", "randomize_va_space 不是 2。"},
    {"H048", "允许任意 ptrace", "EDR", "中危", "yama ptrace_scope 是 0。"},
    {"H049", "打开了 IP 转发", "EDR", "中危", "net.ipv4.ip_forward 是 1。"},
    {"H050", "接受 ICMP 重定向", "FW", "中危", "accept_redirects 是 1。"},
    {"H051", "接受源路由", "FW", "高危", "accept_source_route 是 1。"},
    {"H052", "反向路径过滤关闭", "FW", "中危", "rp_filter 是 0。"},
    {"H053", "SYN Cookie 关闭", "FW", "中危", "tcp_syncookies 是 0。"},
    {"H054", "SUID 可以转储", "EDR", "中危", "suid_dumpable 不是 0。"},
    {"H055", "临时目录可执行", "EDR", "中危", "/tmp 单独挂载但没有 noexec。"},
    {"H056", "内核指针可见", "EDR", "低危", "kptr_restrict 是 0。"},
    {"H057", "敏感文件全局可写", "EDR", "高危", "passwd、shadow 或 sudoers 全局可写或 shadow 可读。"},
    {"H058", "计划任务全局可写", "EDR", "高危", "crontab 全局可写。"},
    {"H059", "临时目录里的 SUID", "EDR", "高危", "/tmp、/var/tmp 或 /dev/shm 有 SUID 文件。"},
    {"H060", "Windows 专用网络防火墙关闭", "FW", "高危", "Windows 专用网络防火墙未启用。"},
    {"H061", "Windows 域网络防火墙关闭", "FW", "高危", "Windows 域网络防火墙未启用。"},
    {"H062", "Windows 公用网络防火墙关闭", "FW", "高危", "Windows 公用网络防火墙未启用。"},
    {"H064", "Defender 实时保护关闭", "EDR", "高危", "Windows Defender 实时保护被关掉。"},
    {"H066", "BitLocker 未保护系统盘", "EDR", "高危", "系统盘 BitLocker 保护是关闭的。"},
    {"H068", "安全启动关闭", "EDR", "中危", "UEFI 安全启动没有打开。"},
    {"H069", "远程桌面打开", "FW", "高危", "Windows 远程桌面已启用。"},
    {"H070", "本地管理员过多", "EDR", "中危", "本地管理员组里的成员超过两个。"},
    {"R061", "黑名单设备", "USB", "高危", "设备在下发的黑名单里。"},
    {"R062", "不在白名单", "USB", "高危", "强制白名单已打开，设备不在名单里。"},
};

int ug_catalog_count(void) {
    return (int)(sizeof CATALOG / sizeof CATALOG[0]);
}

int ug_catalog_has(const char *id) {
    for (int i = 0; i < ug_catalog_count(); i++)
        if (strcmp(CATALOG[i].id, id) == 0) return 1;
    return 0;
}

const char *ug_catalog_type(const char *id) {
    for (int i = 0; i < ug_catalog_count(); i++)
        if (strcmp(CATALOG[i].id, id) == 0) return CATALOG[i].type;
    return "";
}

static void esc(FILE *out, const char *text) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)(text ? text : ""); *p; p++) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', out);
            fputc((int)*p, out);
        } else if (*p >= 0x20) {
            fputc((int)*p, out);
        }
    }
    fputc('"', out);
}

void ug_write_catalog(FILE *out) {
    int n = ug_catalog_count();
    for (int i = 0; i < n; i++) {
        if (i) fputc(',', out);
        fputs("{\"id\":", out);
        esc(out, CATALOG[i].id);
        fputs(",\"name\":", out);
        esc(out, CATALOG[i].name);
        fputs(",\"type\":", out);
        esc(out, CATALOG[i].type);
        fputs(",\"risk\":", out);
        esc(out, CATALOG[i].risk);
        fputs(",\"description\":", out);
        esc(out, CATALOG[i].description);
        fputc('}', out);
    }
}

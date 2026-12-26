#include "ug.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <lm.h>
#include <lmerr.h>
#else
#include <unistd.h>
#endif

static void host_alert(UgAlert *out, int *count, int max, const char *id, const char *name, const char *risk,
                       const char *evidence) {
    if (!ug_rule_on(id) || *count >= max) return;
    UgAlert *a = &out[*count];
    memset(a, 0, sizeof *a);
    snprintf(a->rule_id, sizeof a->rule_id, "%s", id);
    snprintf(a->name, sizeof a->name, "%s", name);
    snprintf(a->risk, sizeof a->risk, "%s", risk);
    snprintf(a->field, sizeof a->field, "host");
    snprintf(a->device_id, sizeof a->device_id, "host");
    snprintf(a->evidence, sizeof a->evidence, "%s", evidence);
    (*count)++;
}

static int sys_num(const char *path, int fallback) {
    FILE *f = fopen(path, "r");
    if (!f) return fallback;
    int value = fallback;
    if (fscanf(f, "%d", &value) != 1) value = fallback;
    fclose(f);
    return value;
}

#ifndef _WIN32
static int world_bad(const char *path, int readable_too) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (st.st_mode & 0002) return 1;
    if (readable_too && (st.st_mode & 0004)) return 1;
    return 0;
}

static void ssh_yes(const char *key, int *found) {
    FILE *f = fopen("/etc/ssh/sshd_config", "r");
    if (!f) return;
    char line[256];
    size_t klen = strlen(key);
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == 0) continue;
        if (strncasecmp(p, key, klen) != 0) continue;
        if (p[klen] != ' ' && p[klen] != '\t') continue;
        p += klen;
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, "yes", 3) == 0) *found = 1;
    }
    fclose(f);
}

static void listen_ports(unsigned char *hit) {
    const char *paths[] = {"/proc/net/tcp", "/proc/net/tcp6", NULL};
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "r");
        if (!f) continue;
        char line[512];
        if (!fgets(line, sizeof line, f)) {
            fclose(f);
            continue;
        }
        while (fgets(line, sizeof line, f)) {
            unsigned lip = 0, lport = 0, rip = 0, rport = 0, state = 0;
            if (sscanf(line, "%*d: %x:%x %x:%x %x", &lip, &lport, &rip, &rport, &state) != 5) continue;
            if (state == 0x0A && lip == 0 && lport < 65536) hit[lport] = 1;
        }
        fclose(f);
    }
}
#endif

int ug_host_eval(UgAlert *out, int max_out) {
    int count = 0;
#ifdef _WIN32
    static const struct {
        const char *path;
        const char *id;
        const char *name;
        const char *evidence;
    } profiles[] = {
        {"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile", "H060",
         "Windows 专用网络防火墙关闭", "专用网络防火墙是关闭的"},
        {"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile", "H061",
         "Windows 域网络防火墙关闭", "域网络防火墙是关闭的"},
        {"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile", "H062",
         "Windows 公用网络防火墙关闭", "公用网络防火墙是关闭的"},
    };
    for (size_t i = 0; i < sizeof profiles / sizeof profiles[0]; i++) {
        HKEY key;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, profiles[i].path, 0, KEY_READ, &key) != ERROR_SUCCESS) continue;
        DWORD value = 1, size = sizeof value;
        if (RegQueryValueExA(key, "EnableFirewall", NULL, NULL, (LPBYTE)&value, &size) == ERROR_SUCCESS && value == 0)
            host_alert(out, &count, max_out, profiles[i].id, profiles[i].name, "高危", profiles[i].evidence);
        RegCloseKey(key);
    }
    HKEY key;
    DWORD off = 0, size = sizeof off;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", 0, KEY_READ, &key) ==
        ERROR_SUCCESS) {
        if (RegQueryValueExA(key, "DisableRealtimeMonitoring", NULL, NULL, (LPBYTE)&off, &size) == ERROR_SUCCESS && off == 1)
            host_alert(out, &count, max_out, "H064", "Defender 实时保护关闭", "高危", "DisableRealtimeMonitoring 是 1");
        RegCloseKey(key);
    }
    size = sizeof off;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows Defender", 0, KEY_READ, &key) == ERROR_SUCCESS) {
        if (RegQueryValueExA(key, "DisableAntiSpyware", NULL, NULL, (LPBYTE)&off, &size) == ERROR_SUCCESS && off == 1)
            host_alert(out, &count, max_out, "H064", "Defender 实时保护关闭", "高危", "策略关闭了 Windows Defender");
        RegCloseKey(key);
    }
    FILE *bde = _popen("manage-bde -status C:", "r");
    if (bde) {
        char buf[2048];
        size_t n = fread(buf, 1, sizeof buf - 1, bde);
        buf[n] = 0;
        _pclose(bde);
        if (strstr(buf, "Protection Off") || strstr(buf, "保护关闭"))
            host_alert(out, &count, max_out, "H066", "BitLocker 未保护系统盘", "高危", "C: 的 BitLocker 保护是关闭的");
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", 0, KEY_READ, &key) ==
        ERROR_SUCCESS) {
        DWORD boot = 1;
        size = sizeof boot;
        if (RegQueryValueExA(key, "UEFISecureBootEnabled", NULL, NULL, (LPBYTE)&boot, &size) == ERROR_SUCCESS && boot == 0)
            host_alert(out, &count, max_out, "H068", "安全启动关闭", "中危", "UEFISecureBootEnabled 是 0");
        RegCloseKey(key);
    } else {
        host_alert(out, &count, max_out, "H068", "安全启动关闭", "中危", "读不到安全启动状态");
    }
    int rdp = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Terminal Server", 0, KEY_READ, &key) ==
        ERROR_SUCCESS) {
        DWORD deny = 1;
        size = sizeof deny;
        if (RegQueryValueExA(key, "fDenyTSConnections", NULL, NULL, (LPBYTE)&deny, &size) == ERROR_SUCCESS && deny == 0) rdp = 1;
        RegCloseKey(key);
    }
    int exposed = 0;
    DWORD tsize = 0;
    if (GetTcpTable(NULL, &tsize, FALSE) == ERROR_INSUFFICIENT_BUFFER) {
        MIB_TCPTABLE *table = (MIB_TCPTABLE *)malloc(tsize);
        if (table && GetTcpTable(table, &tsize, FALSE) == NO_ERROR) {
            for (DWORD i = 0; i < table->dwNumEntries; i++) {
                unsigned short port = ntohs((unsigned short)table->table[i].dwLocalPort);
                if (table->table[i].dwState == MIB_TCP_STATE_LISTEN && port == 3389 &&
                    table->table[i].dwLocalAddr != htonl(INADDR_LOOPBACK))
                    exposed = 1;
            }
        }
        free(table);
    }
    if (exposed)
        host_alert(out, &count, max_out, "H069", "远程桌面打开", "高危", "3389 正在对外监听");
    else if (rdp)
        host_alert(out, &count, max_out, "H069", "远程桌面打开", "中危", "远程桌面策略已允许连接");
    BYTE sidbuf[64];
    DWORD sidlen = sizeof sidbuf;
    WCHAR group[256], domain[256];
    DWORD glen = 256, dlen = 256;
    SID_NAME_USE use;
    if (CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sidbuf, &sidlen) &&
        LookupAccountSidW(NULL, (SID *)sidbuf, group, &glen, domain, &dlen, &use)) {
        LOCALGROUP_MEMBERS_INFO_1 *members = NULL;
        DWORD read = 0, total = 0;
        if (NetLocalGroupGetMembers(NULL, group, 1, (LPBYTE *)&members, MAX_PREFERRED_LENGTH, &read, &total, NULL) ==
            NERR_Success) {
            if (total > 2) {
                char evidence[80];
                snprintf(evidence, sizeof evidence, "本地管理员组有 %lu 个成员", (unsigned long)total);
                host_alert(out, &count, max_out, "H070", "本地管理员过多", "中危", evidence);
            }
            NetApiBufferFree(members);
        }
    }
#else
    char buf[2048];
    int fw = 0;
    FILE *p = popen("timeout 2 ufw status 2>/dev/null", "r");
    if (p) {
        size_t n = fread(buf, 1, sizeof buf - 1, p);
        buf[n] = 0;
        pclose(p);
        if (strstr(buf, "Status: active")) fw = 1;
        else if (strstr(buf, "Status: inactive")) fw = 2;
    }
    if (fw == 0) {
        p = popen("timeout 2 nft list ruleset 2>/dev/null", "r");
        if (p) {
            size_t n = fread(buf, 1, sizeof buf - 1, p);
            buf[n] = 0;
            pclose(p);
            if (strstr(buf, "hook input") || strstr(buf, "hook ingress")) fw = 1;
        }
    }
    int input_accept = 0;
    p = popen("timeout 2 iptables -S 2>/dev/null", "r");
    if (p) {
        size_t n = fread(buf, 1, sizeof buf - 1, p);
        buf[n] = 0;
        pclose(p);
        if (strstr(buf, "-P INPUT DROP") || strstr(buf, "-P INPUT REJECT")) fw = 1;
        else if (strstr(buf, "-A INPUT")) fw = fw == 2 ? 2 : 1;
        if (strstr(buf, "-P INPUT ACCEPT")) input_accept = 1;
    }
    if (fw == 2)
        host_alert(out, &count, max_out, "H001", "主机防火墙未启用", "高危", "ufw 状态是 inactive");
    else if (fw == 0)
        host_alert(out, &count, max_out, "H001", "主机防火墙未启用", "中危", "没有发现启用的主机防火墙规则");
    if (input_accept && fw != 1)
        host_alert(out, &count, max_out, "H002", "防火墙默认放行", "中危", "iptables INPUT 默认是 ACCEPT");

    unsigned char *hit = calloc(65536, 1);
    if (hit) {
        static const struct {
            int port;
            const char *id;
            const char *name;
            const char *risk;
        } ports[] = {
            {21, "H021", "暴露的 FTP", "高危"},       {23, "H022", "暴露的 Telnet", "高危"},
            {111, "H023", "暴露的 RPC", "中危"},      {135, "H024", "暴露的 RPC 终结点", "中危"},
            {139, "H025", "暴露的 NetBIOS", "高危"},  {445, "H026", "暴露的 SMB", "高危"},
            {512, "H027", "暴露的 rexec", "高危"},    {513, "H028", "暴露的 rlogin", "高危"},
            {514, "H029", "暴露的 rsh", "高危"},      {1433, "H030", "暴露的 MSSQL", "高危"},
            {2375, "H031", "暴露的 Docker API", "高危"}, {3306, "H032", "暴露的 MySQL", "中危"},
            {3389, "H033", "暴露的 RDP", "高危"},     {5432, "H034", "暴露的 Postgres", "中危"},
            {5900, "H035", "暴露的 VNC", "高危"},     {6379, "H036", "暴露的 Redis", "高危"},
            {9200, "H037", "暴露的 Elasticsearch", "高危"}, {27017, "H038", "暴露的 MongoDB", "高危"},
        };
        listen_ports(hit);
        for (size_t i = 0; i < sizeof ports / sizeof ports[0]; i++) {
            if (!hit[ports[i].port]) continue;
            char evidence[80];
            snprintf(evidence, sizeof evidence, "0.0.0.0:%d 正在监听", ports[i].port);
            host_alert(out, &count, max_out, ports[i].id, ports[i].name, ports[i].risk, evidence);
        }
        free(hit);
    }

    if (world_bad("/etc/passwd", 0) || world_bad("/etc/shadow", 1) || world_bad("/etc/sudoers", 0))
        host_alert(out, &count, max_out, "H057", "敏感文件全局可写", "高危", "passwd、shadow 或 sudoers 权限过宽");
    if (world_bad("/etc/crontab", 0))
        host_alert(out, &count, max_out, "H058", "计划任务全局可写", "高危", "/etc/crontab 全局可写");

    FILE *preload = fopen("/etc/ld.so.preload", "r");
    if (preload) {
        char line[80];
        if (fgets(line, sizeof line, preload) && line[0] && line[0] != '\n')
            host_alert(out, &count, max_out, "H041", "预加载库", "高危", "存在 /etc/ld.so.preload");
        fclose(preload);
    }

    FILE *pw = fopen("/etc/passwd", "r");
    if (pw) {
        char line[256];
        while (fgets(line, sizeof line, pw)) {
            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = 0;
            char *uid = strchr(colon + 1, ':');
            if (!uid) continue;
            if (atoi(uid + 1) == 0 && strcmp(line, "root") != 0) {
                char evidence[80];
                snprintf(evidence, sizeof evidence, "账号 %s 的 uid 是 0", line);
                host_alert(out, &count, max_out, "H042", "多余的 uid 0", "高危", evidence);
            }
        }
        fclose(pw);
    }
    FILE *shadow = fopen("/etc/shadow", "r");
    if (shadow) {
        char line[256];
        while (fgets(line, sizeof line, shadow)) {
            char *a = strchr(line, ':');
            if (!a) continue;
            char *b = strchr(a + 1, ':');
            if (!b) continue;
            if (b == a + 1) {
                *a = 0;
                char evidence[80];
                snprintf(evidence, sizeof evidence, "账号 %s 密码字段是空的", line);
                host_alert(out, &count, max_out, "H043", "空密码账号", "高危", evidence);
            }
        }
        fclose(shadow);
    }

    int yes = 0;
    ssh_yes("PasswordAuthentication", &yes);
    if (yes) host_alert(out, &count, max_out, "H044", "SSH 允许口令", "中危", "sshd PasswordAuthentication yes");
    yes = 0;
    ssh_yes("PermitEmptyPasswords", &yes);
    if (yes) host_alert(out, &count, max_out, "H045", "SSH 允许空口令", "高危", "sshd PermitEmptyPasswords yes");
    yes = 0;
    ssh_yes("PermitRootLogin", &yes);
    if (yes) host_alert(out, &count, max_out, "H046", "SSH 允许 root", "中危", "sshd PermitRootLogin yes");

    int aslr = sys_num("/proc/sys/kernel/randomize_va_space", -1);
    if (aslr == 0)
        host_alert(out, &count, max_out, "H047", "ASLR 未完全打开", "高危", "randomize_va_space 是 0");
    else if (aslr > 0 && aslr != 2)
        host_alert(out, &count, max_out, "H047", "ASLR 未完全打开", "中危", "randomize_va_space 不是 2");
    if (sys_num("/proc/sys/kernel/yama/ptrace_scope", -1) == 0)
        host_alert(out, &count, max_out, "H048", "允许任意 ptrace", "中危", "ptrace_scope 是 0");
    if (sys_num("/proc/sys/net/ipv4/ip_forward", -1) == 1)
        host_alert(out, &count, max_out, "H049", "打开了 IP 转发", "中危", "ip_forward 是 1");
    if (sys_num("/proc/sys/net/ipv4/conf/all/accept_redirects", -1) == 1)
        host_alert(out, &count, max_out, "H050", "接受 ICMP 重定向", "中危", "accept_redirects 是 1");
    if (sys_num("/proc/sys/net/ipv4/conf/all/accept_source_route", -1) == 1)
        host_alert(out, &count, max_out, "H051", "接受源路由", "高危", "accept_source_route 是 1");
    if (sys_num("/proc/sys/net/ipv4/conf/all/rp_filter", -1) == 0)
        host_alert(out, &count, max_out, "H052", "反向路径过滤关闭", "中危", "rp_filter 是 0");
    if (sys_num("/proc/sys/net/ipv4/tcp_syncookies", -1) == 0)
        host_alert(out, &count, max_out, "H053", "SYN Cookie 关闭", "中危", "tcp_syncookies 是 0");
    if (sys_num("/proc/sys/kernel/suid_dumpable", -1) > 0)
        host_alert(out, &count, max_out, "H054", "SUID 可以转储", "中危", "suid_dumpable 不是 0");
    if (sys_num("/proc/sys/kernel/kptr_restrict", -1) == 0)
        host_alert(out, &count, max_out, "H056", "内核指针可见", "低危", "kptr_restrict 是 0");

    FILE *mnt = fopen("/proc/mounts", "r");
    if (mnt) {
        char line[512];
        while (fgets(line, sizeof line, mnt)) {
            if (!strstr(line, " /tmp ")) continue;
            if (!strstr(line, "noexec"))
                host_alert(out, &count, max_out, "H055", "临时目录可执行", "中危", "/tmp 单独挂载但没有 noexec");
            break;
        }
        fclose(mnt);
    }

    p = popen("timeout 2 find /tmp /var/tmp /dev/shm -xdev -perm -4000 -type f 2>/dev/null | head -n 1", "r");
    if (p) {
        char line[180];
        if (fgets(line, sizeof line, p)) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = 0;
            if (line[0] == '/') host_alert(out, &count, max_out, "H059", "临时目录里的 SUID", "高危", line);
        }
        pclose(p);
    }
#endif
    return count;
}

void ug_host_text(char *text, size_t text_n, const char *only_type) {
    if (!text || text_n == 0) return;
    text[0] = 0;
    UgAlert alerts[UG_MAX_ALERT];
    int n = ug_host_eval(alerts, UG_MAX_ALERT);
    size_t k = 0;
    for (int i = 0; i < n && k + 8 < text_n; i++) {
        const char *type = ug_catalog_type(alerts[i].rule_id);
        if (only_type && only_type[0] && strcmp(type, only_type) != 0) continue;
        int w = snprintf(text + k, text_n - k, "%s %s %s\n", alerts[i].rule_id, alerts[i].risk, alerts[i].evidence);
        if (w < 0 || (size_t)w >= text_n - k) break;
        k += (size_t)w;
    }
}

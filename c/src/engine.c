#include "ug.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#else
#include <dirent.h>
#include <unistd.h>
#endif

static void copy_str(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) src = "";
    snprintf(dst, n, "%s", src);
}

void ug_root(char *out, size_t n) {
    const char *env = getenv("UG_ROOT");
    if (env && env[0]) {
        copy_str(out, n, env);
        return;
    }
    char exe[512];
    exe[0] = 0;
#ifdef _WIN32
    GetModuleFileNameA(NULL, exe, (DWORD)sizeof exe);
#else
    ssize_t got = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (got > 0) exe[got] = 0;
#endif
    if (exe[0]) {
        char *slash = strrchr(exe, '/');
#ifdef _WIN32
        char *bslash = strrchr(exe, '\\');
        if (bslash > slash) slash = bslash;
#endif
        if (slash) *slash = 0;
        char probe[600];
        snprintf(probe, sizeof probe, "%s/config/rules.json", exe);
        FILE *f = fopen(probe, "r");
        if (f) {
            fclose(f);
            copy_str(out, n, exe);
            return;
        }
        slash = strrchr(exe, '/');
#ifdef _WIN32
        bslash = strrchr(exe, '\\');
        if (bslash > slash) slash = bslash;
#endif
        if (slash) {
            *slash = 0;
            snprintf(probe, sizeof probe, "%s/config/rules.json", exe);
            f = fopen(probe, "r");
            if (f) {
                fclose(f);
                copy_str(out, n, exe);
                return;
            }
        }
    }
    copy_str(out, n, ".");
}

static int contains_ci(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    if (n == 0) return 0;
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == n) return 1;
    }
    return 0;
}

void ug_derive(UgDevice *device) {
    device->has_keyboard = 0;
    device->has_storage = 0;
    device->has_network = 0;
    device->keyboard_count = 0;
    for (int i = 0; i < device->iface_count; i++) {
        int cls = device->ifaces[i].cls;
        int proto = device->ifaces[i].proto;
        if (cls == 3 && proto == 1) {
            device->has_keyboard = 1;
            device->keyboard_count++;
        }
        if (cls == 8) device->has_storage = 1;
        if (cls == 2 || cls == 10 || cls == 224) device->has_network = 1;
    }
    if (device->dev_class == 8) device->has_storage = 1;
    if (device->dev_class == 2 || device->dev_class == 10) device->has_network = 1;
    device->composite = device->has_keyboard && device->has_storage;
    char label[360];
    snprintf(label, sizeof label, "%s %s", device->name, device->manufacturer);
    static const char *words[] = {"sandisk", "kingston", "datatraveler", "cruzer", "udisk", "flash drive",
                                  "flashdisk", "mass storage", "usb disk", "闪迪", "金士顿", "u盘", NULL};
    device->storage_named = 0;
    if (device->has_keyboard) {
        for (int i = 0; words[i]; i++) {
            if (contains_ci(label, words[i])) device->storage_named = 1;
        }
    }
}

static void add_alert(UgAlert *out, int *count, int max, const UgDevice *device, const char *id, const char *name,
                      const char *risk, const char *field, const char *desc, const char *evidence) {
    if (*count >= max) return;
    UgAlert *a = &out[*count];
    memset(a, 0, sizeof *a);
    copy_str(a->rule_id, sizeof a->rule_id, id);
    copy_str(a->name, sizeof a->name, name);
    copy_str(a->risk, sizeof a->risk, risk);
    copy_str(a->field, sizeof a->field, field);
    copy_str(a->description, sizeof a->description, desc);
    copy_str(a->device_id, sizeof a->device_id, device->id);
    copy_str(a->evidence, sizeof a->evidence, evidence);
    (*count)++;
}

static int vendor_allowed(const char *vendor) {
    return strcmp(vendor, "0x0781") == 0 || strcmp(vendor, "0x090c") == 0;
}

int ug_mac_allowed(const char *root, const char *mac) {
    char path[512];
    snprintf(path, sizeof path, "%s/config/mac_whitelist.txt", root);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[64];
    int ok = 0;
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        if (line[0] && strcmp(line, mac) == 0) ok = 1;
    }
    fclose(f);
    return ok;
}

int ug_eval(const UgDevice *device, const UgDevice *previous, UgAlert *out, int max_out) {
    int count = 0;
    char evidence[180];
    if (previous && previous->has_storage && !previous->has_keyboard && device->has_keyboard) {
        snprintf(evidence, sizeof evidence, "%s 从存储变成键盘", device->name);
        add_alert(out, &count, max_out, device, "B001", "存储设备改成键盘", "高危", "interface.has_keyboard",
                  "同一接口先是存储，随后出现键盘。BadUSB 常这样重新枚举。", evidence);
    }
    if (device->input_rate > 30) {
        snprintf(evidence, sizeof evidence, "输入速率 %d", device->input_rate);
        add_alert(out, &count, max_out, device, "R001", "键盘宏注入", "高危", "hid.input_rate",
                  "键盘报文过大，或输入速率超过阈值。", evidence);
    } else if (device->packet_size > 64) {
        snprintf(evidence, sizeof evidence, "报文 %d 字节", device->packet_size);
        add_alert(out, &count, max_out, device, "R001", "键盘宏注入", "中危", "hid.packet_size",
                  "键盘报文过大，或输入速率超过阈值。", evidence);
    }
    if (device->has_storage && device->vendor[0] && !vendor_allowed(device->vendor)) {
        snprintf(evidence, sizeof evidence, "厂商 %s", device->vendor);
        add_alert(out, &count, max_out, device, "R002", "陌生存储设备", "低危", "device.vendor_id",
                  "大容量存储的厂商不在允许名单。", evidence);
    }
    if (device->has_storage && device->sector_size && device->sector_size != 512) {
        snprintf(evidence, sizeof evidence, "扇区 %d", device->sector_size);
        add_alert(out, &count, max_out, device, "R002", "陌生存储设备", "中危", "storage.sector_size",
                  "扇区大小不是 512。", evidence);
    }
    if (device->has_network && device->mac[0]) {
        /* R003 由 ug_eval_mac 按白名单文件补上。 */
    }
    if (device->has_keyboard) {
        snprintf(evidence, sizeof evidence, "%s 暴露键盘接口", device->name);
        add_alert(out, &count, max_out, device, "R004", "键盘接口接入", "低危", "interface.has_keyboard",
                  "出现键盘接口。普通键盘也会命中，只提示确认。", evidence);
    }
    if (device->composite) {
        snprintf(evidence, sizeof evidence, "%s 同时有键盘和存储", device->name);
        add_alert(out, &count, max_out, device, "R005", "键盘与存储复合", "高危", "interface.composite_hid_storage",
                  "同一设备同时提供键盘和存储，这是常见的 BadUSB 形态。", evidence);
    }
    if (device->storage_named) {
        snprintf(evidence, sizeof evidence, "%s 像 U 盘却带键盘", device->name);
        add_alert(out, &count, max_out, device, "R006", "U 盘名字却是键盘", "高危", "device.storage_named_keyboard",
                  "设备名称像闪存盘，却暴露了键盘接口。", evidence);
    }
    if (device->keyboard_count > 1) {
        snprintf(evidence, sizeof evidence, "键盘接口 %d 个", device->keyboard_count);
        add_alert(out, &count, max_out, device, "R007", "多个键盘接口", "高危", "interface.keyboard_count",
                  "同一设备暴露了多个键盘接口。", evidence);
    }
    if (device->keys[0]) {
        snprintf(evidence, sizeof evidence, "报文 %s", device->keys);
        add_alert(out, &count, max_out, device, "R008", "可疑键盘报文", "高危", "hid.report",
                  "只在新插入设备像 BadUSB 或输入过快时留下的启动协议报文。普通键盘不会有这条。", evidence);
    }
    return count;
}

int ug_eval_mac(const UgDevice *device, const char *root, const UgDevice *previous, UgAlert *out, int max_out) {
    int count = ug_eval(device, previous, out, max_out);
    if (device->has_network && device->mac[0] && !ug_mac_allowed(root, device->mac)) {
        char evidence[180];
        snprintf(evidence, sizeof evidence, "MAC %s", device->mac);
        add_alert(out, &count, max_out, device, "R003", "未登记的 USB 网卡", "高危", "network.mac",
                  "USB 网卡的 MAC 不在白名单文件里。", evidence);
    }
    return count;
}

static int read_text(const char *path, char *out, size_t n) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(out, (int)n, f)) {
        fclose(f);
        out[0] = 0;
        return -1;
    }
    fclose(f);
    char *nl = strchr(out, '\n');
    if (nl) *nl = 0;
    return 0;
}

static int hex_byte(const char *text) {
    if (!text || !text[0]) return 0;
    return (int)strtol(text, NULL, 16);
}

#ifndef _WIN32
static void read_ifaces(const char *sys, const char *id, UgDevice *device) {
    DIR *dir = opendir(sys);
    if (!dir) return;
    size_t idn = strlen(id);
    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (strncmp(ent->d_name, id, idn) != 0 || ent->d_name[idn] != ':') continue;
        if (device->iface_count >= UG_MAX_IFACE) break;
        char path[512], cls[16], proto[16];
        snprintf(path, sizeof path, "%s/%s/bInterfaceClass", sys, ent->d_name);
        if (read_text(path, cls, sizeof cls) != 0) continue;
        snprintf(path, sizeof path, "%s/%s/bInterfaceProtocol", sys, ent->d_name);
        if (read_text(path, proto, sizeof proto) != 0) proto[0] = 0;
        device->ifaces[device->iface_count].cls = hex_byte(cls);
        device->ifaces[device->iface_count].proto = hex_byte(proto);
        device->iface_count++;
    }
    closedir(dir);
}

static void apply_kernel_line(UgDevice *devs, int n, const char *line) {
    unsigned vid = 0, pid = 0, reports = 0, window_ms = 0;
    char hex[80];
    int is_keys = 0;
    int is_rate = 0;
    if (sscanf(line, "keys vid=%x pid=%x hex=%79s", &vid, &pid, hex) == 3) is_keys = 1;
    else if (sscanf(line, "rate vid=%x pid=%x reports=%u window_ms=%u", &vid, &pid, &reports, &window_ms) == 4)
        is_rate = 1;
    else return;
    for (int i = 0; i < n; i++) {
        unsigned dv = 0, dp = 0;
        sscanf(devs[i].vendor, "0x%x", &dv);
        sscanf(devs[i].product, "0x%x", &dp);
        if (dv != vid || dp != pid) continue;
        if (is_keys) copy_str(devs[i].keys, sizeof devs[i].keys, hex);
        if (is_rate && window_ms) {
            int rate = (int)((reports * 1000ull) / window_ms);
            if (rate > devs[i].input_rate) devs[i].input_rate = rate;
        }
    }
}

static void merge_kernel_proc(UgDevice *devs, int n) {
    FILE *f = fopen("/proc/usbguardian", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof line, f)) apply_kernel_line(devs, n, line);
    fclose(f);
}

int ug_enum(UgDevice *out, int max_out) {
    const char *sys = "/sys/bus/usb/devices";
    DIR *dir = opendir(sys);
    if (!dir) return 0;
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) && count < max_out) {
        if (ent->d_name[0] == '.' || strchr(ent->d_name, ':')) continue;
        char path[512], vendor[16], product[16], name[160], mfg[160], cls[16];
        snprintf(path, sizeof path, "%s/%s/idVendor", sys, ent->d_name);
        if (read_text(path, vendor, sizeof vendor) != 0) continue;
        snprintf(path, sizeof path, "%s/%s/idProduct", sys, ent->d_name);
        if (read_text(path, product, sizeof product) != 0) product[0] = 0;
        snprintf(path, sizeof path, "%s/%s/bDeviceClass", sys, ent->d_name);
        read_text(path, cls, sizeof cls);
        if (hex_byte(cls) == 9) continue;
        snprintf(path, sizeof path, "%s/%s/product", sys, ent->d_name);
        if (read_text(path, name, sizeof name) != 0) copy_str(name, sizeof name, "未命名设备");
        snprintf(path, sizeof path, "%s/%s/manufacturer", sys, ent->d_name);
        if (read_text(path, mfg, sizeof mfg) != 0) mfg[0] = 0;
        UgDevice *device = &out[count];
        memset(device, 0, sizeof *device);
        copy_str(device->id, sizeof device->id, ent->d_name);
        snprintf(device->vendor, sizeof device->vendor, "0x%s", vendor);
        snprintf(device->product, sizeof device->product, "0x%s", product);
        for (char *p = device->vendor; *p; p++) *p = (char)tolower((unsigned char)*p);
        for (char *p = device->product; *p; p++) *p = (char)tolower((unsigned char)*p);
        copy_str(device->name, sizeof device->name, name);
        copy_str(device->manufacturer, sizeof device->manufacturer, mfg);
        device->dev_class = hex_byte(cls);
        read_ifaces(sys, ent->d_name, device);
        ug_derive(device);
        count++;
    }
    closedir(dir);
    merge_kernel_proc(out, count);
    return count;
}
#else
static void add_flag(UgDevice *device, const char *cls) {
    if (!cls) return;
    if (strcmp(cls, "Keyboard") == 0 || strcmp(cls, "HIDClass") == 0) {
        if (device->iface_count < UG_MAX_IFACE) {
            device->ifaces[device->iface_count].cls = 3;
            device->ifaces[device->iface_count].proto = 1;
            device->iface_count++;
        }
    } else if (strcmp(cls, "DiskDrive") == 0 || strcmp(cls, "WPD") == 0) {
        if (device->iface_count < UG_MAX_IFACE) {
            device->ifaces[device->iface_count].cls = 8;
            device->ifaces[device->iface_count].proto = 80;
            device->iface_count++;
        }
    } else if (strcmp(cls, "Net") == 0) {
        if (device->iface_count < UG_MAX_IFACE) {
            device->ifaces[device->iface_count].cls = 2;
            device->ifaces[device->iface_count].proto = 0;
            device->iface_count++;
        }
    }
}

int ug_enum(UgDevice *out, int max_out) {
    HDEVINFO info = SetupDiGetClassDevsA(NULL, "USB", NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (info == INVALID_HANDLE_VALUE) return 0;
    int count = 0;
    SP_DEVINFO_DATA data;
    data.cbSize = sizeof data;
    for (DWORD i = 0; count < max_out && SetupDiEnumDeviceInfo(info, i, &data); i++) {
        char id[256] = {0}, name[160] = {0}, cls[64] = {0};
        SetupDiGetDeviceInstanceIdA(info, &data, id, sizeof id, NULL);
        SetupDiGetDeviceRegistryPropertyA(info, &data, SPDRP_FRIENDLYNAME, NULL, (PBYTE)name, sizeof name, NULL);
        if (!name[0]) SetupDiGetDeviceRegistryPropertyA(info, &data, SPDRP_DEVICEDESC, NULL, (PBYTE)name, sizeof name, NULL);
        SetupDiGetDeviceRegistryPropertyA(info, &data, SPDRP_CLASS, NULL, (PBYTE)cls, sizeof cls, NULL);
        if (strncmp(id, "USB", 3) != 0) continue;
        UgDevice *device = &out[count];
        memset(device, 0, sizeof *device);
        copy_str(device->id, sizeof device->id, id);
        copy_str(device->name, sizeof device->name, name[0] ? name : "未命名设备");
        const char *vid = strstr(id, "VID_");
        const char *pid = strstr(id, "PID_");
        if (vid && strlen(vid) >= 8) snprintf(device->vendor, sizeof device->vendor, "0x%.4s", vid + 4);
        if (pid && strlen(pid) >= 8) snprintf(device->product, sizeof device->product, "0x%.4s", pid + 4);
        for (char *p = device->vendor; *p; p++) *p = (char)tolower((unsigned char)*p);
        for (char *p = device->product; *p; p++) *p = (char)tolower((unsigned char)*p);
        add_flag(device, cls);
        DEVINST parent = 0;
        if (CM_Get_Parent(&parent, data.DevInst, 0) == CR_SUCCESS) {
            char parent_id[256] = {0};
            CM_Get_Device_IDA(parent, parent_id, sizeof parent_id, 0);
            for (int prev = 0; prev < count; prev++) {
                if (strcmp(out[prev].id, parent_id) == 0) {
                    for (int k = 0; k < device->iface_count && out[prev].iface_count < UG_MAX_IFACE; k++) {
                        out[prev].ifaces[out[prev].iface_count++] = device->ifaces[k];
                    }
                }
            }
        }
        ug_derive(device);
        count++;
    }
    SetupDiDestroyDeviceInfoList(info);
    for (int i = 0; i < count; i++) ug_derive(&out[i]);
    return count;
}
#endif

void ug_vuln(const char *root, char *text, size_t text_n) {
    (void)root;
    text[0] = 0;
#ifndef _WIN32
    const char *paths[] = {"/etc/passwd", "/etc/shadow", "/etc/sudoers", NULL};
    for (int i = 0; paths[i]; i++) {
        struct stat st;
        if (stat(paths[i], &st) != 0) continue;
        int mode = (int)(st.st_mode & 0777);
        if (mode & 0002) {
            char line[180];
            snprintf(line, sizeof line, "world-writable|高危|%s 权限 %o\n", paths[i], mode);
            if (strlen(text) + strlen(line) < text_n) strcat(text, line);
        }
        if (strstr(paths[i], "shadow") && (mode & 0004)) {
            char line[180];
            snprintf(line, sizeof line, "shadow-readable|高危|%s 权限 %o\n", paths[i], mode);
            if (strlen(text) + strlen(line) < text_n) strcat(text, line);
        }
    }
    FILE *ssh = fopen("/etc/ssh/sshd_config", "r");
    if (ssh) {
        char line[256];
        while (fgets(line, sizeof line, ssh)) {
            if (strncmp(line, "PermitRootLogin yes", 19) == 0) {
                if (strlen(text) + 48 < text_n) strcat(text, "ssh-root|中危|sshd_config 允许 root 直接登录\n");
                break;
            }
        }
        fclose(ssh);
    }
#endif
#ifdef _WIN32
    DWORD smb = 0, fw = 1, size = sizeof smb;
    HKEY key;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\mrxsmb10", 0, KEY_READ, &key) == ERROR_SUCCESS) {
        if (RegQueryValueExA(key, "Start", NULL, NULL, (LPBYTE)&smb, &size) == ERROR_SUCCESS && smb != 4) {
            strncat(text, "smb1|高危|mrxsmb10 服务未禁用\n", text_n - strlen(text) - 1);
        }
        RegCloseKey(key);
    }
    size = sizeof fw;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile", 0,
                      KEY_READ, &key) == ERROR_SUCCESS) {
        if (RegQueryValueExA(key, "EnableFirewall", NULL, NULL, (LPBYTE)&fw, &size) == ERROR_SUCCESS && fw == 0) {
            strncat(text, "firewall-off|高危|标准配置的防火墙是关闭的\n", text_n - strlen(text) - 1);
        }
        RegCloseKey(key);
    }
#endif
    char osline[180];
#ifdef _WIN32
    snprintf(osline, sizeof osline, "os|信息|Windows");
#else
    FILE *u = popen("uname -srm", "r");
    char uname_txt[120] = "Linux";
    if (u) {
        if (fgets(uname_txt, sizeof uname_txt, u)) {
            char *nl = strchr(uname_txt, '\n');
            if (nl) *nl = 0;
        }
        pclose(u);
    }
    snprintf(osline, sizeof osline, "os|信息|%s", uname_txt);
#endif
    if (strlen(text) + strlen(osline) + 2 < text_n) {
        strcat(text, osline);
        strcat(text, "\n");
    }
}

const char *ug_screenshot(const char *root, char *path, size_t path_n) {
    (void)root;
    path[0] = 0;
    (void)path_n;
#ifdef _WIN32
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w < 1 || h < 1) return "Windows 没有可用的图形会话";
    HDC screen = GetDC(NULL);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, w, h);
    SelectObject(mem, bmp);
    BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY);
    BITMAPINFO info;
    memset(&info, 0, sizeof info);
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = h;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 24;
    info.bmiHeader.biCompression = BI_RGB;
    int stride = ((w * 3 + 3) & ~3);
    unsigned char *pixels = (unsigned char *)malloc((size_t)stride * (size_t)h);
    if (!pixels) return "没有足够内存保存截图";
    GetDIBits(mem, bmp, 0, (UINT)h, pixels, &info, DIB_RGB_COLORS);
    snprintf(path, path_n, "%s/data/shots/screen.bmp", root);
    FILE *f = fopen(path, "wb");
    if (!f) {
        free(pixels);
        return "写不了截图文件";
    }
    unsigned char file_header[14] = {'B', 'M'};
    unsigned int pixel_bytes = (unsigned int)stride * (unsigned int)h;
    unsigned int file_size = 14 + 40 + pixel_bytes;
    file_header[2] = (unsigned char)file_size;
    file_header[3] = (unsigned char)(file_size >> 8);
    file_header[4] = (unsigned char)(file_size >> 16);
    file_header[5] = (unsigned char)(file_size >> 24);
    file_header[10] = 54;
    fwrite(file_header, 1, 14, f);
    fwrite(&info.bmiHeader, 1, 40, f);
    fwrite(pixels, 1, pixel_bytes, f);
    fclose(f);
    free(pixels);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(NULL, screen);
    return NULL;
#else
    if (!getenv("DISPLAY") && !getenv("WAYLAND_DISPLAY")) return "这台终端没有图形会话，不能截图";
    return "有图形会话，但当前没有链接截图库，不会伪造图片";
#endif
}

static void json_escape(FILE *out, const char *text) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)(text ? text : ""); *p; p++) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', out);
            fputc(*p, out);
        } else if (*p < 0x20) {
            fprintf(out, "\\u%04x", *p);
        } else {
            fputc(*p, out);
        }
    }
    fputc('"', out);
}

static void write_alert(FILE *out, const UgAlert *alert) {
    fputs("{\"rule_id\":", out);
    json_escape(out, alert->rule_id);
    fputs(",\"name\":", out);
    json_escape(out, alert->name);
    fputs(",\"risk_level\":", out);
    json_escape(out, alert->risk);
    fputs(",\"field\":", out);
    json_escape(out, alert->field);
    fputs(",\"description\":", out);
    json_escape(out, alert->description);
    fputs(",\"device_id\":", out);
    json_escape(out, alert->device_id);
    fputs(",\"evidence\":", out);
    json_escape(out, alert->evidence);
    fputs(",\"action\":\"audit\"}", out);
}

static void sample_ducky(UgDevice *d) {
    memset(d, 0, sizeof *d);
    copy_str(d->id, sizeof d->id, "sample-ducky");
    copy_str(d->vendor, sizeof d->vendor, "0x1234");
    copy_str(d->product, sizeof d->product, "0x5678");
    copy_str(d->name, sizeof d->name, "复合输入设备");
    d->ifaces[0].cls = 3;
    d->ifaces[0].proto = 1;
    d->ifaces[1].cls = 8;
    d->ifaces[1].proto = 80;
    d->iface_count = 2;
    d->input_rate = 35;
    d->packet_size = 8;
    d->sector_size = 512;
    ug_derive(d);
}

static void sample_disk(UgDevice *d) {
    memset(d, 0, sizeof *d);
    copy_str(d->id, sizeof d->id, "sample-sandisk");
    copy_str(d->vendor, sizeof d->vendor, "0x0781");
    copy_str(d->product, sizeof d->product, "0x5581");
    copy_str(d->name, sizeof d->name, "授权 U 盘");
    d->ifaces[0].cls = 8;
    d->ifaces[0].proto = 80;
    d->iface_count = 1;
    d->sector_size = 512;
    ug_derive(d);
}

static void sample_nic(UgDevice *d) {
    memset(d, 0, sizeof *d);
    copy_str(d->id, sizeof d->id, "sample-nic");
    copy_str(d->vendor, sizeof d->vendor, "0x0b95");
    copy_str(d->product, sizeof d->product, "0x1790");
    copy_str(d->name, sizeof d->name, "USB 网卡");
    d->dev_class = 2;
    d->ifaces[0].cls = 2;
    d->ifaces[0].proto = 0;
    d->iface_count = 1;
    copy_str(d->mac, sizeof d->mac, "aa:bb:cc:dd:ee:ff");
    ug_derive(d);
}

static void write_device(FILE *out, const UgDevice *device) {
    fprintf(out, "{\"id\":");
    json_escape(out, device->id);
    fputs(",\"name\":", out);
    json_escape(out, device->name[0] ? device->name : "未命名设备");
    fputs(",\"vendorId\":", out);
    json_escape(out, device->vendor);
    fputs(",\"productId\":", out);
    json_escape(out, device->product);
    fprintf(out, ",\"keyboard\":%s,\"storage\":%s,\"network\":%s", device->has_keyboard ? "true" : "false",
            device->has_storage ? "true" : "false", device->has_network ? "true" : "false");
    if (device->keys[0]) {
        fputs(",\"keys\":", out);
        json_escape(out, device->keys);
    }
    fputc('}', out);
}

static int high_count(const UgAlert *alerts, int n) {
    int c = 0;
    for (int i = 0; i < n; i++)
        if (strcmp(alerts[i].risk, "高危") == 0) c++;
    return c;
}

static int has_rule(const UgAlert *alerts, int n, const char *id) {
    for (int i = 0; i < n; i++)
        if (strcmp(alerts[i].rule_id, id) == 0) return 1;
    return 0;
}

int ug_self_test(void) {
    unsigned char dig[32];
    ug_sha256((const unsigned char *)"abc", 3, dig);
    char hex[65];
    static const char *abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", dig[i]);
    if (strcmp(hex, abc) != 0) {
        fprintf(stderr, "self-test failed: sha256\n");
        return 1;
    }
    ug_pbkdf2("correct-horse", "00112233445566778899aabbccddeeff", 120000, hex);
    if (strcmp(hex, "8eca257ae4e1688dd7311fa1c5e611c4d447430d2063a45b1acdcdf03951e67a") != 0) {
        fprintf(stderr, "self-test failed: pbkdf2\n");
        return 1;
    }
    char arena[8192], err[64];
    JVal *root = NULL;
    const char *sample = "{\"hostname\":\"pc\",\"n\"::2}";
    if (ug_json_parse(sample, strlen(sample), arena, sizeof arena, &root, err, sizeof err) != 0 ||
        strcmp(ug_jstr(root, "hostname"), "pc") != 0 || ug_jnum(root, "n", 0) != 2) {
        fprintf(stderr, "self-test failed: json\n");
        return 1;
    }
    char rootdir[512];
    ug_root(rootdir, sizeof rootdir);
    UgDevice ducky, disk, nic, named, switched;
    sample_ducky(&ducky);
    sample_disk(&disk);
    sample_nic(&nic);
    UgAlert ducky_alerts[UG_MAX_ALERT], disk_alerts[UG_MAX_ALERT], nic_alerts[UG_MAX_ALERT];
    int nd = ug_eval_mac(&ducky, rootdir, NULL, ducky_alerts, UG_MAX_ALERT);
    int ns = ug_eval_mac(&disk, rootdir, NULL, disk_alerts, UG_MAX_ALERT);
    int nn = ug_eval_mac(&nic, rootdir, NULL, nic_alerts, UG_MAX_ALERT);
    memset(&named, 0, sizeof named);
    copy_str(named.id, sizeof named.id, "sample-named");
    copy_str(named.name, sizeof named.name, "SanDisk Cruzer");
    named.ifaces[0].cls = 3;
    named.ifaces[0].proto = 1;
    named.iface_count = 1;
    ug_derive(&named);
    UgAlert named_alerts[UG_MAX_ALERT];
    int nname = ug_eval_mac(&named, rootdir, NULL, named_alerts, UG_MAX_ALERT);
    switched = disk;
    switched.ifaces[1].cls = 3;
    switched.ifaces[1].proto = 1;
    switched.iface_count = 2;
    ug_derive(&switched);
    UgAlert switch_alerts[UG_MAX_ALERT];
    int nsw = ug_eval_mac(&switched, rootdir, &disk, switch_alerts, UG_MAX_ALERT);
    if (!has_rule(ducky_alerts, nd, "R005") || !has_rule(ducky_alerts, nd, "R001") || high_count(ducky_alerts, nd) < 1 ||
        high_count(disk_alerts, ns) != 0 || !has_rule(nic_alerts, nn, "R003") || !has_rule(named_alerts, nname, "R006") ||
        !has_rule(switch_alerts, nsw, "B001")) {
        fprintf(stderr, "self-test failed: rules\n");
        return 1;
    }
    copy_str(named.keys, sizeof named.keys, "0000041a00000000");
    UgAlert key_alerts[UG_MAX_ALERT];
    int nk = ug_eval_mac(&named, rootdir, NULL, key_alerts, UG_MAX_ALERT);
    UgDevice plain;
    memset(&plain, 0, sizeof plain);
    copy_str(plain.id, sizeof plain.id, "sample-plain");
    copy_str(plain.name, sizeof plain.name, "普通键盘");
    plain.ifaces[0].cls = 3;
    plain.ifaces[0].proto = 1;
    plain.iface_count = 1;
    ug_derive(&plain);
    UgAlert plain_alerts[UG_MAX_ALERT];
    int np = ug_eval_mac(&plain, rootdir, NULL, plain_alerts, UG_MAX_ALERT);
    if (!has_rule(key_alerts, nk, "R008") || has_rule(plain_alerts, np, "R008")) {
        fprintf(stderr, "self-test failed: key capture policy\n");
        return 1;
    }
    puts("self-test ok");
    return 0;
}

static void write_sample(FILE *out, const char *id, const char *name, const char *why, const UgDevice *device,
                         const char *root, int comma) {
    UgAlert alerts[UG_MAX_ALERT];
    int n = ug_eval_mac(device, root, NULL, alerts, UG_MAX_ALERT);
    if (comma) fputc(',', out);
    fputs("{\"id\":", out);
    json_escape(out, id);
    fputs(",\"name\":", out);
    json_escape(out, name);
    fputs(",\"why\":", out);
    json_escape(out, why);
    fputs(",\"alerts\":[", out);
    for (int i = 0; i < n; i++) {
        if (i) fputc(',', out);
        write_alert(out, &alerts[i]);
    }
    fputs("]}", out);
}

int ug_write_scan(FILE *out) {
    char root[512];
    ug_root(root, sizeof root);
    UgDevice devices[UG_MAX_DEVICE];
    int count = ug_enum(devices, UG_MAX_DEVICE);
    char host[64] = "本机";
#ifdef _WIN32
    DWORD host_len = (DWORD)sizeof host;
    if (!GetComputerNameA(host, &host_len)) copy_str(host, sizeof host, "本机");
#else
    if (gethostname(host, sizeof host) != 0) copy_str(host, sizeof host, "本机");
#endif
    time_t now = time(NULL);
    struct tm tm_buf;
#ifdef _WIN32
    gmtime_s(&tm_buf, &now);
#else
    gmtime_r(&now, &tm_buf);
#endif
    char stamp[40];
    strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    fputs("{\"available\":true,\"host\":", out);
    json_escape(out, host);
    fputs(",\"scannedAt\":", out);
    json_escape(out, stamp);
    fputs(",\"devices\":[", out);
    for (int i = 0; i < count; i++) {
        if (i) fputc(',', out);
        write_device(out, &devices[i]);
    }
    fputs("],\"alerts\":[", out);
    int first = 1;
    for (int i = 0; i < count; i++) {
        UgAlert alerts[UG_MAX_ALERT];
        int n = ug_eval_mac(&devices[i], root, NULL, alerts, UG_MAX_ALERT);
        for (int a = 0; a < n; a++) {
            if (!first) fputc(',', out);
            first = 0;
            write_alert(out, &alerts[a]);
        }
    }
    fputs("],\"replay\":[", out);
    UgDevice ducky, disk, nic;
    sample_ducky(&ducky);
    sample_disk(&disk);
    sample_nic(&nic);
    write_sample(out, "ducky", "复合键盘存储", "同一设备同时暴露键盘和存储，并且输入速率过高。这是样本，不是本机设备。", &ducky,
                 root, 0);
    write_sample(out, "sandisk", "允许名单里的 U 盘", "厂商在允许名单里，只有存储接口。不应出高危。这是样本。", &disk, root, 1);
    write_sample(out, "nic", "未登记 USB 网卡", "MAC 不在白名单。这是样本。", &nic, root, 1);
    fputs("],\"rules\":["
          "{\"id\":\"R001\",\"name\":\"键盘宏注入\",\"type\":\"HID\",\"description\":\"输入速率超过 30 记高危。\"},"
          "{\"id\":\"R005\",\"name\":\"键盘与存储复合\",\"type\":\"COMPOSITE\",\"description\":\"同一设备同时是键盘和存储。\"},"
          "{\"id\":\"R006\",\"name\":\"U 盘名字却是键盘\",\"type\":\"BADUSB\",\"description\":\"名字像闪存盘，却有键盘接口。\"},"
          "{\"id\":\"R008\",\"name\":\"可疑键盘报文\",\"type\":\"HID\",\"description\":\"只有 BadUSB 形态或过快的新键盘才留下报文。\"},"
          "{\"id\":\"B001\",\"name\":\"存储改成键盘\",\"type\":\"BADUSB\",\"description\":\"同一设备先存储后键盘。\"}"
          "],\"policy\":{\"defaultAction\":\"audit\",\"allowVendors\":[\"0x0781\",\"0x090c\"],\"note\":",
          out);
    json_escape(out, "检测引擎是 C。键盘内容只在新设备像 BadUSB 或输入过快时保留，普通键盘不记录。远程动作只有复查、漏洞基线和截图。");
    fputs("}}\n", out);
    return 0;
}

int ug_cmd_watch(int argc, char **argv) {
    int interval = 2;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) interval = atoi(argv[i + 1]);
    }
    if (interval < 1) interval = 1;
    if (interval > 60) interval = 60;
    char root[512];
    ug_root(root, sizeof root);
    char logpath[600];
    snprintf(logpath, sizeof logpath, "%s/logs/detection.log", root);
    fprintf(stderr, "C 引擎开始监视，间隔 %d 秒。日志 %s\n", interval, logpath);
    for (;;) {
        UgDevice devices[UG_MAX_DEVICE];
        int count = ug_enum(devices, UG_MAX_DEVICE);
        FILE *log = fopen(logpath, "a");
        for (int i = 0; i < count; i++) {
            UgAlert alerts[UG_MAX_ALERT];
            int n = ug_eval_mac(&devices[i], root, NULL, alerts, UG_MAX_ALERT);
            for (int a = 0; a < n; a++) {
                if (strcmp(alerts[a].risk, "低危") == 0) continue;
                printf("%s %s %s\n", alerts[a].risk, alerts[a].rule_id, alerts[a].evidence);
                if (log) fprintf(log, "%s %s %s\n", alerts[a].risk, alerts[a].rule_id, alerts[a].evidence);
            }
        }
        if (log) fclose(log);
#ifdef _WIN32
        Sleep((DWORD)interval * 1000);
#else
        sleep((unsigned)interval);
#endif
    }
}

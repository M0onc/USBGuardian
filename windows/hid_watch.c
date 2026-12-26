/* Windows 用户态。未签名内核驱动加载不了，所以这里不进内核。
 * 只打开「键盘并且同时是存储，或名字像 U 盘」的 HID。
 * 普通键盘不打开，也不读。最多 3 秒、4 个报文。
 * MSVC：cl hid_watch.c setupapi.lib hid.lib
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "hid.lib")

struct group {
    unsigned vid, pid;
    int kbd, disk, named;
    char path[512];
};

static int contains_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    if (!hay || n == 0) return 0;
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == n) return 1;
    }
    return 0;
}

static int storage_name(const char *label)
{
    static const char *words[] = {"sandisk", "kingston", "cruzer", "udisk", "flash", "usb disk", "mass storage", NULL};
    for (int i = 0; words[i]; i++)
        if (contains_ci(label, words[i])) return 1;
    return 0;
}

static int parse_id(const char *text, unsigned *vid, unsigned *pid)
{
    const char *v = strstr(text, "VID_");
    const char *p = strstr(text, "PID_");
    if (!v) v = strstr(text, "vid_");
    if (!p) p = strstr(text, "pid_");
    if (!v || !p || strlen(v) < 8 || strlen(p) < 8) return 0;
    if (sscanf(v + 4, "%4x", vid) != 1) return 0;
    if (sscanf(p + 4, "%4x", pid) != 1) return 0;
    return 1;
}

static struct group *find_group(struct group *g, int *n, unsigned vid, unsigned pid)
{
    for (int i = 0; i < *n; i++)
        if (g[i].vid == vid && g[i].pid == pid) return &g[i];
    if (*n >= 64) return NULL;
    memset(&g[*n], 0, sizeof g[*n]);
    g[*n].vid = vid;
    g[*n].pid = pid;
    return &g[(*n)++];
}

static int watch_shape(void)
{
    struct group groups[64];
    int ng = 0;
    HDEVINFO info = SetupDiGetClassDevsA(NULL, "USB", NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    SP_DEVINFO_DATA dev;
    if (info == INVALID_HANDLE_VALUE) return 1;
    dev.cbSize = sizeof dev;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(info, i, &dev); i++) {
        char id[256] = {0}, cls[64] = {0}, name[256] = {0};
        unsigned vid = 0, pid = 0;
        struct group *g;
        SetupDiGetDeviceInstanceIdA(info, &dev, id, sizeof id, NULL);
        SetupDiGetDeviceRegistryPropertyA(info, &dev, SPDRP_CLASS, NULL, (PBYTE)cls, sizeof cls, NULL);
        SetupDiGetDeviceRegistryPropertyA(info, &dev, SPDRP_FRIENDLYNAME, NULL, (PBYTE)name, sizeof name, NULL);
        if (!name[0]) SetupDiGetDeviceRegistryPropertyA(info, &dev, SPDRP_DEVICEDESC, NULL, (PBYTE)name, sizeof name, NULL);
        if (!parse_id(id, &vid, &pid)) continue;
        g = find_group(groups, &ng, vid, pid);
        if (!g) continue;
        if (strcmp(cls, "Keyboard") == 0 || strcmp(cls, "HIDClass") == 0) g->kbd = 1;
        if (strcmp(cls, "DiskDrive") == 0 || strcmp(cls, "WPD") == 0) g->disk = 1;
        if (storage_name(name)) g->named = 1;
    }
    SetupDiDestroyDeviceInfoList(info);

    GUID hid = {0x4d1e55b2, 0xf16f, 0x11cf, {0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30}};
    info = SetupDiGetClassDevsA(&hid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (info == INVALID_HANDLE_VALUE) return 1;
    SP_DEVICE_INTERFACE_DATA iface;
    iface.cbSize = sizeof iface;
    int opened = 0;
    for (DWORD i = 0; !opened && SetupDiEnumDeviceInterfaces(info, NULL, &hid, i, &iface); i++) {
        DWORD need = 0;
        char raw[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_A *detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)raw;
        unsigned vid = 0, pid = 0;
        struct group *g = NULL;
        SetupDiGetDeviceInterfaceDetailA(info, &iface, NULL, 0, &need, NULL);
        if (need < sizeof *detail || need > sizeof raw) continue;
        detail->cbSize = sizeof *detail;
        if (!SetupDiGetDeviceInterfaceDetailA(info, &iface, detail, sizeof raw, NULL, NULL)) continue;
        if (!parse_id(detail->DevicePath, &vid, &pid)) continue;
        for (int k = 0; k < ng; k++)
            if (groups[k].vid == vid && groups[k].pid == pid) g = &groups[k];
        if (!g || !g->kbd || !(g->disk || g->named)) continue;
        HANDLE h = CreateFileA(detail->DevicePath, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        printf("watch vid=%04x pid=%04x\n", vid, pid);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD start = GetTickCount();
        int got = 0;
        while (got < 4 && GetTickCount() - start < 3000) {
            unsigned char report[8];
            DWORD n = 0;
            ResetEvent(ov.hEvent);
            if (!ReadFile(h, report, sizeof report, &n, &ov)) {
                if (GetLastError() != ERROR_IO_PENDING) break;
                if (WaitForSingleObject(ov.hEvent, 500) != WAIT_OBJECT_0) continue;
                if (!GetOverlappedResult(h, &ov, &n, FALSE)) continue;
            }
            if (n == 0) continue;
            printf("keys vid=%04x pid=%04x hex=", vid, pid);
            for (DWORD b = 0; b < n && b < 8; b++) printf("%02x", report[b]);
            printf("\n");
            got++;
        }
        CloseHandle(ov.hEvent);
        CloseHandle(h);
        opened = 1;
    }
    SetupDiDestroyDeviceInfoList(info);
    if (!opened) printf("no suspicious hid\n");
    return 0;
}

int main(void)
{
    return watch_shape();
}

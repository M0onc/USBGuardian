/* 加载 usb_guard.bpf.o。只监视启动之后新出现的键盘。
 * 3 秒后：BadUSB 形态或速率 > 30/秒才打印报文，否则丢弃。
 * 需要 root、clang 编出来的对象，以及 libbpf。
 */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct watch_cfg {
    uint64_t start_ns;
    uint32_t reports;
    uint8_t hold[32];
    uint8_t hold_len;
    uint8_t shape;
    uint8_t armed;
};

struct seen {
    char id[64];
    unsigned vid, pid;
    int kbd;
    uint64_t armed_ns;
    int decided;
};

static volatile sig_atomic_t stop_flag;

static void on_stop(int sig)
{
    (void)sig;
    stop_flag = 1;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int read_line(const char *path, char *out, size_t n)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(out, (int)n, f)) {
        fclose(f);
        out[0] = 0;
        return -1;
    }
    fclose(f);
    out[strcspn(out, "\n")] = 0;
    return 0;
}

static int contains_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == n) return 1;
    }
    return 0;
}

static int storage_name(const char *label)
{
    static const char *words[] = {"sandisk", "kingston", "datatraveler", "cruzer", "udisk",
                                  "flash drive", "flashdisk", "mass storage", "usb disk",
                                  "闪迪", "金士顿", "u盘", NULL};
    for (int i = 0; words[i]; i++)
        if (contains_ci(label, words[i])) return 1;
    return 0;
}

static void hex_out(const uint8_t *p, int n)
{
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
}

static int decide(int map_fd, struct seen *s)
{
    uint64_t key = ((uint64_t)s->vid << 32) | s->pid;
    struct watch_cfg cfg;
    uint64_t span;
    unsigned rate = 0;
    int publish;

    memset(&cfg, 0, sizeof cfg);
    if (bpf_map_lookup_elem(map_fd, &key, &cfg) != 0) {
        s->decided = 1;
        return 0;
    }
    span = now_ns() - cfg.start_ns;
    if (span < 3000000000ull) return 0;
    if (span == 0) span = 1;
    rate = (unsigned)((cfg.reports * 1000000000ull) / span);
    publish = cfg.shape || rate > 30;
    printf("rate vid=%04x pid=%04x reports=%u per_sec=%u\n", s->vid, s->pid, cfg.reports, rate);
    if (publish && cfg.hold_len) {
        printf("keys vid=%04x pid=%04x hex=", s->vid, s->pid);
        hex_out(cfg.hold, cfg.hold_len);
        printf("\n");
    } else {
        printf("drop vid=%04x pid=%04x\n", s->vid, s->pid);
    }
    bpf_map_delete_elem(map_fd, &key);
    s->decided = 1;
    return 0;
}

static int arm(int map_fd, unsigned vid, unsigned pid, int shape)
{
    uint64_t key = ((uint64_t)vid << 32) | pid;
    struct watch_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.start_ns = now_ns();
    cfg.shape = shape ? 1 : 0;
    cfg.armed = 1;
    return bpf_map_update_elem(map_fd, &key, &cfg, BPF_ANY);
}

int main(int argc, char **argv)
{
    const char *obj_path = argc > 1 ? argv[1] : "usb_guard.bpf.o";
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct bpf_link *link;
    struct bpf_map *map;
    int map_fd;
    struct seen known[128];
    int known_n = 0;
    int baseline = 1;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    signal(SIGINT, on_stop);
    signal(SIGTERM, on_stop);
    obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "打不开 %s: %s\n", obj_path, strerror(errno));
        return 1;
    }
    if (bpf_object__load(obj) != 0) {
        fprintf(stderr, "加载 eBPF 失败。需要 root，以及带 BTF 的内核。\n");
        bpf_object__close(obj);
        return 1;
    }
    prog = bpf_object__find_program_by_name(obj, "on_hid");
    link = bpf_program__attach(prog);
    if (!link) {
        fprintf(stderr, "挂不上 hid_input_report\n");
        bpf_object__close(obj);
        return 1;
    }
    map = bpf_object__find_map_by_name(obj, "watch");
    map_fd = bpf_map__fd(map);
    fprintf(stderr, "eBPF 已挂上。第一轮只建立基线，不读已有键盘。\n");

    while (!stop_flag) {
        DIR *dir = opendir("/sys/bus/usb/devices");
        struct dirent *ent;
        int live[128];
        memset(live, 0, sizeof live);
        if (dir) {
            while ((ent = readdir(dir))) {
                char path[512], vendor[16], product[16], name[160], cls[16];
                unsigned vid = 0, pid = 0;
                int kbd = 0, stor = 0, kbd_count = 0, shape = 0;
                int slot = -1;
                if (ent->d_name[0] == '.' || strchr(ent->d_name, ':')) continue;
                snprintf(path, sizeof path, "/sys/bus/usb/devices/%s/idVendor", ent->d_name);
                if (read_line(path, vendor, sizeof vendor) != 0) continue;
                snprintf(path, sizeof path, "/sys/bus/usb/devices/%s/idProduct", ent->d_name);
                read_line(path, product, sizeof product);
                vid = (unsigned)strtoul(vendor, NULL, 16);
                pid = (unsigned)strtoul(product, NULL, 16);
                snprintf(path, sizeof path, "/sys/bus/usb/devices/%s/product", ent->d_name);
                if (read_line(path, name, sizeof name) != 0) name[0] = 0;
                {
                    DIR *parent = opendir("/sys/bus/usb/devices");
                    struct dirent *ch;
                    if (parent) {
                        size_t idlen = strlen(ent->d_name);
                        while ((ch = readdir(parent))) {
                            if (strncmp(ch->d_name, ent->d_name, idlen) != 0 || ch->d_name[idlen] != ':')
                                continue;
                            snprintf(path, sizeof path, "/sys/bus/usb/devices/%s/bInterfaceClass", ch->d_name);
                            if (read_line(path, cls, sizeof cls) != 0) continue;
                            unsigned ic = (unsigned)strtoul(cls, NULL, 16);
                            snprintf(path, sizeof path, "/sys/bus/usb/devices/%s/bInterfaceProtocol", ch->d_name);
                            char proto[16] = {0};
                            read_line(path, proto, sizeof proto);
                            unsigned ip = (unsigned)strtoul(proto, NULL, 16);
                            if (ic == 3 && ip == 1) {
                                kbd = 1;
                                kbd_count++;
                            }
                            if (ic == 8) stor = 1;
                        }
                        closedir(parent);
                    }
                }
                shape = kbd && (stor || kbd_count > 1 || storage_name(name));
                for (int i = 0; i < known_n; i++) {
                    if (strcmp(known[i].id, ent->d_name) == 0) {
                        slot = i;
                        live[i] = 1;
                        break;
                    }
                }
                if (slot < 0 && known_n < 128) {
                    slot = known_n++;
                    memset(&known[slot], 0, sizeof known[slot]);
                    snprintf(known[slot].id, sizeof known[slot].id, "%s", ent->d_name);
                    known[slot].vid = vid;
                    known[slot].pid = pid;
                    known[slot].kbd = kbd;
                    live[slot] = 1;
                    if (!baseline && kbd) {
                        printf("add vid=%04x pid=%04x shape=%d name=%s\n", vid, pid, shape, name);
                        if (arm(map_fd, vid, pid, shape) != 0)
                            fprintf(stderr, "arm failed vid=%04x\n", vid);
                        known[slot].armed_ns = now_ns();
                    } else {
                        known[slot].decided = 1;
                    }
                }
            }
            closedir(dir);
        }
        for (int i = 0; i < known_n; i++) {
            if (!known[i].decided && known[i].armed_ns) decide(map_fd, &known[i]);
        }
        baseline = 0;
        sleep(1);
    }
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return 0;
}

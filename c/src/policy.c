#include "ug.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define UG_LIST 24

typedef struct UgPolicy {
    int version;
    int rate_high;
    int rate_medium;
    int packet_max;
    char vendors[UG_LIST][16];
    int vendor_n;
    char disabled[80][16];
    int disabled_n;
} UgPolicy;

static UgPolicy g_pol;
static int g_ready;

static void copy_id(char *out, size_t n, const char *text) {
    size_t i = 0;
    if (!text) text = "";
    while (text[i] && i + 1 < n) {
        out[i] = text[i];
        i++;
    }
    out[i] = 0;
}

static void set_defaults(UgPolicy *p) {
    memset(p, 0, sizeof *p);
    p->version = 1;
    p->rate_high = 30;
    p->rate_medium = 16;
    p->packet_max = 64;
    copy_id(p->vendors[0], sizeof p->vendors[0], "0x0781");
    copy_id(p->vendors[1], sizeof p->vendors[1], "0x090c");
    p->vendor_n = 2;
}

void ug_policy_reset(void) {
    set_defaults(&g_pol);
    g_ready = 1;
}

static void ready(void) {
    if (!g_ready) ug_policy_reset();
}

int ug_rate_high(void) {
    ready();
    return g_pol.rate_high;
}

int ug_rate_medium(void) {
    ready();
    return g_pol.rate_medium;
}

int ug_packet_max(void) {
    ready();
    return g_pol.packet_max;
}

int ug_rule_on(const char *id) {
    ready();
    if (!id) return 0;
    for (int i = 0; i < g_pol.disabled_n; i++)
        if (strcmp(g_pol.disabled[i], id) == 0) return 0;
    return 1;
}

int ug_vendor_ok(const char *vendor) {
    ready();
    if (!vendor) return 0;
    for (int i = 0; i < g_pol.vendor_n; i++)
        if (strcmp(g_pol.vendors[i], vendor) == 0) return 1;
    return 0;
}

static int norm_vendor(const char *in, char out[16]) {
    char hex[5];
    if (!in) return -1;
    while (*in == ' ') in++;
    if (in[0] == '0' && (in[1] == 'x' || in[1] == 'X')) in += 2;
    if (strlen(in) != 4) return -1;
    for (int i = 0; i < 4; i++) {
        if (!isxdigit((unsigned char)in[i])) return -1;
        hex[i] = (char)tolower((unsigned char)in[i]);
    }
    hex[4] = 0;
    snprintf(out, 16, "0x%s", hex);
    return 0;
}

static int norm_rule(const char *in, char out[16]) {
    if (!in) return -1;
    size_t n = strlen(in);
    if (n < 2 || n > 8) return -1;
    if (!isalpha((unsigned char)in[0])) return -1;
    for (size_t i = 0; i < n; i++) {
        if (!isalnum((unsigned char)in[i])) return -1;
        out[i] = (char)toupper((unsigned char)in[i]);
    }
    out[n] = 0;
    return 0;
}

int ug_policy_apply_json(JVal *root, char *err, size_t err_n) {
    ready();
    if (!root || root->type != 'o') {
        snprintf(err, err_n, "规则必须是 JSON 对象");
        return -1;
    }
    UgPolicy next = g_pol;
    JVal *rate = ug_jget(root, "rateHigh");
    if (rate) {
        if (rate->type != 'n' || rate->num < 1 || rate->num > 500) {
            snprintf(err, err_n, "rateHigh 要在 1 到 500");
            return -1;
        }
        next.rate_high = (int)rate->num;
    }
    JVal *mid = ug_jget(root, "rateMedium");
    if (mid) {
        if (mid->type != 'n' || mid->num < 0 || mid->num > next.rate_high) {
            snprintf(err, err_n, "rateMedium 不能高于 rateHigh");
            return -1;
        }
        next.rate_medium = (int)mid->num;
    }
    JVal *pkt = ug_jget(root, "packetMax");
    if (pkt) {
        if (pkt->type != 'n' || pkt->num < 1 || pkt->num > 4096) {
            snprintf(err, err_n, "packetMax 要在 1 到 4096");
            return -1;
        }
        next.packet_max = (int)pkt->num;
    }
    JVal *vendors = ug_jget(root, "allowVendors");
    if (vendors) {
        if (vendors->type != 'a') {
            snprintf(err, err_n, "allowVendors 必须是数组");
            return -1;
        }
        next.vendor_n = 0;
        for (JVal *item = vendors->child; item; item = item->next) {
            char norm[16];
            if (item->type != 's' || norm_vendor(item->str, norm) != 0) {
                snprintf(err, err_n, "厂商号必须是 4 位十六进制");
                return -1;
            }
            if (next.vendor_n >= UG_LIST) {
                snprintf(err, err_n, "允许厂商太多");
                return -1;
            }
            copy_id(next.vendors[next.vendor_n], sizeof next.vendors[0], norm);
            next.vendor_n++;
        }
    }
    JVal *off = ug_jget(root, "disabled");
    if (off) {
        if (off->type != 'a') {
            snprintf(err, err_n, "disabled 必须是数组");
            return -1;
        }
        next.disabled_n = 0;
        for (JVal *item = off->child; item; item = item->next) {
            char norm[16];
            if (item->type != 's' || norm_rule(item->str, norm) != 0) {
                snprintf(err, err_n, "规则号只能是字母和数字");
                return -1;
            }
            if (!ug_catalog_has(norm)) {
                snprintf(err, err_n, "没有规则 %s", norm);
                return -1;
            }
            if (next.disabled_n >= 80) {
                snprintf(err, err_n, "关闭的规则太多");
                return -1;
            }
            copy_id(next.disabled[next.disabled_n], sizeof next.disabled[0], norm);
            next.disabled_n++;
        }
    }
    next.version = g_pol.version + 1;
    JVal *ver = ug_jget(root, "version");
    if (ver && ver->type == 'n' && ver->num > 0 && ver->num < 1000000) next.version = (int)ver->num;
    if (next.version < 1) next.version = 1;
    g_pol = next;
    return 0;
}

int ug_policy_format(char *out, size_t n) {
    ready();
    size_t k = 0;
    int w = snprintf(out + k, n - k, "{\"version\":%d,\"rateHigh\":%d,\"rateMedium\":%d,\"packetMax\":%d,\"allowVendors\":[",
                     g_pol.version, g_pol.rate_high, g_pol.rate_medium, g_pol.packet_max);
    if (w < 0 || (size_t)w >= n - k) return -1;
    k += (size_t)w;
    for (int i = 0; i < g_pol.vendor_n; i++) {
        w = snprintf(out + k, n - k, "%s\"%s\"", i ? "," : "", g_pol.vendors[i]);
        if (w < 0 || (size_t)w >= n - k) return -1;
        k += (size_t)w;
    }
    w = snprintf(out + k, n - k, "],\"disabled\":[");
    if (w < 0 || (size_t)w >= n - k) return -1;
    k += (size_t)w;
    for (int i = 0; i < g_pol.disabled_n; i++) {
        w = snprintf(out + k, n - k, "%s\"%s\"", i ? "," : "", g_pol.disabled[i]);
        if (w < 0 || (size_t)w >= n - k) return -1;
        k += (size_t)w;
    }
    w = snprintf(out + k, n - k, "]}");
    if (w < 0 || (size_t)w >= n - k) return -1;
    return 0;
}

int ug_policy_save_file(const char *path) {
    char body[2048];
    if (ug_policy_format(body, sizeof body) != 0) return -1;
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(body, f);
    fputc('\n', f);
    fclose(f);
    return 0;
}

int ug_policy_load_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char arena[8192], err[80];
    JVal *root = NULL;
    if (ug_json_parse(buf, n, arena, sizeof arena, &root, err, sizeof err) != 0) return -1;
    return ug_policy_apply_json(root, err, sizeof err);
}

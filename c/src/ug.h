#ifndef UG_H
#define UG_H

#include <stddef.h>
#include <stdio.h>

#define UG_MAX_ALERT 48
#define UG_MAX_DEVICE 64
#define UG_MAX_IFACE 12

typedef struct UgIface {
    int cls;
    int sub;
    int proto;
} UgIface;

typedef struct UgDevice {
    char id[128];
    char vendor[16];
    char product[16];
    char name[160];
    char manufacturer[160];
    char serial[64];
    char speed[16];
    int dev_class;
    int dev_subclass;
    int dev_protocol;
    int num_configs;
    UgIface ifaces[UG_MAX_IFACE];
    int iface_count;
    int packet_size;
    int input_rate;
    int sector_size;
    char mac[32];
    int has_keyboard;
    int has_storage;
    int has_network;
    int keyboard_count;
    int composite;
    int storage_named;
    char keys[80];
} UgDevice;

typedef struct UgAlert {
    char rule_id[16];
    char name[64];
    char risk[16];
    char field[64];
    char description[180];
    char device_id[128];
    char evidence[180];
} UgAlert;

typedef struct JVal {
    char type; /* s n b o a z */
    long num;
    int flag;
    char *str;
    char *key;
    struct JVal *child;
    struct JVal *next;
} JVal;

void ug_root(char *out, size_t n);
int ug_sha256(const unsigned char *data, size_t len, unsigned char out[32]);
int ug_pbkdf2(const char *password, const char *salt, int iters, char hex[65]);
int ug_random_hex(char *out, size_t hex_len);
int ug_ct_equal(const char *a, const char *b);

int ug_json_parse(const char *text, size_t len, char *arena, size_t arena_sz, JVal **out, char *err, size_t err_n);
JVal *ug_jget(JVal *obj, const char *key);
const char *ug_jstr(JVal *obj, const char *key);
long ug_jnum(JVal *obj, const char *key, long fallback);

void ug_derive(UgDevice *device);
int ug_eval(const UgDevice *device, const UgDevice *previous, UgAlert *out, int max_out);
int ug_eval_mac(const UgDevice *device, const char *root, const UgDevice *previous, UgAlert *out, int max_out);
int ug_eval_fleet(const UgDevice *devs, int n, UgAlert *out, int max_out);
int ug_host_eval(UgAlert *out, int max_out);
void ug_host_text(char *text, size_t text_n, const char *only_type);
int ug_catalog_count(void);
int ug_catalog_has(const char *id);
const char *ug_catalog_type(const char *id);
void ug_write_catalog(FILE *out);
void ug_policy_reset(void);
int ug_policy_apply_json(JVal *root, char *err, size_t err_n);
int ug_policy_format(char *out, size_t n);
int ug_policy_save_file(const char *path);
int ug_policy_load_file(const char *path);
int ug_rule_on(const char *id);
int ug_vendor_ok(const char *vendor);
int ug_rate_high(void);
int ug_rate_medium(void);
int ug_packet_max(void);
int ug_device_block_reason(const char *vendor, const char *product, const char *serial);
int ug_enforce_devices(const UgDevice *devices, int count);
int ug_enum(UgDevice *out, int max_out);
int ug_mac_allowed(const char *root, const char *mac);

void ug_vuln(const char *root, char *text, size_t text_n);
const char *ug_screenshot(const char *root, char *path, size_t path_n);

int ug_write_scan(FILE *out);
int ug_self_test(void);

int ug_cmd_control(int argc, char **argv);
int ug_cmd_agent(int argc, char **argv);
int ug_cmd_guard(int argc, char **argv);
int ug_cmd_set_admin(int argc, char **argv);
int ug_cmd_watch(int argc, char **argv);
int ug_cmd_baseline(int argc, char **argv);

#endif

#include "ug.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "scan") == 0) return ug_write_scan(stdout);
    if (strcmp(argv[1], "self-test") == 0) return ug_self_test();
    if (strcmp(argv[1], "watch") == 0) return ug_cmd_watch(argc - 2, argv + 2);
    if (strcmp(argv[1], "baseline") == 0) return ug_cmd_baseline(argc - 2, argv + 2);
    if (strcmp(argv[1], "control") == 0) return ug_cmd_control(argc - 2, argv + 2);
    if (strcmp(argv[1], "agent") == 0) return ug_cmd_agent(argc - 2, argv + 2);
    if (strcmp(argv[1], "guard") == 0) return ug_cmd_guard(argc - 2, argv + 2);
    if (strcmp(argv[1], "set-admin") == 0) return ug_cmd_set_admin(argc - 2, argv + 2);
    fprintf(stderr,
            "用法：usbguardian [scan|self-test|baseline|watch|control|agent|guard|set-admin]\n"
            "不带参数时扫描本机 USB，并输出 JSON。\n");
    return 2;
}

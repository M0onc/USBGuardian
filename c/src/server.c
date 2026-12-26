#include "ug.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#define close closesocket
typedef int socklen_t;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define MAX_AGENTS 64
#define MAX_ALERTS 200
#define MAX_TASKS 100
#define MAX_STATE 128
#define MAX_SESSIONS 32

typedef struct {
    char id[24];
    char host[64];
    char os[80];
    char token_hash[65];
    char seen[32];
} AgentRec;

typedef struct {
    char agent[24];
    char rule[16];
    char name[48];
    char risk[16];
    char evidence[160];
} AlertRec;

typedef struct {
    int id;
    char agent[24];
    char kind[16];
    char status[16];
    char detail[240];
} TaskRec;

typedef struct {
    char agent[24];
    char device[96];
    int keyboard;
    int storage;
} StateRec;

static AgentRec g_agents[MAX_AGENTS];
static int g_agent_n;
static AlertRec g_alerts[MAX_ALERTS];
static int g_alert_n;
static TaskRec g_tasks[MAX_TASKS];
static int g_task_n;
static StateRec g_state[MAX_STATE];
static int g_state_n;
static char g_sessions[MAX_SESSIONS][65];
static int g_session_n;
static char g_findings[MAX_AGENTS][1600];
static int g_next_task = 1;
static char g_root[512];
static char g_enroll[80];
static char g_salt[80];
static char g_hash[80];
static int g_iters = 120000;

static void now_stamp(char *out, size_t n) {
    time_t t = time(NULL);
    struct tm tm;
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static void sha_hex(const char *text, char out[65]) {
    unsigned char dig[32];
    ug_sha256((const unsigned char *)text, strlen(text), dig);
    for (int i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", dig[i]);
}

static void ensure_dir(const char *path) {
#ifdef _WIN32
    _mkdir(path);
#else
    mkdir(path, 0755);
#endif
}

static void store_path(char *out, size_t n) { snprintf(out, n, "%s/data/cstore.txt", g_root); }

static void save_store(void) {
    char dir[540], path[560], tmp[580];
    snprintf(dir, sizeof dir, "%s/data", g_root);
    ensure_dir(dir);
    store_path(path, sizeof path);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    for (int i = 0; i < g_agent_n; i++) {
        fprintf(f, "A\t%s\t%s\t%s\t%s\t%s\n", g_agents[i].id, g_agents[i].host, g_agents[i].os, g_agents[i].token_hash,
                g_agents[i].seen);
    }
    for (int i = 0; i < g_alert_n; i++) {
        fprintf(f, "L\t%s\t%s\t%s\t%s\t%s\n", g_alerts[i].agent, g_alerts[i].rule, g_alerts[i].name, g_alerts[i].risk,
                g_alerts[i].evidence);
    }
    for (int i = 0; i < g_task_n; i++) {
        fprintf(f, "T\t%d\t%s\t%s\t%s\t%s\n", g_tasks[i].id, g_tasks[i].agent, g_tasks[i].kind, g_tasks[i].status,
                g_tasks[i].detail);
    }
    for (int i = 0; i < g_state_n; i++) {
        fprintf(f, "D\t%s\t%s\t%d\t%d\n", g_state[i].agent, g_state[i].device, g_state[i].keyboard, g_state[i].storage);
    }
    for (int i = 0; i < g_session_n; i++) fprintf(f, "S\t%s\n", g_sessions[i]);
    for (int i = 0; i < g_agent_n; i++) {
        if (g_findings[i][0]) fprintf(f, "F\t%s\t%s\n", g_agents[i].id, g_findings[i]);
    }
    fprintf(f, "N\t%d\n", g_next_task);
    fclose(f);
    rename(tmp, path);
}

static void load_store(void) {
    char path[560];
    store_path(path, sizeof path);
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[1200];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        if (line[0] == 'A' && g_agent_n < MAX_AGENTS) {
            AgentRec *a = &g_agents[g_agent_n];
            if (sscanf(line, "A\t%23s\t%63s\t%79s\t%64s\t%31s", a->id, a->host, a->os, a->token_hash, a->seen) == 5)
                g_agent_n++;
        } else if (line[0] == 'T' && g_task_n < MAX_TASKS) {
            TaskRec *t = &g_tasks[g_task_n];
            if (sscanf(line, "T\t%d\t%23s\t%15s\t%15s\t%239[^\n]", &t->id, t->agent, t->kind, t->status, t->detail) >= 4)
                g_task_n++;
        } else if (line[0] == 'S' && g_session_n < MAX_SESSIONS) {
            if (sscanf(line, "S\t%64s", g_sessions[g_session_n]) == 1) g_session_n++;
        } else if (line[0] == 'N') {
            sscanf(line, "N\t%d", &g_next_task);
        }
    }
    fclose(f);
}

static int load_config(void) {
    char path[560];
    snprintf(path, sizeof path, "%s/config/control.json", g_root);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char buf[2048];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char arena[4096], err[64];
    JVal *root = NULL;
    if (ug_json_parse(buf, n, arena, sizeof arena, &root, err, sizeof err) != 0) return -1;
    snprintf(g_enroll, sizeof g_enroll, "%s", ug_jstr(root, "enrollKey"));
    snprintf(g_salt, sizeof g_salt, "%s", ug_jstr(root, "adminSalt"));
    snprintf(g_hash, sizeof g_hash, "%s", ug_jstr(root, "adminHash"));
    g_iters = (int)ug_jnum(root, "adminIters", 120000);
    return 0;
}

static int admin_ok(const char *token) {
    if (!token || !token[0]) return 0;
    char hex[65];
    sha_hex(token, hex);
    for (int i = 0; i < g_session_n; i++) {
        if (ug_ct_equal(g_sessions[i], hex)) return 1;
    }
    return 0;
}

static AgentRec *agent_by_token(const char *token) {
    if (!token || !token[0]) return NULL;
    char hex[65];
    sha_hex(token, hex);
    for (int i = 0; i < g_agent_n; i++) {
        if (ug_ct_equal(g_agents[i].token_hash, hex)) return &g_agents[i];
    }
    return NULL;
}

static void send_json(int fd, int code, const char *body) {
    char head[256];
    int n = snprintf(head, sizeof head,
                     "HTTP/1.1 %d OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                     code, strlen(body));
    send(fd, head, n, 0);
    send(fd, body, (int)strlen(body), 0);
}

static void json_escape_buf(char *out, size_t n, const char *text) {
    size_t k = 0;
    if (n == 0) return;
    out[k++] = '"';
    for (const unsigned char *p = (const unsigned char *)(text ? text : ""); *p && k + 8 < n; p++) {
        if (*p == '"' || *p == '\\') {
            out[k++] = '\\';
            out[k++] = (char)*p;
        } else if (*p < 0x20 || *p == '\t') {
            k += (size_t)snprintf(out + k, n - k, "\\u%04x", *p);
        } else {
            out[k++] = (char)*p;
        }
    }
    if (k < n) out[k++] = '"';
    if (k < n) out[k] = 0;
}

static int kind_ok(const char *kind) {
    return strcmp(kind, "rescan") == 0 || strcmp(kind, "vuln-scan") == 0 || strcmp(kind, "fw-audit") == 0 ||
           strcmp(kind, "screenshot") == 0;
}

static void fill_device(JVal *node, UgDevice *device) {
    memset(device, 0, sizeof *device);
    snprintf(device->id, sizeof device->id, "%s", ug_jstr(node, "id"));
    snprintf(device->vendor, sizeof device->vendor, "%s", ug_jstr(node, "vendorId"));
    snprintf(device->product, sizeof device->product, "%s", ug_jstr(node, "productId"));
    snprintf(device->name, sizeof device->name, "%s", ug_jstr(node, "name"));
    snprintf(device->manufacturer, sizeof device->manufacturer, "%s", ug_jstr(node, "manufacturer"));
    snprintf(device->mac, sizeof device->mac, "%s", ug_jstr(node, "mac"));
    snprintf(device->serial, sizeof device->serial, "%s", ug_jstr(node, "serial"));
    snprintf(device->speed, sizeof device->speed, "%s", ug_jstr(node, "speed"));
    device->dev_class = (int)ug_jnum(node, "class", 0);
    device->dev_subclass = (int)ug_jnum(node, "subclass", 0);
    device->dev_protocol = (int)ug_jnum(node, "protocol", 0);
    device->num_configs = (int)ug_jnum(node, "configs", 0);
    device->input_rate = (int)ug_jnum(node, "inputRate", 0);
    device->packet_size = (int)ug_jnum(node, "packetSize", 0);
    device->sector_size = (int)ug_jnum(node, "sectorSize", 0);
    JVal *ifs = ug_jget(node, "interfaces");
    if (ifs && ifs->type == 'a') {
        for (JVal *iface = ifs->child; iface && device->iface_count < UG_MAX_IFACE; iface = iface->next) {
            device->ifaces[device->iface_count].cls = (int)ug_jnum(iface, "class", 0);
            device->ifaces[device->iface_count].sub = (int)ug_jnum(iface, "subclass", 0);
            device->ifaces[device->iface_count].proto = (int)ug_jnum(iface, "protocol", 0);
            device->iface_count++;
        }
    }
    ug_derive(device);
}

static StateRec *state_for(const char *agent, const char *device, int create) {
    for (int i = 0; i < g_state_n; i++) {
        if (strcmp(g_state[i].agent, agent) == 0 && strcmp(g_state[i].device, device) == 0) return &g_state[i];
    }
    if (!create || g_state_n >= MAX_STATE) return NULL;
    StateRec *row = &g_state[g_state_n++];
    memset(row, 0, sizeof *row);
    snprintf(row->agent, sizeof row->agent, "%s", agent);
    snprintf(row->device, sizeof row->device, "%s", device);
    return row;
}

static int handle_report(AgentRec *agent, const char *body, size_t len) {
    char *arena = malloc(256 * 1024);
    if (!arena) return 0;
    char err[64];
    JVal *root = NULL;
    if (ug_json_parse(body, len, arena, 256 * 1024, &root, err, sizeof err) != 0) {
        free(arena);
        return -1;
    }
    JVal *arr = ug_jget(root, "devices");
    int created = 0;
    if (arr && arr->type == 'a') {
        for (JVal *node = arr->child; node; node = node->next) {
            UgDevice device;
            fill_device(node, &device);
            if (!device.id[0]) continue;
            StateRec *prev = state_for(agent->id, device.id, 0);
            UgDevice previous;
            memset(&previous, 0, sizeof previous);
            if (prev) {
                previous.has_keyboard = prev->keyboard;
                previous.has_storage = prev->storage;
            }
            UgAlert alerts[UG_MAX_ALERT];
            int n = ug_eval_mac(&device, g_root, prev ? &previous : NULL, alerts, UG_MAX_ALERT);
            for (int i = 0; i < n; i++) {
                if (strcmp(alerts[i].rule_id, "R004") == 0) continue;
                if (g_alert_n >= MAX_ALERTS) break;
                AlertRec *row = &g_alerts[g_alert_n++];
                memset(row, 0, sizeof *row);
                snprintf(row->agent, sizeof row->agent, "%s", agent->id);
                snprintf(row->rule, sizeof row->rule, "%s", alerts[i].rule_id);
                snprintf(row->name, sizeof row->name, "%s", alerts[i].name);
                snprintf(row->risk, sizeof row->risk, "%s", alerts[i].risk);
                snprintf(row->evidence, sizeof row->evidence, "%s", alerts[i].evidence);
                created++;
            }
            StateRec *slot = state_for(agent->id, device.id, 1);
            if (slot) {
                slot->keyboard = device.has_keyboard;
                slot->storage = device.has_storage;
            }
        }
    }
    now_stamp(agent->seen, sizeof agent->seen);
    free(arena);
    save_store();
    return created;
}

static const char *header_value(const char *headers, const char *key) {
    size_t klen = strlen(key);
    const char *p = headers;
    while (*p) {
        if (strncasecmp(p, key, klen) == 0 && p[klen] == ':') {
            p += klen + 1;
            while (*p == ' ') p++;
            return p;
        }
        const char *nl = strstr(p, "\r\n");
        if (!nl) break;
        p = nl + 2;
    }
    return NULL;
}

static void copy_header(const char *src, char *out, size_t n) {
    size_t i = 0;
    if (!src) {
        if (n) out[0] = 0;
        return;
    }
    while (src[i] && src[i] != '\r' && src[i] != '\n' && i + 1 < n) {
        out[i] = src[i];
        i++;
    }
    out[i] = 0;
}

static void page(int fd) {
    const char *html =
        "<!doctype html><html lang=zh-CN><meta charset=utf-8><title>USBGuardian 控制端</title>"
        "<body style=\"font-family:sans-serif;background:#f3f1eb;color:#1c1b17;max-width:720px;margin:24px auto\">"
        "<h1>USBGuardian</h1><p>管理员是 root。可以下发检测阈值和要关闭的规则号，不能下发命令。</p>"
        "<form id=f><input id=pw type=password placeholder=root口令 style=\"min-height:44px;width:100%\">"
        "<button style=\"min-height:44px;margin-top:8px\">进入</button></form>"
        "<div id=box style=\"display:none\">"
        "<h2>规则</h2>"
        "<p>高危速率 <input id=rate value=30 style=\"width:4em\"> 报文上限 <input id=pkt value=64 style=\"width:4em\"></p>"
        "<p>允许厂商 <input id=vendors value=\"0x0781,0x090c\" style=\"width:100%\"></p>"
        "<p>黑名单 <input id=deny placeholder=\"0x1234:0x5678 或 0x1234:0x5678:序列号\" style=\"width:100%\"></p>"
        "<p>白名单 <input id=allow placeholder=\"0x0781:0x5581\" style=\"width:100%\"></p>"
        "<p><label><input id=force type=checkbox> 不在白名单里的设备拒绝</label></p>"
        "<p>关闭规则 <input id=off placeholder=\"R004,H032\" style=\"width:100%\"></p>"
        "<button id=push type=button style=\"min-height:44px\">下发规则</button>"
        "<h2>终端</h2><div id=agents>还没有终端</div>"
        "<p>终端 ID <input id=agent style=\"width:12em\"> "
        "<button type=button data-k=rescan>复查</button> <button type=button data-k=vuln-scan>基线</button> "
        "<button type=button data-k=fw-audit>防火墙</button> <button type=button data-k=screenshot>截图</button></p>"
        "<h2>告警</h2><pre id=alerts>没有告警</pre>"
        "<h2>任务</h2><pre id=tasks>没有任务</pre>"
        "<h2>检查结果</h2><pre id=findings>没有检查结果</pre>"
        "</div><pre id=out></pre>"
        "<script>const o=document.getElementById('out');let token='';"
        "function split(v){return v.split(',').map(s=>s.trim()).filter(Boolean);}"
        "document.getElementById('f').onsubmit=async(e)=>{e.preventDefault();"
        "const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},"
        "body:JSON.stringify({username:'root',password:document.getElementById('pw').value})});"
        "const d=await r.json(); if(!r.ok){o.textContent=d.error||'口令不对';return;} token=d.token;"
        "document.getElementById('box').style.display='block';"
        "const pr=await fetch('/api/rules',{headers:{'X-Admin-Token':token}}); if(pr.ok){const p=await pr.json();"
        "if(p.rateHigh)document.getElementById('rate').value=p.rateHigh;"
        "if(p.packetMax)document.getElementById('pkt').value=p.packetMax;"
        "if(p.allowVendors)document.getElementById('vendors').value=p.allowVendors.join(',');"
        "if(p.denyDevices)document.getElementById('deny').value=p.denyDevices.join(',');"
        "if(p.allowDevices)document.getElementById('allow').value=p.allowDevices.join(',');"
        "document.getElementById('force').checked=!!p.enforceAllow;"
        "if(p.disabled)document.getElementById('off').value=p.disabled.join(',');} load();};"
        "async function load(){const r=await fetch('/api/overview',{headers:{'X-Admin-Token':token}}); const d=await r.json();"
        "const ag=document.getElementById('agents'); ag.textContent='';"
        "if(!d.agents||!d.agents.length){ag.textContent='还没有终端';}"
        "else d.agents.forEach(function(a){const b=document.createElement('button'); b.type='button';"
        "b.textContent=(a.hostname||a.id)+' '+(a.lastSeen||''); b.style.marginRight='8px';"
        "b.onclick=function(){document.getElementById('agent').value=a.id;}; ag.appendChild(b);});"
        "document.getElementById('alerts').textContent=(d.alerts&&d.alerts.length)?d.alerts.slice(-12).map(a=>a.risk+' '+a.ruleId+' '+a.evidence).join('\\n'):'没有告警';"
        "document.getElementById('tasks').textContent=(d.tasks&&d.tasks.length)?d.tasks.slice(-8).map(t=>t.id+' '+t.kind+' '+t.status+' '+(t.detail||'')).join('\\n'):'没有任务';"
        "document.getElementById('findings').textContent=(d.findings&&d.findings.length)?d.findings.map(f=>f.agentId+'\\n'+f.text).join('\\n'):'没有检查结果';}"
        "document.getElementById('push').onclick=async()=>{"
        "const body={rateHigh:Number(document.getElementById('rate').value),rateMedium:16,"
        "packetMax:Number(document.getElementById('pkt').value),allowVendors:split(document.getElementById('vendors').value),"
        "denyDevices:split(document.getElementById('deny').value),allowDevices:split(document.getElementById('allow').value),"
        "enforceAllow:document.getElementById('force').checked,disabled:split(document.getElementById('off').value)};"
        "const r=await fetch('/api/rules',{method:'POST',headers:{'Content-Type':'application/json','X-Admin-Token':token},"
        "body:JSON.stringify(body)}); const d=await r.json(); o.textContent=r.ok?'规则已下发':(d.error||'下发失败');};"
        "document.querySelectorAll('[data-k]').forEach(b=>b.onclick=async()=>{"
        "const r=await fetch('/api/command',{method:'POST',headers:{'Content-Type':'application/json','X-Admin-Token':token},"
        "body:JSON.stringify({kind:b.dataset.k,agentId:document.getElementById('agent').value})});"
        "const d=await r.json(); o.textContent=r.ok?('任务 '+d.taskId):(d.error||'没有发出去');});"
        "setInterval(()=>{if(token)load();},5000);"
        "</script></body></html>";
    char head[160];
    int n = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                     strlen(html));
    send(fd, head, n, 0);
    send(fd, html, (int)strlen(html), 0);
}

static void handle(int fd, const char *method, const char *path, const char *headers, const char *body, size_t body_n) {
    char auth[180] = {0}, admin[180] = {0};
    const char *auth_h = header_value(headers, "Authorization");
    const char *admin_h = header_value(headers, "X-Admin-Token");
    copy_header(auth_h, auth, sizeof auth);
    copy_header(admin_h, admin, sizeof admin);
    const char *bearer = strncmp(auth, "Bearer ", 7) == 0 ? auth + 7 : "";
    char arena[8192], err[64];
    JVal *root = NULL;
    int parsed = 0;
    if (body_n && strcmp(method, "GET") != 0) {
        parsed = ug_json_parse(body, body_n, arena, sizeof arena, &root, err, sizeof err) == 0;
    }
    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        page(fd);
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/login") == 0) {
        if (!parsed || strcmp(ug_jstr(root, "username"), "root") != 0 || !g_hash[0]) {
            send_json(fd, 401, "{\"error\":\"root 口令不对\"}");
            return;
        }
        char got[65];
        if (ug_pbkdf2(ug_jstr(root, "password"), g_salt, g_iters, got) != 0 || !ug_ct_equal(got, g_hash)) {
            send_json(fd, 401, "{\"error\":\"root 口令不对\"}");
            return;
        }
        char token[33];
        if (ug_random_hex(token, 32) != 0 || g_session_n >= MAX_SESSIONS) {
            send_json(fd, 500, "{\"error\":\"开不了会话\"}");
            return;
        }
        sha_hex(token, g_sessions[g_session_n++]);
        save_store();
        char resp[80];
        snprintf(resp, sizeof resp, "{\"token\":\"%s\",\"user\":\"root\"}", token);
        send_json(fd, 200, resp);
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/enroll") == 0) {
        if (!parsed || !ug_ct_equal(ug_jstr(root, "enrollKey"), g_enroll) || !g_enroll[0]) {
            send_json(fd, 401, "{\"error\":\"接入密钥不对\"}");
            return;
        }
        if (g_agent_n >= MAX_AGENTS) {
            send_json(fd, 500, "{\"error\":\"终端已满\"}");
            return;
        }
        AgentRec *agent = &g_agents[g_agent_n];
        memset(agent, 0, sizeof *agent);
        ug_random_hex(agent->id, 16);
        char token[49];
        ug_random_hex(token, 48);
        sha_hex(token, agent->token_hash);
        snprintf(agent->host, sizeof agent->host, "%s", ug_jstr(root, "hostname"));
        snprintf(agent->os, sizeof agent->os, "%s", ug_jstr(root, "os"));
        now_stamp(agent->seen, sizeof agent->seen);
        g_agent_n++;
        save_store();
        char resp[160];
        snprintf(resp, sizeof resp, "{\"agentId\":\"%s\",\"token\":\"%s\"}", agent->id, token);
        send_json(fd, 200, resp);
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/report") == 0) {
        AgentRec *agent = agent_by_token(bearer);
        if (!agent) {
            send_json(fd, 401, "{\"error\":\"终端未登记\"}");
            return;
        }
        int n = handle_report(agent, body, body_n);
        if (n < 0) {
            send_json(fd, 400, "{\"error\":\"设备数据无法解析\"}");
            return;
        }
        char resp[64];
        snprintf(resp, sizeof resp, "{\"alerts\":%d}", n);
        send_json(fd, 200, resp);
        return;
    }
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/tasks") == 0) {
        AgentRec *agent = agent_by_token(bearer);
        if (!agent) {
            send_json(fd, 401, "{\"error\":\"终端未登记\"}");
            return;
        }
        for (int i = 0; i < g_task_n; i++) {
            if (strcmp(g_tasks[i].agent, agent->id) == 0 && strcmp(g_tasks[i].status, "pending") == 0) {
                snprintf(g_tasks[i].status, sizeof g_tasks[i].status, "running");
                save_store();
                char resp[128];
                snprintf(resp, sizeof resp, "{\"task\":{\"id\":%d,\"kind\":\"%s\"}}", g_tasks[i].id, g_tasks[i].kind);
                send_json(fd, 200, resp);
                return;
            }
        }
        send_json(fd, 200, "{\"task\":null}");
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/tasks/result") == 0) {
        AgentRec *agent = agent_by_token(bearer);
        if (!agent || !parsed) {
            send_json(fd, 401, "{\"error\":\"终端未登记\"}");
            return;
        }
        int task_id = (int)ug_jnum(root, "taskId", 0);
        for (int i = 0; i < g_task_n; i++) {
            if (g_tasks[i].id == task_id && strcmp(g_tasks[i].agent, agent->id) == 0) {
                snprintf(g_tasks[i].status, sizeof g_tasks[i].status, "done");
                snprintf(g_tasks[i].detail, sizeof g_tasks[i].detail, "%s", ug_jstr(root, "detail"));
            }
        }
        for (int i = 0; i < g_agent_n; i++) {
            if (strcmp(g_agents[i].id, agent->id) == 0) {
                snprintf(g_findings[i], sizeof g_findings[i], "%s", ug_jstr(root, "findingsText"));
            }
        }
        save_store();
        send_json(fd, 200, "{\"ok\":true}");
        return;
    }
    if ((strcmp(method, "GET") == 0 && (strcmp(path, "/api/policy") == 0 || strcmp(path, "/api/rules") == 0)) ||
        (strcmp(method, "POST") == 0 && strcmp(path, "/api/rules") == 0)) {
        int as_agent = strcmp(path, "/api/policy") == 0 && agent_by_token(bearer);
        int as_admin = strcmp(path, "/api/rules") == 0 && admin_ok(admin);
        if (!as_agent && !as_admin) {
            send_json(fd, 401, "{\"error\":\"没有权限\"}");
            return;
        }
        if (strcmp(method, "POST") == 0) {
            char err[80];
            if (!parsed || ug_policy_apply_json(root, err, sizeof err) != 0) {
                char body[160];
                snprintf(body, sizeof body, "{\"error\":\"%s\"}", parsed ? err : "规则无效");
                send_json(fd, 400, body);
                return;
            }
            char dir[540], file[560];
            snprintf(dir, sizeof dir, "%s/data", g_root);
            ensure_dir(dir);
            snprintf(file, sizeof file, "%s/policy.json", dir);
            if (ug_policy_save_file(file) != 0) {
                send_json(fd, 500, "{\"error\":\"规则没有写下去\"}");
                return;
            }
        }
        char body[8192];
        if (ug_policy_format(body, sizeof body) != 0) {
            send_json(fd, 500, "{\"error\":\"规则格式失败\"}");
            return;
        }
        send_json(fd, 200, body);
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/command") == 0) {
        if (!admin_ok(admin)) {
            send_json(fd, 401, "{\"error\":\"管理口令不对\"}");
            return;
        }
        const char *kind = parsed ? ug_jstr(root, "kind") : "";
        const char *agent_id = parsed ? ug_jstr(root, "agentId") : "";
        if (!kind_ok(kind)) {
            send_json(fd, 400, "{\"error\":\"只允许复查、漏洞基线、防火墙审计、截图\"}");
            return;
        }
        int found = 0;
        for (int i = 0; i < g_agent_n; i++)
            if (strcmp(g_agents[i].id, agent_id) == 0) found = 1;
        if (!found || g_task_n >= MAX_TASKS) {
            send_json(fd, 400, "{\"error\":\"终端不存在\"}");
            return;
        }
        TaskRec *task = &g_tasks[g_task_n++];
        memset(task, 0, sizeof *task);
        task->id = g_next_task++;
        snprintf(task->agent, sizeof task->agent, "%s", agent_id);
        snprintf(task->kind, sizeof task->kind, "%s", kind);
        snprintf(task->status, sizeof task->status, "pending");
        save_store();
        char resp[64];
        snprintf(resp, sizeof resp, "{\"taskId\":%d}", task->id);
        send_json(fd, 200, resp);
        return;
    }
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/overview") == 0) {
        if (!admin_ok(admin)) {
            send_json(fd, 401, "{\"error\":\"管理口令不对\"}");
            return;
        }
        char *buf = malloc(64 * 1024);
        if (!buf) {
            send_json(fd, 500, "{\"error\":\"内存不足\"}");
            return;
        }
        size_t k = 0;
        k += (size_t)snprintf(buf + k, 65536 - k, "{\"agents\":[");
        for (int i = 0; i < g_agent_n && k < 60000; i++) {
            char host[140], os[180];
            json_escape_buf(host, sizeof host, g_agents[i].host);
            json_escape_buf(os, sizeof os, g_agents[i].os);
            k += (size_t)snprintf(buf + k, 65536 - k, "%s{\"id\":\"%s\",\"hostname\":%s,\"os\":%s,\"lastSeen\":\"%s\"}",
                                  i ? "," : "", g_agents[i].id, host, os, g_agents[i].seen);
        }
        k += (size_t)snprintf(buf + k, 65536 - k, "],\"alerts\":[");
        for (int i = 0; i < g_alert_n && k < 60000; i++) {
            char ev[360];
            json_escape_buf(ev, sizeof ev, g_alerts[i].evidence);
            k += (size_t)snprintf(buf + k, 65536 - k, "%s{\"agentId\":\"%s\",\"ruleId\":\"%s\",\"risk\":\"%s\",\"evidence\":%s}",
                                  i ? "," : "", g_alerts[i].agent, g_alerts[i].rule, g_alerts[i].risk, ev);
        }
        k += (size_t)snprintf(buf + k, 65536 - k, "],\"tasks\":[");
        for (int i = 0; i < g_task_n && k < 62000; i++) {
            char detail[520];
            json_escape_buf(detail, sizeof detail, g_tasks[i].detail);
            k += (size_t)snprintf(buf + k, 65536 - k, "%s{\"id\":%d,\"agentId\":\"%s\",\"kind\":\"%s\",\"status\":\"%s\",\"detail\":%s}",
                                  i ? "," : "", g_tasks[i].id, g_tasks[i].agent, g_tasks[i].kind, g_tasks[i].status, detail);
        }
        k += (size_t)snprintf(buf + k, 65536 - k, "],\"findings\":[");
        int first = 1;
        for (int i = 0; i < g_agent_n && k < 64000; i++) {
            if (!g_findings[i][0]) continue;
            char text[900];
            json_escape_buf(text, sizeof text, g_findings[i]);
            k += (size_t)snprintf(buf + k, 65536 - k, "%s{\"agentId\":\"%s\",\"text\":%s}", first ? "" : ",", g_agents[i].id, text);
            first = 0;
        }
        snprintf(buf + k, 65536 - k, "]}");
        send_json(fd, 200, buf);
        free(buf);
        return;
    }
    send_json(fd, 404, "{\"error\":\"没有这个地址\"}");
}

static void serve_client(int fd) {
    char buf[16 * 1024];
    size_t got = 0;
    while (got < sizeof buf - 1) {
        int n = recv(fd, buf + got, (int)(sizeof buf - 1 - got), 0);
        if (n <= 0) break;
        got += (size_t)n;
        buf[got] = 0;
        if (strstr(buf, "\r\n\r\n")) break;
    }
    char *split = strstr(buf, "\r\n\r\n");
    if (!split) {
        close(fd);
        return;
    }
    *split = 0;
    char *body = split + 4;
    size_t have = got - (size_t)(body - buf);
    char method[8] = {0}, path[80] = {0};
    sscanf(buf, "%7s %79s", method, path);
    const char *len_h = header_value(buf, "Content-Length");
    int need = len_h ? atoi(len_h) : 0;
    if (need < 0 || need > 48 * 1024) {
        send_json(fd, 400, "{\"error\":\"请求过大\"}");
        close(fd);
        return;
    }
    char *payload = malloc((size_t)need + 1);
    if (!payload) {
        close(fd);
        return;
    }
    size_t copied = have < (size_t)need ? have : (size_t)need;
    memcpy(payload, body, copied);
    while (copied < (size_t)need) {
        int n = recv(fd, payload + copied, (int)(need - copied), 0);
        if (n <= 0) break;
        copied += (size_t)n;
    }
    payload[copied] = 0;
    handle(fd, method, path, buf, payload, copied);
    free(payload);
    close(fd);
}

int ug_cmd_control(int argc, char **argv) {
    ug_root(g_root, sizeof g_root);
    char bind_host[64] = "127.0.0.1";
    int port = 8787;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            snprintf(bind_host, sizeof bind_host, "%s", argv[i + 1]);
            char *colon = strrchr(bind_host, ':');
            if (colon) {
                *colon = 0;
                port = atoi(colon + 1);
            }
        }
    }
    if (load_config() != 0) {
        fprintf(stderr, "读不到 %s/config/control.json\n", g_root);
        return 1;
    }
    load_store();
    ug_policy_reset();
    char pol[560];
    snprintf(pol, sizeof pol, "%s/data/policy.json", g_root);
    ug_policy_load_file(pol);
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof yes);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, bind_host, &addr.sin_addr) != 1) {
        fprintf(stderr, "监听地址不对\n");
        return 1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        fprintf(stderr, "端口 %d 绑不上\n", port);
        return 1;
    }
    listen(fd, 16);
    fprintf(stderr, "控制端 http://%s:%d\n", bind_host, port);
    for (;;) {
        int client = accept(fd, NULL, NULL);
        if (client < 0) continue;
        serve_client(client);
    }
}

static int http_post(const char *base, const char *path, const char *token, const char *admin, const char *json,
                     char *resp, size_t resp_n) {
    char host[64] = "127.0.0.1";
    int port = 8787;
    if (strncmp(base, "http://", 7) == 0) {
        snprintf(host, sizeof host, "%s", base + 7);
        char *colon = strrchr(host, ':');
        char *slash = strchr(host, '/');
        if (slash) *slash = 0;
        if (colon) {
            *colon = 0;
            port = atoi(colon + 1);
        }
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return -1;
    }
    char head[512];
    int body_n = json ? (int)strlen(json) : 0;
    int h = snprintf(head, sizeof head, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n",
                     json ? "POST" : "GET", path, host, body_n);
    if (token && token[0]) h += snprintf(head + h, sizeof head - (size_t)h, "Authorization: Bearer %s\r\n", token);
    if (admin && admin[0]) h += snprintf(head + h, sizeof head - (size_t)h, "X-Admin-Token: %s\r\n", admin);
    h += snprintf(head + h, sizeof head - (size_t)h, "\r\n");
    send(fd, head, h, 0);
    if (json) send(fd, json, body_n, 0);
    size_t got = 0;
    while (got + 1 < resp_n) {
        int n = recv(fd, resp + got, (int)(resp_n - 1 - got), 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    resp[got] = 0;
    close(fd);
    char *split = strstr(resp, "\r\n\r\n");
    if (!split) return -1;
    int code = 0;
    sscanf(resp, "HTTP/1.1 %d", &code);
    memmove(resp, split + 4, strlen(split + 4) + 1);
    return code;
}

static void agent_wait(int interval) {
    unsigned sec = (unsigned)(interval < 2 ? 2 : interval);
#ifdef _WIN32
    Sleep(sec * 1000);
#else
    sleep(sec);
#endif
}

static size_t append_json_str(char *out, size_t cap, size_t k, const char *text) {
    if (k + 2 >= cap) return k;
    out[k++] = '"';
    for (const unsigned char *p = (const unsigned char *)(text ? text : ""); *p && k + 8 < cap; p++) {
        if (*p == '"' || *p == '\\') {
            out[k++] = '\\';
            out[k++] = (char)*p;
        } else if (*p < 0x20) {
            k += (size_t)snprintf(out + k, cap - k, "\\u%04x", *p);
        } else {
            out[k++] = (char)*p;
        }
    }
    if (k < cap) out[k++] = '"';
    return k;
}

static int run_task(const char *kind, char *detail, size_t detail_n, char *findings, size_t findings_n) {
    findings[0] = 0;
    if (strcmp(kind, "rescan") == 0) {
        UgDevice devices[UG_MAX_DEVICE];
        int n = ug_enum(devices, UG_MAX_DEVICE);
        snprintf(detail, detail_n, "复查完成，当前 USB 设备 %d 台", n);
        return 0;
    }
    if (strcmp(kind, "vuln-scan") == 0) {
        ug_vuln(g_root, findings, findings_n);
        snprintf(detail, detail_n, "基线检查已完成");
        return 0;
    }
    if (strcmp(kind, "fw-audit") == 0) {
        ug_host_text(findings, findings_n, "FW");
        snprintf(detail, detail_n, "防火墙审计已完成");
        return 0;
    }
    if (strcmp(kind, "screenshot") == 0) {
        char path[512];
        char dir[540];
        snprintf(dir, sizeof dir, "%s/data/shots", g_root);
        ensure_dir(dir);
        const char *reason = ug_screenshot(g_root, path, sizeof path);
        snprintf(detail, detail_n, "%s", reason ? reason : path);
        return 0;
    }
    snprintf(detail, detail_n, "不支持的远程动作");
    return -1;
}

int ug_cmd_agent(int argc, char **argv) {
    ug_root(g_root, sizeof g_root);
    int once = 0;
    for (int i = 0; i < argc; i++)
        if (strcmp(argv[i], "--once") == 0) once = 1;
    char path[560];
    snprintf(path, sizeof path, "%s/config/agent.json", g_root);
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "读不到 config/agent.json\n");
        return 1;
    }
    char buf[1024];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char arena[2048], err[64];
    JVal *cfg = NULL;
    if (ug_json_parse(buf, n, arena, sizeof arena, &cfg, err, sizeof err) != 0) return 1;
    const char *base = ug_jstr(cfg, "control");
    const char *key = ug_jstr(cfg, "enrollKey");
    int interval = (int)ug_jnum(cfg, "interval", 5);
    char token[80] = {0};
    char token_path[560];
    snprintf(token_path, sizeof token_path, "%s/data/agent-token.txt", g_root);
    FILE *tf = fopen(token_path, "r");
    if (tf) {
        if (fgets(token, sizeof token, tf)) {
            char *nl = strchr(token, '\n');
            if (nl) *nl = 0;
        }
        fclose(tf);
    }
    for (;;) {
        if (!token[0]) {
            char req[256], resp[512];
            char host[64] = "pc";
            gethostname(host, sizeof host);
            snprintf(req, sizeof req, "{\"hostname\":\"%s\",\"os\":\"c-agent\",\"enrollKey\":\"%s\"}", host, key);
            int code = http_post(base, "/api/enroll", "", "", req, resp, sizeof resp);
            if (code != 200) {
                fprintf(stderr, "登记失败 %d，%u 秒后重试\n", code, (unsigned)(interval < 2 ? 2 : interval));
                if (once) return 1;
                agent_wait(interval);
                continue;
            }
            char *mark = strstr(resp, "\"token\":\"");
            if (!mark) return 1;
            mark += 9;
            size_t i = 0;
            while (mark[i] && mark[i] != '"' && i + 1 < sizeof token) {
                token[i] = mark[i];
                i++;
            }
            token[i] = 0;
            ensure_dir(g_root);
            char datadir[540];
            snprintf(datadir, sizeof datadir, "%s/data", g_root);
            ensure_dir(datadir);
            tf = fopen(token_path, "w");
            if (tf) {
                fputs(token, tf);
                fclose(tf);
            }
        }
        {
            char presp[8192], parena[16384], perr[80];
            int pcode = http_post(base, "/api/policy", token, "", NULL, presp, sizeof presp);
            JVal *pcfg = NULL;
            if (pcode == 200 && ug_json_parse(presp, strlen(presp), parena, sizeof parena, &pcfg, perr, sizeof perr) == 0 &&
                ug_policy_apply_json(pcfg, perr, sizeof perr) == 0) {
                char ppath[560];
                snprintf(ppath, sizeof ppath, "%s/config/policy.json", g_root);
                ug_policy_save_file(ppath);
            }
        }
        UgDevice devices[UG_MAX_DEVICE];
        int count = ug_enum(devices, UG_MAX_DEVICE);
        ug_enforce_devices(devices, count);
        char *report = malloc(32 * 1024);
        if (!report) return 1;
        size_t k = 0;
        k += (size_t)snprintf(report + k, 32768 - k, "{\"devices\":[");
        for (int i = 0; i < count && k + 256 < 30000; i++) {
            k += (size_t)snprintf(report + k, 32768 - k, "%s{\"id\":", i ? "," : "");
            k = append_json_str(report, 32768, k, devices[i].id);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"vendorId\":");
            k = append_json_str(report, 32768, k, devices[i].vendor);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"productId\":");
            k = append_json_str(report, 32768, k, devices[i].product);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"name\":");
            k = append_json_str(report, 32768, k, devices[i].name);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"manufacturer\":");
            k = append_json_str(report, 32768, k, devices[i].manufacturer);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"serial\":");
            k = append_json_str(report, 32768, k, devices[i].serial);
            k += (size_t)snprintf(report + k, 32768 - k,
                                  ",\"class\":%d,\"subclass\":%d,\"protocol\":%d,\"configs\":%d,\"speed\":",
                                  devices[i].dev_class, devices[i].dev_subclass, devices[i].dev_protocol,
                                  devices[i].num_configs);
            k = append_json_str(report, 32768, k, devices[i].speed);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"inputRate\":%d,\"packetSize\":%d,\"sectorSize\":%d,\"mac\":",
                                  devices[i].input_rate, devices[i].packet_size, devices[i].sector_size);
            k = append_json_str(report, 32768, k, devices[i].mac);
            k += (size_t)snprintf(report + k, 32768 - k, ",\"interfaces\":[");
            for (int j = 0; j < devices[i].iface_count; j++) {
                k += (size_t)snprintf(report + k, 32768 - k, "%s{\"class\":%d,\"subclass\":%d,\"protocol\":%d}",
                                      j ? "," : "", devices[i].ifaces[j].cls, devices[i].ifaces[j].sub,
                                      devices[i].ifaces[j].proto);
            }
            k += (size_t)snprintf(report + k, 32768 - k, "]}");
        }
        snprintf(report + k, 32768 - k, "]}");
        char resp[1024];
        int code = http_post(base, "/api/report", token, "", report, resp, sizeof resp);
        free(report);
        if (code != 200) {
            fprintf(stderr, "上报失败 %d，稍后重试\n", code);
            if (code == 401) token[0] = 0;
            if (once) return 1;
            agent_wait(interval);
            continue;
        }
        int pulled = 0;
        while (pulled < 5) {
            code = http_post(base, "/api/tasks", token, "", NULL, resp, sizeof resp);
            if (code != 200 || !strstr(resp, "\"kind\"")) break;
            pulled++;
            int task_id = 0;
            char kind[32] = {0};
            char *idm = strstr(resp, "\"id\":");
            char *km = strstr(resp, "\"kind\":\"");
            if (idm) task_id = atoi(idm + 5);
            if (km) {
                km += 8;
                size_t i = 0;
                while (km[i] && km[i] != '"' && i + 1 < sizeof kind) {
                    kind[i] = km[i];
                    i++;
                }
                kind[i] = 0;
            }
            char detail[180], findings[1200], result[1500];
            run_task(kind, detail, sizeof detail, findings, sizeof findings);
            for (char *p = detail; *p; p++)
                if (*p == '"' || *p == '\\' || *p == '\n' || *p == '\r') *p = ' ';
            for (char *p = findings; *p; p++)
                if (*p == '"' || *p == '\\' || *p == '\n' || *p == '\r') *p = ' ';
            snprintf(result, sizeof result, "{\"taskId\":%d,\"detail\":\"%s\",\"findingsText\":\"%s\"}", task_id, detail, findings);
            http_post(base, "/api/tasks/result", token, "", result, resp, sizeof resp);
            printf("%s\n", detail);
        }
        if (!pulled) puts("没有待执行的任务");
        if (once) return 0;
        agent_wait(interval);
    }
}

static int password_ok(const char *password) {
    if (!g_hash[0] || !password || strlen(password) < 8) return 0;
    char got[65];
    if (ug_pbkdf2(password, g_salt, g_iters, got) != 0) return 0;
    return ug_ct_equal(got, g_hash);
}

int ug_cmd_guard(int argc, char **argv) {
    int unlock = 0;
    for (int i = 0; i < argc; i++)
        if (strcmp(argv[i], "--unlock") == 0) unlock = 1;
    if (!unlock) {
        fprintf(stderr, "用法：usbguardian guard --unlock\n从标准输入读入 root 口令。\n");
        return 2;
    }
    ug_root(g_root, sizeof g_root);
    if (load_config() != 0) return 1;
    char password[128];
    if (!fgets(password, sizeof password, stdin)) return 1;
    char *nl = strchr(password, '\n');
    if (nl) *nl = 0;
    if (!password_ok(password)) {
        fprintf(stderr, "root 口令不对。控制端保持锁定。\n");
        return 1;
    }
    char dir[540], path[560];
    snprintf(dir, sizeof dir, "%s/data", g_root);
    ensure_dir(dir);
    snprintf(path, sizeof path, "%s/uninstall.ok", dir);
    FILE *f = fopen(path, "w");
    if (!f) return 1;
    char stamp[40];
    now_stamp(stamp, sizeof stamp);
    fprintf(f, "%s\n", stamp);
    fclose(f);
    puts("已允许卸载。");
    return 0;
}

int ug_cmd_set_admin(int argc, char **argv) {
    (void)argc;
    (void)argv;
    ug_root(g_root, sizeof g_root);
    char password[128];
    if (!fgets(password, sizeof password, stdin)) return 1;
    char *nl = strchr(password, '\n');
    if (nl) *nl = 0;
    if (strlen(password) < 8) {
        fprintf(stderr, "root 口令至少 8 位\n");
        return 1;
    }
    char salt[33], hash[65];
    if (ug_random_hex(salt, 32) != 0 || ug_pbkdf2(password, salt, 120000, hash) != 0) return 1;
    char dir[540], path[560];
    snprintf(dir, sizeof dir, "%s/config", g_root);
    ensure_dir(dir);
    snprintf(path, sizeof path, "%s/control.json", dir);
    char listen[64] = "127.0.0.1";
    int port = 8787;
    char enroll[80] = "change-me";
    load_config();
    if (g_enroll[0]) snprintf(enroll, sizeof enroll, "%s", g_enroll);
    FILE *f = fopen(path, "w");
    if (!f) return 1;
    fprintf(f,
            "{\n  \"listen\": \"%s\",\n  \"port\": %d,\n  \"enrollKey\": \"%s\",\n  \"adminUser\": \"root\",\n"
            "  \"adminSalt\": \"%s\",\n  \"adminHash\": \"%s\",\n  \"adminIters\": 120000\n}\n",
            listen, port, enroll, salt, hash);
    fclose(f);
#ifndef _WIN32
    chmod(path, 0600);
#endif
    puts("root 口令已写入。明文不会保存。");
    return 0;
}

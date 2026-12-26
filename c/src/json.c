#include "ug.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *s;
    size_t n;
    size_t i;
    char *arena;
    size_t used;
    size_t cap;
    int nodes;
    char err[64];
} Parse;

static void *bump(Parse *p, size_t n) {
    n = (n + 7u) & ~7u;
    if (p->used + n > p->cap) return NULL;
    void *out = p->arena + p->used;
    p->used += n;
    memset(out, 0, n);
    return out;
}

static void skip(Parse *p) {
    while (p->i < p->n && isspace((unsigned char)p->s[p->i])) p->i++;
}

static JVal *parse_value(Parse *p);

static char *parse_string(Parse *p) {
    if (p->i >= p->n || p->s[p->i] != '"') {
        snprintf(p->err, sizeof p->err, "需要字符串");
        return NULL;
    }
    size_t i = p->i + 1;
    size_t len = 0;
    int closed = 0;
    while (i < p->n) {
        unsigned char c = (unsigned char)p->s[i++];
        if (c == '"') {
            closed = 1;
            break;
        }
        if (c == '\\') {
            if (i >= p->n) break;
            if (p->s[i] == 'u') {
                if (i + 5 > p->n) break;
                i += 5;
            } else {
                i++;
            }
        }
        len++;
        if (len > 1023) {
            snprintf(p->err, sizeof p->err, "字符串过长");
            return NULL;
        }
    }
    if (!closed) {
        snprintf(p->err, sizeof p->err, "字符串没有结束");
        return NULL;
    }
    char *out = bump(p, len + 1);
    if (!out) return NULL;
    p->i++;
    size_t k = 0;
    while (p->i < p->n) {
        unsigned char c = (unsigned char)p->s[p->i++];
        if (c == '"') {
            out[k] = 0;
            return out;
        }
        if (c == '\\') {
            if (p->i >= p->n) break;
            char e = p->s[p->i++];
            if (e == 'n') c = '\n';
            else if (e == 't') c = '\t';
            else if (e == 'u') {
                if (p->i + 4 > p->n) break;
                p->i += 4;
                c = '?';
            } else c = (unsigned char)e;
        }
        if (k < len) out[k++] = (char)c;
    }
    snprintf(p->err, sizeof p->err, "字符串没有结束");
    return NULL;
}

static JVal *make(Parse *p, char type) {
    if (p->nodes++ > 4096) return NULL;
    JVal *v = bump(p, sizeof(JVal));
    if (!v) return NULL;
    v->type = type;
    return v;
}

static JVal *parse_value(Parse *p) {
    skip(p);
    if (p->i >= p->n) return NULL;
    char c = p->s[p->i];
    if (c == '"') {
        char *s = parse_string(p);
        if (!s) return NULL;
        JVal *v = make(p, 's');
        if (!v) return NULL;
        v->str = s;
        return v;
    }
    if (c == '{') {
        p->i++;
        JVal *obj = make(p, 'o');
        if (!obj) return NULL;
        JVal *tail = NULL;
        skip(p);
        if (p->i < p->n && p->s[p->i] == '}') {
            p->i++;
            return obj;
        }
        while (p->i < p->n) {
            skip(p);
            char *key = parse_string(p);
            if (!key) return NULL;
            skip(p);
            if (p->i >= p->n || p->s[p->i] != ':') return NULL;
            p->i++;
            JVal *val = parse_value(p);
            if (!val) return NULL;
            val->key = key;
            if (!obj->child) obj->child = val;
            else tail->next = val;
            tail = val;
            skip(p);
            if (p->i < p->n && p->s[p->i] == ',') {
                p->i++;
                continue;
            }
            if (p->i < p->n && p->s[p->i] == '}') {
                p->i++;
                return obj;
            }
            return NULL;
        }
        return NULL;
    }
    if (c == '[') {
        p->i++;
        JVal *arr = make(p, 'a');
        if (!arr) return NULL;
        JVal *tail = NULL;
        skip(p);
        if (p->i < p->n && p->s[p->i] == ']') {
            p->i++;
            return arr;
        }
        while (p->i < p->n) {
            JVal *val = parse_value(p);
            if (!val) return NULL;
            if (!arr->child) arr->child = val;
            else tail->next = val;
            tail = val;
            skip(p);
            if (p->i < p->n && p->s[p->i] == ',') {
                p->i++;
                continue;
            }
            if (p->i < p->n && p->s[p->i] == ']') {
                p->i++;
                return arr;
            }
            return NULL;
        }
        return NULL;
    }
    if (strncmp(p->s + p->i, "true", 4) == 0) {
        p->i += 4;
        JVal *v = make(p, 'b');
        if (!v) return NULL;
        v->flag = 1;
        return v;
    }
    if (strncmp(p->s + p->i, "false", 5) == 0) {
        p->i += 5;
        JVal *v = make(p, 'b');
        if (!v) return NULL;
        return v;
    }
    if (strncmp(p->s + p->i, "null", 4) == 0) {
        p->i += 4;
        return make(p, 'z');
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        char *end = NULL;
        long num = strtol(p->s + p->i, &end, 10);
        if (end == p->s + p->i) return NULL;
        p->i = (size_t)(end - p->s);
        JVal *v = make(p, 'n');
        if (!v) return NULL;
        v->num = num;
        return v;
    }
    snprintf(p->err, sizeof p->err, "无法解析");
    return NULL;
}

int ug_json_parse(const char *text, size_t len, char *arena, size_t arena_sz, JVal **out, char *err, size_t err_n) {
    Parse p;
    memset(&p, 0, sizeof p);
    p.s = text;
    p.n = len;
    p.arena = arena;
    p.cap = arena_sz;
    JVal *v = parse_value(&p);
    if (!v) {
        if (err && err_n) snprintf(err, err_n, "%s", p.err[0] ? p.err : "JSON 无效");
        return -1;
    }
    *out = v;
    return 0;
}

JVal *ug_jget(JVal *obj, const char *key) {
    if (!obj || obj->type != 'o') return NULL;
    for (JVal *c = obj->child; c; c = c->next) {
        if (c->key && strcmp(c->key, key) == 0) return c;
    }
    return NULL;
}

const char *ug_jstr(JVal *obj, const char *key) {
    JVal *v = ug_jget(obj, key);
    if (!v || v->type != 's' || !v->str) return "";
    return v->str;
}

long ug_jnum(JVal *obj, const char *key, long fallback) {
    JVal *v = ug_jget(obj, key);
    if (!v || v->type != 'n') return fallback;
    return v->num;
}

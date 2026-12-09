#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "esp_http_server.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_mac.h"
#include "esp_heap_caps.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "nvs.h"

#include "admin_web.h"
#include "rules_store.h"
#include "stats_store.h"
#include "dns_server.h"
#include "portal_web.h"
#include "wifi_prov.h"

static const char *TAG = "admin";

/* 内嵌页面 */
extern const char _binary_admin_html_start[] asm("_binary_admin_html_start");
extern const char _binary_admin_html_end[]   asm("_binary_admin_html_end");

#define NVS_NS       "dns"
#define KEY_PROTECT  "protect"
#define CUSTOM_MAX   64
#define DOMAIN_MAX   64

/* ---------- 规则源（当前为固定三条，后续由规则引擎替换为可增删的实现） ---------- */

/* ---------- 规则源（内置三条，可改名/改址/删除，状态存 NVS） ---------- */

typedef struct {
    int         id;
    char        name[40];
    char        url[192];
    bool        on;
    bool        deleted;
} filter_src_t;

#define FILTER_N 4

/* 内置源布局版本：改默认源表就 +1，开机发现版本不符时忽略 NVS 里的旧 B 记录，
   按源码重建（NVS 只留用户在此之上的改名/改址/启停） */
#define KEY_FL_VER "fl_ver"
#define FL_VER     2

static bool s_src_layout_reset = false;

static filter_src_t s_filters[FILTER_N];

/* 源表读写互斥：页面增删改与规则调度快照不能同时改同一张表 */
static SemaphoreHandle_t s_src_mux = NULL;

static bool cfg_get_str(const char *key, char *out, size_t cap);
static bool cfg_get_u8(const char *key, uint8_t *out);
static void src_store_load(void);

static void filters_init(void)
{
    /* 出厂内置四条规则源（可在页面改名/改址/删除，状态另存 NVS） */
    static const struct { const char *name; const char *url; } def[FILTER_N] = {
        { "AWAvenue",           "https://adguardteam.github.io/HostlistsRegistry/assets/filter_53.txt" },
        { "home-dns-adblock",   "https://fastly.jsdelivr.net/gh/abclq/home-dns-adblock@main/dist/adguard-dns-full.txt" },
        { "AdGuard Mobile Ads", "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt" },
        { "EasyList China",     "https://fastly.jsdelivr.net/gh/easylist/easylistchina@master/easylistchina.txt" },
    };
    for (int i = 0; i < FILTER_N; i++) {
        s_filters[i].id = i;
        snprintf(s_filters[i].name, sizeof(s_filters[i].name), "%s", def[i].name);
        snprintf(s_filters[i].url, sizeof(s_filters[i].url), "%s", def[i].url);
        s_filters[i].on = true;
        s_filters[i].deleted = false;
    }
}

static void filters_load(void) { src_store_load(); }

/* ---------- 用户添加的规则源（与内置槽一起存 data 分区，最多 12 条） ---------- */

#define EXTRA_MAX     12
#define EXTRA_NAME    40
#define EXTRA_URL     192
#define KEY_EXTRA     "f_extra"     /* 一行一条：name\turl\t0/1 */

typedef struct {
    char name[EXTRA_NAME];
    char url[EXTRA_URL];
    bool on;
} extra_src_t;

static extra_src_t s_extra[EXTRA_MAX];
static int         s_extra_n = 0;

/* ---------- 上游 DNS / 解析 DNS（逗号分隔，各最多 4 个） ----------
   上游支持三种写法：IP、IP:port、tls://host[:port]（853 = DNS over TLS）
   解析 DNS 用于解析上游域名，同时承载白名单直通查询 */
#define DNS_UP_KEY   "dns_up"
#define DNS_BOOT_KEY "dns_boot"
#define DNS_UP_MAX   200
#define DNS_BOOT_MAX 96
#define DNS_DEF_UP   "tls://dns.18bit.cn"   /* 上游留空时走这个 */
#define DNS_DEF_BOOT "119.29.29.29"         /* 解析 DNS 留空时走这个 */
static char s_dns_up[DNS_UP_MAX]     = DNS_DEF_UP;
static char s_dns_boot[DNS_BOOT_MAX] = DNS_DEF_BOOT;

static bool cfg_get_str(const char *key, char *out, size_t cap)
{
    nvs_handle_t h;
    size_t n = cap;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return false;
    esp_err_t e = nvs_get_str(h, key, out, &n);
    nvs_close(h);
    return e == ESP_OK;
}

static bool cfg_set_str(const char *key, const char *v)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGE(TAG, "NVS 打开失败 %s", key);
        return false;
    }
    esp_err_t e1 = nvs_set_str(h, key, v ? v : "");
    esp_err_t e2 = nvs_commit(h);
    nvs_close(h);
    if (e1 != ESP_OK || e2 != ESP_OK)
        ESP_LOGE(TAG, "NVS 写入失败 %s: %s/%s", key, esp_err_to_name(e1), esp_err_to_name(e2));
    return e1 == ESP_OK && e2 == ESP_OK;
}

/* ---------- 自定义名单：实现移到 dns_server.c（参与匹配 + NVS 落盘） ---------- */

static bool  s_protect = true;
static int64_t s_boot_us = 0;

/* ---------- NVS ---------- */

static bool cfg_get_u8(const char *key, uint8_t *out)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return false;
    esp_err_t e = nvs_get_u8(h, key, out);
    nvs_close(h);
    return e == ESP_OK;
}
static void cfg_set_u8(const char *key, uint8_t v)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_u8(h, key, v);
    nvs_commit(h);
    nvs_close(h);
}

/* ---------- 规则源列表：整表存 NVS（data 分区已删除，出厂为空） ---------- */

#define SRC_STORE_BYTES 8192
#define NVS_NS_SRCS "srcs"
#define SRC_CHUNK 3000

static void src_store_save(void)
{
    if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);

    char *buf = heap_caps_malloc(SRC_STORE_BYTES, MALLOC_CAP_8BIT);
    if (!buf) { ESP_LOGE(TAG, "规则源缓冲区分配失败"); goto out; }
    int off = 0;
    buf[0] = '\0';
    for (int i = 0; i < FILTER_N; i++) {
        if (!s_filters[i].url[0]) continue;   /* 空槽不落盘 */
        int w = snprintf(buf + off, SRC_STORE_BYTES - (size_t)off,
                         "B\t%d\t%d\t%d\t%s\t%s\n", i,
                         s_filters[i].on ? 1 : 0, s_filters[i].deleted ? 1 : 0,
                         s_filters[i].name, s_filters[i].url);
        if (w <= 0 || off + w >= SRC_STORE_BYTES) break;
        off += w;
    }
    for (int i = 0; i < s_extra_n; i++) {
        int w = snprintf(buf + off, SRC_STORE_BYTES - (size_t)off,
                         "E\t%d\t%s\t%s\n", s_extra[i].on ? 1 : 0,
                         s_extra[i].name, s_extra[i].url);
        if (w <= 0 || off + w >= SRC_STORE_BYTES) break;
        off += w;
    }

    nvs_handle_t nh;
    esp_err_t e = nvs_open(NVS_NS_SRCS, NVS_READWRITE, &nh);
    if (e == ESP_OK) {
        char key[8];
        for (int c = 0; c < 3; c++) {
            size_t n = 0;
            if (off > c * SRC_CHUNK) n = (size_t)(off - c * SRC_CHUNK);
            if (n > SRC_CHUNK) n = SRC_CHUNK;
            snprintf(key, sizeof(key), "t%d", c);
            if (n) e = nvs_set_blob(nh, key, buf + (size_t)c * SRC_CHUNK, n);
            else {
                /* 空块就删掉；键不存在同样当作成功 */
                esp_err_t re = nvs_erase_key(nh, key);
                if (re != ESP_OK && re != ESP_ERR_NVS_NOT_FOUND) e = re;
            }
            if (e != ESP_OK) break;
        }
        if (e == ESP_OK) e = nvs_set_u32(nh, "len", (uint32_t)off);
        if (e == ESP_OK) e = nvs_commit(nh);
        nvs_close(nh);
    }
    heap_caps_free(buf);
    if (e != ESP_OK) { ESP_LOGE(TAG, "写规则源失败：%s", esp_err_to_name(e)); goto out; }
    ESP_LOGD(TAG, "规则源已存 NVS：%d 字节，自定义 %d 条", off, s_extra_n);
out:
    if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
}

static void src_store_load(void)
{
    s_extra_n = 0;
    nvs_handle_t nh;
    if (nvs_open(NVS_NS_SRCS, NVS_READONLY, &nh) != ESP_OK) {
        ESP_LOGD(TAG, "规则源：NVS 无记录（出厂为空）");
        return;
    }
    uint32_t len = 0;
    nvs_get_u32(nh, "len", &len);
    if (len == 0 || len >= SRC_STORE_BYTES) { nvs_close(nh); return; }

    char *buf = heap_caps_malloc(SRC_STORE_BYTES, MALLOC_CAP_8BIT);
    if (!buf) { ESP_LOGW(TAG, "规则源：缓冲区分配失败"); nvs_close(nh); return; }
    memset(buf, 0, SRC_STORE_BYTES);
    size_t got = 0;
    for (int c = 0; c < 3 && got < len; c++) {
        char key[8];
        snprintf(key, sizeof(key), "t%d", c);
        size_t n = len - got;
        if (n > SRC_CHUNK) n = SRC_CHUNK;
        esp_err_t e = nvs_get_blob(nh, key, buf + got, &n);
        if (e != ESP_OK) break;
        got += n;
    }
    nvs_close(nh);
    if (got != len) {
        ESP_LOGW(TAG, "规则源读取不完整 %u/%u", (unsigned)got, (unsigned)len);
        heap_caps_free(buf);
        return;
    }

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (line[1] != '\t') continue;
        char *q = line + 2;
        if (line[0] == 'B') {
            if (s_src_layout_reset) continue;   /* 布局升级：丢弃旧的槽位记录，用源码默认 */
            int idx = atoi(q);
            q = strchr(q, '\t'); if (!q) continue; int on  = atoi(++q);
            q = strchr(q, '\t'); if (!q) continue; int del = atoi(++q);
            q = strchr(q, '\t'); if (!q) continue; char *nm = ++q;
            q = strchr(nm, '\t'); if (!q) continue; *q = '\0'; char *ur = q + 1;
            if (idx < 0 || idx >= FILTER_N) continue;
            s_filters[idx].on = (on != 0);
            s_filters[idx].deleted = (del != 0);
            snprintf(s_filters[idx].name, sizeof(s_filters[idx].name), "%s", nm);
            snprintf(s_filters[idx].url, sizeof(s_filters[idx].url), "%s", ur);
        } else if (line[0] == 'E' && s_extra_n < EXTRA_MAX) {
            int on = atoi(q);
            q = strchr(q, '\t'); if (!q) continue; char *nm = ++q;
            q = strchr(nm, '\t'); if (!q) continue; *q = '\0'; char *ur = q + 1;
            /* 与内置源同址的旧自定义记录直接跳过（老固件把出厂三条存成了 E 记录） */
            bool dup = false;
            for (int i = 0; i < FILTER_N; i++) {
                if (s_filters[i].url[0] && strcmp(s_filters[i].url, ur) == 0) { dup = true; break; }
            }
            if (dup) continue;
            extra_src_t *x = &s_extra[s_extra_n++];
            snprintf(x->name, sizeof(x->name), "%s", nm);
            snprintf(x->url, sizeof(x->url), "%s", ur);
            x->on = (on != 0);
        }
    }
    ESP_LOGI(TAG, "规则源载入：自定义 %d 条", s_extra_n);
    heap_caps_free(buf);
}

static void extra_save(void) { src_store_save(); }
/* 一次性读全表：内置槽与自定义源同在一个文件里，filters_load 已经读过 */
static void extra_load(void) { }

/* 规则引擎每次更新前现取启用中的源（按值复制，避免与页面编辑竞态） */
static int admin_rules_src_snapshot(rules_src_rec_t *out, int max)
{
    if (!out || max <= 0) return 0;
    int n = 0;
    if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
    for (int i = 0; i < FILTER_N && n < max; i++) {
        if (!s_filters[i].on || s_filters[i].deleted || !s_filters[i].url[0]) continue;
        snprintf(out[n].name, sizeof(out[n].name), "%s", s_filters[i].name);
        snprintf(out[n].url, sizeof(out[n].url), "%s", s_filters[i].url);
        n++;
    }
    for (int i = 0; i < s_extra_n && n < max; i++) {
        if (!s_extra[i].on || !s_extra[i].url[0]) continue;
        snprintf(out[n].name, sizeof(out[n].name), "%s", s_extra[i].name);
        snprintf(out[n].url, sizeof(out[n].url), "%s", s_extra[i].url);
        n++;
    }
    if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
    return n;
}

/* ---------- 工具 ---------- */

static esp_err_t send_json(httpd_req_t *req, const char *json)
{
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

/* 取 body 里的整数：找 "key"，冒号后数字 */
static bool body_int(const char *body, const char *key, int *out)
{
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    *out = (int)strtol(p + 1, NULL, 10);
    return true;
}

static bool body_bool(const char *body, const char *key, bool *out)
{
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p == ' ') p++;
    *out = (strncmp(p, "true", 4) == 0 || *p == '1');
    return true;
}

static bool body_str(const char *body, const char *key, char *out, size_t cap)
{
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p = strchr(p, '"');
    if (!p) return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = '\0';
    return i > 0;
}

static int read_body(httpd_req_t *req, char *buf, size_t cap)
{
    int n = req->content_len < (int)cap - 1 ? req->content_len : (int)cap - 1;
    if (n <= 0) { buf[0] = '\0'; return 0; }
    int got = 0;
    while (got < n) {
        int r = httpd_req_recv(req, buf + got, n - got);
        if (r <= 0) break;
        got += r;
    }
    buf[got] = '\0';
    return got;
}

/* 域名归一化：小写、去协议与路径、去尾部点 */
static void norm_domain(char *d)
{
    if (!d || !*d) return;
    char *slash = strchr(d, '/');
    if (slash) *slash = '\0';
    for (char *q = d; *q; q++) *q = (char)tolower((unsigned char)*q);
    size_t l = strlen(d);
    while (l > 0 && d[l-1] == '.') d[--l] = '\0';
}

static bool domain_valid(const char *d)
{
    size_t l = strlen(d);
    if (l < 3 || l >= DOMAIN_MAX) return false;
    if (!strchr(d, '.')) return false;
    return true;
}

/* ---------- 页面 ---------- */

static esp_err_t h_index(httpd_req_t *req)
{
    /* 还没配网：首页直接给配网页，热点关掉后这里才回后台 */
    if (wifi_prov_is_provisioning()) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "/wifi");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        return httpd_resp_send(req, "To /wifi", HTTPD_RESP_USE_STRLEN);
    }
    size_t len = (size_t)(_binary_admin_html_end - _binary_admin_html_start);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    /* 原始 HTML 原样发送，不压缩 */
    return httpd_resp_send(req, _binary_admin_html_start, (int)len);
}

/* ---------- 状态 ---------- */

/* 单个源的真实条数与上次成功更新时间（来自规则引擎的 NVS 记录） */
static void src_stat(const char *url, int *count, char *upd, size_t cap)
{
    uint32_t cnt = 0, ts = 0;
    *count = 0;
    snprintf(upd, cap, "未更新");
    if (!rules_stat_get(url, &cnt, &ts)) return;
    *count = (int)cnt;
    if (ts >= 1577836800u) {                 /* 2020-01-01 之后才算有效时间 */
        time_t t = (time_t)ts;
        struct tm tmv;
        localtime_r(&t, &tmv);
        snprintf(upd, cap, "%04d年%d月%d日 %02d:%02d",
                 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min);
    } else {
        snprintf(upd, cap, "已更新");
    }
}

/* ---------- 运行指标：CPU / SRAM / PSRAM / WiFi ---------- */

/* CPU：双核各有一个 IDLE 任务，累加其运行时间即空闲时间（需开启运行时间统计） */
#define CPU_SAMPLE_MIN_US  (2 * 1000 * 1000)

static int cpu_usage_pct(void)
{
    int64_t up_us = esp_timer_get_time() - s_boot_us;
    if (up_us < CPU_SAMPLE_MIN_US) return 0;         /* 样本太短，数字不准 */

    static TaskStatus_t st[32];
    UBaseType_t n = uxTaskGetSystemState(st, 32, NULL);
    uint64_t idle = 0;
    for (UBaseType_t i = 0; i < n; i++) {
        if (st[i].uxCurrentPriority == tskIDLE_PRIORITY)
            idle += (uint64_t)st[i].ulRunTimeCounter;
    }
    uint64_t cap = (uint64_t)up_us * (uint64_t)portNUM_PROCESSORS;
    if (idle >= cap) return 0;
    int busy = (int)((cap - idle) * 100 / cap);
    if (busy < 0) busy = 0;
    if (busy > 100) busy = 100;
    return busy;
}

static int heap_used_pct(uint32_t caps)
{
    size_t tot  = heap_caps_get_total_size(caps);
    size_t freeb = heap_caps_get_free_size(caps);
    if (!tot || freeb > tot) return 0;
    return (int)((tot - freeb) * 100 / tot);
}

static int wifi_rssi(void)
{
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) return 0;
    return ap.rssi;
}

static esp_err_t h_status(httpd_req_t *req)
{
    /* 7 天有 336 个序列数字，再加源表/名单，4KB 静态缓冲会截断甚至越界。
       改用 PSRAM 大缓冲，所有追加都检查剩余长度。自定义名单已放宽到 512 条，
       这里同步放大到 64KB，避免名单填满后 status 被截断。 */
    const size_t cap = 65536;
    char *buf = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = heap_caps_malloc(cap, MALLOC_CAP_8BIT);
    if (!buf) return send_json(req, "{\"error\":\"oom\"}");
    size_t n = 0;
    bool truncated = false;

#define APPEND(...) do { \
        int _w = snprintf(buf + n, cap - n, __VA_ARGS__); \
        if (_w < 0 || (size_t)_w >= cap - n) { truncated = true; goto done; } \
        n += (size_t)_w; \
    } while (0)

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);

    int64_t up_s = (esp_timer_get_time() - s_boot_us) / 1000000;
    char uptime[32];
    snprintf(uptime, sizeof(uptime), "%lld天 %02lld:%02lld",
             up_s / 86400, (up_s % 86400) / 3600, (up_s % 3600) / 60);

    char heap[32];
    snprintf(heap, sizeof(heap), "%u KB", (unsigned)(esp_get_free_heap_size() / 1024));

    /* 只统计总数：卡片显示开机以来的累计值（存 NVS，重启不清零） */
    uint64_t q_total = 0, b_total = 0;
    dstats_grand(&q_total, &b_total);

    int dc_n = 0;
    unsigned dc_hit = 0, dc_miss = 0, dc_fail = 0;
    dns_cache_stats(&dc_n, &dc_hit, &dc_miss, &dc_fail);

    /* 卡片上的“规则总数”用真正参与匹配的条数，不是分区里存了多少条 */
    unsigned long rules_all = (unsigned long)dns_server_rules_active();

    char up_buf[200];
    unsigned up_fail = 0;
    int up_n = dns_server_up_addrs(up_buf, sizeof(up_buf), &up_fail);
    char up_stat[800];
    up_stat[0] = '\0';
    dns_server_up_stats(up_stat, sizeof(up_stat));
    char up_pref[48];
    dns_server_up_pref(up_pref, sizeof(up_pref));
    char dot_pool[24];
    dns_server_dot_pool(dot_pool, sizeof(dot_pool));
    char cli_list[640];
    dns_client_list(cli_list, sizeof(cli_list));

    size_t m_tbl = 0, m_pool = 0, m_cache = 0, m_jobs = 0;
    dns_server_mem_report(&m_tbl, &m_pool, &m_cache, &m_jobs);
    size_t sram_tot  = heap_caps_get_total_size(MALLOC_CAP_INTERNAL) / 1024;
    size_t sram_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024;
    size_t psram_tot  = heap_caps_get_total_size(MALLOC_CAP_SPIRAM) / 1024;
    size_t psram_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024;

    APPEND("{\"protection\":%d,\"device\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
           "\"version\":\"%s\",\"uptime\":\"%s\",\"heap\":\"%s\","
           "\"queries\":%llu,\"blocked\":%llu,\"blocked_pct\":%u,"
           "\"clients\":%d,\"clients_list\":[%s],\"rules\":%lu,"
           "\"cpu\":%d,\"sram\":%d,\"psram\":%d,\"rssi\":%d,"
           "\"up\":{\"n\":%d,\"addrs\":\"%s\",\"fail\":%u,\"pref\":\"%s\",\"pool\":\"%s\",\"stat\":[%s]},"
           "\"mem\":{\"sram\":{\"tot\":%u,\"free\":%u},\"psram\":{\"tot\":%u,\"free\":%u},"
           "\"own\":{\"tbl\":%u,\"pool\":%u,\"cache\":%u,\"jobs\":%u}},"
           "\"cache\":{\"n\":%d,\"cap\":100,\"hit\":%u,\"miss\":%u},\"upfail\":%u,\"dns_up\":\"%s\",\"dns_boot\":\"%s\",\"filters\":[",
           s_protect ? 1 : 0,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
           "v1.0.0", uptime, heap,
           (unsigned long long)q_total, (unsigned long long)b_total,
           (unsigned)(q_total ? (b_total * 100ull) / q_total : 0),
           dns_client_count(), cli_list, rules_all,
           cpu_usage_pct(), heap_used_pct(MALLOC_CAP_INTERNAL), heap_used_pct(MALLOC_CAP_SPIRAM),
           wifi_rssi(),
           up_n, up_buf, up_fail, up_pref, dot_pool, up_stat,
           (unsigned)sram_tot, (unsigned)sram_free, (unsigned)psram_tot, (unsigned)psram_free,
           (unsigned)(m_tbl / 1024), (unsigned)(m_pool / 1024),
           (unsigned)(m_cache / 1024), (unsigned)(m_jobs / 1024),
           dc_n, dc_hit, dc_miss, dc_fail,
           s_dns_up, s_dns_boot);

    int ffirst = 1;
    for (int i = 0; i < FILTER_N; i++) {
        if (s_filters[i].deleted) continue;
        int cnt = 0;
        char upd[40];
        src_stat(s_filters[i].url, &cnt, upd, sizeof(upd));
        APPEND("%s{\"id\":%d,\"name\":\"%s\",\"url\":\"%s\",\"count\":%d,\"updated\":\"%s\",\"on\":%d,\"builtin\":1}",
               ffirst ? "" : ",", s_filters[i].id, s_filters[i].name, s_filters[i].url,
               cnt, upd, s_filters[i].on ? 1 : 0);
        ffirst = 0;
    }
    for (int i = 0; i < s_extra_n; i++) {
        int cnt = 0;
        char upd[40];
        src_stat(s_extra[i].url, &cnt, upd, sizeof(upd));
        APPEND("%s{\"id\":%d,\"name\":\"%s\",\"url\":\"%s\",\"count\":%d,\"updated\":\"%s\",\"on\":%d,\"builtin\":0}",
               ffirst ? "" : ",", 100 + i, s_extra[i].name, s_extra[i].url, cnt, upd, s_extra[i].on ? 1 : 0);
        ffirst = 0;
    }

    APPEND("],\"custom\":{\"whitelist\":[");
    for (int i = 0; i < dns_custom_count(false); i++)
        APPEND("%s\"%s\"", i ? "," : "", dns_custom_get(false, i));
    APPEND("],\"blacklist\":[");
    for (int i = 0; i < dns_custom_count(true); i++)
        APPEND("%s\"%s\"", i ? "," : "", dns_custom_get(true, i));
    APPEND("]}}");

done:
    if (truncated) {
        heap_caps_free(buf);
        return send_json(req, "{\"error\":\"status too large\"}");
    }
    esp_err_t r = send_json(req, buf);
    heap_caps_free(buf);
    return r;
#undef APPEND
}

/* ---------- 防护开关 ---------- */

static esp_err_t h_protection(httpd_req_t *req)
{
    char body[96];
    read_body(req, body, sizeof(body));
    bool on;
    if (!body_bool(body, "on", &on)) return send_json(req, "{\"ok\":0,\"error\":\"bad request\"}");
    s_protect = on;
    cfg_set_u8(KEY_PROTECT, on ? 1 : 0);
    dns_server_set_protect(on);
    ESP_LOGI(TAG, "防护 -> %s", on ? "开" : "关");
    return send_json(req, on ? "{\"ok\":1,\"on\":true}" : "{\"ok\":1,\"on\":false}");
}

/* 新增规则源 */
static esp_err_t h_filter_add(httpd_req_t *req)
{
    char body[384];
    read_body(req, body, sizeof(body));

    char name[EXTRA_NAME] = {0}, url[EXTRA_URL] = {0};
    if (!body_str(body, "url", url, sizeof(url)) || !url[0])
        return send_json(req, "{\"ok\":0,\"error\":\"缺少地址\"}");
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0)
        return send_json(req, "{\"ok\":0,\"error\":\"地址需以 http(s):// 开头\"}");
    body_str(body, "name", name, sizeof(name));
    if (!name[0]) {
        const char *p = strstr(url, "://");
        p = p ? p + 3 : url;
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len >= sizeof(name)) len = sizeof(name) - 1;
        memcpy(name, p, len);
        name[len] = '\0';
    }
    /* 源表加锁：与规则更新的快照互斥 */
    if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
    if (s_extra_n >= EXTRA_MAX) {
        if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
        return send_json(req, "{\"ok\":0,\"error\":\"规则源已满\"}");
    }

    extra_src_t *x = &s_extra[s_extra_n];
    snprintf(x->name, sizeof(x->name), "%s", name);
    snprintf(x->url, sizeof(x->url), "%s", url);
    x->on = true;
    s_extra_n++;
    int total = s_extra_n;
    if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
    extra_save();
    ESP_LOGI(TAG, "新增规则源 %s -> %s（共 %d 条自定义）", name, url, total);

    char out[96];
    snprintf(out, sizeof(out), "{\"ok\":1,\"id\":%d}", 99 + total);
    return send_json(req, out);
}

/* ---- 地址校验：IP / 域名 / 可选端口 / tls:// 前缀 ---- */

static bool ipv4_ok(const char *s, int len)
{
    int part = 0, val = 0, digits = 0;
    if (len <= 0 || len >= 16) return false;
    for (int i = 0; i < len; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            val = val * 10 + (c - '0');
            if (++digits > 3 || val > 255) return false;
        } else if (c == '.') {
            if (digits == 0) return false;
            if (++part > 3) return false;
            val = 0; digits = 0;
        } else {
            return false;
        }
    }
    return part == 3 && digits > 0;
}

static bool host_ok(const char *s, int len)
{
    if (len <= 0 || len > 253) return false;
    if (ipv4_ok(s, len)) return true;
    int dots = 0, label = 0;
    for (int i = 0; i < len; i++) {
        char c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
            label++;
        } else if (c == '.') {
            if (label == 0) return false;
            dots++; label = 0;
        } else {
            return false;
        }
    }
    return dots >= 1 && label > 0;
}

static bool port_ok(const char *s, int len)
{
    int v = 0;
    if (len <= 0 || len > 5) return false;
    for (int i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10 + (s[i] - '0');
    }
    return v >= 1 && v <= 65535;
}

/* allow_tls: 是否接受 tls:// 前缀（上游用） */
static bool entry_ok(const char *s, int len, bool allow_tls)
{
    if (allow_tls && len > 6 && strncmp(s, "tls://", 6) == 0) {
        s += 6; len -= 6;
    }
    const char *colon = NULL;
    for (int i = 0; i < len; i++) if (s[i] == ':') colon = s + i;
    if (colon) {
        int hlen = (int)(colon - s), plen = len - hlen - 1;
        if (!host_ok(s, hlen)) return false;
        return port_ok(colon + 1, plen);
    }
    return host_ok(s, len);
}

/* 把逗号/空格分隔的列表规范化写进 out，返回条数，-1 表示格式错 */
static int clean_list(const char *raw, char *out, size_t cap, int max_n, bool allow_tls)
{
    int n = 0, cnt = 0;
    const char *p = raw;
    out[0] = '\0';
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',' || (unsigned char)*p >= 0x80 ||
               *p == ';' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t' && (unsigned char)*p < 0x80 &&
               *p != ';' && *p != '\n' && *p != '\r') p++;
        int len = (int)(p - st);
        if (!entry_ok(st, len, allow_tls)) return -1;
        if (cnt >= max_n) return -2;
        /* 只有显式写 tls:// 才走 DoT；纯域名按明文处理（固件会解析全部 A 记录并发查询） */
        int extra = 0;
        if (n + len + extra + 2 >= (int)cap) return -2;
        if (cnt) out[n++] = ',';
        memcpy(out + n, st, len);
        n += len;
        out[n] = '\0';
        cnt++;
    }
    return cnt;
}

static esp_err_t h_dns_set(httpd_req_t *req)
{
    char body[420];
    read_body(req, body, sizeof(body));

    char raw_up[200] = {0}, raw_boot[120] = {0};
    bool has_up   = strstr(body, "\"servers\"") != NULL;
    bool has_boot = strstr(body, "\"boot\"") != NULL;
    if (has_up)   body_str(body, "servers", raw_up, sizeof(raw_up));
    if (has_boot) body_str(body, "boot", raw_boot, sizeof(raw_boot));
    if (!has_up && !has_boot)
        return send_json(req, "{\"ok\":0,\"error\":\"缺少地址\"}");

    char up[DNS_UP_MAX] = {0}, boot[DNS_BOOT_MAX] = {0};

    if (has_up) {
        int r = clean_list(raw_up, up, sizeof(up), 4, true);
        if (r == -1) return send_json(req, "{\"ok\":0,\"error\":\"上游 DNS 格式不对\"}");
        if (r == -2) return send_json(req, "{\"ok\":0,\"error\":\"上游最多 4 个\"}");
        /* r == 0：清空，表示不指定，保持空 */
    } else {
        snprintf(up, sizeof(up), "%s", s_dns_up);
    }

    if (has_boot) {
        int r = clean_list(raw_boot, boot, sizeof(boot), 4, false);
        if (r == -1) return send_json(req, "{\"ok\":0,\"error\":\"解析 DNS 格式不对\"}");
        if (r == -2) return send_json(req, "{\"ok\":0,\"error\":\"解析 DNS 最多 4 个\"}");
        /* r == 0：清空，表示不指定，保持空 */
    } else {
        snprintf(boot, sizeof(boot), "%s", s_dns_boot);
    }

    snprintf(s_dns_up, sizeof(s_dns_up), "%s", up);
    snprintf(s_dns_boot, sizeof(s_dns_boot), "%s", boot);
    if (!cfg_set_str(DNS_UP_KEY, s_dns_up) || !cfg_set_str(DNS_BOOT_KEY, s_dns_boot))
        return send_json(req, "{\"ok\":0,\"error\":\"写入失败\"}");
    ESP_LOGI(TAG, "上游 DNS -> %s｜解析 DNS -> %s", s_dns_up, s_dns_boot);
    static char out[DNS_UP_MAX + DNS_BOOT_MAX + 40];
    snprintf(out, sizeof(out), "{\"ok\":1,\"up\":\"%.*s\",\"boot\":\"%.*s\"}",
             DNS_UP_MAX - 1, s_dns_up, DNS_BOOT_MAX - 1, s_dns_boot);
    return send_json(req, out);
}

/* 删除规则源：内置源标记删除（存 NVS），自定义源直接摘掉 */
static esp_err_t h_filter_del(httpd_req_t *req)
{
    char body[96];
    read_body(req, body, sizeof(body));
    int id = -1;
    if (!body_int(body, "id", &id)) return send_json(req, "{\"ok\":0,\"error\":\"bad request\"}");

    if (id >= 0 && id < FILTER_N) {
        if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
        s_filters[id].deleted = true;
        if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
        src_store_save();
        ESP_LOGI(TAG, "删除内置规则源 %s", s_filters[id].name);
        return send_json(req, "{\"ok\":1}");
    }

    if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
    if (id < 100 || id >= 100 + s_extra_n) {
        if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
        return send_json(req, "{\"ok\":0,\"error\":\"不可删除\"}");
    }

    int k = id - 100;
    for (int i = k; i < s_extra_n - 1; i++) s_extra[i] = s_extra[i + 1];
    s_extra_n--;
    int left = s_extra_n;
    if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
    extra_save();
    ESP_LOGI(TAG, "删除自定义规则源，剩 %d 条", left);
    return send_json(req, "{\"ok\":1}");
}

/* 编辑规则源：改名称 / 改 URL */
static esp_err_t h_filter_edit(httpd_req_t *req)
{
    char body[420];
    read_body(req, body, sizeof(body));
    int id = -1;
    if (!body_int(body, "id", &id)) return send_json(req, "{\"ok\":0,\"error\":\"bad request\"}");

    char name[40] = {0}, url[192] = {0};
    bool has_name = body_str(body, "name", name, sizeof(name));
    bool has_url  = body_str(body, "url", url, sizeof(url));
    if (!has_name && !has_url) return send_json(req, "{\"ok\":0,\"error\":\"没有要改的内容\"}");
    if (has_url && strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0)
        return send_json(req, "{\"ok\":0,\"error\":\"地址要以 http(s):// 开头\"}");
    if (has_name && name[0] == '\0') has_name = false;

    if (id >= 0 && id < FILTER_N) {
        if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
        if (has_name) snprintf(s_filters[id].name, sizeof(s_filters[id].name), "%s", name);
        if (has_url)  snprintf(s_filters[id].url, sizeof(s_filters[id].url), "%s", url);
        if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
        src_store_save();
        ESP_LOGI(TAG, "编辑规则源 %s -> %s", s_filters[id].name, s_filters[id].url);
        return send_json(req, "{\"ok\":1}");
    }
    if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
    if (id >= 100 && id < 100 + s_extra_n) {
        extra_src_t *e = &s_extra[id - 100];
        if (has_name) snprintf(e->name, sizeof(e->name), "%s", name);
        if (has_url)  snprintf(e->url, sizeof(e->url), "%s", url);
        if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
        extra_save();
        ESP_LOGI(TAG, "编辑自定义规则源 %s", e->name);
        return send_json(req, "{\"ok\":1}");
    }
    if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
    return send_json(req, "{\"ok\":0,\"error\":\"not found\"}");
}

/* ---------- 规则源开关 ---------- */

static esp_err_t h_filter_toggle(httpd_req_t *req)
{
    char body[96];
    read_body(req, body, sizeof(body));
    int id = -1;
    bool on = false;
    if (!body_int(body, "id", &id) || !body_bool(body, "on", &on))
        return send_json(req, "{\"ok\":0,\"error\":\"bad request\"}");
    if (s_src_mux) xSemaphoreTakeRecursive(s_src_mux, portMAX_DELAY);
    for (int i = 0; i < FILTER_N; i++) {
        if (s_filters[i].id == id) {
            s_filters[i].on = on;
            if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
            src_store_save();
            ESP_LOGI(TAG, "规则源 %s -> %s", s_filters[i].name, on ? "开" : "关");
            return send_json(req, "{\"ok\":1}");
        }
    }
    if (id >= 100 && id < 100 + s_extra_n) {
        s_extra[id - 100].on = on;
        if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
        extra_save();
        ESP_LOGI(TAG, "规则源 %s -> %s", s_extra[id - 100].name, on ? "开" : "关");
        return send_json(req, "{\"ok\":1}");
    }
    if (s_src_mux) xSemaphoreGiveRecursive(s_src_mux);
    return send_json(req, "{\"ok\":0,\"error\":\"not found\"}");
}

/* ---------- 自定义名单 ---------- */

static esp_err_t h_custom_add(httpd_req_t *req)
{
    char body[256];
    read_body(req, body, sizeof(body));

    char list[16] = {0}, domain[DOMAIN_MAX] = {0};
    if (!body_str(body, "list", list, sizeof(list)) ||
        !body_str(body, "domain", domain, sizeof(domain)))
        return send_json(req, "{\"ok\":0,\"error\":\"参数缺失\"}");

    norm_domain(domain);
    if (!domain_valid(domain)) return send_json(req, "{\"ok\":0,\"error\":\"域名格式不对\"}");

    bool is_bl = (strcmp(list, "blacklist") == 0);
    esp_err_t e = dns_custom_add(is_bl, domain);
    if (e == ESP_ERR_NO_MEM)
        return send_json(req, "{\"ok\":0,\"error\":\"名单已满\"}");
    if (e != ESP_OK)
        return send_json(req, "{\"ok\":0,\"error\":\"保存失败\"}");
    ESP_LOGI(TAG, "%s 添加 %s（共 %d 条）", is_bl ? "黑名单" : "白名单", domain,
             dns_custom_count(is_bl));

    char out[160];
    snprintf(out, sizeof(out), "{\"ok\":1,\"domain\":\"%s\"}", domain);
    return send_json(req, out);
}

static esp_err_t h_custom_del(httpd_req_t *req)
{
    char body[256];
    read_body(req, body, sizeof(body));

    char list[16] = {0}, domain[DOMAIN_MAX] = {0};
    if (!body_str(body, "list", list, sizeof(list)) ||
        !body_str(body, "domain", domain, sizeof(domain)))
        return send_json(req, "{\"ok\":0,\"error\":\"参数缺失\"}");
    norm_domain(domain);

    bool is_bl = (strcmp(list, "blacklist") == 0);
    if (dns_custom_del(is_bl, domain) != ESP_OK)
        return send_json(req, "{\"ok\":0,\"error\":\"未找到\"}");
    ESP_LOGI(TAG, "%s 删除 %s（剩 %d 条）", is_bl ? "黑名单" : "白名单", domain,
             dns_custom_count(is_bl));
    return send_json(req, "{\"ok\":1}");
}

/* ---------- 规则更新 ---------- */

static esp_err_t h_rules_update(httpd_req_t *req)
{
    if (rules_update_busy())
        return send_json(req, "{\"ok\":0,\"error\":\"正在更新中\"}");
    rules_update_request();
    return send_json(req, "{\"ok\":1,\"msg\":\"开始更新\"}");
}

static esp_err_t h_rules_status(httpd_req_t *req)
{
    char out[256];
    const char *st = rules_update_stage();
    const char *er = rules_update_err();
    int rxb = 0, rxa = 0;
    dns_server_regex_stats(&rxb, &rxa);
    snprintf(out, sizeof(out),
             "{\"busy\":%d,\"pct\":%d,\"stage\":\"%s\",\"err\":\"%s\","
             "\"block\":%lu,\"allow\":%lu,\"rx_block\":%d,\"rx_allow\":%d,\"updated\":%lu}",
             rules_update_busy() ? 1 : 0, rules_update_pct(),
             st ? st : "", er ? er : "",
             (unsigned long)rules_store_block_n(),
             (unsigned long)rules_store_allow_n(),
             rxb, rxa,
             (unsigned long)rules_store_updated());
    return send_json(req, out);
}

/* ---------- 内部内存明细 ---------- */

/* ---------- OTA 升级：raw body 流式写备用分区 ---------- */
static esp_err_t h_ota(httpd_req_t *req)
{
    const esp_partition_t *upd = esp_ota_get_next_update_partition(NULL);
    if (!upd) return send_json(req, "{\"error\":\"没有可写的 OTA 分区\"}");
    if (req->content_len <= 0 || req->content_len > (int)upd->size)
        return send_json(req, "{\"error\":\"文件大小不合法\"}");

    uint8_t *buf = heap_caps_malloc(4096, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = malloc(4096);
    if (!buf) return send_json(req, "{\"error\":\"内存不足\"}");

    ESP_LOGW(TAG, "OTA 开始：%u 字节 → %s", (unsigned)req->content_len, upd->label);

    esp_ota_handle_t h = 0;
    esp_err_t err = esp_ota_begin(upd, req->content_len, &h);
    if (err != ESP_OK) {
        free(buf);
        ESP_LOGE(TAG, "esp_ota_begin 失败 %s", esp_err_to_name(err));
        return send_json(req, "{\"error\":\"ota_begin\"}");
    }

    int left = req->content_len;
    while (left > 0) {
        int want = left > 4096 ? 4096 : left;
        int r = httpd_req_recv(req, (char *)buf, want);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) {
            esp_ota_abort(h);
            free(buf);
            ESP_LOGE(TAG, "OTA 接收中断，剩 %d 字节", left);
            return ESP_FAIL;
        }
        err = esp_ota_write(h, buf, (size_t)r);
        if (err != ESP_OK) {
            esp_ota_abort(h);
            free(buf);
            ESP_LOGE(TAG, "esp_ota_write 失败 %s", esp_err_to_name(err));
            return send_json(req, "{\"error\":\"write\"}");
        }
        left -= r;
    }
    free(buf);

    err = esp_ota_end(h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "镜像校验失败 %s", esp_err_to_name(err));
        return send_json(req, "{\"error\":\"镜像校验失败\"}");
    }
    err = esp_ota_set_boot_partition(upd);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "设置启动分区失败 %s", esp_err_to_name(err));
        return send_json(req, "{\"error\":\"setboot\"}");
    }

    ESP_LOGW(TAG, "OTA 完成，重启进入 %s", upd->label);
    httpd_resp_set_type(req, "text/plain");
    httpd_resp_sendstr(req, "ok");
    vTaskDelay(pdMS_TO_TICKS(800));
    esp_restart();
    return ESP_OK;
}

/* ---------- 清除统计 / 缓存 / 客户端 ---------- */
static esp_err_t h_clear(httpd_req_t *req)
{
    dstats_clear();
    dns_cache_clear();
    dns_client_clear();
    ESP_LOGW(TAG, "数据已清除");
    httpd_resp_set_type(req, "text/plain");
    return httpd_resp_sendstr(req, "ok");
}

/* ---------- 域名排行（拦截 / 上游无应答 / 上游返回 0.0.0.0） ---------- */
static esp_err_t h_top(httpd_req_t *req)
{
    static char buf[2048];
    size_t n = 0;
    int w;

    w = snprintf(buf + n, sizeof(buf) - n, "{\"blocked\":");
    n += (size_t)w;
    w = dstats_top(STATS_KIND_BLOCK, buf + n, sizeof(buf) - n, 10);
    n += (size_t)w;
    if (n < sizeof(buf) - 32) {
        w = snprintf(buf + n, sizeof(buf) - n, ",\"fail\":");
        n += (size_t)w;
        w = dstats_top(STATS_KIND_FAIL, buf + n, sizeof(buf) - n, 10);
        n += (size_t)w;
    }
    if (n < sizeof(buf) - 32) {
        w = snprintf(buf + n, sizeof(buf) - n, ",\"upb\":");
        n += (size_t)w;
        w = dstats_top(STATS_KIND_UPBLOCK, buf + n, sizeof(buf) - n, 10);
        n += (size_t)w;
    }
    if (n < sizeof(buf) - 2) {
        w = snprintf(buf + n, sizeof(buf) - n, "}");
        n += (size_t)w;
    }
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;

    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, n);
}

/* ---------- 单个客户端的最近查询记录 ----------
   GET /api/client?ip=192.168.0.161  →  [{"t":1733,"ip":"..","d":"a.com","b":1},...] */
static esp_err_t h_client(httpd_req_t *req)
{
    const size_t cap = 20480;
    char *buf = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = heap_caps_malloc(cap, MALLOC_CAP_8BIT);
    if (!buf) return send_json(req, "{\"error\":\"oom\"}");

    char qs[96] = {0}, ip[24] = {0};
    size_t ql = httpd_req_get_url_query_len(req);
    if (ql > 0 && ql < sizeof(qs) &&
        httpd_req_get_url_query_str(req, qs, sizeof(qs)) == ESP_OK)
        httpd_query_key_value(qs, "ip", ip, sizeof(ip));

    buf[0] = '[';
    dns_qlog_dump(ip, buf + 1, cap - 3);
    size_t sl = strlen(buf + 1);
    buf[1 + sl] = ']';
    buf[2 + sl] = '\0';

    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t r = httpd_resp_send(req, buf, HTTPD_RESP_USE_STRLEN);
    heap_caps_free(buf);
    return r;
}

/* ---------- 自定义规则整段文本 ---------- */
static int json_unescape_str(const char *body, const char *key, char *out, size_t cap)
{
    char pat[32];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return -1;
    p = strchr(p + strlen(pat), ':');
    if (!p) return -1;
    p = strchr(p, '"');
    if (!p) return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) {
            char c = p[1];
            p += 2;
            if (c == 'n') out[i++] = '\n';
            else if (c == 'r') { }
            else if (c == 't') out[i++] = '\t';
            else if (c == 'u') { p += 4; }
            else out[i++] = c;
            continue;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (int)i;
}

/* GET /api/custom/text → {"text":"...","bl":n,"wl":m} */
static esp_err_t h_custom_text_get(httpd_req_t *req)
{
    const size_t tcap = 16384, ocap = 24576;
    char *t = heap_caps_malloc(tcap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!t) t = heap_caps_malloc(tcap, MALLOC_CAP_8BIT);
    char *o = heap_caps_malloc(ocap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!o) o = heap_caps_malloc(ocap, MALLOC_CAP_8BIT);
    if (!t || !o) {
        if (t) heap_caps_free(t);
        if (o) heap_caps_free(o);
        return send_json(req, "{\"error\":\"oom\"}");
    }

    dns_custom_text_get(t, tcap);
    size_t w = 0;
    w += (size_t)snprintf(o + w, ocap - w, "{\"bl\":%d,\"wl\":%d,\"text\":\"",
                          dns_custom_count(true), dns_custom_count(false));
    for (const char *p = t; *p && w + 8 < ocap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\n')      { o[w++] = '\\'; o[w++] = 'n'; }
        else if (c == '\r') { }
        else if (c == '\t') { o[w++] = '\\'; o[w++] = 't'; }
        else if (c == '"')  { o[w++] = '\\'; o[w++] = '"'; }
        else if (c == '\\') { o[w++] = '\\'; o[w++] = '\\'; }
        else if (c < 0x20)  { }
        else o[w++] = (char)c;
    }
    o[w++] = '"';
    o[w++] = '}';
    o[w] = '\0';

    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t r = httpd_resp_send(req, o, HTTPD_RESP_USE_STRLEN);
    heap_caps_free(t);
    heap_caps_free(o);
    return r;
}

/* POST /api/custom/text  {"text":"..."} */
static esp_err_t h_custom_text_post(httpd_req_t *req)
{
    const size_t cap = 16384;
    char *body = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!body) body = heap_caps_malloc(cap, MALLOC_CAP_8BIT);
    char *txt = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!txt) txt = heap_caps_malloc(cap, MALLOC_CAP_8BIT);
    if (!body || !txt) {
        if (body) heap_caps_free(body);
        if (txt) heap_caps_free(txt);
        return send_json(req, "{\"ok\":0,\"error\":\"内存不足\"}");
    }
    if (read_body(req, body, cap) <= 0) {
        heap_caps_free(body);
        heap_caps_free(txt);
        return send_json(req, "{\"ok\":0,\"error\":\"内容为空\"}");
    }
    if (json_unescape_str(body, "text", txt, cap) < 0) txt[0] = '\0';

    int bl = 0, wl = 0, rx = 0;
    esp_err_t e = dns_custom_text_set(txt, &bl, &wl, &rx);
    heap_caps_free(body);
    heap_caps_free(txt);

    if (e == ESP_ERR_NO_MEM) return send_json(req, "{\"ok\":0,\"error\":\"名单已满或内存不足\"}");
    if (e != ESP_OK)         return send_json(req, "{\"ok\":0,\"error\":\"保存失败\"}");

    char out[96];
    snprintf(out, sizeof(out), "{\"ok\":1,\"bl\":%d,\"wl\":%d,\"rx\":%d}", bl, wl, rx);
    return send_json(req, out);
}

static esp_err_t h_mem(httpd_req_t *req)
{
    char *out = heap_caps_malloc(2560, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!out) return send_json(req, "{\"error\":\"oom\"}");
    TaskStatus_t *ts = heap_caps_malloc(sizeof(TaskStatus_t) * 20,
                                        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    size_t n = 0, cap = 2560;
    multi_heap_info_t hi;
    heap_caps_get_info(&hi, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);

    n += snprintf(out + n, cap - n,
        "{\"int\":{\"tot\":%u,\"free\":%u,\"min\":%u,\"big\":%u,\"blk\":%u,\"allocc\":%u},",
        (unsigned)((hi.total_free_bytes + hi.total_allocated_bytes) / 1024),
        (unsigned)(hi.total_free_bytes / 1024),
        (unsigned)(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) / 1024),
        (unsigned)(hi.largest_free_block / 1024),
        (unsigned)hi.allocated_blocks,
        (unsigned)hi.total_allocated_bytes);

    UBaseType_t cnt = 0;
    if (ts) cnt = uxTaskGetSystemState(ts, 20, NULL);
    n += snprintf(out + n, cap - n, "\"tasks\":[");
    for (UBaseType_t i = 0; i < cnt; i++) {
        if (n > cap - 200) break;
        n += snprintf(out + n, cap - n, "%s{\"n\":\"%s\",\"p\":%u,\"left\":%u}",
                      i ? "," : "", ts[i].pcTaskName,
                      (unsigned)ts[i].uxCurrentPriority,
                      (unsigned)(ts[i].usStackHighWaterMark * sizeof(StackType_t)));
    }
    n += snprintf(out + n, cap - n, "]}");

    httpd_resp_set_type(req, "application/json");
    esp_err_t r = httpd_resp_send(req, out, n);
    if (ts) heap_caps_free(ts);
    heap_caps_free(out);
    return r;
}

/* ---------- 注册 ---------- */

static const httpd_uri_t U_INDEX  = { .uri = "/",                  .method = HTTP_GET,  .handler = h_index };
static const httpd_uri_t U_STATUS = { .uri = "/api/status",        .method = HTTP_GET,  .handler = h_status };
static const httpd_uri_t U_PROT   = { .uri = "/api/protection",    .method = HTTP_POST, .handler = h_protection };
static const httpd_uri_t U_FTOG   = { .uri = "/api/filters/toggle",.method = HTTP_POST, .handler = h_filter_toggle };
static const httpd_uri_t U_FADD   = { .uri = "/api/filters/add",   .method = HTTP_POST, .handler = h_filter_add };
static const httpd_uri_t U_DSET   = { .uri = "/api/dns/set",       .method = HTTP_POST, .handler = h_dns_set };
static const httpd_uri_t U_FDEL   = { .uri = "/api/filters/del",   .method = HTTP_POST, .handler = h_filter_del };
static const httpd_uri_t U_FEDIT  = { .uri = "/api/filters/edit",  .method = HTTP_POST, .handler = h_filter_edit };
static const httpd_uri_t U_CADD   = { .uri = "/api/custom/add",    .method = HTTP_POST, .handler = h_custom_add };
static const httpd_uri_t U_CDEL   = { .uri = "/api/custom/del",    .method = HTTP_POST, .handler = h_custom_del };
static const httpd_uri_t U_RUPD   = { .uri = "/api/rules/update",  .method = HTTP_POST, .handler = h_rules_update };
static const httpd_uri_t U_RSTA   = { .uri = "/api/rules/status",  .method = HTTP_GET,  .handler = h_rules_status };
static const httpd_uri_t U_MEM    = { .uri = "/api/mem",           .method = HTTP_GET,  .handler = h_mem };
static const httpd_uri_t U_OTA    = { .uri = "/api/ota",           .method = HTTP_POST, .handler = h_ota };
static const httpd_uri_t U_CLEAR  = { .uri = "/api/data/clear",    .method = HTTP_POST, .handler = h_clear };
static const httpd_uri_t U_TOP    = { .uri = "/api/top",           .method = HTTP_GET,  .handler = h_top };
static const httpd_uri_t U_CLIENT = { .uri = "/api/client",        .method = HTTP_GET,  .handler = h_client };
static const httpd_uri_t U_CTXT   = { .uri = "/api/custom/text",   .method = HTTP_GET,  .handler = h_custom_text_get };
static const httpd_uri_t U_CSET   = { .uri = "/api/custom/text",   .method = HTTP_POST, .handler = h_custom_text_post };

bool dns_protection_enabled(void) { return s_protect; }

esp_err_t admin_web_start(void)
{
    s_boot_us = esp_timer_get_time();

    uint8_t v = 1;
    if (cfg_get_u8(KEY_PROTECT, &v)) s_protect = (v != 0);
    s_src_mux = xSemaphoreCreateRecursiveMutex();
    filters_init();
    {
        uint8_t fv = 0;
        bool fresh = !cfg_get_u8(KEY_FL_VER, &fv) || fv != FL_VER;
        /* 布局变了：先按源码默认重建，再落盘覆盖旧的槽位记录 */
        s_src_layout_reset = fresh;
        filters_load();
        if (fresh) {
            cfg_set_u8(KEY_FL_VER, FL_VER);
            src_store_save();
            ESP_LOGI(TAG, "规则源布局升级到 v%d，已按源码重建 %d 条内置源", FL_VER, FILTER_N);
        }
    }
    extra_load();
    if (!cfg_get_str(DNS_UP_KEY, s_dns_up, sizeof(s_dns_up)) || !s_dns_up[0])
        snprintf(s_dns_up, sizeof(s_dns_up), DNS_DEF_UP);
    if (!cfg_get_str(DNS_BOOT_KEY, s_dns_boot, sizeof(s_dns_boot)) || !s_dns_boot[0])
        snprintf(s_dns_boot, sizeof(s_dns_boot), DNS_DEF_BOOT);
    /* 留空即走内置默认：键不存在或存的是空串，都回退到 DNS_DEF_* */

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 48;     /* 后台 16 + 配网门户 18，留余量 */
    cfg.lru_purge_enable = true;
    cfg.stack_size = 6144;
    cfg.max_open_sockets = 3;      /* 单用户管理页，省下 socket 给上游并发 */

    httpd_handle_t srv = NULL;
    esp_err_t e = httpd_start(&srv, &cfg);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start 失败: %s", esp_err_to_name(e));
        return e;
    }

    httpd_register_uri_handler(srv, &U_INDEX);
    httpd_register_uri_handler(srv, &U_STATUS);
    httpd_register_uri_handler(srv, &U_PROT);
    httpd_register_uri_handler(srv, &U_FTOG);
    httpd_register_uri_handler(srv, &U_FADD);
    httpd_register_uri_handler(srv, &U_DSET);
    httpd_register_uri_handler(srv, &U_FDEL);
    httpd_register_uri_handler(srv, &U_FEDIT);
    httpd_register_uri_handler(srv, &U_CADD);
    httpd_register_uri_handler(srv, &U_CDEL);
    httpd_register_uri_handler(srv, &U_RUPD);
    httpd_register_uri_handler(srv, &U_RSTA);
    httpd_register_uri_handler(srv, &U_MEM);
    httpd_register_uri_handler(srv, &U_OTA);
    httpd_register_uri_handler(srv, &U_CLEAR);
    httpd_register_uri_handler(srv, &U_TOP);
    httpd_register_uri_handler(srv, &U_CLIENT);
    httpd_register_uri_handler(srv, &U_CTXT);
    httpd_register_uri_handler(srv, &U_CSET);

    /* 配网门户挂在同一实例上（/wifi、/scan、/submit …） */
    portal_web_register(srv);

    /* 规则：读分区统计，并注册开机一次 + 每天 12:00 的更新调度 */
    rules_store_init();
    dstats_init();
    /* 源列表不再启动时固定：调度每次更新前回调页面模块现取 */
    rules_sched_start(admin_rules_src_snapshot);

    ESP_LOGI(TAG, "后台已启动：http://192.168.4.1/");
    return ESP_OK;
}

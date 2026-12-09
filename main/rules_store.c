/*
 * rules_store.c —— 规则下载、去重、落 rules 分区
 *
 * 规格（按需求定稿）：
 *   1. 规则一律存进 rules 分区（label "rules"，4MB，裸分区读写，不用文件系统）
 *   2. 去重按整条规则完全一致比较（排序去重），不做域名归一、不用哈希
 *   3. 白名单（@@ 开头的整行）单独存一段，供 DNS 引擎直通解析
 *   4. 开机联网后更新一次，之后固定每天 12:00 更新一次
 */
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "esp_crc.h"
#include "esp_timer.h"
#include "nvs.h"

#include "rules_store.h"
#include "wifi_prov.h"
#include "dns_server.h"

#define TAG "rules"

#define HDR_MAGIC   0x52534E44u     /* "DNSR" */
#define HDR_VER     2
#define HDR_VER_OLD 1
#define HDR_BAK_RSV 0x100000u       /* 分区尾部预留 1MB：写前备份上一版，掉电可回滚 */
#define RULE_MAX_N  300000u

#define POOL_MAX    (3u * 1024 * 1024)  /* 域名原文池，PSRAM */
#define IDX_MAX     RULE_MAX_N          /* 最多收 30 万条 */
#define RULE_LINE_MAX 512
#define SRC_MAX     16

/* ---------------- 分区与状态 ---------------- */

/* v2：带数据 CRC 和序号；头最后写，掉电由备份回滚 */
typedef struct {
    uint32_t magic;
    uint16_t ver;
    uint16_t rsv;
    uint32_t seq;
    uint32_t block_n;
    uint32_t allow_n;
    uint32_t data_len;
    uint32_t updated;
    uint32_t data_crc;   /* 数据区 CRC32，用于识别半写 */
    uint32_t hdr_crc;    /* 本结构前 32 字节 CRC32 */
} rules_hdr_t;

/* v1：旧格式，仅用于读回与备份识别 */
typedef struct {
    uint32_t magic;
    uint16_t ver;
    uint16_t rsv;
    uint32_t block_n;
    uint32_t allow_n;
    uint32_t data_len;
    uint32_t updated;
    uint32_t crc;
    uint32_t rsv2;
} rules_hdr_v1_t;

static const esp_partition_t *s_part = NULL;
static rules_hdr_t s_hdr = { 0 };

static char     *s_pool = NULL;
static uint32_t *s_idx  = NULL;
static uint32_t  s_cnt  = 0;
static size_t    s_used = 0;

static volatile bool s_busy = false;
static volatile int  s_pct  = 0;
static char s_stage[48] = "";
static char s_err[64]   = "";

static rules_src_rec_t s_src[SRC_MAX];
static int         s_src_n = 0;
static rules_src_provider_t s_src_provider = NULL;

/* ---------------- 工具 ---------------- */

static uint32_t crc_hdr(const rules_hdr_t *h)
{
    /* 覆盖 magic/ver/seq/block/allow/len/updated/data_crc 共 32 字节 */
    return esp_crc32_le(0, (const uint8_t *)h, 32);
}

/* 分区内数据区 CRC（4KB 分块，避免大缓冲） */
static uint32_t crc_flash(uint32_t off, uint32_t len)
{
    uint8_t buf[2048];
    uint32_t crc = 0;
    while (len) {
        size_t n = len > sizeof(buf) ? sizeof(buf) : len;
        if (esp_partition_read(s_part, off, buf, n) != ESP_OK) return 0;
        crc = esp_crc32_le(crc, buf, (uint32_t)n);
        off += n;
        len -= (uint32_t)n;
    }
    return crc;
}

static bool hdr_v2_ok(const rules_hdr_t *h)
{
    if (h->magic != HDR_MAGIC || h->ver != HDR_VER) return false;
    if (h->hdr_crc != crc_hdr(h)) return false;
    if (h->data_len == 0) return false;
    if ((uint64_t)h->data_len + sizeof(rules_hdr_t) + HDR_BAK_RSV > s_part->size) return false;
    if ((uint64_t)h->block_n + h->allow_n > RULE_MAX_N) return false;
    return true;
}

static bool hdr_v1_ok(const rules_hdr_v1_t *h)
{
    return h->magic == HDR_MAGIC && h->ver == HDR_VER_OLD &&
           h->crc == (h->block_n ^ h->allow_n ^ h->data_len) &&
           (h->block_n + h->allow_n) > 0;
}

/* 主区坏了就从分区尾部备份恢复：先擦主区，再按 4KB 块搬回 */
static bool restore_from_backup(void)
{
    if (!s_part || s_part->size <= HDR_BAK_RSV + 4096) return false;
    uint32_t bak = s_part->size - HDR_BAK_RSV;

    uint8_t base[sizeof(rules_hdr_t)];
    if (esp_partition_read(s_part, bak, base, sizeof(base)) != ESP_OK) return false;

    size_t blen = 0;
    rules_hdr_t bh;
    memcpy(&bh, base, sizeof(bh));
    if (hdr_v2_ok(&bh)) {
        if (crc_flash(bak + sizeof(bh), bh.data_len) != bh.data_crc) return false;
        blen = sizeof(bh) + bh.data_len;
    } else {
        rules_hdr_v1_t b1;
        memcpy(&b1, base, sizeof(b1));
        if (!hdr_v1_ok(&b1)) return false;
        blen = sizeof(b1) + b1.data_len;
    }
    size_t er = (blen + 4095u) & ~(size_t)4095u;
    if (er > s_part->size - HDR_BAK_RSV) return false;

    uint8_t buf[2048];
    esp_err_t e = esp_partition_erase_range(s_part, 0, er);
    for (size_t off = 0; e == ESP_OK && off < blen; ) {
        size_t n = (blen - off) > sizeof(buf) ? sizeof(buf) : (blen - off);
        e = esp_partition_read(s_part, bak + off, buf, n);
        if (e == ESP_OK) e = esp_partition_write(s_part, off, buf, n);
        off += n;
    }
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "从备份恢复失败：%s", esp_err_to_name(e));
        return false;
    }
    ESP_LOGW(TAG, "主区不完整，已从尾部备份恢复 %u 字节", (unsigned)blen);
    return true;
}

static bool load_main(void)
{
    uint8_t raw[sizeof(rules_hdr_t)];
    if (esp_partition_read(s_part, 0, raw, sizeof(raw)) != ESP_OK) return false;

    rules_hdr_t h;
    memcpy(&h, raw, sizeof(h));
    if (hdr_v2_ok(&h) && crc_flash(sizeof(h), h.data_len) == h.data_crc) {
        s_hdr = h;
        return true;
    }
    rules_hdr_v1_t h1;
    memcpy(&h1, raw, sizeof(h1));
    if (hdr_v1_ok(&h1)) {
        memset(&s_hdr, 0, sizeof(s_hdr));
        s_hdr.magic = HDR_MAGIC;
        s_hdr.ver = HDR_VER_OLD;
        s_hdr.block_n = h1.block_n;
        s_hdr.allow_n = h1.allow_n;
        s_hdr.data_len = h1.data_len;
        s_hdr.updated = h1.updated;
        return true;
    }
    return false;
}

esp_err_t rules_store_init(void)
{
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                      ESP_PARTITION_SUBTYPE_DATA_SPIFFS, "rules");
    if (!s_part) {
        ESP_LOGE(TAG, "找不到 rules 分区");
        return ESP_ERR_NOT_FOUND;
    }
    if (load_main()) {
        ESP_LOGD(TAG, "rules 分区已有：拦截 %lu / 白名单 %lu（头版本 v%u）",
                 (unsigned long)s_hdr.block_n, (unsigned long)s_hdr.allow_n,
                 (unsigned)s_hdr.ver);
        return ESP_OK;
    }

    /* 头或数据 CRC 对不上：多半是更新中掉电，用分区尾部备份回滚 */
    if (restore_from_backup() && load_main()) {
        ESP_LOGW(TAG, "已回滚到上一版：拦截 %lu / 白名单 %lu",
                 (unsigned long)s_hdr.block_n, (unsigned long)s_hdr.allow_n);
        return ESP_OK;
    }

    memset(&s_hdr, 0, sizeof(s_hdr));
    s_hdr.magic = HDR_MAGIC;
    s_hdr.ver = HDR_VER;
    ESP_LOGD(TAG, "rules 分区为空（偏移 0x%lx，大小 %luKB）",
             (unsigned long)s_part->address, (unsigned long)(s_part->size / 1024));
    return ESP_OK;
}

uint32_t rules_store_block_n(void) { return s_hdr.block_n; }
uint32_t rules_store_allow_n(void) { return s_hdr.allow_n; }
uint32_t rules_store_updated(void) { return s_hdr.updated; }

bool        rules_update_busy(void)  { return s_busy; }
int         rules_update_pct(void)   { return s_pct; }
const char *rules_update_stage(void) { return s_stage; }
const char *rules_update_err(void)   { return s_err; }

static void stage(const char *fmt, const char *arg)
{
    if (arg) snprintf(s_stage, sizeof(s_stage), fmt, arg);
    else     snprintf(s_stage, sizeof(s_stage), "%s", fmt);
}

/* ---------------- 单源统计（供页面显示真实条数/时间） ---------------- */

static uint32_t url_hash(const char *s)
{
    uint32_t h = 2166136261u;
    while (*s) { h ^= (uint8_t)*s++; h *= 16777619u; }
    return h;
}

void rules_stat_set(const char *url, uint32_t count, uint32_t ts)
{
    nvs_handle_t h;
    if (nvs_open("dns", NVS_READWRITE, &h) != ESP_OK) return;
    char k[16];
    snprintf(k, sizeof(k), "sr_%08lx", (unsigned long)url_hash(url));
    uint32_t v[2] = { count, ts };
    if (nvs_set_blob(h, k, v, sizeof(v)) != ESP_OK ||
        nvs_commit(h) != ESP_OK)
        ESP_LOGW(TAG, "单源统计写入失败 %s", k);
    nvs_close(h);
}

bool rules_stat_get(const char *url, uint32_t *count, uint32_t *ts)
{
    nvs_handle_t h;
    if (nvs_open("dns", NVS_READONLY, &h) != ESP_OK) return false;
    char k[16];
    snprintf(k, sizeof(k), "sr_%08lx", (unsigned long)url_hash(url));
    uint32_t v[2] = { 0, 0 };
    size_t len = sizeof(v);
    esp_err_t e = nvs_get_blob(h, k, v, &len);
    nvs_close(h);
    if (e != ESP_OK || len != sizeof(v)) return false;
    *count = v[0];
    *ts    = v[1];
    return true;
}

/* ---------------- 域名池 ---------------- */

static bool pool_add(const char *d, int len, int allow)
{
    if (s_cnt >= IDX_MAX) return false;
    if (s_used + (size_t)len + 1 > POOL_MAX) return false;
    uint32_t off = (uint32_t)s_used;
    memcpy(s_pool + s_used, d, (size_t)len);
    s_pool[s_used + len] = '\0';
    s_used += (size_t)len + 1;
    s_idx[s_cnt++] = (off << 1) | (allow ? 1u : 0u);
    return true;
}

static int cmp_idx(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    if ((x & 1u) != (y & 1u)) return (x & 1u) ? 1 : -1;   /* 拦截在前，白名单在后 */
    return strcmp(s_pool + (x >> 1), s_pool + (y >> 1));
}

/* ---------------- 行解析 ---------------- */

/* 取一行：去两端空白，丢弃空行与注释行；规则本身原样保留
   （去重按整行完全一致比较，不做域名归一） */
static bool parse_line(char *s, int len, char *out, int *out_len, int *allow)
{
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t')) s[--len] = '\0';
    int i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i >= len) return false;
    s += i; len -= i;
    if (len < 3) return false;
    if (s[0] == '!' || s[0] == '#' || s[0] == '[' || s[0] == ';') return false;

    *allow = (s[0] == '@' && s[1] == '@') ? 1 : 0;

    /* 超长行截断会造出一条看似合法的错误规则，直接丢弃 */
    if (len > 250) return false;
    memcpy(out, s, (size_t)len);
    *out_len = len;
    return true;
}
/* ---------------- 下载一个源 ---------------- */

static char s_line[RULE_LINE_MAX];
static int  s_ll    = 0;        /* 行缓冲里已有字节数（跨分段保留） */
static uint32_t s_added = 0;    /* 本次 fetch 解析出的规则条数 */

/* 把收到的数据逐字节喂给行解析器，行可跨分段 */
static void feed(const char *buf, int n)
{
    char dom[300];
    int  dn = 0, allow = 0;
    for (int i = 0; i < n; i++) {
        char ch = buf[i];
        if (ch == '\n' || ch == '\r') {
            if (s_ll > 0) {
                s_line[s_ll] = '\0';
                if (parse_line(s_line, s_ll, dom, &dn, &allow) &&
                    dns_rule_is_useful(dom, dn)) {
                    if (pool_add(dom, dn, allow)) s_added++;
                }
                s_ll = 0;
            }
        } else if (s_ll < RULE_LINE_MAX - 1) {
            s_line[s_ll++] = ch;
        }
    }
}

/*
 * 分段下载：CDN 会在长连接上提前断开（errno 128），一次性读 700KB 常常只拿到
 * 头部几十 KB。这里用 HTTP Range 每段 32KB 请求，断了就从断点续。
 * 是否到文件尾用本段 Content-Length 判断：小于段长即为末段；读够了才收工。
 */
#define FETCH_CHUNK 262144          /* 256KB 一段：请求数少，不容易被 CDN 限流 */
#define FETCH_RETRY 6

static esp_err_t fetch_one(const char *url, uint32_t *added)
{
    s_ll = 0;
    s_added = 0;

    long off = 0;
    int  fails = 0;
    bool trunc = false;
    char buf[1024];

    for (;;) {
        char range[48];
        snprintf(range, sizeof(range), "bytes=%ld-%ld", off, off + FETCH_CHUNK - 1);

        esp_http_client_config_t cfg = {
            .url = url,
            .timeout_ms = 20000,
            .buffer_size = 2048,
            .crt_bundle_attach = esp_crt_bundle_attach,
            .keep_alive_enable = false,
        };
        esp_http_client_handle_t c = esp_http_client_init(&cfg);
        if (!c) return ESP_FAIL;
        esp_http_client_set_header(c, "Range", range);
        esp_http_client_set_header(c, "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0 Safari/537.36");

        esp_err_t e = esp_http_client_open(c, 0);
        if (e != ESP_OK) {
            esp_http_client_cleanup(c);
            if (++fails <= FETCH_RETRY) { vTaskDelay(pdMS_TO_TICKS(1500)); continue; }
            ESP_LOGW(TAG, "%s 第 %ld 字节处连不上: %s", url, off, esp_err_to_name(e));
            trunc = true;
            break;
        }

        esp_http_client_fetch_headers(c);
        int code = esp_http_client_get_status_code(c);
        if (code == 416) {                      /* Range 越过末尾：已经拿完 */
            esp_http_client_close(c);
            esp_http_client_cleanup(c);
            break;
        }
        if (code != 200 && code != 206) {
            ESP_LOGW(TAG, "HTTP %d（offset %ld）: %s", code, off, url);
            esp_http_client_close(c);
            esp_http_client_cleanup(c);
            trunc = true;
            break;
        }

        int64_t cl = esp_http_client_get_content_length(c);

        long got = 0;
        for (;;) {
            int r = esp_http_client_read(c, buf, (int)sizeof(buf));
            if (r <= 0) break;
            feed(buf, r);
            got += r;
        }
        esp_http_client_close(c);
        esp_http_client_cleanup(c);

        off += got;
        snprintf(s_stage, sizeof(s_stage), "下载 %ldKB", off / 1024);
        ESP_LOGD(TAG, "段 code=%d off=%ld got=%ld cl=%ld", code, off, got, (long)cl);

        if (code == 200) break;                              /* 服务器忽略 Range */
        bool seg_full = (cl <= 0) || (got >= cl);
        if (seg_full && cl > 0 && cl < FETCH_CHUNK) break;    /* 完整拿到末段 */
        if (seg_full && cl <= 0 && got < FETCH_CHUNK) break;  /* 长度未知，按末尾处理 */
        if (got == 0) {
            if (++fails <= FETCH_RETRY) { vTaskDelay(pdMS_TO_TICKS(1500)); continue; }
            ESP_LOGW(TAG, "%s 在 %ld 处读取停滞", url, off);
            trunc = true;
            break;
        }
        fails = 0;
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    if (s_ll > 0) {         /* 文件末尾没有换行的最后一行 */
        char dom[300];
        int  dn = 0, allow = 0;
        s_line[s_ll] = '\0';
        if (parse_line(s_line, s_ll, dom, &dn, &allow) &&
            dns_rule_is_useful(dom, dn)) {
            if (pool_add(dom, dn, allow)) s_added++;
        }
        s_ll = 0;
    }

    *added = s_added;
    ESP_LOGI(TAG, "%s +%lu 条 / 共 %ld 字节%s（累计 %lu）",
             url, (unsigned long)s_added, off, trunc ? "，未下完" : "",
             (unsigned long)s_cnt);
    return trunc ? ESP_ERR_INVALID_SIZE : ESP_OK;
}

/* ---------------- 去重并写分区 ---------------- */

typedef struct {
    uint8_t buf[4096];
    size_t  n;
    size_t  off;
    uint32_t crc;      /* 已写数据的 CRC32，用于头部校验 */
} wbuf_t;

static esp_err_t w_flush(wbuf_t *w)
{
    if (w->n == 0) return ESP_OK;
    esp_err_t e = esp_partition_write(s_part, w->off, w->buf, w->n);
    if (e == ESP_OK) {
        w->crc = esp_crc32_le(w->crc, w->buf, (uint32_t)w->n);
        w->off += w->n;
        w->n = 0;
    }
    return e;
}

static esp_err_t w_byte(wbuf_t *w, uint8_t b)
{
    w->buf[w->n++] = b;
    if (w->n == sizeof(w->buf)) return w_flush(w);
    return ESP_OK;
}

/* 擦写中途失败：用 suspend 留下的 PSRAM 旧规则副本把分区恢复回上一版 */
static esp_err_t commit_abort(esp_err_t e)
{
    ESP_LOGE(TAG, "写规则分区失败：%s，尝试恢复旧规则", esp_err_to_name(e));
    esp_err_t r = dns_server_rules_restore();
    if (r != ESP_OK) ESP_LOGE(TAG, "旧规则恢复失败：%s", esp_err_to_name(r));
    return e;
}

/* 写前把当前主区整份复制到分区尾部；更新中掉电时，启动阶段靠它回滚 */
static esp_err_t backup_current(void)
{
    if (!s_part || s_part->size <= HDR_BAK_RSV + 4096) return ESP_ERR_INVALID_SIZE;

    uint8_t raw[sizeof(rules_hdr_t)];
    if (esp_partition_read(s_part, 0, raw, sizeof(raw)) != ESP_OK) return ESP_FAIL;

    size_t blen = 0;
    rules_hdr_t h;
    memcpy(&h, raw, sizeof(h));
    if (h.magic == HDR_MAGIC && h.ver == HDR_VER && hdr_v2_ok(&h)) {
        blen = sizeof(h) + h.data_len;
    } else {
        rules_hdr_v1_t h1;
        memcpy(&h1, raw, sizeof(h1));
        if (hdr_v1_ok(&h1)) blen = sizeof(h1) + h1.data_len;
    }
    /* 空分区（首次写入）：没有上一版，不必备份 */
    if (blen == 0) return ESP_OK;
    if (blen > HDR_BAK_RSV - 4096) {
        ESP_LOGW(TAG, "旧规则 %u 字节，超出备份区容量，跳过备份", (unsigned)blen);
        return ESP_ERR_INVALID_SIZE;
    }

    uint32_t bak = s_part->size - HDR_BAK_RSV;
    size_t er = (blen + 4095u) & ~(size_t)4095u;
    uint8_t buf[2048];
    esp_err_t e = esp_partition_erase_range(s_part, bak, er);
    for (size_t off = 0; e == ESP_OK && off < blen; ) {
        size_t n = (blen - off) > sizeof(buf) ? sizeof(buf) : (blen - off);
        e = esp_partition_read(s_part, off, buf, n);
        if (e == ESP_OK) e = esp_partition_write(s_part, bak + off, buf, n);
        off += n;
    }
    if (e != ESP_OK) ESP_LOGE(TAG, "备份旧规则失败：%s", esp_err_to_name(e));
    else ESP_LOGD(TAG, "旧规则已备份到分区尾部 0x%lx（%u 字节）",
                  (unsigned long)bak, (unsigned)blen);
    return e;
}

static esp_err_t store_commit(uint32_t *out_block, uint32_t *out_allow)
{
    /* 1. 排序（原文比较，拦截在前） */
    qsort(s_idx, s_cnt, sizeof(uint32_t), cmp_idx);

    /* 2. 相邻去重，统计条数与数据长度 */
    uint32_t block_n = 0, allow_n = 0, data_len = 0;
    uint32_t prev_off = 0xFFFFFFFFu;
    bool     prev_allow = false;
    for (uint32_t i = 0; i < s_cnt; i++) {
        uint32_t v = s_idx[i];
        uint32_t off = v >> 1;
        bool     al  = (v & 1u) != 0;
        if (prev_off != 0xFFFFFFFFu && al == prev_allow &&
            strcmp(s_pool + prev_off, s_pool + off) == 0)
            continue;
        prev_off = off; prev_allow = al;
        size_t dl = strlen(s_pool + off);
        data_len += (uint32_t)dl + 1;
        if (al) allow_n++; else block_n++;
    }

    size_t need = sizeof(rules_hdr_t) + data_len;
    /* 尾部 1MB 固定留给上一版备份，主区不能占满 */
    if (need > s_part->size - HDR_BAK_RSV) {
        snprintf(s_err, sizeof(s_err), "规则超出可用容量");
        return ESP_ERR_NO_MEM;
    }
    size_t erase_len = (need + 4095u) & ~(size_t)4095u;
    /* 规则正文是 flash 映射直读：擦写前先搬到 PSRAM 副本，更新期间拦截不断 */
    dns_server_rules_suspend();

    /* 擦除前先把上一版整份备份到分区尾部：中途掉电可在启动时回滚 */
    esp_err_t e = backup_current();
    if (e != ESP_OK) return commit_abort(e);

    e = esp_partition_erase_range(s_part, 0, erase_len);
    if (e != ESP_OK) return commit_abort(e);

    /* 头部先在内存里填好，最后才落盘；头有效即代表数据完整 */
    rules_hdr_t h = { 0 };
    h.magic = HDR_MAGIC;
    h.ver = HDR_VER;
    h.seq = (s_hdr.ver == HDR_VER) ? s_hdr.seq + 1u : 1u;
    h.block_n = block_n;
    h.allow_n = allow_n;
    h.data_len = data_len;
    h.updated = (uint32_t)time(NULL);

    /* 4. 顺序写数据（每行 len + 域名，len ≤ 253 用单字节） */
    wbuf_t w;
    memset(&w, 0, sizeof(w));
    w.off = sizeof(rules_hdr_t);
    prev_off = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < s_cnt; i++) {
        uint32_t v = s_idx[i];
        uint32_t off = v >> 1;
        bool     al  = (v & 1u) != 0;
        if (prev_off != 0xFFFFFFFFu && al == prev_allow &&
            strcmp(s_pool + prev_off, s_pool + off) == 0)
            continue;
        prev_off = off; prev_allow = al;
        const char *d = s_pool + off;
        size_t dl = strlen(d);
        e = w_byte(&w, (uint8_t)dl);
        if (e != ESP_OK) return commit_abort(e);
        for (size_t k = 0; k < dl; k++) {
            e = w_byte(&w, (uint8_t)d[k]);
            if (e != ESP_OK) return commit_abort(e);
        }
    }
    e = w_flush(&w);
    if (e != ESP_OK) return commit_abort(e);

    /* 数据写完后补 CRC，最后写头并回读确认 */
    h.data_crc = w.crc;
    h.hdr_crc = crc_hdr(&h);
    e = esp_partition_write(s_part, 0, &h, sizeof(h));
    if (e != ESP_OK) return commit_abort(e);

    rules_hdr_t chk;
    if (esp_partition_read(s_part, 0, &chk, sizeof(chk)) != ESP_OK ||
        chk.hdr_crc != h.hdr_crc || chk.data_crc != h.data_crc) {
        ESP_LOGE(TAG, "头部回读校验失败");
        return commit_abort(ESP_FAIL);
    }

    s_hdr = h;
    *out_block = block_n;
    *out_allow = allow_n;
    ESP_LOGI(TAG, "写入完成：拦截 %lu 条，白名单 %lu 条，数据 %lu 字节",
             (unsigned long)block_n, (unsigned long)allow_n, (unsigned long)data_len);
    return ESP_OK;
}

/* ---------------- 更新流程 ---------------- */

static void update_run(void)
{
    s_busy = true;
    s_pct = 0;
    s_err[0] = '\0';
    s_cnt = 0;
    s_used = 0;
    stage("准备", NULL);

    /* 每次更新现取源列表：页面增删改、启停都立即生效 */
    s_src_n = s_src_provider ? s_src_provider(s_src, SRC_MAX) : 0;
    if (s_src_n <= 0) {
        snprintf(s_err, sizeof(s_err), "没有启用中的规则源");
        goto done;
    }

    if (!s_pool) s_pool = heap_caps_malloc(POOL_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_idx)  s_idx  = heap_caps_malloc(IDX_MAX * sizeof(uint32_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_pool || !s_idx) {
        snprintf(s_err, sizeof(s_err), "PSRAM 不足");
        goto done;
    }

    int ok_src = 0, fail_src = 0, bad_src = 0;
    for (int i = 0; i < s_src_n; i++) {
        stage("下载 %s", s_src[i].name);
        s_pct = (i * 100) / (s_src_n > 0 ? s_src_n : 1);
        uint32_t added = 0;
        esp_err_t fe = fetch_one(s_src[i].url, &added);
        if (fe == ESP_OK) {
            ok_src++;
            rules_stat_set(s_src[i].url, added, (uint32_t)time(NULL));
            ESP_LOGD(TAG, "源「%s」本次 %lu 条", s_src[i].name, (unsigned long)added);
        } else if (fe == ESP_ERR_INVALID_SIZE) {
            /* 没下完：不写表，免得用残缺表覆盖掉完整表 */
            if (bad_src == 0) snprintf(s_err, sizeof(s_err), "%.24s 未下完", s_src[i].name);
            bad_src++;
        } else {
            fail_src++;
        }
        vTaskDelay(pdMS_TO_TICKS(120));
    }

    if (ok_src == 0) {
        if (bad_src == 0) snprintf(s_err, sizeof(s_err), "全部下载失败");
        goto done;
    }
    /* 任一源缺数据都不写表：残缺规则集会漏掉整段广告域名，保留上一份完整规则更安全 */
    if (bad_src > 0) {
        snprintf(s_err, sizeof(s_err), "有源未下完，已保留旧规则");
        goto done;
    }
    if (fail_src > 0) {
        snprintf(s_err, sizeof(s_err), "%d 个源下载失败，已保留旧规则", fail_src);
        goto done;
    }

    stage("去重并写入分区", NULL);
    s_pct = 92;
    uint32_t bn = 0, an = 0;
    esp_err_t e = store_commit(&bn, &an);
    if (e != ESP_OK) {
        snprintf(s_err, sizeof(s_err), "写入失败");
        goto done;
    }
    s_pct = 100;
    dns_server_reload_rules();
    s_err[0] = '\0';

done:
    /* 规则已进 flash，这两块临时缓冲（3MB + 1.2MB）留着纯浪费 PSRAM，用完即还 */
    if (s_pool) { heap_caps_free(s_pool); s_pool = NULL; }
    if (s_idx)  { heap_caps_free(s_idx);  s_idx  = NULL; }
    s_cnt = 0;
    s_used = 0;
    stage("完成", NULL);
    s_busy = false;
}

/* ---------------- 调度：定时器轮询 + 按需临时任务 ---------------- */

static volatile bool s_kick = false;
static bool s_sched_ready = false;     /* 联网门闩：开机不自动更新 */
static int  s_last_day = -1;
static esp_timer_handle_t s_tick;

void rules_update_request(void)
{
    s_kick = true;
}

/* 真正干活的一次性任务：跑完自删。平时这 7KB 栈还给堆，只在更新那一两分钟存在 */
static void upd_task(void *arg)
{
    (void)arg;
    update_run();           /* 内部负责置位/清除 s_busy */
    vTaskDelete(NULL);
}

/* 1 秒一次的轻量巡检：判断联网、12:00、是否有更新请求 */
static void sched_tick(void *arg)
{
    (void)arg;

    wifi_status_t ws;
    wifi_prov_get_status(&ws);
    if (!ws.sta_connected || !ws.sta_ip[0]) return;

    if (!s_sched_ready) {
        s_sched_ready = true;
        ESP_LOGI(TAG, "联网完成，规则调度就绪（开机不自动更新）");
    }

    /* 每天 12:00 那一分钟 */
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    if (tmv.tm_year > 120 && tmv.tm_hour == 12 && tmv.tm_min == 0 && tmv.tm_mday != s_last_day) {
        s_last_day = tmv.tm_mday;
        s_kick = true;
        ESP_LOGI(TAG, "到达 12:00，定时更新规则");
    }

    if (!s_kick || s_busy) return;
    s_kick = false;
    s_busy = true;          /* 先占住，避免下一 tick 又建一个 */

    /* 栈必须在内部 RAM：更新结束要擦写 flash，禁 cache 期间不能拿 PSRAM 当栈 */
    if (xTaskCreate(upd_task, "rules_upd", 7168, NULL, 4, NULL) != pdPASS) {
        ESP_LOGE(TAG, "规则更新任务创建失败（内部 RAM 不足）");
        s_busy = false;
        s_kick = true;      /* 下一个 tick 再试 */
    }
}

void rules_sched_start(rules_src_provider_t provider)
{
    s_src_provider = provider;

    esp_timer_create_args_t a = {
        .callback = sched_tick,
        .name = "rules_tick",
    };
    if (esp_timer_create(&a, &s_tick) != ESP_OK ||
        esp_timer_start_periodic(s_tick, 1000 * 1000ULL) != ESP_OK) {
        ESP_LOGE(TAG, "规则调度定时器创建失败");
        return;
    }
    ESP_LOGI(TAG, "规则调度已启动（临时任务按需拉起，源列表每次更新现取）");
}

/* 统计：只保留两类数据
   1) 开机以来的累计查询 / 拦截总数 —— 存 NVS，重启不清零
   2) 域名排行（拦截 / 无应答 / 上游回 0.0.0.0）—— 仅内存，重启清零

   data 分区已从分区表删除，30 天 + 48 小时时间序列与明细环形区全部不再维护。 */

#include <string.h>
#include <stdio.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "nvs.h"
#include "stats_store.h"

#define TAG "stats"

/* 累计总数：NVS 两个 u64。节流写，掉电最多丢三分钟 */
#define NVS_NS_STATS "stats"

static uint64_t s_tot_q = 0, s_tot_b = 0;
static uint64_t s_tot_saved_q = 0, s_tot_saved_b = 0;
static TickType_t s_tot_last_tick = 0;

/* 域名聚合表（排行用）：查询数 / 拦截数 / 无应答数 / 上游 0.0.0.0 */
#define DN_SLOTS 512
#define DN_NAME  64
typedef struct {
    uint32_t h;                 /* 0 = 空槽 */
    uint32_t q, b, f, u;
    char     name[DN_NAME];
} dn_ent_t;

static dn_ent_t *s_dn = NULL;
static dn_ent_t  s_dn_fb[32];   /* PSRAM 分配失败时的兜底 */
static int       s_dn_cap = 0;
static bool      s_ready = false;

static SemaphoreHandle_t s_mux = NULL;
#define ST_LOCK()   do { if (s_mux) xSemaphoreTake(s_mux, portMAX_DELAY); } while (0)
#define ST_UNLOCK() do { if (s_mux) xSemaphoreGive(s_mux); } while (0)

static uint32_t dn_hash(const char *s)
{
    uint32_t v = 5381u;
    while (*s) v = v * 33u + (uint8_t)*s++;
    return v ? v : 1u;
}

/* 调用方需持有 ST_LOCK */
static void dn_note(const char *name, int kind)
{
    if (!s_dn || s_dn_cap <= 0 || !name || !*name) return;
    uint32_t h = dn_hash(name);
    int base = (int)(h % (uint32_t)s_dn_cap);
    dn_ent_t *e = NULL;
    int empty = -1;

    for (int k = 0; k < 8; k++) {
        int i = (base + k) % s_dn_cap;
        if (!s_dn[i].h) { empty = i; break; }
        if (s_dn[i].h == h && strncmp(s_dn[i].name, name, DN_NAME - 1) == 0) {
            e = &s_dn[i];
            break;
        }
    }
    if (!e) {
        e = &s_dn[(empty >= 0) ? empty : base];
        memset(e, 0, sizeof(*e));
        e->h = h;
        strncpy(e->name, name, DN_NAME - 1);
    }
    e->q++;
    if (kind & STATS_KIND_BLOCK)   e->b++;
    if (kind & STATS_KIND_FAIL)    e->f++;
    if (kind & STATS_KIND_UPBLOCK) e->u++;
}

/* 累计总数节流写 NVS：最多每 3 分钟一次，掉电最多丢这 3 分钟的计数 */
static void totals_try_save(void)
{
    TickType_t now = xTaskGetTickCount();
    if (s_tot_last_tick && (now - s_tot_last_tick) < pdMS_TO_TICKS(180000)) return;

    uint64_t q, b;
    ST_LOCK();
    q = s_tot_q;
    b = s_tot_b;
    ST_UNLOCK();
    if (q == s_tot_saved_q && b == s_tot_saved_b) { s_tot_last_tick = now; return; }

    nvs_handle_t nh;
    if (nvs_open(NVS_NS_STATS, NVS_READWRITE, &nh) != ESP_OK) return;
    nvs_set_u64(nh, "q", q);
    nvs_set_u64(nh, "b", b);
    nvs_commit(nh);
    nvs_close(nh);
    s_tot_saved_q = q;
    s_tot_saved_b = b;
    s_tot_last_tick = now;
}

esp_err_t dstats_init(void)
{
    if (!s_mux) s_mux = xSemaphoreCreateMutex();

    s_dn = heap_caps_malloc(sizeof(dn_ent_t) * DN_SLOTS, MALLOC_CAP_SPIRAM);
    if (s_dn) {
        s_dn_cap = DN_SLOTS;
        memset(s_dn, 0, sizeof(dn_ent_t) * DN_SLOTS);
    } else {
        s_dn = s_dn_fb;
        s_dn_cap = (int)(sizeof(s_dn_fb) / sizeof(s_dn_fb[0]));
        memset(s_dn, 0, sizeof(s_dn_fb));
    }
    ESP_LOGD(TAG, "域名排行表 %d 槽（%s），统计只留累计与排行",
             s_dn_cap, (s_dn == s_dn_fb) ? "内部 SRAM 兜底" : "PSRAM");

    /* 累计总数从 NVS 读回：两张卡片重启不清零 */
    nvs_handle_t nh;
    if (nvs_open(NVS_NS_STATS, NVS_READONLY, &nh) == ESP_OK) {
        nvs_get_u64(nh, "q", &s_tot_q);
        nvs_get_u64(nh, "b", &s_tot_b);
        nvs_close(nh);
    }
    s_tot_saved_q = s_tot_q;
    s_tot_saved_b = s_tot_b;
    ESP_LOGD(TAG, "累计总数（NVS）：查询 %llu / 拦截 %llu",
             (unsigned long long)s_tot_q, (unsigned long long)s_tot_b);

    s_ready = true;
    return ESP_OK;
}

void dstats_log(const char *domain, int kind)
{
    if (!s_ready || !domain) return;

    /* 规则拦截、上游无应答、上游回 0.0.0.0 都算“拦住了” */
    bool is_block = (kind & (STATS_KIND_BLOCK | STATS_KIND_FAIL | STATS_KIND_UPBLOCK)) != 0;

    ST_LOCK();
    dn_note(domain, kind);
    if (s_tot_q != UINT64_MAX) s_tot_q++;
    if (is_block && s_tot_b != UINT64_MAX) s_tot_b++;
    ST_UNLOCK();

    totals_try_save();
}

/* 累计总数（开机以来，存 NVS，重启不清零） */
void dstats_grand(uint64_t *queries, uint64_t *blocked)
{
    uint64_t q, b;
    ST_LOCK();
    q = s_tot_q;
    b = s_tot_b;
    ST_UNLOCK();
    if (queries) *queries = q;
    if (blocked) *blocked = b;
}

void dstats_clear(void)
{
    if (!s_ready) return;
    ST_LOCK();
    if (s_dn) memset(s_dn, 0, sizeof(dn_ent_t) * (size_t)s_dn_cap);
    s_tot_q = 0;
    s_tot_b = 0;
    ST_UNLOCK();
    s_tot_saved_q = 0;
    s_tot_saved_b = 0;
    s_tot_last_tick = 0;

    nvs_handle_t nh;
    if (nvs_open(NVS_NS_STATS, NVS_READWRITE, &nh) == ESP_OK) {
        nvs_erase_key(nh, "q");
        nvs_erase_key(nh, "b");
        nvs_commit(nh);
        nvs_close(nh);
    }
    ESP_LOGW(TAG, "统计数据已清空（累计 + 排行）");
}

/* 取排行用的计数值：0=拦截 1=无应答 2=上游 0.0.0.0 */
static uint32_t dn_val(const dn_ent_t *e, int sel)
{
    if (sel == 0) return e->b;
    if (sel == 1) return e->f;
    return e->u;
}

/* 域名排行：kind = STATS_KIND_BLOCK / STATS_KIND_FAIL / STATS_KIND_UPBLOCK */
int dstats_top(int kind, char *buf, size_t cap, int limit)
{
    if (!buf || cap < 3) return 0;
    if (!s_dn || s_dn_cap <= 0) {
        snprintf(buf, cap, "[]");
        return 2;
    }
    if (limit < 1) limit = 1;
    if (limit > 16) limit = 16;

    int sel = (kind & STATS_KIND_BLOCK) ? 0 : ((kind & STATS_KIND_FAIL) ? 1 : 2);

    ST_LOCK();
    uint32_t total = 0;
    for (int i = 0; i < s_dn_cap; i++)
        if (s_dn[i].h) total += dn_val(&s_dn[i], sel);

    int picked[16], cnt = 0;
    for (int k = 0; k < limit; k++) {
        int best = -1;
        uint32_t bv = 0;
        for (int i = 0; i < s_dn_cap; i++) {
            if (!s_dn[i].h) continue;
            uint32_t v = dn_val(&s_dn[i], sel);
            if (!v) continue;
            bool skip = false;
            for (int j = 0; j < cnt; j++) if (picked[j] == i) { skip = true; break; }
            if (skip) continue;
            if (best < 0 || v > bv) { best = i; bv = v; }
        }
        if (best < 0) break;
        picked[cnt++] = best;
    }

    size_t n = 0;
    n += snprintf(buf + n, cap - n, "[");
    for (int k = 0; k < cnt && n + 16 < cap; k++) {
        dn_ent_t *e = &s_dn[picked[k]];
        uint32_t v = dn_val(e, sel);
        double pct = total ? (double)v * 100.0 / (double)total : 0.0;
        int w = snprintf(buf + n, cap - n, "%s{\"d\":\"%s\",\"n\":%lu,\"p\":%.1f}",
                         k ? "," : "", e->name, (unsigned long)v, pct);
        if (w <= 0) break;
        n += (size_t)w;
    }
    if (n + 2 <= cap) n += (size_t)snprintf(buf + n, cap - n, "]");
    ST_UNLOCK();
    buf[cap - 1] = '\0';
    return (int)((n < cap) ? n : cap - 1);
}

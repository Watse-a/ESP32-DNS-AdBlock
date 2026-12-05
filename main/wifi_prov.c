#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#include "esp_log.h"
#include "esp_mac.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "esp_timer.h"

#include "wifi_prov.h"

static const char *TAG = "wifi_prov";

#define NVS_NS      "dns"
#define KEY_UP_SSID "up_ssid"
#define KEY_UP_PASS "up_pass"
#define KEY_UP_BSSID "up_bssid"   /* 上次成功连上的 AP，开机直连用（跳过扫描，省 3~4 秒） */
#define KEY_UP_CH    "up_ch"      /* 该 AP 的信道，直连时要带上，否则仍会全信道扫 */
#define PROV_AP_SSID "DNS-AdBlock"
#define MAX_RETRY   5
#define AP_CLOSE_DELAY_MS 4000   /* 配网成功后延迟关热点，留出页面提示的时间 */
#define TX_POWER_20DBM    80     /* esp_wifi_set_max_tx_power 单位 0.25 dBm，80 = 20 dBm */

static esp_netif_t *s_ap  = NULL;
static esp_netif_t *s_sta = NULL;
static bool     s_ap_on = false;           /* 配网热点是否还开着 */
static bool     s_ap_close_pending = false;
static SemaphoreHandle_t s_lock = NULL;
static wifi_status_t s_status;

/* 连接任务：同名 SSID 多 AP 时扫全信道挑最强；断线由它重试 */
static SemaphoreHandle_t s_conn_req = NULL;
static char    s_up_ssid[33] = {0};
static char    s_up_pass[65] = {0};
static uint8_t s_up_bssid[6] = {0};
static bool    s_up_bssid_valid = false;
static TickType_t s_last_req = 0;

/* 上次成功连上的 AP（NVS 持久化）：开机先直连它，避免每次上电都全信道扫描 */
static uint8_t s_mem_bssid[6] = {0};
static bool    s_mem_valid = false;
static uint8_t s_mem_ch = 0;
static bool    s_pin_attempt = false;      /* 本轮是否走的"记忆 BSSID 直连" */
static TickType_t s_pin_start = 0;

/* ---------------- NVS ---------------- */

static bool nvs_read_str(const char *key, char *buf, size_t len)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return false;
    size_t n = len;
    esp_err_t e = nvs_get_str(h, key, buf, &n);
    nvs_close(h);
    return e == ESP_OK;
}

static esp_err_t nvs_write_str(const char *key, const char *val)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_str(h, key, val ? val : "");
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

/* 读取上次成功 AP（MAC 字符串 + 信道） */
static bool nvs_read_mem_ap(void)
{
    char s[24] = {0}, c[8] = {0};
    if (!nvs_read_str(KEY_UP_BSSID, s, sizeof(s))) return false;
    unsigned a0, a1, a2, a3, a4, a5;
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &a0, &a1, &a2, &a3, &a4, &a5) != 6) return false;
    s_mem_bssid[0] = (uint8_t)a0; s_mem_bssid[1] = (uint8_t)a1; s_mem_bssid[2] = (uint8_t)a2;
    s_mem_bssid[3] = (uint8_t)a3; s_mem_bssid[4] = (uint8_t)a4; s_mem_bssid[5] = (uint8_t)a5;
    s_mem_ch = 0;
    if (nvs_read_str(KEY_UP_CH, c, sizeof(c))) s_mem_ch = (uint8_t)atoi(c);
    s_mem_valid = true;
    return true;
}

static void nvs_save_mem_ap(const uint8_t *bssid, uint8_t ch)
{
    char s[24], c[8];
    snprintf(s, sizeof(s), MACSTR, MAC2STR(bssid));
    snprintf(c, sizeof(c), "%d", ch);
    nvs_write_str(KEY_UP_BSSID, s);
    nvs_write_str(KEY_UP_CH, c);
    memcpy(s_mem_bssid, bssid, 6);
    s_mem_ch = ch;
    s_mem_valid = true;
}

/* ---------------- 状态 ---------------- */

static void status_lock(void)   { xSemaphoreTake(s_lock, portMAX_DELAY); }
static void status_unlock(void) { xSemaphoreGive(s_lock); }

/* ---------------- 配置 ---------------- */

/* 关热点：停 DHCP 服务、切纯 STA、释放 AP netif */
static void ap_close_cb(void *arg)
{
    (void)arg;
    if (!s_ap_on) return;
    s_ap_on = false;
    if (s_ap) esp_netif_dhcps_stop(s_ap);
    esp_wifi_set_mode(WIFI_MODE_STA);
    ESP_LOGI(TAG, "配网热点已关闭，切纯 STA");
}

static void apply_ap_config(void)
{
    wifi_config_t ap = {0};
    strncpy((char *)ap.ap.ssid, PROV_AP_SSID, sizeof(ap.ap.ssid) - 1);
    ap.ap.ssid_len = strlen(PROV_AP_SSID);
    ap.ap.channel = 1;
    ap.ap.max_connection = 4;
    ap.ap.authmode = WIFI_AUTH_OPEN;
    ap.ap.pmf_cfg.required = false;
    esp_wifi_set_config(WIFI_IF_AP, &ap);
}

static void apply_sta_config(const char *ssid, const char *pass, bool pin_bssid)
{
    wifi_config_t sta = {0};
    strncpy((char *)sta.sta.ssid, ssid, sizeof(sta.sta.ssid) - 1);
    strncpy((char *)sta.sta.password, pass ? pass : "", sizeof(sta.sta.password) - 1);
    sta.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    sta.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    sta.sta.failure_retry_cnt = MAX_RETRY;
    sta.sta.threshold.authmode = (pass && pass[0]) ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    if (pin_bssid) {
        memcpy(sta.sta.bssid, s_up_bssid, 6);
        sta.sta.bssid_set = 1;
    }
    esp_wifi_set_config(WIFI_IF_STA, &sta);
}

/* 直连已知 AP：带上 BSSID + 信道，走 WIFI_FAST_SCAN，跳过全信道扫描 */
static void apply_sta_config_pin(const char *ssid, const char *pass, const uint8_t *bssid, uint8_t ch)
{
    wifi_config_t sta = {0};
    strncpy((char *)sta.sta.ssid, ssid, sizeof(sta.sta.ssid) - 1);
    strncpy((char *)sta.sta.password, pass ? pass : "", sizeof(sta.sta.password) - 1);
    sta.sta.scan_method = WIFI_FAST_SCAN;
    sta.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    sta.sta.failure_retry_cnt = MAX_RETRY;
    sta.sta.threshold.authmode = (pass && pass[0]) ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    memcpy(sta.sta.bssid, bssid, 6);
    sta.sta.bssid_set = 1;
    if (ch) sta.sta.channel = ch;
    esp_wifi_set_config(WIFI_IF_STA, &sta);
}

/* 扫描同名 SSID 全部 AP，挑 RSSI 最大者；成功填 s_up_bssid 并返回 true */
static bool pick_strongest_ap(const char *ssid)
{
    static wifi_ap_record_t recs[16];
    wifi_scan_config_t sc = {0};
    sc.ssid = (uint8_t *)ssid;
    sc.show_hidden = false;
    sc.scan_type = WIFI_SCAN_TYPE_ACTIVE;

    s_up_bssid_valid = false;
    if (esp_wifi_scan_start(&sc, true) != ESP_OK) {
        ESP_LOGW(TAG, "扫描同名 AP 失败，改用默认排序连接");
        return false;
    }
    uint16_t n = sizeof(recs) / sizeof(recs[0]);
    esp_err_t e = esp_wifi_scan_get_ap_records(&n, recs);
    esp_wifi_clear_ap_list();
    if (e != ESP_OK || n == 0) {
        ESP_LOGW(TAG, "同名 AP 扫描到 0 个（%s），改用默认排序连接", ssid);
        return false;
    }
    int best = 0;
    for (int i = 1; i < (int)n; i++)
        if (recs[i].rssi > recs[best].rssi) best = i;
    memcpy(s_up_bssid, recs[best].bssid, 6);
    s_up_bssid_valid = true;
    ESP_LOGI(TAG, "同名 AP 共 %d 个，选最强 " MACSTR " RSSI=%d 信道=%d",
             (int)n, MAC2STR(s_up_bssid), recs[best].rssi, recs[best].primary);
    return true;
}

static void conn_task(void *arg)
{
    while (1) {
        xSemaphoreTake(s_conn_req, portMAX_DELAY);
        if (!s_up_ssid[0]) continue;

        if (s_mem_valid) {
            /* 开机/断线先直连上次成功的 AP：省掉 3~4 秒的全信道扫描。
             * 若 4 秒内没连上（换了 AP / 信道变了），断线事件会作废记忆并改走扫描。 */
            s_pin_attempt = true;
            s_pin_start = xTaskGetTickCount();
            apply_sta_config_pin(s_up_ssid, s_up_pass, s_mem_bssid, s_mem_ch);
            esp_wifi_disconnect();
            esp_wifi_connect();
            ESP_LOGI(TAG, "直连上次 AP " MACSTR " 信道 %d（跳过扫描）",
                     MAC2STR(s_mem_bssid), (int)s_mem_ch);
            continue;
        }

        bool found = pick_strongest_ap(s_up_ssid);
        apply_sta_config(s_up_ssid, s_up_pass, found);
        esp_wifi_disconnect();
        esp_wifi_connect();
        ESP_LOGI(TAG, "发起连接 %s%s", s_up_ssid, found ? "（已锁定最强 BSSID）" : "");
    }
}

/* ---------------- 事件 ---------------- */

static void wifi_event_handler(void *arg, esp_event_base_t base,
                               int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        wifi_event_ap_staconnected_t *e = data;
        ESP_LOGI(TAG, "配网手机接入 " MACSTR "，AID=%d", MAC2STR(e->mac), e->aid);

    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STADISCONNECTED) {
        wifi_event_ap_stadisconnected_t *e = data;
        ESP_LOGI(TAG, "配网手机离开 " MACSTR "，原因=%d", MAC2STR(e->mac), e->reason);

    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        bool has = s_status.sta_ssid[0];
        if (has && s_conn_req) xSemaphoreGive(s_conn_req);

    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *e = data;
        status_lock();
        s_status.sta_connected = false;
        memset(s_status.sta_ip, 0, sizeof(s_status.sta_ip));
        memset(s_status.sta_gw, 0, sizeof(s_status.sta_gw));
        memset(s_status.sta_mask, 0, sizeof(s_status.sta_mask));
        status_unlock();
        ESP_LOGW(TAG, "STA 断开，原因码=%d，重试中", e->reason);

        TickType_t now = xTaskGetTickCount();
        /* 直连记忆 AP 失败（超过 4 秒仍未连上）→ 作废记忆，立刻改走扫描，
         * 否则会一直拿旧 BSSID 撞墙，反而比扫码更慢。 */
        if (s_pin_attempt && (now - s_pin_start) > pdMS_TO_TICKS(4000)) {
            s_pin_attempt = false;
            s_mem_valid = false;
            ESP_LOGW(TAG, "直连记忆 AP 失败，改为扫描全部 AP");
            s_last_req = now;
            if (s_conn_req) xSemaphoreGive(s_conn_req);
            return;
        }
        if (s_conn_req && (now - s_last_req) >= pdMS_TO_TICKS(3000)) {
            s_last_req = now;
            xSemaphoreGive(s_conn_req);
        }

    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        status_lock();
        s_status.sta_connected = true;
        s_status.provisioning  = false;
        snprintf(s_status.sta_ip,   sizeof(s_status.sta_ip),   IPSTR, IP2STR(&e->ip_info.ip));
        snprintf(s_status.sta_mask, sizeof(s_status.sta_mask), IPSTR, IP2STR(&e->ip_info.netmask));
        snprintf(s_status.sta_gw,   sizeof(s_status.sta_gw),   IPSTR, IP2STR(&e->ip_info.gw));
        status_unlock();

        /* 配网成功：先让 /submit 的响应和页面跳转发完，4 秒后再关热点切纯 STA。
           立刻 set_mode(STA) 会把 AP 侧正在收的 TCP 直接掐断，浏览器只看到"提交失败" */
        if (s_ap_on && !s_ap_close_pending) {
            s_ap_close_pending = true;
            esp_timer_handle_t t = NULL;
            esp_timer_create_args_t ta = { .callback = ap_close_cb, .name = "ap_off" };
            if (esp_timer_create(&ta, &t) == ESP_OK) {
                esp_timer_start_once(t, AP_CLOSE_DELAY_MS * 1000ULL);
                ESP_LOGI(TAG, "已联网，%d ms 后关闭配网热点", AP_CLOSE_DELAY_MS);
            } else {
                ap_close_cb(NULL);
            }
        }

        wifi_ap_record_t info;
        if (esp_wifi_sta_get_ap_info(&info) == ESP_OK) {
            status_lock();
            s_status.sta_rssi = info.rssi;
            s_status.sta_channel = info.primary;
            strncpy(s_status.sta_ssid, (char *)info.ssid, sizeof(s_status.sta_ssid) - 1);
            status_unlock();
            ESP_LOGI(TAG, "上游 RSSI=%d dBm，信道=%d", info.rssi, info.primary);

            /* v3.0.10：关掉 WiFi 省电。IDF 默认 WIFI_PS_MIN_MODEM，空闲时射频
               睡到下一个 DTIM 才醒来收包，实测局域网 HTTP 延迟 100~300ms、
               TLS 握手要 5 秒，网页遥控和电台拉流都被这一条拖慢。 */
            esp_wifi_set_ps(WIFI_PS_NONE);
            ESP_LOGW(TAG, "WiFi 省电已关闭（WIFI_PS_NONE），局域网延迟应降到几十毫秒");
            /* 记住这次成功的 AP，下次开机直连它（跳过扫描） */
            s_pin_attempt = false;
            nvs_save_mem_ap(info.bssid, info.primary);
        }
        ESP_LOGI(TAG, "STA 已联网 IP=%s 网关=%s", s_status.sta_ip, s_status.sta_gw);
    }
}

/* ---------------- 对外接口 ---------------- */

void wifi_prov_get_status(wifi_status_t *out)
{
    if (!out) return;
    status_lock();
    memcpy(out, &s_status, sizeof(*out));
    status_unlock();
}

int wifi_prov_scan_json(char *buf, size_t cap)
{
    static wifi_ap_record_t recs[24];
    wifi_scan_config_t sc = {0};
    sc.show_hidden = false;
    sc.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    sc.scan_time.active.min = 100;
    sc.scan_time.active.max = 300;

    if (esp_wifi_scan_start(&sc, true) != ESP_OK) {
        return snprintf(buf, cap, "[]");
    }

    uint16_t n = sizeof(recs) / sizeof(recs[0]);
    if (esp_wifi_scan_get_ap_records(&n, recs) != ESP_OK) {
        esp_wifi_clear_ap_list();
        return snprintf(buf, cap, "[]");
    }
    esp_wifi_clear_ap_list();

    size_t off = 0;
    int written = snprintf(buf, cap, "[");
    if (written > 0) off = (size_t)written;

    for (int i = 0; i < (int)n && off + 64 < cap; ++i) {
        if (!recs[i].ssid[0]) continue;
        const char *ssid = (const char *)recs[i].ssid;
        /* 简单转义：双引号与反斜杠 */
        char esc[66];
        size_t k = 0;
        for (size_t j = 0; ssid[j] && k < sizeof(esc) - 2; ++j) {
            if (ssid[j] == '"' || ssid[j] == '\\') esc[k++] = '\\';
            esc[k++] = ssid[j];
        }
        esc[k] = '\0';

        written = snprintf(buf + off, cap - off, "%s{\"ssid\":\"%s\",\"rssi\":%d,\"auth\":%d}",
                           (off > 1) ? "," : "", esc, recs[i].rssi,
                           (int)recs[i].authmode);
        if (written <= 0) break;
        off += (size_t)written;
    }

    if (off + 2 < cap) {
        buf[off++] = ']';
        buf[off] = '\0';
    } else {
        buf[cap - 1] = '\0';
    }
    return (int)off;
}

/* 配网门户 /scan 契约：{support_5g, scan_err, aps:[{ssid,rssi,authmode,bssid,channel}]} */
int wifi_prov_portal_scan_json(char *buf, size_t cap)
{
    static wifi_ap_record_t recs[24];
    wifi_scan_config_t sc = {0};
    sc.show_hidden = false;
    sc.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    sc.scan_time.active.min = 100;
    sc.scan_time.active.max = 300;

    int scan_err = 0;
    if (esp_wifi_scan_start(&sc, true) != ESP_OK) scan_err = 1;

    uint16_t n = 0;
    if (scan_err == 0) {
        n = sizeof(recs) / sizeof(recs[0]);
        if (esp_wifi_scan_get_ap_records(&n, recs) != ESP_OK) {
            esp_wifi_clear_ap_list();
            scan_err = 1;
            n = 0;
        }
    }
    if (scan_err == 0) esp_wifi_clear_ap_list();

    size_t off = 0;
    int w = snprintf(buf, cap, "{\"support_5g\":false,\"scan_err\":%d,\"aps\":[", scan_err);
    if (w > 0) off = (size_t)w;

    for (int i = 0; i < (int)n && off + 96 < cap; ++i) {
        if (!recs[i].ssid[0]) continue;
        const char *ssid = (const char *)recs[i].ssid;
        char esc[66]; size_t k = 0;
        for (size_t j = 0; ssid[j] && k < sizeof(esc) - 2; ++j) {
            if (ssid[j] == '"' || ssid[j] == '\\') esc[k++] = '\\';
            esc[k++] = ssid[j];
        }
        esc[k] = '\0';

        char bssid[18];
        snprintf(bssid, sizeof(bssid), MACSTR, MAC2STR(recs[i].bssid));

        w = snprintf(buf + off, cap - off, "%s{\"ssid\":\"%s\",\"rssi\":%d,\"authmode\":%d,\"bssid\":\"%s\",\"channel\":%d}",
                     (off > 48) ? "," : "", esc, recs[i].rssi, (int)recs[i].authmode,
                     bssid, recs[i].primary);
        if (w <= 0) break;
        off += (size_t)w;
    }

    if (off + 4 < cap) {
        buf[off++] = ']'; buf[off++] = '}'; buf[off] = '\0';
    } else {
        buf[cap - 1] = '\0';
    }
    return (int)off;
}

esp_err_t wifi_prov_save_upstream(const char *ssid, const char *pass){
    if (!ssid || !ssid[0]) return ESP_ERR_INVALID_ARG;
    esp_err_t e = nvs_write_str(KEY_UP_SSID, ssid);
    if (e != ESP_OK) return e;
    e = nvs_write_str(KEY_UP_PASS, pass ? pass : "");
    if (e != ESP_OK) return e;

    status_lock();
    strncpy(s_status.sta_ssid, ssid, sizeof(s_status.sta_ssid) - 1);
    status_unlock();

    snprintf(s_up_ssid, sizeof(s_up_ssid), "%s", ssid);
    snprintf(s_up_pass, sizeof(s_up_pass), "%s", pass ? pass : "");
    if (s_conn_req) {
        s_last_req = xTaskGetTickCount();
        xSemaphoreGive(s_conn_req);
    } else {
        apply_sta_config(ssid, pass, false);
        esp_wifi_disconnect();
        esp_wifi_connect();
    }
    ESP_LOGI(TAG, "已保存上游凭据，交连接任务挑最强 AP：%s", ssid);
    return ESP_OK;
}

void wifi_prov_start(void)
{
    s_lock = xSemaphoreCreateMutex();

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler, NULL, NULL));

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    char up_ssid[33] = {0}, up_pass[65] = {0};
    nvs_read_str(KEY_UP_SSID, up_ssid, sizeof(up_ssid));
    nvs_read_str(KEY_UP_PASS, up_pass, sizeof(up_pass));

    bool has_creds = up_ssid[0];

    s_sta = esp_netif_create_default_wifi_sta();

    snprintf(s_up_ssid, sizeof(s_up_ssid), "%s", up_ssid);
    snprintf(s_up_pass, sizeof(s_up_pass), "%s", up_pass);
    nvs_read_mem_ap();          /* 有记忆则开机直连，跳过扫描 */
    s_conn_req = xSemaphoreCreateBinary();
    xTaskCreatePinnedToCore(conn_task, "wifi_conn", 4096, NULL, 4, NULL, 0);

    if (has_creds) {
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
        apply_sta_config(up_ssid, up_pass, false);
    } else {
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
        s_ap = esp_netif_create_default_wifi_ap();
        s_ap_on = true;
        apply_ap_config();
    }

    status_lock();
    memset(&s_status, 0, sizeof(s_status));
    s_status.provisioning = !has_creds;
    if (has_creds) strncpy(s_status.sta_ssid, up_ssid, sizeof(s_status.sta_ssid) - 1);
    status_unlock();

    ESP_ERROR_CHECK(esp_wifi_start());

    /* v3.0.10：WiFi 关省电必须在 esp_wifi_start 之后立刻设，默认 MIN_MODEM 会让
       射频睡到下一个 DTIM 才收包（实测局域网 HTTP 稳定卡在 ~110ms、TLS 握手 5 秒） */
    esp_err_t ps_err = esp_wifi_set_ps(WIFI_PS_NONE);
    ESP_LOGW(TAG, "WiFi 省电 -> NONE (%s)", ps_err == ESP_OK ? "ok" : esp_err_to_name(ps_err));

    /* 发射功率固定 20 dBm（单位 0.25 dBm：20 dBm = 80） */
    esp_err_t tx_err = esp_wifi_set_max_tx_power(TX_POWER_20DBM);
    int8_t tx_now = 0;
    esp_wifi_get_max_tx_power(&tx_now);
    ESP_LOGW(TAG, "WiFi 发射功率 -> %d dBm (设 %s，当前 %d.%02d dBm)",
             TX_POWER_20DBM / 4, tx_err == ESP_OK ? "ok" : esp_err_to_name(tx_err),
             tx_now / 4, (tx_now % 4) * 25);

    if (s_ap) {
        esp_netif_dhcps_start(s_ap);
        ESP_LOGI(TAG, "配网 AP DHCP 已启动，地址 192.168.4.1");
    }

    ESP_LOGI(TAG, "启动完成，%s", has_creds ? "已配置上游，STA 连接中" : "进入配网热点 " PROV_AP_SSID);
}

bool wifi_prov_is_provisioning(void)
{
    bool v;
    if (!s_lock) return false;
    status_lock();
    v = s_status.provisioning;
    status_unlock();
    return v;
}

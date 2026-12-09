#include <string.h>
#include <stdio.h>

#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_timer.h"

#include "wifi_prov.h"
#include "portal_web.h"

static const char *TAG = "portal";

/* 由 EMBED_FILES 生成的符号（main/CMakeLists.txt 的 assets/wifi_cfg.html） */
extern const char _binary_wifi_cfg_html_start[] asm("_binary_wifi_cfg_html_start");
extern const char _binary_wifi_cfg_html_end[]   asm("_binary_wifi_cfg_html_end");

static char     s_scan_cache[1536];
static uint64_t s_scan_last_ms = 0;
static bool     s_scan_cached  = false;

/* ---------- 小工具 ---------- */

static esp_err_t send_json(httpd_req_t *req, const char *json)
{
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

/* 极简 JSON 取值：找 "key" : "value"，只处理字符串值 */
static bool json_get_str(const char *body, const char *key, char *out, size_t cap)
{
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = '\0';
    return true;
}

/* ---------- 页面 ---------- */

static esp_err_t h_portal_page(httpd_req_t *req)
{
    size_t len = (size_t)(_binary_wifi_cfg_html_end - _binary_wifi_cfg_html_start);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    /* 原始 HTML 原样发送，不做 gzip */
    return httpd_resp_send(req, _binary_wifi_cfg_html_start, (int)len);
}

/* 配网完成页：轻量提示，不重复发 138KB 的主页面 */
static esp_err_t h_done(httpd_req_t *req)
{
    static const char page[] =
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>配网完成</title>"
        "<style>html,body{margin:0;height:100%;background:#131415;color:#f1f2f4;"
        "font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;"
        "display:flex;align-items:center;justify-content:center}"
        ".box{text-align:center;padding:32px 24px}"
        ".ok{width:72px;height:72px;margin:0 auto 18px;border-radius:50%;"
        "background:rgba(92,187,114,.15);color:#5cbb72;font-size:38px;line-height:72px}"
        "h1{font-size:20px;font-weight:600;margin:0}"
        "</style></head><body><div class=\"box\">"
        "<div class=\"ok\">&#10003;</div>"
        "<h1>配网完成</h1>"
        "</div></body></html>";
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, page, HTTPD_RESP_USE_STRLEN);
}

/* 手机连上热点时的联网探测：配网阶段一律 302 到配网页，浏览器会自动弹出来 */
static esp_err_t h_captive(httpd_req_t *req)
{
    if (wifi_prov_is_provisioning()) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "/wifi");
    } else {
        httpd_resp_set_status(req, "204 No Content");
    }
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, NULL, 0);
}

/* ---------- 扫描 ---------- */

static esp_err_t h_scan(httpd_req_t *req)
{
    uint64_t now = (uint64_t)(esp_timer_get_time() / 1000);
    if (!s_scan_cached || now - s_scan_last_ms > 25000) {
        wifi_prov_portal_scan_json(s_scan_cache, sizeof(s_scan_cache));
        s_scan_last_ms = now;
        s_scan_cached  = true;
    }
    return send_json(req, s_scan_cache);
}

/* ---------- 提交 ---------- */

static esp_err_t h_submit(httpd_req_t *req)
{
    char body[256] = {0};
    int n = req->content_len < (int)sizeof(body) - 1 ? req->content_len : (int)sizeof(body) - 1;
    if (n > 0) {
        int got = 0;
        while (got < n) {
            int r = httpd_req_recv(req, body + got, n - got);
            if (r <= 0) break;
            got += r;
        }
        body[got] = '\0';
    }

    char ssid[33] = {0}, pass[65] = {0};
    bool ok = json_get_str(body, "ssid", ssid, sizeof(ssid)) && ssid[0];
    if (ok) json_get_str(body, "password", pass, sizeof(pass));

    if (ok && wifi_prov_save_upstream(ssid, pass) != ESP_OK) ok = false;
    ESP_LOGD(TAG, "配网提交 ssid=%s 结果=%d", ssid, ok ? 1 : 0);

    return ok ? send_json(req, "{\"success\":true}")
              : send_json(req, "{\"success\":false,\"error\":\"Invalid SSID\"}");
}

/* ---------- 高级配置（当前未落盘，先给页面一个可用契约） ---------- */

static esp_err_t h_advanced_config(httpd_req_t *req)
{
    return send_json(req, "{\"max_tx_power\":0,\"remember_bssid\":false,\"sleep_mode\":false}");
}

static esp_err_t h_advanced_submit(httpd_req_t *req)
{
    if (req->content_len > 0) {
        char tmp[128];
        int n = req->content_len < (int)sizeof(tmp) ? req->content_len : (int)sizeof(tmp);
        httpd_req_recv(req, tmp, n);
    }
    return send_json(req, "{\"success\":true}");
}

/* ---------- 支线接口 ---------- */

static esp_err_t h_saved_list(httpd_req_t *req)
{
    return send_json(req, "[]");
}

static esp_err_t h_json_ok(httpd_req_t *req)
{
    return send_json(req, "{\"success\":true}");
}

/* ---------- 注册 ---------- */

static const httpd_uri_t URI_WIFI    = { .uri = "/wifi",              .method = HTTP_GET,  .handler = h_portal_page };
static const httpd_uri_t URI_DONE    = { .uri = "/done.html",         .method = HTTP_GET,  .handler = h_done };
static const httpd_uri_t URI_SCAN    = { .uri = "/scan",              .method = HTTP_GET,  .handler = h_scan };
static const httpd_uri_t URI_SUBMIT  = { .uri = "/submit",            .method = HTTP_POST, .handler = h_submit };
static const httpd_uri_t URI_ADVCFG  = { .uri = "/advanced/config",   .method = HTTP_GET,  .handler = h_advanced_config };
static const httpd_uri_t URI_ADVSUB  = { .uri = "/advanced/submit",   .method = HTTP_POST, .handler = h_advanced_submit };
static const httpd_uri_t URI_SAVED   = { .uri = "/saved/list",        .method = HTTP_GET,  .handler = h_saved_list };
static const httpd_uri_t URI_SAVDEL  = { .uri = "/saved/delete",      .method = HTTP_GET,  .handler = h_json_ok };
static const httpd_uri_t URI_SAVDEF  = { .uri = "/saved/set_default", .method = HTTP_GET,  .handler = h_json_ok };
static const httpd_uri_t URI_EXIT    = { .uri = "/exit",              .method = HTTP_POST, .handler = h_json_ok };

/* 各家系统的联网探测端点，统一走捕获门户 */
static const httpd_uri_t URI_CAP_ANDROID = { .uri = "/generate_204",              .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_ANDROID2= { .uri = "/gen_204",                   .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_APPLE   = { .uri = "/hotspot-detect.html",       .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_APPLE2  = { .uri = "/library/test/success.html", .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_WIN     = { .uri = "/connecttest.txt",           .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_WIN2    = { .uri = "/ncsi.txt",                  .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_WIN3    = { .uri = "/canonical.html",            .method = HTTP_GET, .handler = h_captive };
static const httpd_uri_t URI_CAP_FF      = { .uri = "/success.txt",               .method = HTTP_GET, .handler = h_captive };

esp_err_t portal_web_register(httpd_handle_t srv)
{
    if (!srv) return ESP_ERR_INVALID_ARG;

    httpd_register_uri_handler(srv, &URI_WIFI);
    httpd_register_uri_handler(srv, &URI_DONE);
    httpd_register_uri_handler(srv, &URI_SCAN);
    httpd_register_uri_handler(srv, &URI_SUBMIT);
    httpd_register_uri_handler(srv, &URI_ADVCFG);
    httpd_register_uri_handler(srv, &URI_ADVSUB);
    httpd_register_uri_handler(srv, &URI_SAVED);
    httpd_register_uri_handler(srv, &URI_SAVDEL);
    httpd_register_uri_handler(srv, &URI_SAVDEF);
    httpd_register_uri_handler(srv, &URI_EXIT);

    httpd_register_uri_handler(srv, &URI_CAP_ANDROID);
    httpd_register_uri_handler(srv, &URI_CAP_ANDROID2);
    httpd_register_uri_handler(srv, &URI_CAP_APPLE);
    httpd_register_uri_handler(srv, &URI_CAP_APPLE2);
    httpd_register_uri_handler(srv, &URI_CAP_WIN);
    httpd_register_uri_handler(srv, &URI_CAP_WIN2);
    httpd_register_uri_handler(srv, &URI_CAP_WIN3);
    httpd_register_uri_handler(srv, &URI_CAP_FF);

    ESP_LOGI(TAG, "配网门户已挂载：http://192.168.4.1/wifi");
    return ESP_OK;
}

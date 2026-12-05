#ifndef WIFI_PROV_H
#define WIFI_PROV_H

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool     sta_connected;
    char     sta_ssid[33];
    char     sta_ip[16];
    char     sta_gw[16];
    char     sta_mask[16];
    int8_t   sta_rssi;
    uint8_t  sta_channel;
    bool     provisioning;   // true: 仍在配网热点阶段；false: 已切纯 STA
} wifi_status_t;

/* 初始化 NVS/事件/WiFi，按持久化凭据决定起 STA 还是临时配网 AP */
void wifi_prov_start(void);

void wifi_prov_get_status(wifi_status_t *out);

/* 网页/串口提交上游凭据并发起连接（配网提交时调用） */
esp_err_t wifi_prov_save_upstream(const char *ssid, const char *pass);

/* 扫描周边 AP，填 JSON 数组文本（[{"ssid","rssi","auth"}]），返回实际写入长度 */
int wifi_prov_scan_json(char *buf, size_t cap);

/* 是否仍在配网阶段（true 时 http 首页应导到配网页） */
bool wifi_prov_is_provisioning(void);

/* 配网门户 /scan 契约：{support_5g,scan_err,aps:[{ssid,rssi,authmode,bssid,channel}]} */
int wifi_prov_portal_scan_json(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* WIFI_PROV_H */

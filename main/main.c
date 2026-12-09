#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_psram.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "wifi_prov.h"
#include "portal_web.h"
#include "admin_web.h"
#include "dns_server.h"

static const char *TAG = "dns";

/* 对时成功后把 SNTP 收掉：它的任务和缓冲只在对时那一小会儿有用，
   收掉能把 2~3KB 内部 RAM 还给堆。时钟已经写进系统 RTC，继续走。 */
static void sntp_release_cb(void *arg)
{
    (void)arg;
    esp_sntp_stop();
    ESP_LOGI(TAG, "对时完成，SNTP 已收掉（内部RAM 空闲 %uK）",
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
}

static void sntp_synced_cb(struct timeval *tv)
{
    (void)tv;
    static esp_timer_handle_t rel;
    if (rel) return;
    esp_timer_create_args_t a = { .callback = sntp_release_cb, .name = "sntp_off" };
    /* 不能在 SNTP 自己的任务里删自己，交给定时器 300ms 后收尾 */
    if (esp_timer_create(&a, &rel) == ESP_OK) esp_timer_start_once(rel, 300 * 1000ULL);
}

/* 时区 + SNTP：定时任务要按本地时间判断 12:00 */
static void time_sync_start(void)
{
    setenv("TZ", "CST-8", 1);
    tzset();

    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "ntp.aliyun.com");
    esp_sntp_setservername(1, "cn.pool.ntp.org");
    esp_sntp_set_time_sync_notification_cb(sntp_synced_cb);
    esp_sntp_init();
    ESP_LOGI(TAG, "SNTP 已启动（CST-8）");
}

void app_main(void)
{
    /* 串口降噪：先全静音到 WARN，只放行本项目 6 个模块的关键节点 */
    esp_log_level_set("*", ESP_LOG_WARN);
    esp_log_level_set("dns", ESP_LOG_INFO);
    esp_log_level_set("admin", ESP_LOG_INFO);
    esp_log_level_set("rules", ESP_LOG_INFO);
    esp_log_level_set("stats", ESP_LOG_INFO);
    esp_log_level_set("wifi_prov", ESP_LOG_INFO);
    esp_log_level_set("portal", ESP_LOG_INFO);

    esp_chip_info_t chip;
    esp_chip_info(&chip);
    uint32_t flash_size = 0;
    esp_flash_get_size(NULL, &flash_size);
    ESP_LOGI(TAG, "ESP32-DNS boot: cores=%d flash=%luMB psram=%uMB",
             chip.cores,
             (unsigned long)(flash_size / (1024 * 1024)),
             (unsigned)(esp_psram_get_size() / (1024 * 1024)));

    /* WiFi + 配网热点（热点名 DNS-AdBlock，未配置凭据时开 AP 配网） */
    wifi_prov_start();

    time_sync_start();

    /* HTTP 服务：后台主页与 api 接口，同时挂载配网门户（wifi、scan、submit 等） */
    admin_web_start();

    /* DNS 服务：UDP 53，规则来自 rules 分区 */
    dns_server_start();
}

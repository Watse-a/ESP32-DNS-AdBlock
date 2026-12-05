#ifndef PORTAL_WEB_H
#define PORTAL_WEB_H

#include "esp_err.h"
#include "esp_http_server.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 把配网门户的路由挂到已有的 httpd 实例上（不自己起服务，避免和后台争 80 端口）：
 *   /wifi, /done.html   → 配网页面（内嵌 wifi_cfg.html，原样发送不压缩）
 *   /scan               → AP 扫描 JSON（25 秒缓存）
 *   /submit             → 提交 SSID/密码（JSON）
 *   /advanced/config    → 高级配置 JSON
 *   /advanced/submit    → 高级配置提交
 *   /saved/list|delete|set_default, /exit → 支线接口
 */
esp_err_t portal_web_register(httpd_handle_t srv);

#ifdef __cplusplus
}
#endif

#endif /* PORTAL_WEB_H */

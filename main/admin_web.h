#ifndef ADMIN_WEB_H
#define ADMIN_WEB_H

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 后台主页（内嵌 admin.html）：
 *   GET  /                      → 后台页面
 *   GET  /api/status            → 防护状态 + 规则源 + 自定义名单 + 设备信息
 *   POST /api/protection        → {"on":bool} 开关防护
 *   POST /api/filters/toggle    → {"id":n,"on":bool} 开关某条规则源
 *   POST /api/custom/add        → {"list":"whitelist|blacklist","domain":"x"} 添加
 *   POST /api/custom/del        → {"list":"...","domain":"x"} 删除
 *   POST /api/rules/update      → 触发规则更新（规则引擎接入前返回未就绪）
 */
esp_err_t admin_web_start(void);

/* 供 DNS 过滤侧查询是否开启防护 */
bool dns_protection_enabled(void);

#ifdef __cplusplus
}
#endif

#endif /* ADMIN_WEB_H */

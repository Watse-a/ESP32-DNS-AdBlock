#ifndef STATS_STORE_H
#define STATS_STORE_H

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 查询分类：正常 / 规则拦截 / 上游无应答 / 上游返回 0.0.0.0 */
#define STATS_KIND_NORMAL  0
#define STATS_KIND_BLOCK   1
#define STATS_KIND_FAIL    2
#define STATS_KIND_UPBLOCK 4

/* 初始化：域名排行表（PSRAM）+ 从 NVS 读回累计总数 */
esp_err_t dstats_init(void);

/* 记一条查询：域名 + 分类（累计数写 NVS 由内部节流） */
void dstats_log(const char *domain, int kind);

/* 域名排行（kind=STATS_KIND_BLOCK 按拦截数，STATS_KIND_FAIL 按无应答数），
   输出 JSON 数组 [{"d":"a.com","n":123,"p":40.0},...]，返回写入字节数 */
int dstats_top(int kind, char *buf, size_t cap, int limit);

/* 开机以来的累计总数（NVS 持久化，重启不清零），用于首页两张统计卡 */
void dstats_grand(uint64_t *queries, uint64_t *blocked);

/* 清空统计（内存排行 + NVS 累计） */
void dstats_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* STATS_STORE_H */

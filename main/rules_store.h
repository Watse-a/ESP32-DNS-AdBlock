#ifndef RULES_STORE_H
#define RULES_STORE_H

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 一条规则源（调用方持有正文，调度侧按值复制） */
typedef struct {
    char name[40];
    char url[192];
} rules_src_rec_t;

/* 取当前启用的源：由页面模块实现，每次更新前调用，保证增删改立即生效 */
typedef int (*rules_src_provider_t)(rules_src_rec_t *out, int max);

/* 读 rules 分区头部（不掉电加载全表） */
esp_err_t rules_store_init(void);

uint32_t rules_store_block_n(void);
uint32_t rules_store_allow_n(void);
uint32_t rules_store_updated(void);

/* 单个源最近一次成功更新的条数与时间（按 url 记，持久化到 NVS） */
void rules_stat_set(const char *url, uint32_t count, uint32_t ts);
bool rules_stat_get(const char *url, uint32_t *count, uint32_t *ts);

/* 调度：开机联网后跑一次，之后每天 12:00 跑一次；源列表每次通过 provider 现取 */
void rules_sched_start(rules_src_provider_t provider);

/* 立即触发一次更新（已有任务在跑则忽略） */
void rules_update_request(void);

bool        rules_update_busy(void);
int         rules_update_pct(void);
const char *rules_update_stage(void);
const char *rules_update_err(void);

#ifdef __cplusplus
}
#endif

#endif /* RULES_STORE_H */

#ifndef DNS_SERVER_H
#define DNS_SERVER_H

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 启动 UDP 53 监听（内部任务） */
esp_err_t dns_server_start(void);

/* 防护开关变化时同步 */
void dns_server_set_protect(bool on);

/* 规则分区更新后重新加载匹配表 */
void dns_server_reload_rules(void);

/* 写 rules 分区前必须调用：释放 flash 映射与编译产物，避免擦写时访问映射区 */
void dns_server_rules_release(void);

/* 写 rules 分区前调用（优先用它）：把旧规则搬到 PSRAM 副本，擦写期间拦截不中断 */
void dns_server_rules_suspend(void);

/* 擦写中途失败时调用：把 suspend 留下的旧副本写回分区并重新加载 */
esp_err_t dns_server_rules_restore(void);

/* 上游 DoT 地址池快照（优先地址在前），返回地址个数；fail 可选回传失败次数 */
int dns_server_up_addrs(char *buf, size_t cap, unsigned *fail);

/* 每个上游地址的选址统计（rtt/fail/ok/权重），写成 JSON 数组，返回写入字节数 */
size_t dns_server_up_stats(char *buf, size_t cap);
size_t dns_server_up_pref(char *buf, size_t cap);
void dns_server_dot_pool(char *buf, size_t cap);

/* 自用内存明细（字节）：规则索引表、兜底池、缓存、任务池 */
void dns_server_mem_report(size_t *tbl, size_t *pool, size_t *cache, size_t *jobs);

/* 已加载的规则条数（拦截 / 白名单） */
void dns_server_rule_stats(int *block, int *allow);

/* 已编译的正则规则条数（拦截 / 白名单） */
void dns_server_regex_stats(int *block, int *allow);

/* 当前真正参与匹配的规则总条数（域名单 + 前缀 + 正则，含重要/白名单） */
int dns_server_rules_active(void);

/* 判断一条规则文本在 DNS 层是否可用（供 rules_store 下载时预过滤，复用运行期解析器） */
bool dns_rule_is_useful(const char *s, int len);

/* DNS 缓存：在用条数、命中、未命中、上游无应答复数 */
void dns_cache_stats(int *n, unsigned *hit, unsigned *miss, unsigned *upfail);
void dns_cache_clear(void);
void dns_client_clear(void);

/* 最近 10 分钟来查过的客户端数 */
int dns_client_count(void);

/* 客户端排行（按查询次数降序）写入 JSON 数组 [{"ip":"x.x.x.x","q":123},...]，返回条数 */
int dns_client_list(char *buf, size_t cap);

/* 某客户端的最近查询记录（按时间倒序）写成 JSON 数组，返回条数；ip 为空则取全部 */
int dns_qlog_dump(const char *ip, char *buf, size_t cap);
void dns_qlog_clear(void);

/* 自定义名单（黑名单强行拦截 / 白名单强行放行），NVS 持久化，各最多 64 条 */
void dns_custom_init(void);
int  dns_custom_count(bool black);
const char *dns_custom_get(bool black, int i);
esp_err_t dns_custom_add(bool black, const char *domain);
esp_err_t dns_custom_del(bool black, const char *domain);

/* 整段自定义规则文本（AdGuard Home 风格），原文存 NVS */
int dns_custom_text_get(char *buf, size_t cap);
esp_err_t dns_custom_text_set(const char *txt, int *nbl, int *nwl, int *nrx);

#ifdef __cplusplus
}
#endif

#endif /* DNS_SERVER_H */

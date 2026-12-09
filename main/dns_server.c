/*
 * dns_server.c —— UDP 53 监听、AdGuard 语法规则匹配、上游转发、统计
 *
 * 规则提取与 AdGuard 一致：
 *   ||domain^        域名锚点：匹配 domain 及其所有子域（按标签边界，不误伤相似域名）
 *   ||domain         同上（无 ^ 也按域名锚处理）
 *   @@||domain^      例外（白名单），优先级高于拦截
 *   0.0.0.0 domain   hosts 写法
 *   domain           普通写法，DNS 层按域名后缀匹配
 *   ...$modifier     忽略 $ 之后的修饰符（DNS 层无法区分 third-party 等）
 *   /regex/          正则：在查询域名上做 ERE 匹配（不支持 \d \w，自动翻译）
 *   @@/regex/        正则例外，命中走解析 DNS
 *   含 *             跳过（通配只能靠正则表达），只计数
 */
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <ctype.h>
#include <time.h>
#include <regex.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_heap_caps.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"
#include "nvs.h"
#include "esp_tls.h"
#include "mbedtls/platform.h"
#include "esp_crt_bundle.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "spi_flash_mmap.h"

#include "dns_server.h"
#include "wifi_prov.h"
#include "stats_store.h"

#define TAG "dns"

#define RULE_MAX   120000
#define POOL_MAX   (64 * 1024)       /* 兜底池：非规范写法（大写/端口）才复制，PSRAM */
#define RX_MAX     512               /* 正则/通配规则上限（编译后常驻） */
#define MAXPKT     1500
#define NVS_NS     "dns"

/* 规则索引：指向 flash 映射区里的域名子串，不再整份搬进 RAM。
   len 最高位是“仅精确匹配”标志：AdGuard 里裸域名 `example.org` 和
   hosts 写法只匹配自身、不匹配子域；`||example.org` 才含子域。 */
#define RENT_EXACT 0x8000u
#define RENT_LEN(l) ((int)((l) & 0x7FFFu))
typedef struct {
    const char *p;
    uint16_t    len;          /* 低 15 位长度 + RENT_EXACT 标志 */
    uint16_t    grp;          /* $denyallow 例外组号（0 = 无） */
    uint16_t    dt;           /* $dnstype 类型位图（0 = 不限；bit15 = 取反） */
} rent_t;

/* $dnstype：按查询类型(QTYPE)限定规则是否生效，与 AdGuard 语义一致 */
#define DT_A      (1u << 0)   /* 1   */
#define DT_AAAA   (1u << 1)   /* 28  */
#define DT_CNAME  (1u << 2)   /* 5   */
#define DT_TXT    (1u << 3)   /* 16  */
#define DT_MX     (1u << 4)   /* 15  */
#define DT_NS     (1u << 5)   /* 2   */
#define DT_SOA    (1u << 6)   /* 6   */
#define DT_SRV    (1u << 7)   /* 33  */
#define DT_PTR    (1u << 8)   /* 12  */
#define DT_HTTPS  (1u << 9)   /* 65  */
#define DT_SVCB   (1u << 10)  /* 64  */
#define DT_ANY    (1u << 11)  /* 255 */
#define DT_NEG    (1u << 15)

/* $denyallow：只对所属规则生效的例外域名。查询名等于其中某项或是它的子域时，
   这条规则不算命中（与全局 @@ 白名单不同，不影响其它规则）。 */
#define DNL_MAX      256
#define DNL_GRP_MAX  64
#define DNL_POOL_SZ  16384
typedef struct { const char *p; uint16_t len; } dnl_ent_t;
typedef struct { uint16_t start, cnt; } dnl_grp_t;
static dnl_ent_t s_dnl[DNL_MAX];
static dnl_grp_t s_dnl_grp[DNL_GRP_MAX];
static int       s_dnl_n = 0;
static int       s_dnl_grp_n = 0;
static char     *s_dnl_pool = NULL;
static size_t    s_dnl_used = 0;

static const esp_partition_t *s_part = NULL;
static const void   *s_map = NULL;            /* rules 分区的内存映射 */
static spi_flash_mmap_handle_t s_map_h = 0;
static char   *s_pool = NULL;                 /* 兜底池，放不下映射区引用的才复制 */
static size_t  s_pool_used = 0;
static rent_t *s_blk = NULL, *s_alw = NULL;
static int     s_blk_n = 0, s_alw_n = 0;

/* important 规则单独成表：AdGuard 里它的优先级高于任何不带 important 的规则，
   甚至高于基本例外规则，所以匹配时要排在普通白名单前面 */
static rent_t *s_imp = NULL, *s_imp_alw = NULL;
static int     s_imp_n = 0, s_imp_alw_n = 0;

/* badfilter：只记录“要禁用的规则”，等全部加载完再从表里剔除 */
#define BF_MAX 128
static rent_t  s_bf[BF_MAX];
static int     s_bf_n = 0;

/* |example：主机名开头锚，纯字符串前缀匹配（与 || 的标签后缀是两套），单独成表 */
#define PRE_MAX 1024
static rent_t *s_pre = NULL, *s_pre_alw = NULL;
static int     s_pre_n = 0, s_pre_alw_n = 0;

/* hosts 规则给的应答地址：只有少数规则带 IP，单开一张小表，不给每条规则加字段 */
#define IPMAP_MAX 256
typedef struct { const char *p; uint32_t ip; } ipent_t;
static ipent_t s_ipmap[IPMAP_MAX];
static int     s_ipmap_n = 0;
static uint32_t ipmap_get(const rent_t *r);

/* 正则规则（AdGuard 的 /pattern/ 与含 * 的通配规则都编译成 ERE），编译后常驻 */
static regex_t *s_rx_blk = NULL, *s_rx_alw = NULL;
static int      s_rx_blk_n = 0, s_rx_alw_n = 0;

static volatile bool s_protect = true;
static volatile bool s_running = false;

/* 规则表读写锁：查询匹配与重载/擦写互斥。
   递归锁，reload 内部会调用 release，不需要重复加锁。 */
static SemaphoreHandle_t s_rule_mux = NULL;
static void rule_lock(void)
{
    if (s_rule_mux) xSemaphoreTakeRecursive(s_rule_mux, portMAX_DELAY);
}
static void rule_unlock(void)
{
    if (s_rule_mux) xSemaphoreGiveRecursive(s_rule_mux);
}

void dns_server_set_protect(bool on) { s_protect = on; }
void dns_server_rule_stats(int *block, int *allow)
{
    if (block) *block = s_blk_n + s_imp_n;
    if (allow) *allow = s_alw_n + s_imp_alw_n;
}
void dns_server_regex_stats(int *block, int *allow)
{
    if (block) *block = s_rx_blk_n;
    if (allow) *allow = s_rx_alw_n;
}

int dns_server_rules_active(void)
{
    return s_blk_n + s_imp_n + s_alw_n + s_imp_alw_n +
           s_pre_n + s_pre_alw_n + s_rx_blk_n + s_rx_alw_n;
}

/* POSIX ERE 表达不了的 RE2/PCRE 扩展：环视、非捕获组、词边界、Unicode 类别。
   出现即丢弃（原文里正则必须能匹配 hostname，表达不了就别硬编） */
static int rx_re2_unsupported(const char *p)
{
    for (; *p; p++) {
        if (p[0] == '(' && p[1] == '?') return 1;
        if (p[0] == '\\' && (p[1] == 'b' || p[1] == 'B' || p[1] == 'p' || p[1] == 'P')) return 1;
    }
    return 0;
}

/* AdGuard 正则用 \d \w \s，POSIX ERE 不认，翻译成字符类 */
static void rx_translate(const char *src, char *dst, size_t cap)
{
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 16 < cap; i++) {
        if (src[i] == '\\' && src[i + 1]) {
            char c = src[i + 1];
            const char *rep = NULL;
            if (c == 'd') rep = "[0-9]";
            else if (c == 'D') rep = "[^0-9]";
            else if (c == 'w') rep = "[a-zA-Z0-9_]";
            else if (c == 'W') rep = "[^a-zA-Z0-9_]";
            else if (c == 's') rep = "[ \t]";
            if (rep) {
                size_t rl = strlen(rep);
                memcpy(dst + o, rep, rl);
                o += rl;
                i++;
                continue;
            }
            dst[o++] = src[i];
            dst[o++] = c;
            i++;
            continue;
        }
        dst[o++] = src[i];
    }
    dst[o] = '\0';
}

/*
 * 通配规则转 ERE：||ad*.site.com^ → ^(.*\.)?ad.*\.site\.com$
 * 只接受纯域名的（带路径 / 修饰符的返回 0，DNS 层无从判断）
 */
static int wild_to_regex(const uint8_t *s, int len, char *out, size_t cap, int *allow)
{
    *allow = 0;
    int i = 0;
    if (len > 3 && s[0] == '@' && s[1] == '@') { *allow = 1; i = 2; }

    int anchor = 0;
    if (len - i > 2 && s[i] == '|' && s[i + 1] == '|') { anchor = 1; i += 2; }
    else if (i < len && s[i] == '|') return 0;

    int j = i, solid = 0;
    while (j < len && s[j] != '^' && s[j] != '$' && s[j] != '/' && s[j] != '|') {
        char c = (char)s[j];
        /* 只接受域名里会出现的字符，CSS/元素规则自然被挡掉 */
        /* 原文的特殊字符只有 * || ^ |，问号是普通字面字符；而 hostname
           不可能含 ?，所以含 ? 的 mask 永远匹配不到任何域名，等同忽略 */
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' ||
              c == '*'))
            return 0;
        if (c != '*') solid++;
        j++;
    }
    if (j < len) {
        if (s[j] == '/' || s[j] == '$' || s[j] == '|') return 0;   /* 路径/修饰 */
        if (j + 1 < len) return 0;                                 /* ^ 后还有内容 */
    }
    if (j <= i || solid < 3) return 0;   /* 光靠 * 匹配一切，丢掉 */

    size_t o = 0;
    if (anchor) {
        const char *pre = "^(.*\\.)?";
        size_t pl = strlen(pre);
        if (o + pl + 2 >= cap) return 0;
        memcpy(out + o, pre, pl);
        o += pl;
    }
    for (int k = i; k < j; k++) {
        char c = (char)s[k];
        if (o + 3 >= cap) return 0;
        if (c == '*') { out[o++] = '.'; out[o++] = '*'; }
        else if (strchr(".+()[]{}^$|\\", c)) { out[o++] = '\\'; out[o++] = c; }
        else out[o++] = (char)tolower((unsigned char)c);
    }
    if (anchor) out[o++] = '$';
    out[o] = '\0';
    return 1;
}

/* ---------------- AdGuard 规则取域名 ---------------- */

static bool dom_ok(const char *d, int n)
{
    if (n < 3 || n > 253) return false;
    if (d[0] == '.' || d[0] == '-' || d[n - 1] == '.' || d[n - 1] == '-') return false;
    int dot = 0;
    for (int i = 0; i < n; i++) {
        char c = d[i];
        if (c == '.') { dot++; continue; }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
    }
    return dot >= 1;
}

/* AdGuard《DNS filtering rules syntax》规定：DNS 层可用的修饰符只有
   client / denyallow / dnstype / dnsrewrite / important / badfilter / ctag / respgeo，
   且“规则里出现文档未列出的修饰符时，整条规则必须忽略”。
   所以 $third-party、$script/$image 等资源类型、$domain=、$csp= 之类
   在 AdGuard DNS 里本来就不生效，这里同样丢掉，保证与原文一致。

   上面这几个里本地能安全套用的只有 important：它只提高优先级，
   不改变“该不该拦”（白名单优先级已有独立实现）。client / ctag / respgeo
   需要客户端标签或 GeoIP，denyallow / dnstype 需要额外匹配维度，
   dnsrewrite 需要改写应答报文，badfilter 是“取消别的规则”的元指令，
   这些都未实现，遇到即视为不匹配（丢弃），与 AdGuard 里“条件不满足”等价。 */
/* 修饰符白名单见 mods_dns_ok：只认 important 与 badfilter。 */

/* $dnstype 值 → 位图。支持 A|AAAA|...，前缀 ~ 表示“除这些之外”。
   出现未知类型时整条规则丢弃（宁可不拦，也不误拦）。 */
static bool dt_parse(const char *v, int vl, uint16_t *out)
{
    uint16_t m = 0;
    int neg = 0;
    while (vl > 0) {
        int k = 0;
        while (k < vl && v[k] != '|') k++;
        int o = 0;
        if (k > 0 && v[0] == '~') { neg = 1; o = 1; }
        int nl = k - o;
        if (nl <= 0 || nl >= 8) return false;
        char nm[8];
        for (int i = 0; i < nl; i++) nm[i] = (char)toupper((unsigned char)v[o + i]);
        nm[nl] = '\0';
        uint16_t b;
        if      (strcmp(nm, "A")     == 0) b = DT_A;
        else if (strcmp(nm, "AAAA")  == 0) b = DT_AAAA;
        else if (strcmp(nm, "CNAME") == 0) b = DT_CNAME;
        else if (strcmp(nm, "TXT")   == 0) b = DT_TXT;
        else if (strcmp(nm, "MX")    == 0) b = DT_MX;
        else if (strcmp(nm, "NS")    == 0) b = DT_NS;
        else if (strcmp(nm, "SOA")   == 0) b = DT_SOA;
        else if (strcmp(nm, "SRV")   == 0) b = DT_SRV;
        else if (strcmp(nm, "PTR")   == 0) b = DT_PTR;
        else if (strcmp(nm, "HTTPS") == 0) b = DT_HTTPS;
        else if (strcmp(nm, "SVCB")  == 0) b = DT_SVCB;
        else if (strcmp(nm, "ANY")   == 0) b = DT_ANY;
        else return false;
        m |= b;
        v += k; vl -= k;
        if (vl > 0) { v++; vl--; }
    }
    if (!m) return false;
    *out = (uint16_t)(m | (neg ? DT_NEG : 0));
    return true;
}

static uint16_t dt_bit(uint16_t qt)
{
    switch (qt) {
    case 1:   return DT_A;
    case 28:  return DT_AAAA;
    case 5:   return DT_CNAME;
    case 16:  return DT_TXT;
    case 15:  return DT_MX;
    case 2:   return DT_NS;
    case 6:   return DT_SOA;
    case 33:  return DT_SRV;
    case 12:  return DT_PTR;
    case 65:  return DT_HTTPS;
    case 64:  return DT_SVCB;
    case 255: return DT_ANY;
    default:  return 0;
    }
}

/* dt=0 不限类型；否则按位图判断，bit15 取反 */
static bool dt_hit(uint16_t dt, uint16_t qt)
{
    if (!dt) return true;
    uint16_t bit = dt_bit(qt);
    bool listed = (bit != 0) && ((dt & bit) != 0);
    if (dt & DT_NEG) return !listed;
    return listed;
}

/* 解析修饰符列表：只接受 important / badfilter / denyallow，
   其余一律视为未支持（整条忽略）。
   denyallow 的值用 dnl/dnl_len 输出（指向 m 内部，可能含 | 分隔的多个域名）。 */
static int mods_dns_ok(const char *m, int len, int *imp, int *badf,
                       const char **dnl, int *dnl_len, uint16_t *dt)
{
    *imp = 0;
    *badf = 0;
    if (dnl) *dnl = NULL;
    if (dnl_len) *dnl_len = 0;
    if (dt) *dt = 0;
    while (len > 0) {
        int k = 0;
        while (k < len && m[k] != ',') k++;
        if (k > 0 && m[0] == '~') return 0;          /* 取反项均在未支持范围 */
        int e = 0;
        while (e < k && m[e] != '=') e++;
        if (e < k) {
            /* 带值修饰符：只认 denyallow 与 dnstype */
            char name[16];
            if (e <= 0 || e >= (int)sizeof(name)) return 0;
            for (int i = 0; i < e; i++) name[i] = (char)tolower((unsigned char)m[i]);
            if (e == 9 && memcmp(name, "denyallow", 9) == 0) {
                int vl = k - e - 1;
                if (vl <= 0) return 0;
                if (dnl && dnl_len) { *dnl = m + e + 1; *dnl_len = vl; }
            } else if (e == 7 && memcmp(name, "dnstype", 7) == 0) {
                uint16_t d;
                if (!dt || !dt_parse(m + e + 1, k - e - 1, &d)) return 0;
                *dt = d;
            } else {
                return 0;
            }
        } else {
            char name[24];
            if (k <= 0 || k >= (int)sizeof(name)) return 0;
            for (int i = 0; i < k; i++) name[i] = (char)tolower((unsigned char)m[i]);
            if (k == 9 && memcmp(name, "important", 9) == 0) *imp = 1;
            else if (k == 9 && memcmp(name, "badfilter", 9) == 0) *badf = 1;
            else return 0;
        }
        m += k;
        len -= k;
        if (len > 0) { m++; len--; }                 /* 跳过逗号 */
    }
    return 1;
}

/* 返回 1 取到域名，0 跳过（正则/通配/纯修饰）
   soff 输出域名在原始行文本里的起始偏移，便于直接引用 flash 里的子串 */
static int rule_domain(const char *s, int len, char *out, int *out_len, int *allow, int *soff,
                       int *exact, int *imp, int *badf, uint32_t *ipout, int *pre,
                       const char **dnl, int *dnl_len, uint16_t *dtout)
{
    *allow = 0;
    *soff = -1;
    *exact = 0;
    *imp = 0;
    *badf = 0;
    *ipout = 0;
    *pre = 0;
    if (dnl) *dnl = NULL;
    if (dnl_len) *dnl_len = 0;
    if (dtout) *dtout = 0;
    if (len <= 2) return 0;

    const char *orig = s;
    if (s[0] == '!' || s[0] == '#' || s[0] == '[' || s[0] == ';') return 0;

    if (s[0] == '@' && s[1] == '@') { *allow = 1; s += 2; len -= 2; }
    if (len <= 2) return 0;

    char tmp[256];
    int n = 0;
    int start = 0;                      /* 域名相对 s 的起点 */

    if (s[0] == '|' && s[1] == '|') {
        /* ||domain[^][$修饰] ：域名到 ^ / $ / | / 路径符为止 */
        int l = 2;
        while (l < len && s[l] != '^' && s[l] != '$' && s[l] != '|' && s[l] != '/') l++;
        /* ||domain/path 是路径规则，DNS 层只知道域名，按整域拦会误杀，跳过 */
        if (l < len && s[l] == '/') return 0;
        if (l < len && s[l] == '$') {                    /* ||domain$mods */
            if (!mods_dns_ok(s + l + 1, len - l - 1, imp, badf, dnl, dnl_len, dtout)) return 0;
        } else if (l < len && s[l] == '^') {
            int r = l + 1;
            if (r < len && s[r] == '$') {                /* ||domain^$mods */
                if (!mods_dns_ok(s + r + 1, len - r - 1, imp, badf, dnl, dnl_len, dtout)) return 0;
            } else if (r < len && s[r] != '|') {
                return 0;                                /* ^ 后接路径等内容 */
            }
        }
        n = l - 2;
        if (n <= 0 || n >= (int)sizeof(tmp)) return 0;
        memcpy(tmp, s + 2, (size_t)n);
        start = 2;
    } else if (s[0] == '|') {
        /* |example：主机名开头锚，纯字符串前缀，可跨标签（|ads 命中 ads.foo.com） */
        int l = 1;
        while (l < len && s[l] != '^' && s[l] != '$' && s[l] != '|' && s[l] != '/') l++;
        if (l < len && s[l] == '/') return 0;
        if (l < len && s[l] == '$') {
            if (!mods_dns_ok(s + l + 1, len - l - 1, imp, badf, dnl, dnl_len, dtout)) return 0;
        }
        if (l < len && s[l] == '|' && l + 1 < len) return 0;
        n = l - 1;
        if (n <= 0 || n >= (int)sizeof(tmp)) return 0;
        memcpy(tmp, s + 1, (size_t)n);
        start = 1;
        *pre = 1;
    } else if (s[0] == '/') {
        return 0;                         /* 正则，DNS 层不实现 */
    } else if (isdigit((unsigned char)s[0]) || s[0] == ':') {
        /* hosts：地址 域名 */
        int sp = -1;
        for (int i = 0; i < len; i++) if (s[i] == ' ' || s[i] == '\t') { sp = i; break; }
        if (sp < 0) return 0;
        /* 第一个字段是应答地址：1.2.3.4 → 命中时回这个 IP；0.0.0.0 / IPv6 解析不了就按拦截处理 */
        {
            char ipbuf[48];
            int il = sp < (int)sizeof(ipbuf) - 1 ? sp : (int)sizeof(ipbuf) - 1;
            memcpy(ipbuf, s, (size_t)il);
            ipbuf[il] = '\0';
            char *colon = strchr(ipbuf, ':');
            if (colon && colon != ipbuf) *colon = '\0';      /* 去掉可能带的端口 */
            struct in_addr ia;
            if (inet_aton(ipbuf, &ia)) *ipout = ia.s_addr;
        }
        int i = sp;
        while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
        int k = i;
        while (k < len && s[k] != ' ' && s[k] != '\t') k++;
        n = k - i;
        if (n <= 0 || n >= (int)sizeof(tmp)) return 0;
        memcpy(tmp, s + i, (size_t)n);
        start = i;
        *exact = 1;                       /* hosts 写法：只匹配这个域名本身 */
    } else {
        int l = 0;
        while (l < len && s[l] != '^' && s[l] != '$' && s[l] != '|' && s[l] != '/') l++;
        if (l < len && s[l] == '/') return 0;
        if (l < len && s[l] == '$') {
            if (!mods_dns_ok(s + l + 1, len - l - 1, imp, badf, dnl, dnl_len, dtout)) return 0;
        }
        if (l < len && s[l] == '|' && l + 1 < len) return 0;  /* | 后还有内容才无效 */
        n = l;
        if (n <= 0 || n >= (int)sizeof(tmp)) return 0;
        memcpy(tmp, s, (size_t)n);
        start = 0;
        /* 普通写法里带通配的不处理 */
        if (memchr(tmp, '*', (size_t)n)) return 0;
        *exact = 1;                       /* 裸域名：AdGuard 只拦自身，不含子域 */
    }

    /* 去端口 */
    for (int i = 0; i < n; i++) {
        if (tmp[i] == ':') {
            int okd = 1;
            for (int k = i + 1; k < n; k++)
                if (!isdigit((unsigned char)tmp[k])) { okd = 0; break; }
            if (okd) { n = i; break; }
        }
    }
    while (n > 0 && tmp[n - 1] == '.') n--;
    for (int i = 0; i < n; i++) tmp[i] = (char)tolower((unsigned char)tmp[i]);
    if (*pre) {
        /* 前缀只要求字符合法，允许单标签（|ads） */
        if (n < 2 || n > 253) return 0;
        if (tmp[0] == '.' || tmp[n - 1] == '.') return 0;
        for (int i = 0; i < n; i++) {
            char c = tmp[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '_' || c == '.')) return 0;
        }
    } else if (!dom_ok(tmp, n)) return 0;

    memcpy(out, tmp, (size_t)n);
    *out_len = n;
    *soff = (int)((s + start) - orig);
    return 1;
}

/* 把 $denyallow 的值（a|b|c）规范化后存成一组，返回 1-based 组号；无效返回 -1。
   值为空、全部域名非法或超容量时返回 -1，调用方按「整条规则无效」丢弃。 */
static int dnl_add_group(const char *v, int len)
{
    if (!s_dnl_pool) {
        s_dnl_pool = heap_caps_malloc(DNL_POOL_SZ, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_dnl_pool) s_dnl_pool = heap_caps_malloc(DNL_POOL_SZ, MALLOC_CAP_8BIT);
        if (!s_dnl_pool) return -1;
        s_dnl_used = 0;
    }
    if (s_dnl_grp_n >= DNL_GRP_MAX || s_dnl_n >= DNL_MAX) return -1;

    int start = s_dnl_n;
    int added = 0;
    int i = 0;
    while (i < len) {
        int j = i;
        while (j < len && v[j] != '|') j++;
        int a = i, b = j;
        while (a < b && (v[a] == ' ' || v[a] == '\t')) a++;
        while (b > a && (v[b - 1] == ' ' || v[b - 1] == '\t')) b--;
        if (b - a >= 2 && v[a] == '|' && v[a + 1] == '|') a += 2;   /* 兼容 ||domain 写法 */
        if (b > a && v[b - 1] == '^') b--;
        for (int k = a; k < b; k++) {                               /* 去端口 */
            if (v[k] == ':') {
                int okd = 1;
                for (int m = k + 1; m < b; m++)
                    if (!isdigit((unsigned char)v[m])) { okd = 0; break; }
                if (okd) { b = k; break; }
            }
        }
        while (b > a && v[b - 1] == '.') b--;
        while (b > a && v[a] == '.') a++;

        int n = b - a;
        if (n > 0 && n < 254 && !memchr(v + a, '*', (size_t)n)) {
            char tmp[256];
            for (int k = 0; k < n; k++) tmp[k] = (char)tolower((unsigned char)v[a + k]);
            tmp[n] = '\0';
            if (dom_ok(tmp, n) && s_dnl_n < DNL_MAX &&
                s_dnl_used + (size_t)n <= DNL_POOL_SZ) {
                memcpy(s_dnl_pool + s_dnl_used, tmp, (size_t)n);
                s_dnl[s_dnl_n].p = s_dnl_pool + s_dnl_used;
                s_dnl[s_dnl_n].len = (uint16_t)n;
                s_dnl_n++;
                s_dnl_used += (size_t)n;
                added++;
            }
        }
        i = j + 1;
    }
    if (!added) { s_dnl_n = start; return -1; }

    s_dnl_grp[s_dnl_grp_n].start = (uint16_t)start;
    s_dnl_grp[s_dnl_grp_n].cnt = (uint16_t)added;
    s_dnl_grp_n++;
    return s_dnl_grp_n;            /* 1-based；0 表示无 */
}

/* 查询名是否落在该规则的例外列表里（相等或子域） */
static bool dnl_excluded(int grp, const char *q)
{
    if (grp <= 0 || grp > s_dnl_grp_n) return false;
    const dnl_grp_t *g = &s_dnl_grp[grp - 1];
    size_t ql = strlen(q);
    for (int i = 0; i < g->cnt; i++) {
        const dnl_ent_t *e = &s_dnl[g->start + i];
        if (ql == e->len) {
            if (strncasecmp(q, e->p, e->len) == 0) return true;
        } else if (ql > e->len && q[ql - e->len - 1] == '.' &&
                   strncasecmp(q + ql - e->len, e->p, e->len) == 0) {
            return true;
        }
    }
    return false;
}

/* 供规则下载阶段预过滤：只保留 DNS 层真正能参与匹配的规则。
   与加载器共用同一套解析函数，避免下载与运行两处口径漂移。 */
bool dns_rule_is_useful(const char *s, int len)
{
    /* 只在规则下载任务里调用（串行），缓冲放静态区，避免叠加 TLS 读取把任务栈压爆 */
    static char dom[256];
    static char ere[700];
    static char raw[300];

    if (!s || len <= 2) return false;
    if (s[0] == '!' || s[0] == '#' || s[0] == '[' || s[0] == ';') return false;
    /* 元素隐藏/CSS 注入规则一律含 #，主机名不可能出现，DNS 层无用 */
    if (memchr(s, '#', (size_t)len)) return false;

    const char *p = s;
    int l = len;
    if (l > 2 && p[0] == '@' && p[1] == '@') { p += 2; l -= 2; }

    /* /regex/：RE2 扩展语法编译不了，直接丢 */
    if (l >= 3 && p[0] == '/' && p[l - 1] == '/') {
        int pn = l - 2;
        if (pn > (int)sizeof(raw) - 1) return false;
        memcpy(raw, p + 1, (size_t)pn);
        raw[pn] = '\0';
        return !rx_re2_unsupported(raw);
    }

    /* 含通配：只有能翻成 ERE 的纯域名通配才有用 */
    if (memchr(p, '*', (size_t)l)) {
        int alw = 0;
        return wild_to_regex((const uint8_t *)s, len, ere, sizeof(ere), &alw) != 0;
    }

    /* 普通写法 / || / | / hosts：交给加载器的同一套解析 */
    int dn = 0, allow = 0, soff = -1, exact = 0, imp = 0, badf = 0, pre = 0;
    uint32_t ip = 0;
    uint16_t dt = 0;
    const char *dnlv = NULL;
    int dnll = 0;
    return rule_domain(s, len, dom, &dn, &allow, &soff, &exact, &imp, &badf, &ip, &pre,
                       &dnlv, &dnll, &dt) != 0;
}

/* ---------------- 规则表 ---------------- */

static int cmp_rule(const void *a, const void *b)
{
    const rent_t *x = (const rent_t *)a, *y = (const rent_t *)b;
    int xl = RENT_LEN(x->len), yl = RENT_LEN(y->len);
    size_t n = (size_t)(xl < yl ? xl : yl);
    int c = strncasecmp(x->p, y->p, n);
    if (c) return c;
    return xl - yl;
}

/* 从表里剔除被 badfilter 指名的规则：文本一致即域名、长度、精确标志都相同 */
static int rent_drop(rent_t *t, int *n, const char *d, int dl, int exact, uint16_t dt)
{
    int w = 0, rm = 0;
    for (int i = 0; i < *n; i++) {
        int l = RENT_LEN(t[i].len);
        if (l == dl && !!(t[i].len & RENT_EXACT) == !!exact && t[i].dt == dt &&
            strncasecmp(t[i].p, d, (size_t)dl) == 0) { rm++; continue; }
        if (w != i) t[w] = t[i];
        w++;
    }
    *n = w;
    return rm;
}

/* 兜底：非规范写法（大写、带端口等）仍需一份可读副本 */
static const char *pool_dup(const char *s, int n)
{
    if (s_pool_used + (size_t)n + 1 > POOL_MAX) return NULL;
    char *p = s_pool + s_pool_used;
    memcpy(p, s, (size_t)n);
    p[n] = '\0';
    s_pool_used += (size_t)n + 1;
    return p;
}

/* 擦写分区期间，旧规则数据在 PSRAM 里留一份副本，拦截不中断 */
static uint8_t *s_shadow = NULL;
static size_t   s_shadow_len = 0;

/* 映射区指针 → 分区内偏移；不是映射区指针返回 -1 */
static int map_off(const void *p)
{
    if (!s_map || !s_part) return -1;
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)s_map;
    if (a < b) return -1;
    size_t off = (size_t)(a - b);
    if (off >= s_part->size) return -1;
    return (int)off;
}

/* 释放映射与所有编译产物（写 rules 分区前用 suspend 代替，才能保留旧表） */
void dns_server_rules_release(void)
{
    for (int i = 0; i < s_rx_blk_n; i++) regfree(&s_rx_blk[i]);
    for (int i = 0; i < s_rx_alw_n; i++) regfree(&s_rx_alw[i]);
    s_rx_blk_n = 0;
    s_rx_alw_n = 0;
    s_blk_n = 0;
    s_alw_n = 0;
    s_imp_n = 0;
    s_imp_alw_n = 0;
    s_bf_n = 0;
    s_ipmap_n = 0;
    s_dnl_n = 0;
    s_dnl_grp_n = 0;
    s_dnl_used = 0;
    s_pre_n = 0;
    s_pre_alw_n = 0;
    s_pool_used = 0;
    if (s_shadow) { heap_caps_free(s_shadow); s_shadow = NULL; s_shadow_len = 0; }
    if (s_map_h) {
        spi_flash_munmap(s_map_h);
        s_map_h = 0;
        s_map = NULL;
        ESP_LOGD(TAG, "规则映射已释放");
    }
}

/* 写分区前调用：把旧规则正文整块复制到 PSRAM 并改指针，
   擦写期间匹配照常（正则是编译产物，不受擦写影响） */
void dns_server_rules_suspend(void)
{
    rule_lock();
    if (!s_map) { rule_unlock(); return; }

    const uint32_t *h = (const uint32_t *)s_map;
    uint32_t ver = h[1] & 0xFFFFu;
    size_t need = (ver >= 2) ? 36 : 32;
    if (h[0] == 0x52534E44u) {
        if (ver >= 2 && h[5] > 0) need = 36 + (size_t)h[5];
        else if (ver < 2 && h[4] > 0) need = 32 + (size_t)h[4];
    }
    if (need > s_part->size) need = s_part->size;

    uint8_t *sh = heap_caps_malloc(need, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (sh) {
        memcpy(sh, s_map, need);
        /* 所有指向映射区的表都要改指副本，漏一张表擦除后就会踩空指针 */
        rent_t *tabs[] = { s_blk, s_alw, s_imp, s_imp_alw, s_pre, s_pre_alw };
        int cnts[] = { s_blk_n, s_alw_n, s_imp_n, s_imp_alw_n, s_pre_n, s_pre_alw_n };
        for (int k = 0; k < 6; k++) {
            for (int i = 0; i < cnts[k]; i++) {
                int off = map_off(tabs[k][i].p);
                if (off >= 0) tabs[k][i].p = (const char *)(sh + off);
            }
        }
        for (int i = 0; i < s_ipmap_n; i++) {
            int off = map_off(s_ipmap[i].p);
            if (off >= 0) s_ipmap[i].p = (const char *)(sh + off);
        }
        if (s_shadow) heap_caps_free(s_shadow);
        s_shadow = sh;
        s_shadow_len = need;
        ESP_LOGD(TAG, "旧规则搬进 PSRAM 副本 %u 字节，擦写期间继续拦截", (unsigned)need);
    } else {
        s_blk_n = 0;
        s_alw_n = 0;
        s_imp_n = 0;
        s_imp_alw_n = 0;
        s_pre_n = 0;
        s_pre_alw_n = 0;
        s_ipmap_n = 0;
        ESP_LOGW(TAG, "规则副本分配失败，擦写期间放行");
    }

    if (s_map_h) { spi_flash_munmap(s_map_h); s_map_h = 0; s_map = NULL; }
    rule_unlock();
}

/* 擦写失败：把旧副本原样写回分区，再重新加载。没有副本就返回未恢复 */
esp_err_t dns_server_rules_restore(void)
{
    rule_lock();
    if (!s_shadow || !s_part) { rule_unlock(); return ESP_ERR_INVALID_STATE; }
    const uint32_t *h = (const uint32_t *)s_shadow;
    if (h[0] != 0x52534E44u) { rule_unlock(); return ESP_ERR_INVALID_STATE; }
    size_t need = s_shadow_len ? s_shadow_len : 32;
    if (need > s_part->size) need = s_part->size;
    size_t erase_len = (need + 4095u) & ~(size_t)4095u;

    esp_err_t e = esp_partition_erase_range(s_part, 0, erase_len);
    if (e == ESP_OK) e = esp_partition_write(s_part, 0, s_shadow, need);
    rule_unlock();

    if (e == ESP_OK) dns_server_reload_rules();
    return e;
}

void dns_server_reload_rules(void)
{
    rule_lock();
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                      ESP_PARTITION_SUBTYPE_DATA_SPIFFS, "rules");
    if (!s_part) { ESP_LOGE(TAG, "规则分区不存在"); goto out; }

    if (!s_pool) s_pool = heap_caps_malloc(POOL_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_blk)  s_blk  = heap_caps_malloc(RULE_MAX * sizeof(rent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_alw)  s_alw  = heap_caps_malloc(8000 * sizeof(rent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_imp)  s_imp  = heap_caps_malloc(4096 * sizeof(rent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_imp_alw) s_imp_alw = heap_caps_malloc(1024 * sizeof(rent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_pre)  s_pre  = heap_caps_malloc(PRE_MAX * sizeof(rent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_pre_alw) s_pre_alw = heap_caps_malloc(PRE_MAX * sizeof(rent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_rx_blk) s_rx_blk = heap_caps_malloc(RX_MAX * sizeof(regex_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_rx_alw) s_rx_alw = heap_caps_malloc(RX_MAX * sizeof(regex_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_pool || !s_blk || !s_alw || !s_imp || !s_imp_alw || !s_pre || !s_pre_alw ||
        !s_rx_blk || !s_rx_alw) {
        ESP_LOGE(TAG, "规则表内存不足");
        goto out;
    }

    /* 旧表、旧映射一律先放掉 */
    dns_server_rules_release();

    /* 整个 rules 分区映射进地址空间，规则正文直接读 flash，不再复制进 RAM */
    if (esp_partition_mmap(s_part, 0, s_part->size, ESP_PARTITION_MMAP_DATA,
                           &s_map, &s_map_h) != ESP_OK || !s_map) {
        ESP_LOGE(TAG, "规则分区映射失败");
        s_map = NULL;
        s_map_h = 0;
        goto out;
    }
    const uint8_t *base = (const uint8_t *)s_map;

    /* 头部：v2 带数据 CRC，字段位置后移；v1 兼容旧分区 */
    const uint32_t *hdr = (const uint32_t *)base;
    uint32_t total = 0;
    uint32_t data_off = 32;
    if (hdr[0] == 0x52534E44u) {
        uint32_t ver = hdr[1] & 0xFFFFu;
        if (ver >= 2) {
            total = hdr[3] + hdr[4];
            data_off = 36;
        } else {
            total = hdr[2] + hdr[3];
        }
    }
    if (total == 0 || total > 200000) { ESP_LOGW(TAG, "规则分区为空"); goto out; }

    uint32_t off = data_off;
    int skipped = 0, rx_bad = 0, rx_overflow = 0, pooled = 0, exact_n = 0, rx_re2 = 0, dnl_grp_rules = 0;
    for (uint32_t i = 0; i < total; i++) {
        if (off + 1 > s_part->size) break;
        uint8_t l = base[off];
        off += 1;
        if (l == 0 || l == 0xFF) break;
        if (off + l > s_part->size) break;
        const uint8_t *lb = base + off;
        off += l;

        char dom[256];
        int dn = 0, allow = 0, soff = -1, exact = 0, imp = 0, badf = 0, pre = 0;
        uint32_t hip = 0;

        /* 正则规则：/pattern/ 或 @@/pattern/，在查询域名上做 ERE 匹配 */
        {
            const uint8_t *p = lb;
            int pl = l, ralw = 0;
            if (pl > 3 && p[0] == '@' && p[1] == '@') { ralw = 1; p += 2; pl -= 2; }
            if (pl >= 3 && p[0] == '/' && p[pl - 1] == '/') {
                char raw[300], ere[700];
                int pn = pl - 2;
                if (pn > 250) pn = 250;
                memcpy(raw, p + 1, (size_t)pn);
                raw[pn] = '\0';
                if (rx_re2_unsupported(raw)) { rx_re2++; skipped++; continue; }
                rx_translate(raw, ere, sizeof(ere));
                int idx = ralw ? s_rx_alw_n : s_rx_blk_n;
                if (idx >= RX_MAX) {
                    rx_overflow++;
                } else if (regcomp(ralw ? &s_rx_alw[idx] : &s_rx_blk[idx], ere,
                                   REG_EXTENDED | REG_NOSUB) == 0) {
                    if (ralw) s_rx_alw_n++; else s_rx_blk_n++;
                } else {
                    rx_bad++;
                }
                continue;
            }
        }

        /* 含 * 的通配规则：翻成 ERE，按域名匹配 */
        if (memchr(lb, '*', l)) {
            /* 通配 + 修饰符的组合暂不支持：翻成正则会把 $mods 当匹配文本 */
            if (memchr(lb, '$', l)) { skipped++; continue; }
            char ere[700];
            int walw = 0;
            if (wild_to_regex(lb, l, ere, sizeof(ere), &walw)) {
                int widx = walw ? s_rx_alw_n : s_rx_blk_n;
                if (widx >= RX_MAX) {
                    rx_overflow++;
                } else if (regcomp(walw ? &s_rx_alw[widx] : &s_rx_blk[widx], ere,
                                   REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) {
                    if (walw) s_rx_alw_n++; else s_rx_blk_n++;
                } else {
                    rx_bad++;
                }
            } else {
                skipped++;
            }
            continue;
        }

        const char *dnlv = NULL;
        int dnll = 0;
        uint16_t dt = 0;
        if (!rule_domain((const char *)lb, l, dom, &dn, &allow, &soff, &exact, &imp, &badf, &hip, &pre,
                         &dnlv, &dnll, &dt)) { skipped++; continue; }

        /* badfilter 不是拦截规则，只登记“要禁用的规则”，等全部加载完再剔除 */
        if (badf) {
            if (s_bf_n < BF_MAX) {
                const char *bp = pool_dup(dom, dn);
                if (bp) {
                    s_bf[s_bf_n].p = bp;
                    s_bf[s_bf_n].len = (uint16_t)(dn | (exact ? RENT_EXACT : 0));
                    s_bf[s_bf_n].grp = 0;
                    s_bf[s_bf_n].dt = dt;
                    s_bf_n++;
                }
            }
            continue;
        }

        /* $denyallow：例外列表无效或超容量时整条规则丢弃，避免变成无条件拦截 */
        int grp = 0;
        if (dnll > 0) {
            grp = dnl_add_group(dnlv, dnll);
            if (grp < 0) { skipped++; continue; }
            dnl_grp_rules++;
        }

        /* 规范写法直接指向 flash 映射区；大写/端口这类才复制进兜底池 */
        const char *keep;
        if (soff >= 0 && dn <= (int)l - soff && memcmp(dom, lb + soff, (size_t)dn) == 0) {
            keep = (const char *)(lb + soff);
        } else {
            keep = pool_dup(dom, dn);
            pooled++;
            if (!keep) { ESP_LOGW(TAG, "兜底池满，停在第 %lu 条", (unsigned long)i); break; }
        }
        uint16_t rl = (uint16_t)(dn | (exact ? RENT_EXACT : 0));
        if (exact) exact_n++;
        rent_t *tbl;
        int *cnt, cap;
        if (pre) {
            tbl = allow ? s_pre_alw : s_pre;
            cnt = allow ? &s_pre_alw_n : &s_pre_n;
            cap = PRE_MAX;
        } else if (allow) {
            tbl = imp ? s_imp_alw : s_alw;
            cnt = imp ? &s_imp_alw_n : &s_alw_n;
            cap = imp ? 1024 : 8000;
        } else {
            tbl = imp ? s_imp : s_blk;
            cnt = imp ? &s_imp_n : &s_blk_n;
            cap = imp ? 4096 : RULE_MAX;
        }
        if (*cnt < cap) {
            tbl[*cnt].p = keep;
            tbl[*cnt].len = rl;
            tbl[*cnt].grp = (uint16_t)grp;
            tbl[*cnt].dt = dt;
            (*cnt)++;
        }
        /* hosts 给了具体地址的，记下来，命中时直接用它应答 */
        if (!pre && !allow && hip && s_ipmap_n < IPMAP_MAX) {
            s_ipmap[s_ipmap_n].p = keep;
            s_ipmap[s_ipmap_n].ip = hip;
            s_ipmap_n++;
        }
    }

    /* badfilter：把被指名的规则从四张表里剔掉 */
    int bf_drop = 0;
    for (int i = 0; i < s_bf_n; i++) {
        int dl = RENT_LEN(s_bf[i].len), ex = (s_bf[i].len & RENT_EXACT) != 0;
        bf_drop += rent_drop(s_blk, &s_blk_n, s_bf[i].p, dl, ex, s_bf[i].dt);
        bf_drop += rent_drop(s_alw, &s_alw_n, s_bf[i].p, dl, ex, s_bf[i].dt);
        bf_drop += rent_drop(s_imp, &s_imp_n, s_bf[i].p, dl, ex, s_bf[i].dt);
        bf_drop += rent_drop(s_imp_alw, &s_imp_alw_n, s_bf[i].p, dl, ex, s_bf[i].dt);
    }
    qsort(s_blk, (size_t)s_blk_n, sizeof(rent_t), cmp_rule);
    qsort(s_alw, (size_t)s_alw_n, sizeof(rent_t), cmp_rule);
    qsort(s_imp, (size_t)s_imp_n, sizeof(rent_t), cmp_rule);
    qsort(s_imp_alw, (size_t)s_imp_alw_n, sizeof(rent_t), cmp_rule);

    ESP_LOGI(TAG, "规则已加载（flash 映射）：拦截 %d 条（重要 %d，精确 %d），白名单 %d 条（重要 %d），"
                  "正则 %d+%d 条（前缀 %d+%d，跳过 %d，其中RE2语法 %d，正则失败 %d，超限 %d，"
                  "badfilter %d/剔除 %d，denyallow %d 条，指定IP %d，兜底复制 %d，池用 %u 字节）",
             s_blk_n, s_imp_n, exact_n, s_alw_n, s_imp_alw_n, s_rx_blk_n, s_rx_alw_n,
             s_pre_n, s_pre_alw_n,
             skipped, rx_re2, rx_bad, rx_overflow, s_bf_n, bf_drop, dnl_grp_rules, s_ipmap_n, pooled,
             (unsigned)s_pool_used);
out:
    rule_unlock();
}

/* ---------------- 匹配 ---------------- */

/* 长度感知比较：规则项不一定以 NUL 结尾，大小写不敏感 */
static int rule_cmp(const rent_t *a, const char *s, size_t sl)
{
    int al = RENT_LEN(a->len);
    size_t n = (size_t)al < sl ? (size_t)al : sl;
    int c = strncasecmp(a->p, s, n);
    if (c) return c;
    if (sl == (size_t)al) return 0;
    return (size_t)al < sl ? -1 : 1;
}

/* 找同名的规则项；want_sub 表示这次是「按子域退级」匹配，
   此时精确型（裸域名/hosts）不参与，只认 ||domain 这类 */
static const rent_t *tbl_find(const rent_t *t, int n, const char *name, bool want_sub,
                              const char *qfull, uint16_t qt)
{
    size_t sl = strlen(name);
    int lo = 0, hi = n - 1, found = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        int c = rule_cmp(&t[mid], name, sl);
        if (c == 0) { found = mid; break; }
        if (c < 0) lo = mid + 1; else hi = mid - 1;
    }
    if (found < 0) return NULL;

    /* 同名可能既有精确项又有子域项，向前后找齐再挑 */
    int l = found, r = found;
    while (l > 0 && rule_cmp(&t[l - 1], name, sl) == 0) l--;
    while (r + 1 < n && rule_cmp(&t[r + 1], name, sl) == 0) r++;
    for (int i = l; i <= r; i++) {
        if (want_sub && (t[i].len & RENT_EXACT)) continue;
        if (dnl_excluded(t[i].grp, qfull)) continue;   /* 命中该规则的例外域名，跳过 */
        if (!dt_hit(t[i].dt, qt)) continue;            /* $dnstype 不匹配，跳过 */
        return &t[i];
    }
    return NULL;      /* 同名只有精确项时，退级匹配不算命中 */
}

static uint32_t ipmap_get(const rent_t *r)
{
    for (int i = 0; i < s_ipmap_n; i++)
        if (s_ipmap[i].p == r->p) return s_ipmap[i].ip;
    return 0;
}

static bool prefix_hit(const rent_t *t, int n, const char *q, uint16_t qt)
{
    size_t ql = strlen(q);
    for (int i = 0; i < n; i++) {
        int l = RENT_LEN(t[i].len);
        if ((size_t)l > ql) continue;
        if (strncasecmp(t[i].p, q, (size_t)l) == 0) {
            if (dnl_excluded(t[i].grp, q)) continue;
            if (!dt_hit(t[i].dt, qt)) continue;
            return true;
        }
    }
    return false;
}

/* 按标签逐级后缀匹配：a.b.com → a.b.com / b.com / com
   第 0 级（完整域名）精确项也生效，退级后只认含子域的规则 */
static const rent_t *suffix_find(const rent_t *t, int n, const char *q, uint16_t qt)
{
    if (n <= 0) return NULL;
    char buf[256];
    size_t ql = strlen(q);
    if (ql >= sizeof(buf)) return NULL;
    memcpy(buf, q, ql + 1);
    char *p = buf;
    int level = 0;
    while (p && *p) {
        const rent_t *r = tbl_find(t, n, p, level > 0, q, qt);
        if (r) return r;
        p = strchr(p, '.');
        if (!p) break;
        p++;
        level++;
    }
    return NULL;
}

static bool suffix_hit(const rent_t *t, int n, const char *q, uint16_t qt)
{
    return suffix_find(t, n, q, qt) != NULL;
}

static bool rx_hit(regex_t *arr, int n, const char *q)
{
    for (int i = 0; i < n; i++)
        if (regexec(&arr[i], q, 0, NULL, 0) == 0) return true;
    return false;
}

/* ---------------- 自定义名单：黑/白各 512 条，NVS 持久化 ---------------- */
#define CUS_MAX 512
#define CUS_LEN 64

/* 黑白名单常驻 PSRAM，省 8KB 内部 SRAM；分配失败才退回很小的静态兜底 */
#define CUS_FB_MAX 4
static char (*s_cus_bl)[CUS_LEN] = NULL;
static char s_cus_bl_fb[CUS_FB_MAX][CUS_LEN];
static int  s_cus_bl_n = 0;
static char (*s_cus_wl)[CUS_LEN] = NULL;
static char s_cus_wl_fb[CUS_FB_MAX][CUS_LEN];
static int  s_cus_wl_n = 0;
static int  s_cus_cap = CUS_MAX;
static portMUX_TYPE s_cus_mux = portMUX_INITIALIZER_UNLOCKED;
/* 加载和保存不会同时发生，共用一块搬运缓冲；512 条 × 64B = 32KB，放 PSRAM，
   分配失败才退回 256 字节静态兜底（此时 cap 已降到 CUS_FB_MAX） */
static char *s_cus_scratch = NULL;
static char  s_cus_scratch_fb[CUS_FB_MAX * CUS_LEN];

static void cus_alloc(void)
{
    size_t f0 = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    if (!s_cus_bl)
        s_cus_bl = heap_caps_calloc(CUS_MAX, CUS_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_cus_bl) s_cus_bl = s_cus_bl_fb;

    if (!s_cus_wl)
        s_cus_wl = heap_caps_calloc(CUS_MAX, CUS_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_cus_wl) s_cus_wl = s_cus_wl_fb;

    if (!s_cus_scratch)
        s_cus_scratch = heap_caps_malloc(CUS_MAX * CUS_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_cus_scratch) s_cus_scratch = s_cus_scratch_fb;

    s_cus_cap = (s_cus_bl == s_cus_bl_fb || s_cus_wl == s_cus_wl_fb ||
                 s_cus_scratch == s_cus_scratch_fb) ? CUS_FB_MAX : CUS_MAX;
    ESP_LOGD(TAG, "名单缓冲 bl=%p wl=%p sc=%p cap=%d 内部RAM %u→%u KB",
             s_cus_bl, s_cus_wl, s_cus_scratch, s_cus_cap,
             (unsigned)(f0 / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
}

static void cus_load(void)
{
    cus_alloc();
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    for (int k = 0; k < 2; k++) {
        bool black = (k == 0);
        size_t len = CUS_MAX * CUS_LEN;
        if (nvs_get_blob(h, black ? "s_bl" : "s_wl", s_cus_scratch, &len) != ESP_OK) continue;
        char (*arr)[CUS_LEN] = black ? s_cus_bl : s_cus_wl;
        int n = 0, i = 0;
        while (i < (int)len && n < s_cus_cap) {
            int j = i;
            while (j < (int)len && s_cus_scratch[j] != '\n') j++;
            int l = j - i;
            if (l > 0 && l < CUS_LEN) {
                memcpy(arr[n], s_cus_scratch + i, (size_t)l);
                arr[n][l] = '\0';
                n++;
            }
            i = j + 1;
        }
        if (black) s_cus_bl_n = n; else s_cus_wl_n = n;
    }
    nvs_close(h);
    ESP_LOGI(TAG, "自定义名单：黑 %d 条 / 白 %d 条", s_cus_bl_n, s_cus_wl_n);
}

static esp_err_t cus_save(bool black)
{
    char (*arr)[CUS_LEN] = black ? s_cus_bl : s_cus_wl;
    int cnt = black ? s_cus_bl_n : s_cus_wl_n;
    int n = 0;
    for (int i = 0; i < cnt; i++)
        n += snprintf(s_cus_scratch + n, (size_t)(CUS_MAX * CUS_LEN - n), "%s%s", i ? "\n" : "", arr[i]);

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return ESP_FAIL;
    esp_err_t e = nvs_set_blob(h, black ? "s_bl" : "s_wl", s_cus_scratch, (size_t)n);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

/* ---------------- 自定义规则文本 ----------------
   整段原文存 NVS，解析成 拦截名单 / 放行名单 / 自定义正则 三部分。
   写法与 AdGuard Home 自定义过滤规则一致：
     ||example.org^         拦截 example.org 及其子域
     @@||example.org^       放行
     127.0.0.1 example.org  hosts 写法，按拦截处理
     ! 说明 / # 说明        注释，忽略
     /regex/  @@/regex/     拦截 / 放行正则（ERE，最多各 16 条）
   末尾 $important 之类修饰忽略：自定义规则本来就排在最前。 */
#define CUS_RX_MAX 16
#define CUS_RX_LEN 128
#define CUS_TXT_CAP 16384
#define CUS_TXT_KEY "cus_txt"

static regex_t *s_cus_rx_blk = NULL, *s_cus_rx_alw = NULL;
static int s_cus_rx_bn = 0, s_cus_rx_an = 0;

/* 返回 0 忽略 / 1 域名规则 / 2 正则规则；*allow=1 表示放行 */
static int parse_rule_line(char *s, int *allow, char *dom, size_t dcap,
                           char *rx, size_t rcap)
{
    *allow = 0;
    if (dom) dom[0] = '\0';
    if (rx)  rx[0] = '\0';
    if (!s) return 0;
    while (*s == ' ' || *s == '\t' || *s == '\r') s++;
    if (!*s) return 0;
    if (*s == '!' || *s == '#') return 0;                      /* 注释 */
    if (s[0] == '@' && s[1] == '@') {
        *allow = 1;
        s += 2;
        while (*s == ' ' || *s == '\t') s++;
    }
    if (!*s) return 0;

    if (*s == '/') {                                           /* /正则/ */
        char *e = strrchr(s + 1, '/');
        if (!e || e == s + 1) return 0;
        *e = '\0';
        if (rx && rcap) snprintf(rx, rcap, "%s", s + 1);
        return 2;
    }

    /* hosts 写法：前半是 IP，后半是域名；没有空格就整行当域名 */
    char *sp = s;
    while (*sp && *sp != ' ' && *sp != '\t') sp++;
    char *d = s;
    if (*sp) {
        d = sp;
        while (*d == ' ' || *d == '\t') d++;
    }
    if (d[0] == '|' && d[1] == '|') d += 2;
    char *c = strchr(d, '^');   if (c) *c = '\0';
    char *m = strchr(d, '$');   if (m) *m = '\0';
    char *q = strchr(d, '/');   if (q) *q = '\0';
    size_t l = strlen(d);
    while (l && d[l - 1] == '.') d[--l] = '\0';
    if (!l || l >= dcap || !strchr(d, '.')) return 0;          /* 不像域名 */
    for (size_t i = 0; i < l; i++) {
        char ch = d[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_'))
            return 0;
    }
    for (size_t i = 0; i < l; i++) dom[i] = (char)tolower((unsigned char)d[i]);
    dom[l] = '\0';
    return 1;
}

static int cus_txt_raw_read(char *buf, size_t cap)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return -1;
    size_t len = cap - 1;
    esp_err_t e = nvs_get_blob(h, CUS_TXT_KEY, buf, &len);
    nvs_close(h);
    if (e != ESP_OK) return -1;
    if (len >= cap) len = cap - 1;
    buf[len] = '\0';
    return (int)len;
}

/* 解析整段文本并生效；persist=true 时把名单、文本一起写回 NVS */
static esp_err_t cus_apply(const char *txt, bool persist,
                           int *nbl, int *nwl, int *nrx)
{
    if (!txt) txt = "";
    cus_alloc();

    char (*tbl)[CUS_LEN] = heap_caps_calloc(CUS_MAX, CUS_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    char (*twl)[CUS_LEN] = heap_caps_calloc(CUS_MAX, CUS_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    char *pb = heap_caps_calloc(CUS_RX_MAX, CUS_RX_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    char *pa = heap_caps_calloc(CUS_RX_MAX, CUS_RX_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!tbl || !twl || !pb || !pa) {
        if (tbl) free(tbl);
        if (twl) free(twl);
        if (pb)  free(pb);
        if (pa)  free(pa);
        return ESP_ERR_NO_MEM;
    }

    int nb = 0, nw = 0, rb = 0, ra = 0;
    char line[CUS_RX_LEN * 2], dom[CUS_LEN], rx[CUS_RX_LEN];
    int allow = 0;
    const char *p = txt;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t ll = nl ? (size_t)(nl - p) : strlen(p);
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, p, ll);
        line[ll] = '\0';
        int k = parse_rule_line(line, &allow, dom, sizeof(dom), rx, sizeof(rx));
        if (k == 1) {
            char (*tgt)[CUS_LEN] = allow ? twl : tbl;
            int *cnt = allow ? &nw : &nb;
            int dup = 0;
            for (int i = 0; i < *cnt; i++)
                if (strcasecmp(tgt[i], dom) == 0) { dup = 1; break; }
            if (!dup && *cnt < s_cus_cap) {
                snprintf(tgt[*cnt], CUS_LEN, "%s", dom);
                (*cnt)++;
            }
        } else if (k == 2) {
            if (allow && ra < CUS_RX_MAX) {
                snprintf(pa + ra * CUS_RX_LEN, CUS_RX_LEN, "%s", rx);
                ra++;
            } else if (!allow && rb < CUS_RX_MAX) {
                snprintf(pb + rb * CUS_RX_LEN, CUS_RX_LEN, "%s", rx);
                rb++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    taskENTER_CRITICAL(&s_cus_mux);
    for (int i = 0; i < nb; i++) memcpy(s_cus_bl[i], tbl[i], CUS_LEN);
    s_cus_bl_n = nb;
    for (int i = 0; i < nw; i++) memcpy(s_cus_wl[i], twl[i], CUS_LEN);
    s_cus_wl_n = nw;
    taskEXIT_CRITICAL(&s_cus_mux);

    if (!s_cus_rx_blk)
        s_cus_rx_blk = heap_caps_calloc(CUS_RX_MAX, sizeof(regex_t),
                                        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_cus_rx_alw)
        s_cus_rx_alw = heap_caps_calloc(CUS_RX_MAX, sizeof(regex_t),
                                        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    int nrb = 0, nra = 0;
    if (s_cus_rx_blk && s_cus_rx_alw) {
        for (int i = 0; i < s_cus_rx_bn; i++) regfree(&s_cus_rx_blk[i]);
        for (int i = 0; i < s_cus_rx_an; i++) regfree(&s_cus_rx_alw[i]);
        s_cus_rx_bn = s_cus_rx_an = 0;
        for (int i = 0; i < rb; i++)
            if (regcomp(&s_cus_rx_blk[s_cus_rx_bn], pb + i * CUS_RX_LEN,
                        REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) s_cus_rx_bn++;
        for (int i = 0; i < ra; i++)
            if (regcomp(&s_cus_rx_alw[s_cus_rx_an], pa + i * CUS_RX_LEN,
                        REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) s_cus_rx_an++;
        nrb = s_cus_rx_bn;
        nra = s_cus_rx_an;
    }

    if (persist) {
        cus_save(true);
        cus_save(false);
        nvs_handle_t h;
        if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
            nvs_set_blob(h, CUS_TXT_KEY, txt, strlen(txt));
            nvs_commit(h);
            nvs_close(h);
        }
    }

    free(tbl); free(twl); free(pb); free(pa);
    if (nbl) *nbl = nb;
    if (nwl) *nwl = nw;
    if (nrx) *nrx = nrb + nra;
    return ESP_OK;
}

/* 取整段规则文本；没存过就按当前名单生成一份标准写法 */
int dns_custom_text_get(char *buf, size_t cap)
{
    if (!buf || cap < 4) return 0;
    int n = cus_txt_raw_read(buf, cap);
    if (n >= 0) return n;

    size_t used = 0;
    buf[0] = '\0';
    taskENTER_CRITICAL(&s_cus_mux);
    for (int i = 0; i < s_cus_bl_n; i++) {
        int w = snprintf(buf + used, cap - used, "||%s^\n", s_cus_bl[i]);
        if (w <= 0 || (size_t)w >= cap - used) { used = cap - 1; break; }
        used += (size_t)w;
    }
    if (used < cap - 1)
        for (int i = 0; i < s_cus_wl_n; i++) {
            int w = snprintf(buf + used, cap - used, "@@||%s^\n", s_cus_wl[i]);
            if (w <= 0 || (size_t)w >= cap - used) { used = cap - 1; break; }
            used += (size_t)w;
        }
    taskEXIT_CRITICAL(&s_cus_mux);
    buf[used] = '\0';
    return (int)used;
}

esp_err_t dns_custom_text_set(const char *txt, int *nbl, int *nwl, int *nrx)
{
    esp_err_t e = cus_apply(txt, true, nbl, nwl, nrx);
    if (e == ESP_OK)
        ESP_LOGI(TAG, "自定义规则已保存：拦截 %d / 放行 %d / 正则 %d",
                 nbl ? *nbl : 0, nwl ? *nwl : 0, nrx ? *nrx : 0);
    return e;
}

/* 单条增删时，把已经存下来的整段文本同步一下，别让文本页看到旧内容 */
static void cus_txt_sync(bool black, const char *domain, bool add)
{
    char *buf = heap_caps_malloc(CUS_TXT_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = heap_caps_malloc(CUS_TXT_CAP, MALLOC_CAP_8BIT);
    if (!buf) return;
    if (cus_txt_raw_read(buf, CUS_TXT_CAP) < 0) { free(buf); return; }

    char line[CUS_RX_LEN * 2], dom[CUS_LEN], rx[CUS_RX_LEN];
    int allow = 0;

    if (add) {
        bool has = false;
        const char *p = buf;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t ll = nl ? (size_t)(nl - p) : strlen(p);
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll);
            line[ll] = '\0';
            if (parse_rule_line(line, &allow, dom, sizeof(dom), rx, sizeof(rx)) == 1 &&
                allow == (black ? 0 : 1) && strcasecmp(dom, domain) == 0) { has = true; break; }
            if (!nl) break;
            p = nl + 1;
        }
        if (!has) {
            size_t used = strlen(buf);
            if (used && buf[used - 1] != '\n' && used + 1 < CUS_TXT_CAP) buf[used++] = '\n';
            if (used + strlen(domain) + 8 < CUS_TXT_CAP) {
                used += (size_t)snprintf(buf + used, CUS_TXT_CAP - used, "%s||%s^\n",
                                         black ? "" : "@@", domain);
                buf[used] = '\0';
            }
        }
    } else {
        char *w = buf, *p = buf;
        while (*p) {
            char *nl = strchr(p, '\n');
            char *end = nl ? nl : p + strlen(p);
            size_t ll = (size_t)(end - p);
            size_t cp = ll < sizeof(line) - 1 ? ll : sizeof(line) - 1;
            memcpy(line, p, cp);
            line[cp] = '\0';
            int k = parse_rule_line(line, &allow, dom, sizeof(dom), rx, sizeof(rx));
            bool drop = (k == 1 && allow == (black ? 0 : 1) &&
                         strcasecmp(dom, domain) == 0);
            if (!drop) {
                memmove(w, p, ll);
                w += ll;
                *w++ = '\n';
            }
            if (!nl) break;
            p = nl + 1;
        }
        *w = '\0';
    }

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, CUS_TXT_KEY, buf, strlen(buf));
        nvs_commit(h);
        nvs_close(h);
    }
    free(buf);
}

/* 自身或任意子域命中 */
static bool cus_hit(char (*arr)[CUS_LEN], int n, const char *q)
{
    size_t ql = strlen(q);
    for (int i = 0; i < n; i++) {
        size_t l = strlen(arr[i]);
        if (!l || l > ql) continue;
        if (strcasecmp(arr[i], q) == 0) return true;
        if (ql > l && q[ql - l - 1] == '.' && strcasecmp(arr[i], q + (ql - l)) == 0) return true;
    }
    return false;
}

void dns_custom_init(void)
{
    cus_load();
    /* 开机把整段文本再解析一遍，恢复自定义正则（名单本来已从 NVS 载入） */
    char *buf = heap_caps_malloc(CUS_TXT_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) buf = heap_caps_malloc(CUS_TXT_CAP, MALLOC_CAP_8BIT);
    if (buf) {
        if (cus_txt_raw_read(buf, CUS_TXT_CAP) >= 0) cus_apply(buf, false, NULL, NULL, NULL);
        free(buf);
    }
}

int dns_custom_count(bool black)
{
    taskENTER_CRITICAL(&s_cus_mux);
    int n = black ? s_cus_bl_n : s_cus_wl_n;
    taskEXIT_CRITICAL(&s_cus_mux);
    return n;
}

const char *dns_custom_get(bool black, int i)
{
    const char *r = NULL;
    taskENTER_CRITICAL(&s_cus_mux);
    int n = black ? s_cus_bl_n : s_cus_wl_n;
    if (i >= 0 && i < n) r = black ? s_cus_bl[i] : s_cus_wl[i];
    taskEXIT_CRITICAL(&s_cus_mux);
    return r;
}

esp_err_t dns_custom_add(bool black, const char *domain)
{
    esp_err_t r = ESP_OK;
    taskENTER_CRITICAL(&s_cus_mux);
    char (*arr)[CUS_LEN] = black ? s_cus_bl : s_cus_wl;
    int *cnt = black ? &s_cus_bl_n : &s_cus_wl_n;
    int found = 0;
    for (int i = 0; i < *cnt; i++)
        if (strcasecmp(arr[i], domain) == 0) { found = 1; break; }
    if (!found) {
        if (*cnt >= s_cus_cap) r = ESP_ERR_NO_MEM;
        else {
            snprintf(arr[*cnt], CUS_LEN, "%s", domain);
            (*cnt)++;
        }
    }
    taskEXIT_CRITICAL(&s_cus_mux);
    if (r == ESP_OK) {
        esp_err_t s = cus_save(black);
        cus_txt_sync(black, domain, true);
        return s;
    }
    return r;
}

esp_err_t dns_custom_del(bool black, const char *domain)
{
    esp_err_t r = ESP_ERR_NOT_FOUND;
    taskENTER_CRITICAL(&s_cus_mux);
    char (*arr)[CUS_LEN] = black ? s_cus_bl : s_cus_wl;
    int *cnt = black ? &s_cus_bl_n : &s_cus_wl_n;
    for (int i = 0; i < *cnt; i++) {
        if (strcasecmp(arr[i], domain) == 0) {
            for (int j = i; j < *cnt - 1; j++) memcpy(arr[j], arr[j + 1], CUS_LEN);
            (*cnt)--;
            r = ESP_OK;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_cus_mux);
    if (r == ESP_OK) {
        r = cus_save(black);
        cus_txt_sync(black, domain, false);
    }
    return r;
}

/* 0 不处理 / 1 白名单直通 / 2 拦截；ip 输出 hosts 规则指定的应答地址（0 = 用 0.0.0.0） */
static int rules_match(const char *q, uint32_t *ip, uint16_t qt)
{
    const rent_t *hit;
    uint32_t found_ip = 0;
    int ret = 0;

    rule_lock();
    if (ip) *ip = 0;
    if (cus_hit(s_cus_wl, s_cus_wl_n, q)) { ret = 1; goto out; }
    if (s_cus_rx_an && rx_hit(s_cus_rx_alw, s_cus_rx_an, q)) { ret = 1; goto out; }
    if (prefix_hit(s_pre_alw, s_pre_alw_n, q, qt)) { ret = 1; goto out; }
    /* important 白名单 > important 黑名单 > 普通白名单 > 普通黑名单 */
    if (suffix_hit(s_imp_alw, s_imp_alw_n, q, qt)) { ret = 1; goto out; }
    if ((hit = suffix_find(s_imp, s_imp_n, q, qt)) != NULL) {
        found_ip = ipmap_get(hit);
        ret = 2;
        goto out;
    }
    if (suffix_hit(s_alw, s_alw_n, q, qt)) { ret = 1; goto out; }
    if (rx_hit(s_rx_alw, s_rx_alw_n, q)) { ret = 1; goto out; }
    if (cus_hit(s_cus_bl, s_cus_bl_n, q)) { ret = 2; goto out; }
    if (s_cus_rx_bn && rx_hit(s_cus_rx_blk, s_cus_rx_bn, q)) { ret = 2; goto out; }
    if (prefix_hit(s_pre, s_pre_n, q, qt)) { ret = 2; goto out; }
    if ((hit = suffix_find(s_blk, s_blk_n, q, qt)) != NULL) {
        found_ip = ipmap_get(hit);
        ret = 2;
    }
out:
    rule_unlock();
    if (ret == 2 && ip) *ip = found_ip;
    return ret;
}

/* ---------------- DNS 报文 ---------------- */

static int parse_qname(const uint8_t *p, int len, char *out, int cap)
{
    int i = 12, n = 0;
    while (i < len) {
        int l = p[i++];
        if (l == 0) break;
        if (l & 0xC0) return -1;
        if (i + l > len) return -1;
        if (n + l + 2 >= cap) return -1;
        for (int k = 0; k < l; k++) out[n++] = (char)tolower(p[i + k]);
        i += l;
        out[n++] = '.';
    }
    if (n > 0) n--;
    out[n] = '\0';
    return n;
}

/* ip 非 0 表示 hosts 规则指定了应答地址（网络序），直接回它；否则回 0.0.0.0 */
static int build_block_reply(const uint8_t *req, int rlen, uint8_t *out, int cap, uint32_t ip)
{
    int i = 12;
    while (i < rlen && req[i]) i += req[i] + 1;
    i++;
    if (i + 4 > rlen) return 0;
    int qend = i + 4;
    uint16_t qtype = (uint16_t)((req[qend - 4] << 8) | req[qend - 3]);

    if (qend + 32 > cap) return 0;
    memcpy(out, req, (size_t)qend);
    out[2] |= 0x80;                  /* QR */
    out[3] = (uint8_t)((out[3] & 0xF0) | 0x80);  /* RA，RCODE=0 */
    /* 只有 A 查询带地址；AAAA 一律回 NODATA（空应答），
       设备没有 IPv6 栈，给全零 AAAA 只会让客户端多等一次超时 */
    int an = (qtype == 1) ? 1 : 0;
    out[6] = 0; out[7] = (uint8_t)an;
    out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0;
    int o = qend;
    if (an) {
        out[o++] = 0xC0; out[o++] = 0x0C;
        out[o++] = 0x00; out[o++] = 0x01;
        out[o++] = 0x00; out[o++] = 0x01;
        out[o++] = 0x00; out[o++] = 0x00; out[o++] = 0x00; out[o++] = 0x3C;
        out[o++] = 0x00; out[o++] = 0x04;
        if (ip) { memcpy(out + o, &ip, 4); o += 4; }
        else { memset(out + o, 0, 4); o += 4; }
    }
    return o;
}

/* ---------------- 客户端：最近 2 分钟来查过的源 IP ---------------- */
#define CL_MAX 16
#define CL_IDLE 120            /* 秒 */

typedef struct {
    uint32_t ip;               /* 网络字节序，0 = 空槽 */
    int64_t  seen;
    uint32_t q;                /* 该客户端的查询次数（重启清零） */
} cli_t;

static cli_t s_cli[CL_MAX];

static void cli_touch(uint32_t ip)
{
    if (!ip) return;
    int64_t now = esp_timer_get_time() / 1000000;
    int slot = -1;
    int64_t oldest = 0;
    for (int i = 0; i < CL_MAX; i++) {
        if (s_cli[i].ip == ip) {
            s_cli[i].seen = now;
            if (s_cli[i].q < 0xFFFFFFFFu) s_cli[i].q++;
            return;
        }
        if (!s_cli[i].ip) { slot = i; break; }
        if (slot < 0 || s_cli[i].seen < oldest) { oldest = s_cli[i].seen; slot = i; }
    }
    if (slot < 0) return;
    s_cli[slot].ip = ip;
    s_cli[slot].seen = now;
    s_cli[slot].q = 1;
}

int dns_client_count(void)
{
    int64_t now = esp_timer_get_time() / 1000000;
    int n = 0;
    for (int i = 0; i < CL_MAX; i++) {
        if (s_cli[i].ip && now - s_cli[i].seen < CL_IDLE) n++;
    }
    return n;
}

/* 客户端排行：按查询次数降序，输出 JSON 数组 [{"ip":"x.x.x.x","q":123},...] */
int dns_client_list(char *buf, size_t cap)
{
    if (!buf || cap == 0) return 0;
    buf[0] = '\0';
    int64_t now = esp_timer_get_time() / 1000000;

    int idx[CL_MAX], n = 0;
    for (int i = 0; i < CL_MAX; i++) {
        if (s_cli[i].ip && now - s_cli[i].seen < CL_IDLE) idx[n++] = i;
    }
    for (int a = 0; a < n; a++) {
        for (int b = a + 1; b < n; b++) {
            if (s_cli[idx[b]].q > s_cli[idx[a]].q) {
                int t = idx[a]; idx[a] = idx[b]; idx[b] = t;
            }
        }
    }

    size_t used = 0;
    int cnt = 0;
    for (int i = 0; i < n; i++) {
        struct in_addr a;
        a.s_addr = s_cli[idx[i]].ip;
        char one[64];
        int m = snprintf(one, sizeof(one), "%s{\"ip\":\"%s\",\"q\":%u}",
                         cnt ? "," : "", inet_ntoa(a), (unsigned)s_cli[idx[i]].q);
        if (m <= 0 || (size_t)m >= sizeof(one)) break;
        if (used + (size_t)m >= cap) break;
        memcpy(buf + used, one, (size_t)m);
        used += (size_t)m;
        cnt++;
    }
    buf[used] = '\0';
    return cnt;
}

/* ---------------- 客户端查询记录：全局环形缓冲 512 条，PSRAM ----------------
   后台点客户端 IP 时按源 IP 过滤取最近记录。每条 84B，512 条约 42KB PSRAM。 */
#define QLOG_N   512
#define QLOG_LEN 72
#define QLOG_UP  40

typedef struct {
    uint32_t ip;                 /* 网络字节序，0 = 空槽 */
    uint32_t ts;                 /* epoch 秒 */
    uint8_t  blocked;
    char     name[QLOG_LEN];
    char     up[QLOG_UP];        /* 实际使用的上游，rule / cache / tls://x / udp://x */
} qrec_t;

static qrec_t *s_qlog = NULL;
static int s_qlog_head = 0;      /* 下一个要写的位置 */
static portMUX_TYPE s_qlog_mux = portMUX_INITIALIZER_UNLOCKED;

static void qlog_alloc(void)
{
    size_t f0 = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    if (!s_qlog)
        s_qlog = heap_caps_calloc(QLOG_N, sizeof(qrec_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    ESP_LOGD(TAG, "查询记录缓冲 %p（%u 条）内部RAM %u→%u KB",
             s_qlog, (unsigned)QLOG_N,
             (unsigned)(f0 / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
}

static void qlog_add(uint32_t ip, const char *q, int blocked, const char *up)
{
    if (!s_qlog || !q || !q[0]) return;
    uint32_t now = (uint32_t)time(NULL);
    portENTER_CRITICAL(&s_qlog_mux);
    qrec_t *r = &s_qlog[s_qlog_head];
    r->ip = ip;
    r->ts = now;
    r->blocked = blocked ? 1 : 0;
    size_t l = strlen(q);
    if (l > QLOG_LEN - 1) l = QLOG_LEN - 1;
    memcpy(r->name, q, l);
    r->name[l] = '\0';
    const char *u = (up && up[0]) ? up : "-";
    size_t ul = strlen(u);
    if (ul > QLOG_UP - 1) ul = QLOG_UP - 1;
    memcpy(r->up, u, ul);
    r->up[ul] = '\0';
    s_qlog_head = (s_qlog_head + 1) % QLOG_N;
    portEXIT_CRITICAL(&s_qlog_mux);
}

void dns_qlog_clear(void)
{
    if (!s_qlog) return;
    portENTER_CRITICAL(&s_qlog_mux);
    memset(s_qlog, 0, sizeof(qrec_t) * QLOG_N);
    s_qlog_head = 0;
    portEXIT_CRITICAL(&s_qlog_mux);
}

/* 取某 IP 最近记录（时间倒序）写成 JSON：[{"t":1733,"d":"a.com","b":1},...]
   ip 为空则返回全部客户端最近记录 */
int dns_qlog_dump(const char *ip, char *buf, size_t cap)
{
    if (!buf || cap < 2) return 0;
    buf[0] = '\0';
    if (!s_qlog) return 0;

    uint32_t want = ip && ip[0] ? inet_addr(ip) : 0;
    const int MAXOUT = 60;
    qrec_t *tmp = heap_caps_malloc(sizeof(qrec_t) * (size_t)MAXOUT, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!tmp) tmp = malloc(sizeof(qrec_t) * (size_t)MAXOUT);
    if (!tmp) return 0;

    int n = 0;
    portENTER_CRITICAL(&s_qlog_mux);
    for (int k = 1; k <= QLOG_N && n < MAXOUT; k++) {
        int i = (s_qlog_head - k + QLOG_N * 2) % QLOG_N;
        const qrec_t *r = &s_qlog[i];
        if (!r->ip) break;                       /* 撞到未写过的槽，说明到底了 */
        if (want && r->ip != want) continue;
        tmp[n++] = *r;
    }
    portEXIT_CRITICAL(&s_qlog_mux);

    size_t used = 0;
    int cnt = 0;
    for (int k = 0; k < n; k++) {
        struct in_addr a;
        a.s_addr = tmp[k].ip;
        char one[QLOG_LEN + QLOG_UP + 100];
        int m = snprintf(one, sizeof(one), "%s{\"t\":%lu,\"ip\":\"%s\",\"d\":\"%s\",\"b\":%d,\"u\":\"%s\"}",
                         cnt ? "," : "", (unsigned long)tmp[k].ts, inet_ntoa(a),
                         tmp[k].name, tmp[k].blocked, tmp[k].up);
        if (m <= 0 || (size_t)m >= sizeof(one)) continue;
        if (used + (size_t)m + 2 >= cap) break;
        memcpy(buf + used, one, (size_t)m);
        used += (size_t)m;
        cnt++;
    }
    free(tmp);
    buf[used] = '\0';
    return cnt;
}

/* ---------------- DNS 缓存：100 条，PSRAM ---------------- */
#define DC_N    100
#define DC_PKT  512
#define DC_NAME 68

typedef struct {
    char     name[DC_NAME];   /* 查询名（原样，比较时忽略大小写） */
    uint16_t qtype;
    uint16_t len;             /* 应答包长度，0 表示空槽 */
    int64_t  born;            /* 入缓存时刻（秒） */
    int64_t  expire;          /* 绝对过期时刻（秒） */
    uint32_t seq;             /* LRU 序号 */
    uint8_t  pkt[DC_PKT];
} dcent_t;

static dcent_t *s_dc = NULL;
static uint32_t s_dc_seq = 0;
static uint32_t s_dc_hit = 0, s_dc_miss = 0, s_up_fail = 0;
static SemaphoreHandle_t s_cache_mux = NULL;   /* 主循环与 worker 共用缓存 */

/* question 段结束偏移（12 字节头 + QNAME + QTYPE/QCLASS） */
static int q_end(const uint8_t *q, int qlen)
{
    int i = 12;
    while (i < qlen) {
        uint8_t c = q[i];
        if (c == 0) { i++; break; }
        if ((c & 0xC0) == 0xC0) { i += 2; break; }
        i += (int)(c & 0x3F) + 1;
    }
    if (i + 4 > qlen) return -1;
    return i + 4;
}

/* 收集 answer 段每条 RR 的 TTL 偏移，返回条数 */
static int rr_ttl_offs(const uint8_t *p, int len, int off, int *offs, int max)
{
    int an = (p[6] << 8) | p[7];
    int n = 0, i = off;
    for (int k = 0; k < an && i + 12 <= len; k++) {
        while (i < len) {
            uint8_t c = p[i];
            if (c == 0) { i++; break; }
            if ((c & 0xC0) == 0xC0) { i += 2; break; }
            i += (int)(c & 0x3F) + 1;
        }
        if (i + 10 > len) break;
        int rl = (p[i + 8] << 8) | p[i + 9];
        if (n < max) offs[n++] = i + 4;
        i += 10 + rl;
        if (i > len) break;
    }
    return n;
}

static inline uint32_t ttl_at(const uint8_t *p, int o)
{
    return ((uint32_t)p[o] << 24) | ((uint32_t)p[o + 1] << 16) |
           ((uint32_t)p[o + 2] << 8) | p[o + 3];
}

static inline void ttl_put(uint8_t *p, int o, uint32_t v)
{
    p[o]     = (uint8_t)(v >> 24);
    p[o + 1] = (uint8_t)(v >> 16);
    p[o + 2] = (uint8_t)(v >> 8);
    p[o + 3] = (uint8_t)v;
}

static void cache_init(void)
{
    if (s_cache_mux == NULL) s_cache_mux = xSemaphoreCreateMutex();
    if (s_dc) return;
    s_dc = heap_caps_calloc(DC_N, sizeof(dcent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    ESP_LOGI(TAG, "DNS 缓存 %d 条 / %u 字节（PSRAM）%s", DC_N,
             (unsigned)(DC_N * sizeof(dcent_t)), s_dc ? "已启用" : "分配失败，缓存关闭");
}

/* 只缓存 NOERROR、无 TC、TTL 够长的应答 */
static void cache_put_locked(const uint8_t *resp, int len, const char *name, int qtype, int qe)
{
    if (!s_dc || qe < 0 || len <= qe || len > DC_PKT) return;
    if ((resp[3] & 0x0F) != 0) return;
    if (resp[2] & 0x02) return;

    int offs[16];
    int n = rr_ttl_offs(resp, len, qe, offs, 16);
    if (n <= 0) return;
    uint32_t mn = 0xFFFFFFFFu;
    for (int i = 0; i < n; i++) {
        uint32_t t = ttl_at(resp, offs[i]);
        if (t < mn) mn = t;
    }
    if (mn < 5) return;
    if (mn > 3600) mn = 3600;

    int slot = -1;
    uint32_t oldest = 0xFFFFFFFFu;
    for (int i = 0; i < DC_N; i++) {
        if (s_dc[i].len == 0) { slot = i; break; }
        if (s_dc[i].seq < oldest) { oldest = s_dc[i].seq; slot = i; }
    }
    if (slot < 0) return;

    dcent_t *e = &s_dc[slot];
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->qtype  = (uint16_t)qtype;
    e->len    = (uint16_t)len;
    e->born   = esp_timer_get_time() / 1000000;
    e->expire = e->born + (int64_t)mn;
    e->seq    = ++s_dc_seq;
    memcpy(e->pkt, resp, (size_t)len);
}

/* 命中返回应答长度，未命中返回 0；TTL 按已过时间递减 */
static int cache_get_locked(const uint8_t *req, int qlen, const char *name, int qtype,
                            uint8_t *out, int cap)
{
    if (!s_dc) return 0;
    int qe = q_end(req, qlen);
    if (qe < 0) return 0;

    int64_t now = esp_timer_get_time() / 1000000;
    for (int i = 0; i < DC_N; i++) {
        dcent_t *e = &s_dc[i];
        if (e->len == 0 || e->qtype != qtype) continue;
        if (strcasecmp(e->name, name) != 0) continue;
        if (now >= e->expire) { e->len = 0; continue; }
        if (q_end(e->pkt, e->len) != qe) continue;
        if (e->len > cap) continue;

        int64_t past = now - e->born;
        if (past < 0) past = 0;

        memcpy(out, e->pkt, e->len);
        out[0] = req[0]; out[1] = req[1];               /* 换回客户端 ID */
        memcpy(out + 12, req + 12, (size_t)(qe - 12));  /* question 原样，保 0x20 大小写 */

        int offs[16];
        int n = rr_ttl_offs(out, e->len, qe, offs, 16);
        for (int k = 0; k < n; k++) {
            uint32_t t = ttl_at(out, offs[k]);
            ttl_put(out, offs[k], ((int64_t)t > past) ? (uint32_t)((int64_t)t - past) : 1);
        }
        e->seq = ++s_dc_seq;
        s_dc_hit++;
        return e->len;
    }
    s_dc_miss++;
    return 0;
}

static void cache_put(const uint8_t *resp, int len, const char *name, int qtype, int qe)
{
    if (!s_dc) return;
    if (s_cache_mux) xSemaphoreTake(s_cache_mux, portMAX_DELAY);
    cache_put_locked(resp, len, name, qtype, qe);
    if (s_cache_mux) xSemaphoreGive(s_cache_mux);
}

static int cache_get(const uint8_t *req, int qlen, const char *name, int qtype,
                     uint8_t *out, int cap)
{
    if (!s_dc) return 0;
    if (s_cache_mux) xSemaphoreTake(s_cache_mux, portMAX_DELAY);
    int r = cache_get_locked(req, qlen, name, qtype, out, cap);
    if (s_cache_mux) xSemaphoreGive(s_cache_mux);
    return r;
}

void dns_cache_stats(int *n, unsigned *hit, unsigned *miss, unsigned *upfail)
{
    int cnt = 0;
    if (s_dc) for (int i = 0; i < DC_N; i++) if (s_dc[i].len) cnt++;
    if (n)      *n = cnt;
    if (hit)    *hit = s_dc_hit;
    if (miss)   *miss = s_dc_miss;
    if (upfail) *upfail = s_up_fail;
}

/* 清缓存（保留上游连接与地址表） */
void dns_cache_clear(void)
{
    if (!s_dc) return;
    if (s_cache_mux) xSemaphoreTake(s_cache_mux, portMAX_DELAY);
    memset(s_dc, 0, sizeof(dcent_t) * DC_N);
    s_dc_hit = 0;
    s_dc_miss = 0;
    if (s_cache_mux) xSemaphoreGive(s_cache_mux);
    ESP_LOGD(TAG, "DNS 缓存已清空");
}

/* 清客户端排行（不影响已建立的连接） */
void dns_client_clear(void)
{
    memset(s_cli, 0, sizeof(s_cli));
    dns_qlog_clear();
}

/* ---------------- 上游 ---------------- */

typedef struct {
    bool tls;               /* tls:// 走 DoT(853) */
    char host[96];
    int  port;
} up_t;

/* 从 NVS 读上游与解析 DNS 原始串 */
static void up_raw(char *up, size_t uc, char *boot, size_t bc)
{
    up[0] = '\0';
    boot[0] = '\0';
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t sz = uc;
        nvs_get_str(h, "dns_up", up, &sz);
        sz = bc;
        nvs_get_str(h, "dns_boot", boot, &sz);
        nvs_close(h);
    }
}

/* 取上游列表第一条：tls://host[:port] 或 ip[:port] */
static bool upstream_get(up_t *u)
{
    char up[200], boot[96];
    up_raw(up, sizeof(up), boot, sizeof(boot));

    /* 留空即走内置默认上游 */
    if (!up[0]) snprintf(up, sizeof(up), "tls://dns.18bit.cn");

    u->tls = false;
    u->port = 53;
    u->host[0] = '\0';

    const char *p = up;
    while (p && *p) {
        while (*p == ',' || *p == ' ') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != ',') e++;
        char item[96];
        int len = (int)(e - p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        if (len > 0 && len < (int)sizeof(item)) {
            memcpy(item, p, (size_t)len);
            item[len] = '\0';
            if (strncmp(item, "tls://", 6) == 0) {
                u->tls = true;
                u->port = 853;
                char *hp = item + 6;
                char *c = strchr(hp, ':');
                if (c) { *c = '\0'; u->port = atoi(c + 1); }
                snprintf(u->host, sizeof(u->host), "%s", hp);
                return u->host[0] != '\0';
            }
            char *c = strchr(item, ':');
            if (c) { *c = '\0'; u->port = atoi(c + 1); }
            snprintf(u->host, sizeof(u->host), "%s", item);
            return u->host[0] != '\0';
        }
        p = (*e == ',') ? e + 1 : NULL;
    }
    return false;
}

/* 解析 DNS（明文回退用）：填 host/port，留空或非 IP 时回退 119.29.29.29 */
static void boot_target(char *host, size_t cap, int *port)
{
    char up[200], boot[96];
    up_raw(up, sizeof(up), boot, sizeof(boot));
    const char *b = boot;
    while (*b == ' ') b++;
    int k = 0;
    while (b[k] && b[k] != ',' && b[k] != ':' && k < (int)cap - 1) { host[k] = b[k]; k++; }
    host[k] = '\0';
    *port = 53;
    if (k == 0) snprintf(host, cap, "119.29.29.29");
}

/* DoT 长连接池：1 条主 + 3 条备。
   主连接整条压在内部 SRAM，往返最短；3 条备放 PSRAM，主一断立刻有一条顶上，
   再在后台把主补回 SRAM、把备池补满。 */
static esp_tls_t *s_dot = NULL;         /* 主连接：内部 SRAM */
static bool       s_dot_psram = false;  /* 主连接其实是备顶上的（在 PSRAM），待升级回 SRAM */

#define DOT_POOL_N 3
static esp_tls_t *s_dot_p[DOT_POOL_N];  /* 备池：PSRAM */
static int        s_dot_p_cur[DOT_POOL_N];
static int64_t    s_dot_p_last[DOT_POOL_N];
static bool       s_dot_p_ok[DOT_POOL_N];
static volatile bool s_dot_rebuilding = false;  /* 后台正在建连/补备：业务查询先走明文 */

static char       s_dot_host[96];
static int        s_dot_port = 0;
static char       s_dot_ip[48];         /* 上次真握手成功的地址，重连直接复用 */
static void dot_ips_save(void);         /* 地址表落 NVS（定义在后，up_resolve 要用） */

/* mbedtls 自定义分配：按 s_alloc_psram 决定这次握手的内存域。
   所有 TLS 操作都在 s_dot_mux 下串行，所以这个全局标志是安全的。 */
static volatile int s_alloc_psram = 0;
static void *dot_calloc(size_t n, size_t sz)
{
    size_t tot = n * sz;
    void *p = NULL;
    if (s_alloc_psram) p = heap_caps_calloc(1, tot, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    else               p = heap_caps_calloc(1, tot, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!p) p = heap_caps_calloc(1, tot, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) p = heap_caps_calloc(1, tot, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    return p;
}
static void dot_free(void *p) { free(p); }

#define UP_IP_MAX 8
static char s_up_host[96];              /* 地址表对应的上游域名 */
static int  s_up_port = 0;
static char s_up_ips[UP_IP_MAX][48];
static int  s_up_ipn = 0;
static int  s_up_cur = 0;               /* 当前连接用的地址下标 */
static unsigned s_dot_fail = 0;         /* 上游地址连接失败次数（诊断用） */
static int      s_resolve_fails = 0;    /* 连续建连全失败次数，够 3 次才丢弃地址表重解析 */

/* 每个地址的观测（加权随机选址依据，思路同 AdGuard Home fastest-addr）：
   rtt 为成功查询的平均耗时（EWMA，0 表示还没测过），fail 为累计失败次数（成功一次衰减一次） */
static uint16_t s_up_rtt[UP_IP_MAX];
static uint16_t s_up_fcnt[UP_IP_MAX];
static uint16_t s_up_ok[UP_IP_MAX];
static int64_t s_dot_last = 0;          /* 上次成功查询时刻，用于判断长连接是否已被 NAT 掐掉 */
static int64_t s_dot_born = 0;          /* 当前连接建立时刻，后台保鲜据此换新 */
static int64_t s_req_last = 0;          /* 上次收到客户端查询的时刻，用来判断还有没有人用 */
static SemaphoreHandle_t s_dot_mux = NULL;   /* 递归锁：预热任务与查询任务共用连接 */
static volatile bool s_warm_done = false;

/* 带超时的加锁：预热/重连期间不让查询陪等，拿不到就快速失败让客户端重发 */
static bool dot_lock_to(int ms)
{
    if (!s_dot_mux) s_dot_mux = xSemaphoreCreateRecursiveMutex();
    if (!s_dot_mux) return true;
    return xSemaphoreTakeRecursive(s_dot_mux, pdMS_TO_TICKS(ms)) == pdTRUE;
}

static void dot_unlock(void)
{
    if (s_dot_mux) xSemaphoreGiveRecursive(s_dot_mux);
}

static void dot_close_one(esp_tls_t **pp)
{
    esp_tls_t *t = *pp;
    if (!t) return;
    /* 连接可能早已被对端/NAT 丢掉，正常关闭要发 close_notify 并等对端确认，
       写不出去就按 TCP 重传慢启动等满超时（实测 3 秒），正好顶穿客户端。
       这里直接把底层 fd 用 RST 关掉，让 destroy 的收尾立刻返回。 */
    int fd = -1;
    if (esp_tls_get_conn_sockfd(t, &fd) == ESP_OK && fd >= 0) {
        struct linger lg = { .l_onoff = 1, .l_linger = 0 };
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        shutdown(fd, SHUT_RDWR);
    }
    esp_tls_conn_destroy(t);
    *pp = NULL;
}

static void dot_close(void)
{
    dot_close_one(&s_dot);
    s_dot_psram = false;
    for (int i = 0; i < DOT_POOL_N; i++) {
        dot_close_one(&s_dot_p[i]);
        s_dot_p_cur[i] = -1;
        s_dot_p_last[i] = 0;
        s_dot_p_ok[i] = false;
    }
    s_dot_host[0] = '\0';
    s_dot_port = 0;
}

/* 编码域名到 DNS 报文的 QNAME 形式 */
static int dns_put_name(uint8_t *p, int cap, const char *name)
{
    int n = 0;
    const char *s = name;
    while (*s) {
        const char *d = strchr(s, '.');
        int l = d ? (int)(d - s) : (int)strlen(s);
        if (l <= 0 || l > 63 || n + l + 2 > cap) return -1;
        p[n++] = (uint8_t)l;
        memcpy(p + n, s, (size_t)l);
        n += l;
        if (!d) break;
        s = d + 1;
    }
    if (n + 1 > cap) return -1;
    p[n++] = 0;
    return n;
}

/* 跳过报文里的域名（支持压缩指针），返回下一个字段的偏移，失败返回 -1 */
static int dns_skip_name(const uint8_t *p, int len, int off)
{
    int guard = 0;
    while (off < len && guard++ < 128) {
        uint8_t c = p[off];
        if (c == 0) return off + 1;
        if ((c & 0xC0) == 0xC0) return off + 2;      /* 压缩指针结束 */
        if (c > 63) return -1;
        off += 1 + c;
    }
    return -1;
}

/* 向指定解析 DNS 查 A 记录，结果追加到 ips[have..]，返回新增个数 */
static int resolve_from(const char *server, int port, const char *host,
                        char ips[][48], int have, int max)
{
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    if (inet_aton(server, &dst.sin_addr) == 0) return 0;

    uint8_t q[300];
    uint16_t id = (uint16_t)(esp_timer_get_time() & 0xFFFF);
    memset(q, 0, 12);
    q[0] = (uint8_t)(id >> 8);
    q[1] = (uint8_t)(id & 0xFF);
    q[2] = 0x01;                                  /* RD */
    q[5] = 1;                                     /* QDCOUNT=1 */
    int nl = dns_put_name(q + 12, (int)sizeof(q) - 16, host);
    if (nl < 0) return 0;
    int ql = 12 + nl;
    q[ql++] = 0; q[ql++] = 1;                     /* QTYPE=A */
    q[ql++] = 0; q[ql++] = 1;                     /* QCLASS=IN */

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t r[1200];
    int rl = -1;
    for (int t = 0; t < 2 && rl <= 0; t++) {
        if (sendto(s, q, (size_t)ql, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) break;
        rl = recv(s, r, sizeof(r), 0);
    }
    close(s);
    if (rl < 12) return 0;
    if (((r[0] << 8) | r[1]) != id) return 0;
    if ((r[3] & 0x0F) != 0) return 0;             /* RCODE */

    int qd = (r[4] << 8) | r[5];
    int an = (r[6] << 8) | r[7];
    int off = 12;
    for (int i = 0; i < qd; i++) {
        off = dns_skip_name(r, rl, off);
        if (off < 0 || off + 4 > rl) return 0;
        off += 4;
    }

    int n = 0;
    for (int i = 0; i < an && have + n < max; i++) {
        off = dns_skip_name(r, rl, off);
        if (off < 0 || off + 10 > rl) break;
        int type = (r[off] << 8) | r[off + 1];
        int cls  = (r[off + 2] << 8) | r[off + 3];
        int rdlen = (r[off + 8] << 8) | r[off + 9];
        off += 10;
        if (off + rdlen > rl) break;
        if (type == 1 && cls == 1 && rdlen == 4) {
            char tmp[48];
            snprintf(tmp, sizeof(tmp), "%u.%u.%u.%u",
                     r[off], r[off + 1], r[off + 2], r[off + 3]);
            int dup = 0;
            for (int k = 0; k < have + n; k++)
                if (strcmp(ips[k], tmp) == 0) { dup = 1; break; }
            if (!dup) {
                snprintf(ips[have + n], 48, "%s", tmp);
                n++;
            }
        }
        off += rdlen;
    }
    return n;
}

/* ---- PSRAM 解析池：域名 → A 记录。
   上游是域名时，每次重连都要先解析它；把结果留在这里（默认 5 分钟），
   重连直接拿旧 IP，省掉一轮引导 DNS 往返，也避免"全部地址失败→清表→重解析"的连锁延迟。 ---- */
#define RES_N 16

typedef struct {
    char    name[96];
    char    ips[8][48];
    uint8_t n;
    int64_t exp;        /* 过期时刻（秒，uptime 计时） */
} res_ent_t;

static res_ent_t *s_res = NULL;
static SemaphoreHandle_t s_res_mux = NULL;

static void res_pool_init(void)
{
    if (!s_res) {
        s_res = heap_caps_calloc(RES_N, sizeof(res_ent_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (!s_res_mux) s_res_mux = xSemaphoreCreateMutex();
}

static int res_pool_get(const char *name, char ips[][48], int max)
{
    if (!s_res || !s_res_mux || !name || !name[0]) return 0;
    int64_t now = esp_timer_get_time() / 1000000;
    int n = 0;
    xSemaphoreTake(s_res_mux, portMAX_DELAY);
    for (int i = 0; i < RES_N; i++) {
        if (s_res[i].n && s_res[i].exp > now && strcasecmp(s_res[i].name, name) == 0) {
            n = s_res[i].n < max ? s_res[i].n : max;
            for (int k = 0; k < n; k++) snprintf(ips[k], 48, "%s", s_res[i].ips[k]);
            break;
        }
    }
    xSemaphoreGive(s_res_mux);
    return n;
}

static void res_pool_put(const char *name, char ips[][48], int n, int ttl_s)
{
    if (!s_res || !s_res_mux || !name || !name[0] || n <= 0) return;
    int64_t now = esp_timer_get_time() / 1000000;
    xSemaphoreTake(s_res_mux, portMAX_DELAY);
    int slot = -1, oldest = 0;
    for (int i = 0; i < RES_N; i++) {
        if (s_res[i].n == 0 || s_res[i].exp <= now) { slot = i; break; }
        if (s_res[i].exp < s_res[oldest].exp) oldest = i;
    }
    if (slot < 0) slot = oldest;
    snprintf(s_res[slot].name, sizeof(s_res[slot].name), "%s", name);
    s_res[slot].n = (uint8_t)(n > 8 ? 8 : n);
    for (int k = 0; k < s_res[slot].n; k++)
        snprintf(s_res[slot].ips[k], sizeof(s_res[slot].ips[k]), "%s", ips[k]);
    s_res[slot].exp = now + (ttl_s > 0 ? ttl_s : 300);
    xSemaphoreGive(s_res_mux);
}

/* 向解析 DNS 要 A 记录：一个服务器拿不全就换下一个补齐
   min_n：拿够这么多条就可以停（DoT 只要够切换，明文多路要拿全） */
static int resolve_all_a_raw(const char *host, char ips[][48], int max, int min_n)
{
    (void)min_n;
    /* 只用 119 解析：它稳定返回全量 8 个 A 记录。114 每次只回 3 个且随机轮换，
       既会把假活地址混进来，也可能漏掉唯一稳定的那台。 */
    const char *srv[1] = { "119.29.29.29" };
    int prt[1] = { 53 };
    int sn = 1;

    int n = 0;
    for (int i = 0; i < sn && n < max; i++) {
        int k = resolve_from(srv[i], prt[i], host, ips, n, max);
        if (k > 0) n += k;
    }
    int u = 0;
    for (int i = 0; i < n; i++) {
        bool dup = false;
        for (int j = 0; j < u; j++) if (!strcmp(ips[i], ips[j])) { dup = true; break; }
        if (!dup) {
            if (u != i) { char tmp[48]; snprintf(tmp, sizeof(tmp), "%s", ips[i]); snprintf(ips[u], 48, "%s", tmp); }
            u++;
        }
    }
    return u;
}

/* 带 PSRAM 解析池的版本：先查池，未命中才真去问引导 DNS，拿到结果回写池 */
static int resolve_all_a(const char *host, char ips[][48], int max, int min_n)
{
    res_pool_init();
    int n = res_pool_get(host, ips, max);
    if (n >= min_n) return n;

    char tmp[8][48];
    int m = resolve_all_a_raw(host, tmp, max, min_n);
    if (m <= 0) return n > 0 ? n : 0;

    res_pool_put(host, tmp, m, 300);
    for (int k = 0; k < m; k++) snprintf(ips[k], 48, "%s", tmp[k]);
    return m;
}

/* 取上游域名的全部 A 记录（最多 UP_IP_MAX 个） */
static void up_resolve(const char *host, int port)
{
    s_up_ipn = 0;
    s_up_cur = 0;
    memset(s_up_rtt, 0, sizeof(s_up_rtt));
    memset(s_up_fcnt, 0, sizeof(s_up_fcnt));
    memset(s_up_ok, 0, sizeof(s_up_ok));
    snprintf(s_up_host, sizeof(s_up_host), "%s", host);
    s_up_port = port;

    /* lwIP 的 getaddrinfo 只给一个地址，所以自己查 DNS 收全量 */
    s_up_ipn = resolve_all_a(host, s_up_ips, UP_IP_MAX, 2);

    if (s_up_ipn <= 0) {
        /* 兜底：系统解析给的单个地址 */
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
            struct sockaddr_in *p = (struct sockaddr_in *)res->ai_addr;
            snprintf(s_up_ips[0], sizeof(s_up_ips[0]), "%s", inet_ntoa(p->sin_addr));
            s_up_ipn = 1;
        }
        if (res) freeaddrinfo(res);
    }

    if (s_up_ipn <= 0) {
        s_up_host[0] = '\0';
        ESP_LOGW(TAG, "上游 %s 没解析到地址", host);
        return;
    }
    dot_ips_save();
    ESP_LOGD(TAG, "上游 %s 解析到 %d 个地址：%s %s %s %s", host, s_up_ipn,
             s_up_ips[0], s_up_ipn > 1 ? s_up_ips[1] : "",
             s_up_ipn > 2 ? s_up_ips[2] : "", s_up_ipn > 3 ? s_up_ips[3] : "");
}

static bool dot_open_locked(const char *host, int port);

/* 未测过的地址按"当前最快地址的 1.5 倍"估权重：
   比已验证的地址略低，于是正常情况优先用已知快的，一旦已知地址变慢，
   未测地址的权重自然高过它而被重新抽中（探索）。 */
static uint32_t up_base_rtt(void)
{
    uint32_t best = 0;
    for (int i = 0; i < s_up_ipn; i++) {
        if (s_up_rtt[i] && (!best || s_up_rtt[i] < best)) best = s_up_rtt[i];
    }
    if (!best) return 60;
    uint32_t v = best + best / 2;
    return v < 20 ? 20 : v;
}

static uint32_t up_weight(int i)
{
    uint32_t rtt = s_up_rtt[i] ? s_up_rtt[i] : up_base_rtt();
    uint64_t den = (uint64_t)rtt * (1u + (uint32_t)s_up_fcnt[i] * 4u);
    uint32_t w = den ? (uint32_t)(1000000ULL / den) : 0;
    if (w < 1) w = 1;
    if (w > 20000) w = 20000;
    return w;
}

/* 查询成功：更新平均耗时（EWMA 1/4），失败计数衰减 */
static void up_note_ok(int idx, uint32_t ms)
{
    if (idx < 0 || idx >= UP_IP_MAX) return;
    if (ms > 5000) ms = 5000;
    s_up_rtt[idx] = s_up_rtt[idx] ? (uint16_t)((s_up_rtt[idx] * 3u + ms) / 4u) : (uint16_t)ms;
    if (s_up_fcnt[idx]) s_up_fcnt[idx]--;
    if (s_up_ok[idx] < 60000) s_up_ok[idx]++;
}

/* 查询失败：增加失败计数，平均耗时按最大惩罚抬高，加快被冷落 */
static void up_note_fail(int idx)
{
    if (idx < 0 || idx >= UP_IP_MAX) return;
    if (s_up_fcnt[idx] < 200) s_up_fcnt[idx]++;
    if (!s_up_rtt[idx]) s_up_rtt[idx] = 800;
}

/* 断线重连后的成功：说明地址能通，只是刚断过。只记成功，不用这次耗时污染均值 */
static void up_note_ok_retry(int idx)
{
    if (idx < 0 || idx >= UP_IP_MAX) return;
    if (s_up_fcnt[idx]) s_up_fcnt[idx]--;
    if (s_up_ok[idx] < 60000) s_up_ok[idx]++;
}

/* 并发探测全部候选地址的 TCP 端口是否可达。
   order[] 按"谁先连上"写回（select 完成顺序即 RTT 顺序），返回可用个数。
   timeout_ms 是整个探测窗口的总预算，不是单个地址的。 */
static int dot_probe_parallel(int port, int *order, uint32_t timeout_ms)
{
    int n = s_up_ipn > UP_IP_MAX ? UP_IP_MAX : s_up_ipn;
    if (n <= 0) return 0;

    int fd[UP_IP_MAX];
    int total = 0;
    for (int i = 0; i < n; i++) fd[i] = -1;

    for (int i = 0; i < n; i++) {
        int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s < 0) continue;
        int fl = fcntl(s, F_GETFL, 0);
        if (fl < 0) { close(s); continue; }
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)port);
        if (inet_aton(s_up_ips[i], &sa.sin_addr) == 0) { close(s); continue; }
        connect(s, (struct sockaddr *)&sa, sizeof(sa));
        fd[i] = s;
        total++;
    }
    if (total <= 0) return 0;

    int nok = 0;
    int alive = total;
    int64_t t0 = esp_timer_get_time() / 1000;

    while (alive > 0) {
        int64_t spent = esp_timer_get_time() / 1000 - t0;
        if (spent >= (int64_t)timeout_ms) break;

        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        int maxfd = -1;
        for (int i = 0; i < n; i++) {
            if (fd[i] < 0) continue;
            FD_SET(fd[i], &wfds);
            FD_SET(fd[i], &efds);
            if (fd[i] > maxfd) maxfd = fd[i];
        }
        struct timeval tv;
        uint32_t left = timeout_ms - (uint32_t)spent;
        if (left > 50) left = 50;    /* 50ms 一轮，抢到能用的就收工 */
        tv.tv_sec = 0;
        tv.tv_usec = (long)left * 1000;

        int r = select(maxfd + 1, NULL, &wfds, &efds, &tv);
        if (r < 0) break;
        if (r == 0) continue;

        for (int i = 0; i < n; i++) {
            if (fd[i] < 0) continue;
            if (!FD_ISSET(fd[i], &wfds) && !FD_ISSET(fd[i], &efds)) continue;
            int err = 0;
            socklen_t elen = sizeof(err);
            if (getsockopt(fd[i], SOL_SOCKET, SO_ERROR, &err, &elen) != 0) err = -1;
            close(fd[i]);
            fd[i] = -1;
            alive--;
            if (err == 0) order[nok++] = i;
        }
        if (nok > 0) break;
    }

    for (int i = 0; i < n; i++) {
        if (fd[i] >= 0) { close(fd[i]); fd[i] = -1; }
    }
    return nok;
}

/* 把已验证可用的上游 IP 写进 NVS，重启后直接复用，免去重新踩假活地址 */
static void dot_ip_save(const char *ip)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_str(h, "dot_ip", ip) == ESP_OK) nvs_commit(h);
    nvs_close(h);
}

static void dot_ip_load(void)
{
    nvs_handle_t h;
    s_dot_ip[0] = '\0';
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    size_t l = sizeof(s_dot_ip);
    if (nvs_get_str(h, "dot_ip", s_dot_ip, &l) != ESP_OK) s_dot_ip[0] = '\0';
    nvs_close(h);
}

/* 地址表落 NVS：重启后不必再查一遍 DNS 解析 dns.18bit.cn（那一步实测要 2 秒，
   正好就是冷启动首查 4 秒的一半来源）。真用起来后后台照常刷新。 */
static void dot_ips_save(void)
{
    if (s_up_ipn <= 0) return;
    char buf[560];
    int n = snprintf(buf, sizeof(buf), "%s|%d|", s_up_host, s_up_port);
    for (int i = 0; i < s_up_ipn && n > 0 && n < (int)sizeof(buf) - 48; i++) {
        n += snprintf(buf + n, sizeof(buf) - n, "%s%s:%u:%u", i ? "," : "",
                      s_up_ips[i], (unsigned)s_up_ok[i], (unsigned)s_up_rtt[i]);
    }
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_str(h, "dot_cache", buf) == ESP_OK) nvs_commit(h);
    nvs_close(h);
}

static void dot_ips_load(void)
{
    nvs_handle_t h;
    char buf[560];
    size_t l = sizeof(buf);
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    esp_err_t e = nvs_get_str(h, "dot_cache", buf, &l);
    nvs_close(h);
    if (e != ESP_OK) return;

    char *bar1 = strchr(buf, '|');
    if (!bar1) return;
    char *bar2 = strchr(bar1 + 1, '|');
    if (!bar2) return;
    *bar1 = '\0';
    *bar2 = '\0';
    int port = atoi(bar1 + 1);
    if (port <= 0) return;

    int n = 0;
    char *p = bar2 + 1;
    while (p && *p && n < UP_IP_MAX) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        char *c1 = strchr(p, ':');          /* ip:ok:rtt */
        unsigned ok = 0, rtt = 0;
        if (c1) {
            *c1 = '\0';
            char *c2 = strchr(c1 + 1, ':');
            if (c2) { *c2 = '\0'; ok = (unsigned)atoi(c1 + 1); rtt = (unsigned)atoi(c2 + 1); }
            else ok = (unsigned)atoi(c1 + 1);
        }
        struct in_addr ia;
        if (inet_aton(p, &ia)) {
            snprintf(s_up_ips[n], sizeof(s_up_ips[n]), "%s", p);
            s_up_ok[n] = (uint16_t)ok;
            s_up_rtt[n] = (uint16_t)rtt;
            s_up_fcnt[n] = 0;
            n++;
        }
        p = comma ? comma + 1 : NULL;
    }
    if (n <= 0) return;
    size_t hl = strlen(buf);
    if (hl >= sizeof(s_up_host)) hl = sizeof(s_up_host) - 1;
    memcpy(s_up_host, buf, hl);
    s_up_host[hl] = '\0';
    s_up_port = port;
    s_up_ipn = n;
    ESP_LOGD(TAG, "地址表从 NVS 恢复：%d 个", n);
}

/* 对第 idx 个地址做一次 TLS 握手。psram=true 时整条连接的缓冲都分配在 PSRAM。
   成功返回句柄，不碰主/备槽位，由调用方决定塞哪一格。 */
static esp_tls_t *dot_link(int idx, const char *host, int port, bool is_ip, bool psram)
{
    esp_tls_cfg_t cfg = {
        .crt_bundle_attach = esp_crt_bundle_attach,
        .common_name = is_ip ? NULL : host,   /* 证书按域名校验，连接用 IP */
        .timeout_ms = 400,
    };
    esp_tls_t *t = esp_tls_init();
    if (!t) return NULL;
    s_alloc_psram = psram ? 1 : 0;
    int hs = esp_tls_conn_new_sync(s_up_ips[idx], (int)strlen(s_up_ips[idx]),
                                   port, &cfg, t);
    s_alloc_psram = 0;
    if (hs != 1) {
        esp_tls_conn_destroy(t);
        s_dot_fail++;
        up_note_fail(idx);
        ESP_LOGW(TAG, "DoT %s(%s):%d 握手失败", host, s_up_ips[idx], port);
        return NULL;
    }
    int fd = -1;
    if (esp_tls_get_conn_sockfd(t, &fd) == ESP_OK && fd >= 0) {
        /* DoT 是"2 字节长度 + 报文"两段小数据，Nagle 会让第二段等第一段的 ACK，
           再撞上对端 delayed ACK 就是 100-200ms 的凭空延迟。必须关掉。 */
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct timeval tv = { .tv_sec = 0, .tv_usec = (psram ? 150 : 400) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        /* 发送也要有上限：连接被 NAT/对端悄悄丢掉后，send 会按 TCP
           重传慢启动一直卡（实测 2 秒+），300ms 写不进去立刻判死重连 */
        struct timeval sv = { .tv_sec = 0, .tv_usec = 300 * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sv, sizeof(sv));
    }
    up_note_ok(idx, 0);
    ESP_LOGD(TAG, "DoT 已连上 %s(%s):%d (%s)", host, s_up_ips[idx], port,
             psram ? "PSRAM" : "SRAM");
    return t;
}

/* 建主连接（SRAM）并接管，成功后成为当前业务连接 */
static bool dot_tls_connect(int idx, const char *host, int port, bool is_ip)
{
    esp_tls_t *t = dot_link(idx, host, port, is_ip, false);
    if (!t) return false;
    dot_close_one(&s_dot);
    s_dot = t;
    s_dot_psram = false;
    s_up_cur = idx;
    s_dot_born = esp_timer_get_time() / 1000000;
    snprintf(s_dot_host, sizeof(s_dot_host), "%s", host);
    s_dot_port = port;
    return true;
}

static bool dot_open(const char *host, int port)
{
    if (!dot_lock_to(1500)) return false;
    bool ok = dot_open_locked(host, port);
    dot_unlock();
    return ok;
}

static bool dot_open_locked(const char *host, int port)
{
    dot_close();

    struct in_addr ip;
    bool is_ip = inet_aton(host, &ip) != 0;
    if (is_ip) {
        snprintf(s_up_host, sizeof(s_up_host), "%s", host);
        s_up_port = port;
        s_up_ipn = 1;
        s_up_cur = 0;
        snprintf(s_up_ips[0], sizeof(s_up_ips[0]), "%s", host);
    } else if (s_up_port != port || strcmp(s_up_host, host) != 0 || s_up_ipn <= 0) {
        up_resolve(host, port);
        if (s_up_ipn <= 0) return false;
    }

    /* 先信"上次真回包的那台"：重启后统计全为 0，如果还要求 rtt 最优就走不到这条路，
       冷启动首查必付一次 500ms 探测 + 串行握手。这里改成只要它在地址表里就先握它，
       握不通再走完整探测，省掉冷启动那 4 秒。 */
    if (s_dot_ip[0]) {
        int pref = -1, best = -1;
        for (int i = 0; i < s_up_ipn; i++) {
            if (!strcmp(s_up_ips[i], s_dot_ip)) pref = i;
            if (s_up_rtt[i] > 0 && (best < 0 || s_up_rtt[i] < s_up_rtt[best])) best = i;
        }
        if (pref >= 0) {
            bool trust = (best < 0) || (s_up_rtt[pref] > 0 && s_up_rtt[pref] <= s_up_rtt[best]);
            if (trust && dot_tls_connect(pref, host, port, is_ip)) return true;
        }
    }

    /* 8 个地址同时探 TCP，谁先通就先跟谁握手 */
    int order[UP_IP_MAX];
    int nok = dot_probe_parallel(port, order, 400);
    if (nok <= 0) {
        /* 全不可达。别立刻把地址表扔了——扔了下次就得重新查 DNS 解析域名，
           那一步实测 2 秒，正好把一次抖动画成 4 秒尖峰。连续 3 次全失败再重解析。 */
        for (int i = 0; i < s_up_ipn && i < UP_IP_MAX; i++) up_note_fail(i);
        s_dot_fail++;
        if (++s_resolve_fails >= 3) {
            s_up_ipn = 0;
            s_up_host[0] = '\0';
            s_resolve_fails = 0;
            ESP_LOGW(TAG, "DoT %s:%d 连续 3 次全不可达，丢弃地址表", host, port);
        }
        return false;
    }

    /* TCP 853 通不等于 DoT 可用：有的机器端口开着但应完握手就不回 DNS。
       历史成功过的地址排前面，实测只有一台真伺候（83ms），不排序就会先踩假活的。 */
    for (int a = 0; a < nok; a++) {
        for (int b = a + 1; b < nok; b++) {
            int ia = order[a], ib = order[b];
            bool sw = false;
            if (s_up_ok[ib] != s_up_ok[ia]) {
                sw = s_up_ok[ib] > s_up_ok[ia];
            } else if (s_up_rtt[ia] == 0 && s_up_rtt[ib] != 0) {
                sw = true;
            } else if (s_up_rtt[ia] != 0 && s_up_rtt[ib] != 0) {
                sw = s_up_rtt[ib] < s_up_rtt[ia];
            }
            if (sw) { int tmp = order[a]; order[a] = order[b]; order[b] = tmp; }
        }
    }

    /* 排序后 ok>0 的排在前面。假活地址一台就要白等 400ms，8 台全试就是 3 秒多，
       正好是一次尖峰的来源。所以历史从没回包过的地址最多试 2 台。 */
    int spare = 0;
    for (int j = 0; j < nok; j++) {
        int idx = order[j];
        if (s_up_ok[idx] == 0) {
            if (spare >= 2) continue;
            spare++;
        }
        if (dot_tls_connect(idx, host, port, is_ip)) { s_resolve_fails = 0; return true; }
    }

    if (++s_resolve_fails >= 3) {
        s_up_ipn = 0;
        s_up_host[0] = '\0';
        s_resolve_fails = 0;
    }
    return false;
}

/* TCP 上的 DNS：2 字节长度前缀 + 报文 */
static int dot_query_locked(const char *host, int port, const uint8_t *q, int qlen,
                            uint8_t *resp, int cap);

static int dot_query(const char *host, int port, const uint8_t *q, int qlen,
                     uint8_t *resp, int cap)
{
    if (!s_dot) return -1;               /* 没连接就立刻让上层走明文，不在这里等 */
    if (!dot_lock_to(400)) return -1;    /* 背景在建/保活，别让这一条排在后面 */
    int r = dot_query_locked(host, port, q, qlen, resp, cap);
    dot_unlock();
    return r;
}

/* 在一条已建好的 TLS 连接上完成一次「2 字节长度 + 报文」往返。
   失败一律返回 -1，由调用方决定换备还是重连。 */
static int dot_xfer(esp_tls_t *t, const uint8_t *q, int qlen, uint8_t *resp, int cap)
{
    if (!t) return -1;
    /* 长度头和报文合并成一次写：分两次写再被 Nagle/延迟 ACK 一夹，就多出上百毫秒 */
    uint8_t out[2 + 512];
    if (qlen <= 0 || qlen > 512) return -1;
    out[0] = (uint8_t)((qlen >> 8) & 0xFF);
    out[1] = (uint8_t)(qlen & 0xFF);
    memcpy(out + 2, q, (size_t)qlen);
    if (esp_tls_conn_write(t, out, qlen + 2) != qlen + 2) return -1;
    uint8_t hdr[2];
    int got = 0, r;
    while (got < 2) {
        r = esp_tls_conn_read(t, hdr + got, 2 - got);
        if (r <= 0) return -1;
        got += r;
    }
    int rl = (hdr[0] << 8) | hdr[1];
    if (rl <= 12 || rl > cap) return -1;
    got = 0;
    while (got < rl) {
        r = esp_tls_conn_read(t, resp + got, rl - got);
        if (r <= 0) return -1;
        got += r;
    }
    return rl;
}

static int dot_query_raw_locked(const char *host, int port, const uint8_t *q, int qlen,
                                uint8_t *resp, int cap, bool *reconn, uint32_t *ms)
{
    if (reconn) *reconn = false;

    /* 空闲超过 15 秒的连接基本已被对端或 NAT 收掉，写进去不报错但永远等不到回包。
       这里只在真有查询要发时才重连，不搞后台定时断开。 */
    /* 空闲不主动重连：这条链路的 NAT 保活通常比 15 秒长，贸然重连反而要付
       一次"新连接首包不回"的代价。直接复用，真死了下面的读超时自会兜住。 */

    if (!s_dot || strcmp(s_dot_host, host) != 0 || s_dot_port != port) {
        if (!dot_open_locked(host, port)) return -1;
        if (reconn) *reconn = true;
    }
    int64_t t_q = 0;   /* 首次发出查询的时刻，用来只统计"纯往返"，不含建连 */
    for (int attempt = 0; attempt < 2; attempt++) {
        if (t_q == 0) t_q = esp_timer_get_time() / 1000;

        int rl = dot_xfer(s_dot, q, qlen, resp, cap);
        if (rl < 0) {
            /* 主连接废了。别急着重新找机器：从 PSRAM 备池里拎一条能用的顶上，
               客户端这一包当场就能发出去，后面再慢慢把主补回 SRAM。 */
            dot_close_one(&s_dot);
            s_dot_psram = false;
            for (int i = 0; i < DOT_POOL_N; i++) {
                if (!s_dot_p[i] || !s_dot_p_ok[i]) continue;
                esp_tls_t *cand = s_dot_p[i];
                s_dot_p[i] = NULL;
                s_dot_p_ok[i] = false;
                s_dot_p_last[i] = 0;
                int cand_cur = s_dot_p_cur[i];
                s_dot_p_cur[i] = -1;
                int rl2 = dot_xfer(cand, q, qlen, resp, cap);
                if (rl2 < 0) {            /* 这条备也死的，扔掉继续找 */
                    dot_close_one(&cand);
                    continue;
                }
                s_dot = cand;
                s_up_cur = cand_cur;
                s_dot_psram = true;      /* 现在这条在 PSRAM，标记待升级 */
                s_dot_born = esp_timer_get_time() / 1000000;
                if (reconn) *reconn = true;
                rl = rl2;
                break;
            }
        }
        if (rl < 0) {
            dot_close_one(&s_dot);
            s_dot_psram = false;
            /* 不在业务路径上同步重建：探测+串行握手要 1 秒多，会把这一条顶穿。
               直接把这条让给解析 DNS（forward_query 里判空就切明文），
               后台保鲜任务会把加密链路补回来。 */
            return -1;
        }

        s_dot_last = esp_timer_get_time() / 1000000;
        /* 只有真回了正常应答（rcode=0）才算"这台能用"，才值得记下来。
           有地址能握手但永不回包，或只回 REFUSED，按"收到字节"去记会把重连永久钉死。 */
        if ((resp[3] & 0x0F) == 0 && s_up_cur >= 0 && s_up_cur < s_up_ipn &&
            strcmp(s_dot_ip, s_up_ips[s_up_cur]) != 0) {
            snprintf(s_dot_ip, sizeof(s_dot_ip), "%s", s_up_ips[s_up_cur]);
            dot_ip_save(s_dot_ip);
        }
        if (ms) *ms = (uint32_t)(esp_timer_get_time() / 1000 - t_q);
        return rl;
    }
    return -1;
}

/* 带统计的查询入口：干净往返计入平均耗时；发生过重连只记成功不记耗时；失败记在首选地址上 */
static int dot_query_locked(const char *host, int port, const uint8_t *q, int qlen,
                            uint8_t *resp, int cap)
{
    int idx0 = s_up_cur;
    bool reconn = false;
    uint32_t ms = 0;
    int r = dot_query_raw_locked(host, port, q, qlen, resp, cap, &reconn, &ms);
    if (r > 0) {
        if (reconn) up_note_ok_retry(s_up_cur);
        else up_note_ok(s_up_cur, ms);
    } else {
        up_note_fail(idx0);
    }
    return r;
}

/* 上游地址池快照：按"优先地址在前"写出逗号分隔列表，返回地址个数；
   fail 回传累计连接失败次数 */
int dns_server_up_addrs(char *buf, size_t cap, unsigned *fail)
{
    if (fail) *fail = s_dot_fail;
    if (!buf || cap == 0) return 0;
    buf[0] = '\0';

    /* 按当前权重从高到低输出：第一个就是加权随机里最容易抽中的地址 */
    int order[UP_IP_MAX];
    for (int i = 0; i < s_up_ipn; i++) order[i] = i;
    for (int i = 0; i < s_up_ipn; i++) {
        for (int j = i + 1; j < s_up_ipn; j++) {
            if (up_weight(order[j]) > up_weight(order[i])) {
                int t = order[i]; order[i] = order[j]; order[j] = t;
            }
        }
    }

    size_t used = 0;
    for (int k = 0; k < s_up_ipn; k++) {
        int n = snprintf(buf + used, cap - used, "%s%s",
                         used ? "," : "", s_up_ips[order[k]]);
        if (n <= 0 || (size_t)n >= cap - used) break;
        used += (size_t)n;
    }
    return s_up_ipn;
}

/* 每个上游地址的选址统计，写成 JSON 数组（不含外层方括号） */
size_t dns_server_up_stats(char *buf, size_t cap)
{
    if (!buf || cap == 0) return 0;
    size_t used = 0;
    for (int i = 0; i < s_up_ipn; i++) {
        /* 先格式化到临时区：snprintf 截断时也会写半截字符串，
           直接往 buf 里写会产出非法 JSON，前端整份 /api/status 都解析失败 */
        char one[96];
        int n = snprintf(one, sizeof(one),
                         "%s{\"a\":\"%s\",\"rtt\":%u,\"f\":%u,\"ok\":%u,\"w\":%u,\"cur\":%d}",
                         used ? "," : "", s_up_ips[i],
                         (unsigned)s_up_rtt[i], (unsigned)s_up_fcnt[i],
                         (unsigned)s_up_ok[i], (unsigned)up_weight(i),
                         i == s_up_cur ? 1 : 0);
        if (n <= 0 || (size_t)n >= sizeof(one)) break;
        if (used + (size_t)n >= cap) break;
        memcpy(buf + used, one, (size_t)n);
        used += (size_t)n;
    }
    buf[used] = '\0';
    return used;
}

/* 上次握手成功的上游 IP（诊断用，也说明"记住的地址"是否从 NVS 读回） */
size_t dns_server_up_pref(char *buf, size_t cap)
{
    if (!buf || cap == 0) return 0;
    snprintf(buf, cap, "%s", s_dot_ip);
    return strlen(buf);
}

/* 备池诊断：写 "活备数,主是否在PSRAM" */
void dns_server_dot_pool(char *buf, size_t cap)
{
    if (!buf || cap == 0) return;
    int n = 0;
    for (int i = 0; i < DOT_POOL_N; i++)
        if (s_dot_p[i] && s_dot_p_ok[i]) n++;
    snprintf(buf, cap, "%d,%d", n, s_dot_psram ? 1 : 0);
}

static int udp_query(const char *host, int port, const uint8_t *q, int qlen,
                     uint8_t *resp, int cap)
{
    struct sockaddr_in up;
    memset(&up, 0, sizeof(up));
    up.sin_family = AF_INET;
    up.sin_port = htons((uint16_t)port);
    if (inet_aton(host, &up.sin_addr) == 0) {
        ESP_LOGW(TAG, "上游 %s 不是 IP，回退 223.5.5.5", host);
        up.sin_addr.s_addr = inet_addr("223.5.5.5");
        up.sin_port = htons(53);
    }

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int r = sendto(s, q, (size_t)qlen, 0, (struct sockaddr *)&up, sizeof(up));
    if (r < 0) { close(s); return -1; }
    r = recv(s, resp, (size_t)cap, 0);
    close(s);
    return r;
}

/* ---- 明文域名上游：解析出全部 A 记录，同时并发查询，取最先回来的 ---- */
static char    s_pm_ips[UP_IP_MAX][48];
static int     s_pm_n = 0;
static char    s_pm_host[96];
static int     s_pm_port = 0;
static int64_t s_pm_at = 0;          /* 上次解析时刻（秒），5 分钟过期 */

static void up_multi_resolve(const char *host, int port)
{
    int64_t now = esp_timer_get_time() / 1000000;
    if (s_pm_n > 0 && s_pm_port == port && strcmp(s_pm_host, host) == 0 &&
        now - s_pm_at < 300) {
        return;
    }
    s_pm_n = resolve_all_a(host, s_pm_ips, UP_IP_MAX, UP_IP_MAX);
    snprintf(s_pm_host, sizeof(s_pm_host), "%s", host);
    s_pm_port = port;
    s_pm_at = now;
    if (s_pm_n > 0) {
        ESP_LOGD(TAG, "明文上游 %s 解析到 %d 个地址，并发查询", host, s_pm_n);
    } else {
        ESP_LOGW(TAG, "明文上游 %s 没解析到地址", host);
    }
}

/* 所有地址同时发同一条查询，谁先回有效包用谁；总超时 1.5 秒 */
static int udp_query_multi(const char *host, int port, const uint8_t *q, int qlen,
                           uint8_t *resp, int cap)
{
    if (qlen < 12 || cap < 256) return -1;

    up_multi_resolve(host, port);
    if (s_pm_n <= 0) return -1;

    uint16_t want = (uint16_t)((q[0] << 8) | q[1]);
    int socks[UP_IP_MAX + 2];
    int sn = 0;

    for (int i = 0; i < s_pm_n; i++) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        a.sin_addr.s_addr = inet_addr(s_pm_ips[i]);
        if (a.sin_addr.s_addr == INADDR_NONE) continue;

        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0) continue;
        if (sendto(s, q, (size_t)qlen, 0, (struct sockaddr *)&a, sizeof(a)) != qlen) {
            close(s);
            continue;
        }
        socks[sn++] = s;
    }
    if (!sn) return -1;

    int ret = -1;
    int64_t t0 = esp_timer_get_time();
    int64_t deadline = t0 + 900000;
    bool backup_sent = false;

    while (sn > 0) {
        /* 第一波 350ms 没人回，说明上游这台在丢包：立刻借解析 DNS 补一路，别干等到超时 */
        if (!backup_sent && esp_timer_get_time() - t0 >= 350000) {
            backup_sent = true;
            const char *bk[] = { "223.5.5.5", "119.29.29.29" };
            for (int b = 0; b < 2 && sn < (int)(sizeof(socks) / sizeof(socks[0])); b++) {
                struct sockaddr_in a;
                memset(&a, 0, sizeof(a));
                a.sin_family = AF_INET;
                a.sin_port = htons((uint16_t)port);
                a.sin_addr.s_addr = inet_addr(bk[b]);
                int s = socket(AF_INET, SOCK_DGRAM, 0);
                if (s < 0) continue;
                if (sendto(s, q, (size_t)qlen, 0, (struct sockaddr *)&a, sizeof(a)) != qlen) {
                    close(s);
                    continue;
                }
                socks[sn++] = s;
            }
        }

        fd_set rs;
        FD_ZERO(&rs);
        int mx = -1;
        for (int i = 0; i < sn; i++) {
            FD_SET(socks[i], &rs);
            if (socks[i] > mx) mx = socks[i];
        }
        int64_t left = deadline - esp_timer_get_time();
        if (left <= 0) break;
        if (left > 40000) left = 40000;          /* 40ms 一轮，好及时补发兜底 */
        struct timeval tv = { .tv_sec = (time_t)(left / 1000000),
                              .tv_usec = (suseconds_t)(left % 1000000) };
        int r = select(mx + 1, &rs, NULL, NULL, &tv);
        if (r <= 0) continue;

        for (int i = 0; i < sn && ret < 0; i++) {
            if (!FD_ISSET(socks[i], &rs)) continue;
            int got = recv(socks[i], resp, (size_t)cap, 0);
            /* 只认我们这条查询的回包：ID 对得上、且确实是响应（QR=1） */
            if (got >= 12 && (uint16_t)((resp[0] << 8) | resp[1]) == want &&
                (resp[2] & 0x80) != 0) {
                ret = got;
            }
        }
        if (ret > 0) break;
    }

    for (int i = 0; i < sn; i++) close(socks[i]);
    return ret;
}

static int forward_query(const uint8_t *q, int qlen, uint8_t *resp, int cap,
                         char *up, size_t upc)
{
    if (up && upc) up[0] = '\0';
    up_t u;
    if (upstream_get(&u)) {
        if (u.tls) {
            /* 上游正在后台重建（或压根还没建好）：这一条别在 TLS 上陪等 1 秒多，
               直接拿解析 DNS 答出来，几十毫秒就能回客户端。重建完自动回到加密链路。 */
            if (!s_dot || s_dot_rebuilding) {
                char h[96];
                int p = 53;
                boot_target(h, sizeof(h), &p);
                int r = udp_query(h, p, q, qlen, resp, cap);
                if (r > 0) {
                    if (up && upc) snprintf(up, upc, "udp://%s", h);
                    return r;
                }
            }
            int r = dot_query(u.host, u.port, q, qlen, resp, cap);
            if (r > 0) {
                if (up && upc) {
                    if (s_dot_ip[0]) snprintf(up, upc, "tls://%s", s_dot_ip);
                    else            snprintf(up, upc, "tls://%s", u.host);
                }
                return r;
            }
            ESP_LOGW(TAG, "DoT %s:%d 未通，本次改用解析 DNS", u.host, u.port);
            char h[96];
            int p = 53;
            boot_target(h, sizeof(h), &p);
            r = udp_query(h, p, q, qlen, resp, cap);
            if (r > 0) {
                if (up && upc) snprintf(up, upc, "udp://%s", h);
                return r;
            }
            return -1;
        } else {
            struct in_addr ia;
            if (inet_aton(u.host, &ia) != 0) {
                int r = udp_query(u.host, u.port, q, qlen, resp, cap);
                if (r > 0 && up && upc) snprintf(up, upc, "udp://%s", u.host);
                return r;
            }
            /* 明文域名：全部 A 记录并发，取最快回来的。
               多路里已经包含公共 DNS 的兜底波次，失败就不再串行重试（否则客户端必超 3 秒） */
            int r = udp_query_multi(u.host, u.port, q, qlen, resp, cap);
            if (r > 0) {
                if (up && upc) snprintf(up, upc, "udp://%s", u.host);
                return r;
            }
            return -1;
        }
    }
    char host[96];
    int port = 53;
    boot_target(host, sizeof(host), &port);
    int r = udp_query(host, port, q, qlen, resp, cap);
    if (r > 0 && up && upc) snprintf(up, upc, "udp://%s", host);
    return r;
}

/* ---------------- 主循环 ---------------- */

/* 需要问上游的请求交给 worker，避免慢上游把拦截/缓存命中一起堵住 */
#define DNS_JOB_N 8

typedef struct {
    struct sockaddr_in from;
    socklen_t fl;
    int len;
    int qtype;
    int qe;
    char qname[256];
    uint8_t pkt[MAXPKT];
    uint8_t resp[MAXPKT];      /* worker 填好，主循环统一从 53 端口发出 */
    int out;
    char up[QLOG_UP];          /* 本次实际使用的上游，回报给查询记录 */
} dns_job_t;

static dns_job_t        *s_jobs = NULL;
static QueueHandle_t     s_job_q = NULL;
static QueueHandle_t     s_job_free_q = NULL;
static QueueHandle_t     s_reply_q = NULL;
static SemaphoreHandle_t s_stats_mux = NULL;

static void stats_log(uint32_t ip, const char *qname, int kind, const char *up)
{
    /* 顺带把这条查询记进客户端查询记录（后台按 IP 查看，含上游） */
    qlog_add(ip, qname, (kind & STATS_KIND_BLOCK) ? 1 : 0, up);
    if (s_stats_mux) xSemaphoreTake(s_stats_mux, portMAX_DELAY);
    dstats_log(qname, kind);
    if (s_stats_mux) xSemaphoreGive(s_stats_mux);
}

/* 上游用 0.0.0.0 应答，说明是上游自己把这个域名拦了 */
static bool resp_null_a(const uint8_t *p, int len)
{
    if (!p || len < 12) return false;
    if ((p[3] & 0x0F) != 0) return false;

    int qd = (p[4] << 8) | p[5];
    int an = (p[6] << 8) | p[7];
    if (an <= 0) return false;

    int off = 12;
    for (int i = 0; i < qd; i++) {
        while (off < len && p[off]) {
            if ((p[off] & 0xC0) == 0xC0) { off += 2; break; }
            off += p[off] + 1;
        }
        if (off < len && p[off] == 0) off += 1;
        off += 4;
        if (off > len) return false;
    }

    for (int i = 0; i < an; i++) {
        if (off >= len) break;
        if ((p[off] & 0xC0) == 0xC0) {
            off += 2;
        } else {
            while (off < len && p[off]) off += p[off] + 1;
            off += 1;
        }
        if (off + 10 > len) break;
        int type  = (p[off] << 8) | p[off + 1];
        int rdlen = (p[off + 8] << 8) | p[off + 9];
        off += 10;
        if (type == 1 && rdlen == 4 && off + 4 <= len) {
            if (!p[off] && !p[off + 1] && !p[off + 2] && !p[off + 3]) return true;
        }
        off += rdlen;
    }
    return false;
}

static void dns_job_init(void)
{
    if (s_jobs) return;
    s_jobs = heap_caps_calloc(DNS_JOB_N, sizeof(dns_job_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_jobs) { ESP_LOGE(TAG, "任务池分配失败"); return; }
    s_job_q = xQueueCreate(DNS_JOB_N, sizeof(int));
    s_job_free_q = xQueueCreate(DNS_JOB_N, sizeof(int));
    s_reply_q = xQueueCreate(DNS_JOB_N, sizeof(int));
    if (s_cache_mux == NULL) s_cache_mux = xSemaphoreCreateMutex();
    if (s_stats_mux == NULL) s_stats_mux = xSemaphoreCreateMutex();
    for (int i = 0; i < DNS_JOB_N; i++) xQueueSend(s_job_free_q, &i, 0);
}

static void dns_worker(void *arg)
{
    (void)arg;
    for (;;) {
        int idx = -1;
        if (xQueueReceive(s_job_q, &idx, portMAX_DELAY) != pdPASS) continue;
        if (idx < 0 || idx >= DNS_JOB_N || !s_jobs) continue;
        dns_job_t *j = &s_jobs[idx];

        int out = forward_query(j->pkt, j->len, j->resp, sizeof(j->resp), j->up, sizeof(j->up));
        j->out = out;
        if (out > 0) {
            if (j->qtype > 0) cache_put(j->resp, out, j->qname, j->qtype, j->qe);
            stats_log(j->from.sin_addr.s_addr, j->qname, STATS_KIND_NORMAL |
                      (resp_null_a(j->resp, out) ? STATS_KIND_UPBLOCK : 0), j->up);
        } else {
            if (s_stats_mux) xSemaphoreTake(s_stats_mux, portMAX_DELAY);
            s_up_fail++;
            if (s_stats_mux) xSemaphoreGive(s_stats_mux);
            /* 上游无应答照旧计入拦截，同时单独进无应答排行 */
            stats_log(j->from.sin_addr.s_addr, j->qname, STATS_KIND_BLOCK | STATS_KIND_FAIL,
                      j->up[0] ? j->up : "上游无应答");
            ESP_LOGW(TAG, "上游无应答 %s（计入拦截）", j->qname);
        }
        /* 回包交给主循环，统一用 53 端口发，避免源端口不对被客户端丢弃 */
        xQueueSend(s_reply_q, &idx, portMAX_DELAY);
    }
}

static void dns_task(void *arg)
{
    (void)arg;
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) { ESP_LOGE(TAG, "socket 失败"); s_running = false; vTaskDelete(NULL); return; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        ESP_LOGE(TAG, "bind 53 失败");
        close(sock);
        s_running = false;
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "DNS 53 已监听（UDP）");

    static uint8_t req[MAXPKT];
    static uint8_t resp[MAXPKT];
    char qname[256];

    for (;;) {
        /* 轮询等包（20ms），间隙把 worker 备好的应答用 53 端口发出去 */
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(sock, &rf);
        struct timeval wt = { .tv_sec = 0, .tv_usec = 20000 };
        int sr = select(sock + 1, &rf, NULL, NULL, &wt);

        if (sr > 0 && FD_ISSET(sock, &rf)) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            int r = recvfrom(sock, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
            if (r >= 12) {
                cli_touch(from.sin_addr.s_addr);
                s_req_last = esp_timer_get_time() / 1000000;

                if (parse_qname(req, r, qname, sizeof(qname)) >= 0) {
                    int act = 0;
                    uint32_t hip = 0;
                    int qe    = q_end(req, r);
                    int qtype = (qe > 0) ? ((req[qe - 4] << 8) | req[qe - 3]) : 0;
                    if (s_protect) act = rules_match(qname, &hip, (uint16_t)qtype);

                    int out = 0;
                    if (act == 2) {
                        out = build_block_reply(req, r, resp, sizeof(resp), hip);
                        /* 规则命中一律算拦截，构造失败也是"挡住了没给结果" */
                        stats_log(from.sin_addr.s_addr, qname, STATS_KIND_BLOCK, "本地规则");
                        if (out <= 0) ESP_LOGW(TAG, "拦截应答构造失败 %s", qname);
                    } else if (qtype > 0) {
                        out = cache_get(req, r, qname, qtype, resp, sizeof(resp));
                        if (out > 0)
                            stats_log(from.sin_addr.s_addr, qname, STATS_KIND_NORMAL |
                                      (resp_null_a(resp, out) ? STATS_KIND_UPBLOCK : 0), "缓存");
                    }
                    if (out > 0) {
                        sendto(sock, resp, (size_t)out, 0, (struct sockaddr *)&from, fl);
                    } else {
                        /* 需要问上游：投给 worker，主循环立刻回去收下一个包 */
                        int jidx = -1;
                        if (s_jobs && xQueueReceive(s_job_free_q, &jidx, 0) == pdPASS &&
                            jidx >= 0 && jidx < DNS_JOB_N) {
                            dns_job_t *j = &s_jobs[jidx];
                            j->from = from;
                            j->fl = fl;
                            j->len = r;
                            j->qtype = qtype;
                            j->qe = qe;
                            j->out = 0;
                            memcpy(j->qname, qname, sizeof(qname));
                            memcpy(j->pkt, req, (size_t)r);
                            if (xQueueSend(s_job_q, &jidx, 0) == pdPASS) {
                                goto drain_replies;
                            }
                            xQueueSend(s_job_free_q, &jidx, 0);
                        }

                        /* 任务池满：同步兜底 */
                        char up_tmp[QLOG_UP];
                        out = forward_query(req, r, resp, sizeof(resp), up_tmp, sizeof(up_tmp));
                        if (out > 0) {
                            if (qtype > 0) cache_put(resp, out, qname, qtype, qe);
                            stats_log(from.sin_addr.s_addr, qname, STATS_KIND_NORMAL |
                                      (resp_null_a(resp, out) ? STATS_KIND_UPBLOCK : 0), up_tmp);
                            sendto(sock, resp, (size_t)out, 0, (struct sockaddr *)&from, fl);
                        } else {
                            s_up_fail++;
                            stats_log(from.sin_addr.s_addr, qname, STATS_KIND_BLOCK | STATS_KIND_FAIL,
                                      up_tmp[0] ? up_tmp : "上游无应答");
                            ESP_LOGW(TAG, "上游无应答 %s（计入拦截）", qname);
                        }
                    }
                }
            }
        }

drain_replies:
        {
            int ridx = -1;
            while (s_jobs && xQueueReceive(s_reply_q, &ridx, 0) == pdPASS) {
                if (ridx < 0 || ridx >= DNS_JOB_N) continue;
                dns_job_t *j = &s_jobs[ridx];
                if (j->out > 0)
                    sendto(sock, j->resp, (size_t)j->out, 0,
                           (struct sockaddr *)&j->from, j->fl);
                xQueueSend(s_job_free_q, &ridx, 0);
            }
        }
    }
}

/* ---------------- DNS over TCP（RFC 1035 2.3.3，2 字节长度前缀） ----------------
   大应答和强制 TCP 的客户端走这里，规则/缓存/上游逻辑与 UDP 完全一致。 */
#define TCP_MAX_CONN 4
static SemaphoreHandle_t s_tcp_sem = NULL;

static int tcp_recv_all(int fd, uint8_t *b, int n)
{
    int got = 0;
    while (got < n) {
        int r = recv(fd, b + got, (size_t)(n - got), 0);
        if (r <= 0) return -1;
        got += r;
    }
    return got;
}

static bool tcp_send_all(int fd, const uint8_t *b, int n)
{
    int sent = 0;
    while (sent < n) {
        int r = send(fd, b + sent, (size_t)(n - sent), 0);
        if (r <= 0) return false;
        sent += r;
    }
    return true;
}

typedef struct { int fd; uint32_t ip; } tcp_conn_arg_t;

static void dns_tcp_conn(void *arg)
{
    tcp_conn_arg_t *ca = (tcp_conn_arg_t *)arg;
    int fd = ca->fd;
    uint32_t peer = ca->ip;
    free(ca);
    uint8_t *req  = heap_caps_malloc(MAXPKT, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    uint8_t *resp = heap_caps_malloc(MAXPKT, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!req)  req  = heap_caps_malloc(MAXPKT, MALLOC_CAP_8BIT);
    if (!resp) resp = heap_caps_malloc(MAXPKT, MALLOC_CAP_8BIT);

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char qname[256];
    uint8_t lb[2];
    while (req && resp && tcp_recv_all(fd, lb, 2) == 2) {
        int rlen = ((int)lb[0] << 8) | lb[1];
        if (rlen < 12 || rlen > MAXPKT) break;
        if (tcp_recv_all(fd, req, rlen) != rlen) break;

        int out = 0;
        int qe = q_end(req, rlen);
        int qtype = (qe > 0) ? ((req[qe - 4] << 8) | req[qe - 3]) : 0;
        if (parse_qname(req, rlen, qname, sizeof(qname)) >= 0) {
            int act = 0;
            uint32_t hip = 0;
            if (s_protect) act = rules_match(qname, &hip, (uint16_t)qtype);
            if (act == 2) {
                out = build_block_reply(req, rlen, resp, MAXPKT, hip);
                stats_log(peer, qname, STATS_KIND_BLOCK, "本地规则");
            } else if (qtype > 0) {
                out = cache_get(req, rlen, qname, qtype, resp, MAXPKT);
                if (out > 0)
                    stats_log(peer, qname, STATS_KIND_NORMAL |
                              (resp_null_a(resp, out) ? STATS_KIND_UPBLOCK : 0), "缓存");
            }
            if (out <= 0) {
                char up_tmp[QLOG_UP];
                out = forward_query(req, rlen, resp, MAXPKT, up_tmp, sizeof(up_tmp));
                if (out > 0) {
                    if (qtype > 0) cache_put(resp, out, qname, qtype, qe);
                    stats_log(peer, qname, STATS_KIND_NORMAL |
                              (resp_null_a(resp, out) ? STATS_KIND_UPBLOCK : 0), up_tmp);
                } else {
                    s_up_fail++;
                    stats_log(peer, qname, STATS_KIND_BLOCK | STATS_KIND_FAIL,
                              up_tmp[0] ? up_tmp : "上游无应答");
                }
            }
        }
        if (out <= 0) break;
        uint8_t hb[2] = { (uint8_t)(out >> 8), (uint8_t)(out & 0xFF) };
        if (!tcp_send_all(fd, hb, 2) || !tcp_send_all(fd, resp, out)) break;
    }

    if (req)  heap_caps_free(req);
    if (resp) heap_caps_free(resp);
    close(fd);
    if (s_tcp_sem) xSemaphoreGive(s_tcp_sem);
    vTaskDelete(NULL);
}

static void dns_tcp_task(void *arg)
{
    (void)arg;
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) { ESP_LOGE(TAG, "TCP socket 失败"); vTaskDelete(NULL); return; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(s, TCP_MAX_CONN) < 0) {
        ESP_LOGE(TAG, "TCP 53 bind/listen 失败");
        close(s);
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "DNS 53 已监听（TCP）");

    for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int fd = accept(s, (struct sockaddr *)&from, &fl);
        if (fd < 0) { vTaskDelay(pdMS_TO_TICKS(30)); continue; }
        cli_touch(from.sin_addr.s_addr);
        if (!s_tcp_sem || xSemaphoreTake(s_tcp_sem, 0) != pdPASS) { close(fd); continue; }
        tcp_conn_arg_t *ca = malloc(sizeof(*ca));
        if (!ca) { close(fd); xSemaphoreGive(s_tcp_sem); continue; }
        ca->fd = fd;
        ca->ip = from.sin_addr.s_addr;
        if (xTaskCreate(dns_tcp_conn, "dns_tcp_c", 5120, ca, 4, NULL) != pdPASS) {
            free(ca);
            close(fd);
            xSemaphoreGive(s_tcp_sem);
        }
    }
}

/* 上电预热：先把上游域名解析成地址池并试连一次，
   这样客户端第一个查询不用等坏地址超时 */
static void dot_warm_task(void *arg)
{
    (void)arg;
    up_t u;
    if (!upstream_get(&u) || !u.tls) {
        s_warm_done = true;
        vTaskDelete(NULL);
        return;
    }

    /* 预热不能只看"能握手"：dns.18bit.cn 有地址能建连但不回查询，
       所以等联网后真发一条 example.com 的 A 查询，通了才算预热成功 */
    static const uint8_t probe[] = {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        0x07,'e','x','a','m','p','l','e', 0x03,'c','o','m', 0x00,
        0x00,0x01, 0x00,0x01
    };
    uint8_t rsp[512];

    for (int i = 0; i < 12; i++) {
        vTaskDelay(pdMS_TO_TICKS(i == 0 ? 600 : 1000));
        wifi_status_t ws;
        wifi_prov_get_status(&ws);
        if (!ws.sta_connected || !ws.sta_ip[0]) continue;

        bool ok = false;
        for (int k = 0; k < 5 && !ok; k++) {
            if (!dot_open(u.host, u.port)) break;
            if (dot_query(u.host, u.port, probe, sizeof(probe), rsp, sizeof(rsp)) > 0) {
                ok = true;
            } else {
                dot_close();   /* 这条地址能握手但不回包，fail 计数已抬高，下一轮会换 */
            }
        }
        if (ok) {
            ESP_LOGD(TAG, "上游预热完成（第 %d 轮，真实查询通过）", i + 1);
            break;
        }
    }
    s_warm_done = true;

    /* 持续保鲜：上游连接活不过约 20 秒，空闲后首查必然要重新握手。
       这里不等查询，WiFi 一连上就每 3 秒检查一次，连接超过 10 秒就后台换新，
       把重连成本从查询路径挪走；长时间没人用才停手。 */
    int fails = 0;
    bool first_ka = true;
    for (;;) {
        /* 首次先干活再睡：启动预热结束后立刻接上，别留空窗让上游把连接收走 */
        if (!first_ka) vTaskDelay(pdMS_TO_TICKS(fails ? 15000 : 1200));
        first_ka = false;
        if (!s_running) continue;

        wifi_status_t ws;
        wifi_prov_get_status(&ws);
        if (!ws.sta_connected || !ws.sta_ip[0]) continue;

        up_t cu;
        if (!upstream_get(&cu) || !cu.tls) continue;

        int64_t now = esp_timer_get_time() / 1000000;
        /* 靠客户端真实请求判断有没有人用（保活不刷新这个时间）。
           没人用就彻底不动作，连空连接一起关掉。 */
        if (!s_req_last) continue;
        if (now - s_req_last > 300) {
            if (s_dot && dot_lock_to(200)) {
                dot_close();
                dot_unlock();
            }
            continue;
        }

        /* 1 秒内有客户端查询：连接本来就在跑业务流量，上游不会回收，
           这时候插保活只会跟业务抢锁、把往返从 90ms 顶到 160ms。让路。
           但没有连接时必须照建，否则业务会一直走明文。 */
        if (now - s_req_last < 1 && s_dot) continue;

        if (!dot_lock_to(200)) continue;   /* 业务正在用，抢不到就让路 */

        if (!s_dot) {
            /* 没有连接就建一条。建的过程中放行标志，业务查询走明文，不用陪着等握手 */
            s_dot_rebuilding = true;
            bool ok = dot_open_locked(cu.host, cu.port);
            s_dot_rebuilding = false;
            fails = ok ? 0 : (fails < 8 ? fails + 1 : 8);
        } else if (now - s_dot_last >= 1) {
            /* 连接还活着但快闲置到被回收：就地补一条廉价查询续命。
               保住同一条连接，就不必再赌"新连接首包"，也就没有重连尖峰。 */
            uint8_t rsp[512];
            uint32_t ms = 0;
            int rn = dot_query_raw_locked(cu.host, cu.port, probe, sizeof(probe),
                                          rsp, sizeof(rsp), NULL, &ms);
            bool ok = rn > 12 && (rsp[3] & 0x0F) == 0;
            if (ok) {
                if (s_up_cur >= 0 && s_up_cur < s_up_ipn) up_note_ok(s_up_cur, ms);
                fails = 0;
            } else {
                /* 主已经废了：dot_query_raw_locked 内部用备顶过并已关掉死连接。
                   这里只清掉"记住的偏好地址"，别把还用得着的备一起关掉。
                   注意不抬高 fails：保活失手是常态，抬高会导致整个保鲜循环退避 15 秒，
                   那 15 秒里备也不补，客户端一来就是 2 秒多的冷重建。 */
                if (s_dot_ip[0]) {
                    s_dot_ip[0] = '\0';
                    dot_ip_save("");
                }
            }
        }

        struct in_addr ia;
        bool is_ip = inet_aton(cu.host, &ia) != 0;

        /* 主在 PSRAM（刚由备顶上）：在 SRAM 重新握手一条，验证通了再替换，全程不断流 */
        if (s_dot && s_dot_psram && s_up_cur >= 0 && s_up_cur < s_up_ipn) {
            s_dot_rebuilding = true;
            esp_tls_t *t = dot_link(s_up_cur, cu.host, cu.port, is_ip, false);
            s_dot_rebuilding = false;
            if (t) {
                uint8_t r2[512];
                int rl2 = dot_xfer(t, probe, sizeof(probe), r2, sizeof(r2));
                if (rl2 > 12 && (r2[3] & 0x0F) == 0) {
                    dot_close_one(&s_dot);
                    s_dot = t;
                    s_dot_psram = false;
                    s_dot_born = now;
                    s_dot_last = now;
                    snprintf(s_dot_host, sizeof(s_dot_host), "%s", cu.host);
                    s_dot_port = cu.port;
                    ESP_LOGD(TAG, "主连接已归位 SRAM");
                } else {
                    dot_close_one(&t);
                }
            }
        }

        /* 备池维护：先把已有备续命，再补一个空槽 */
        for (int i = 0; i < DOT_POOL_N; i++) {
            if (!s_dot_p[i] || now - s_dot_p_last[i] < 1) continue;
            /* 备也按 3 秒续命：上游空闲回收阈值就在 2-3 秒，慢了备就成摆设 */
            uint8_t rb[512];
            int rlb = dot_xfer(s_dot_p[i], probe, sizeof(probe), rb, sizeof(rb));
            if (rlb > 12 && (rb[3] & 0x0F) == 0) {
                s_dot_p_last[i] = now;
            } else {
                dot_close_one(&s_dot_p[i]);
                s_dot_p_cur[i] = -1;
                s_dot_p_last[i] = 0;
                s_dot_p_ok[i] = false;
            }
        }
        /* 每轮最多补一条备：单次握手要占 CPU，一次只做一个 */
        if (s_dot && s_up_ipn > 0) {
            int slot = -1;
            for (int i = 0; i < DOT_POOL_N; i++) if (!s_dot_p[i]) { slot = i; break; }
            if (slot >= 0) {
                /* 这个域名实测 8 个地址里长期只有 2-3 台真能回包，所以：
                   先用"没被占用的可用地址"，凑不够再允许同一台开第二条，
                   免得每 2 秒拿一台假活机器白等 400ms 握手。 */
                int pick = -1;
                for (int pass = 0; pass < 2 && pick < 0; pass++) {
                    for (int i = 0; i < s_up_ipn; i++) {
                        /* 第一轮避开主那台；第二轮允许同机开第二条独立 TCP 连接。
                           尖峰来自"NAT 把某条连接收走"，不是机器挂，同机备份同样有效，
                           而这个域名实测就一台稳定回包，不给复用就永远凑不出备。 */
                        if (pass == 0 && i == s_up_cur) continue;
                        bool usable = (s_up_ok[i] > 0) || (s_up_rtt[i] > 0);
                        if (!usable || s_up_fcnt[i] >= 3) continue;
                        bool used = false;
                        for (int k = 0; k < DOT_POOL_N; k++)
                            if (s_dot_p[k] && s_dot_p_cur[k] == i) { used = true; break; }
                        if (pass == 0 && used) continue;
                        if (pick < 0 || s_up_ok[i] > s_up_ok[pick] ||
                            (s_up_ok[i] == s_up_ok[pick] && s_up_rtt[i] > 0 &&
                             (s_up_rtt[pick] == 0 || s_up_rtt[i] < s_up_rtt[pick]))) pick = i;
                    }
                }
                if (pick >= 0) {
                    s_dot_rebuilding = true;
                    esp_tls_t *b = dot_link(pick, cu.host, cu.port, is_ip, true);
                    s_dot_rebuilding = false;
                    if (b) {
                        uint8_t rb[512];
                        int rlb = dot_xfer(b, probe, sizeof(probe), rb, sizeof(rb));
                        if (rlb > 12 && (rb[3] & 0x0F) == 0) {
                            s_dot_p[slot] = b;
                            s_dot_p_cur[slot] = pick;
                            s_dot_p_last[slot] = now;
                            s_dot_p_ok[slot] = true;
                            ESP_LOGD(TAG, "备池 +1（PSRAM）%s，共 %d 条", s_up_ips[pick],
                                     (int)(slot + 1));
                        } else {
                            dot_close_one(&b);
                        }
                    }
                }
            }
        }
        dot_unlock();
    }
}

/* 自用内存明细（字节）：规则索引表、兜底池、缓存、任务池 */
void dns_server_mem_report(size_t *tbl, size_t *pool, size_t *cache, size_t *jobs)
{
    if (tbl)   *tbl   = (size_t)s_blk_n * sizeof(rent_t) + (size_t)s_alw_n * sizeof(rent_t);
    if (pool)  *pool  = s_pool_used;
    if (cache) *cache = s_dc ? (size_t)DC_N * sizeof(dcent_t) : 0;
    if (jobs)  *jobs  = s_jobs ? (size_t)DNS_JOB_N * sizeof(dns_job_t) : 0;
}

esp_err_t dns_server_start(void)
{
    if (s_running) return ESP_OK;
    if (!s_rule_mux) s_rule_mux = xSemaphoreCreateRecursiveMutex();

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        uint8_t v = 1;
        if (nvs_get_u8(h, "protect", &v) == ESP_OK) s_protect = (v != 0);
        nvs_close(h);
    }

    dns_server_reload_rules();
    dns_custom_init();
    cache_init();
    qlog_alloc();
    dns_job_init();
    dot_ip_load();
    dot_ips_load();
    /* 让 mbedtls 的内存分配走我们自己的桥：主连接锁内部 SRAM，备连接落 PSRAM */
    mbedtls_platform_set_calloc_free(dot_calloc, dot_free);
    s_running = true;
    if (xTaskCreate(dns_task, "dns_srv", 5120, NULL, 6, NULL) != pdPASS) {
        s_running = false;
        return ESP_FAIL;
    }
    xTaskCreate(dns_worker, "dns_up", 5120, NULL, 5, NULL);
    xTaskCreate(dot_warm_task, "dot_warm", 7168, NULL, 4, NULL);
    /* 客户端 TCP 53：大应答或强制 TCP 的解析请求走这里 */
    s_tcp_sem = xSemaphoreCreateCounting(TCP_MAX_CONN, TCP_MAX_CONN);
    xTaskCreate(dns_tcp_task, "dns_tcp", 4096, NULL, 5, NULL);
    return ESP_OK;
}

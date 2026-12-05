# ESP32-DNS-AdBlock

ESP32-S3（N16R8：16MB Flash + 8MB Octal PSRAM）上的局域网 DNS 去广告网关。规则匹配、上游转发、统计全部在设备本地完成，不依赖任何外部服务。

- 当前版本 **v1.0.0**，ESP-IDF **v6.1.1**
- 对外服务：DNS 53（UDP + TCP）、后台 HTTP 80
- 上游默认 `tls://dns.18bit.cn:853`（DoT），后台可改为 `IP` 或 `tls://host[:port]`

## 查询流程

1. 命中拦截规则 → A 记录回 `0.0.0.0`（TTL 10s），其它类型回空应答
2. 命中白名单 → 跳过拦截，照常解析
3. 都没命中 → 先查应答缓存，未命中再走上游
4. 上游失败 → 回 SERVFAIL，计入 `/api/status` 的 `upfail`

## 功能

- **规则匹配**：域名锚、前缀锚、通配、正则四套独立索引；白名单优先于拦截，`$important` 优先级最高
- **应答缓存**：100 槽、单包 512B；只缓存 NOERROR 且无 TC 的应答，回包按已过时间递减 TTL
- **DoT 连接池**：1 条主连接常驻内部 SRAM（往返最短），3 条备用放 PSRAM，主连接断立刻顶上并在后台补回
- **上游地址表**：`dns.18bit.cn` 的解析结果落 NVS，开机不再走一次系统解析
- **规则源**：出厂自带 3 条（AdGuard Chinese、AWAvenue、home-dns-adblock），首次开机自动拉取；网页增删改、启停，内置 3 + 自定义 12 共 16 个源；按 256KB 分段拉取、失败重试，任一源失败不影响已有规则
- **统计**：累计查询/拦截存 NVS，最多每 3 分钟落盘一次（掉电最多丢 3 分钟）；客户端域名排行放 PSRAM 512 槽，重启清零
- **配网**：无凭据时开热点 `DNS-AdBlock`（`192.168.4.1`），网页填 SSID/密码；支持保存多网络、发射功率可调；连过的 AP 记 BSSID，开机直连跳过扫描

## 规则语法

| 写法 | 含义 |
|---|---|
| `\|\|example.com^` | 域名锚，匹配自身及所有子域，按标签边界不误伤相似域名 |
| `\|\|example.com` | 同上，无 `^` 也按域名锚处理 |
| `@@\|\|example.com^` | 白名单，优先级高于拦截 |
| `0.0.0.0 example.com` | hosts 写法，可带应答 IP |
| `example.com` | 裸域名，只匹配自身，不含子域 |
| `\|example` | 主机名开头锚，纯字符串前缀匹配 |
| `ad*.example.com` | 纯域名通配，编译为 ERE |
| `/regex/` | 正则，在查询域名上做 ERE 匹配 |

支持修饰符：`$important`、`$badfilter`、`$denyallow`、`$dnstype`。带 `$client`、`$dnsrewrite`、`$ctag`、`$respgeo` 的规则整条丢弃。

## 容量上限

| 项目 | 上限 | 位置 |
|---|---|---|
| 内存规则索引 | 120000 条 | PSRAM |
| 分区可写规则 | 300000 条 | rules 分区 |
| 域名原文池 | 3 MB | PSRAM |
| 正则 / 通配规则 | 512 条 | 编译后常驻内部 RAM |
| `$badfilter` 记录 | 128 条 | 内部 RAM |
| 前缀锚规则 | 1024 条 | PSRAM |
| hosts 应答 IP | 256 条 | 内部 RAM |
| `$denyallow` | 256 域名 / 64 组 | PSRAM |
| 规则源 | 16 个 | NVS `srcs` |

超过内存索引上限的部分会写进分区，但查询时不生效。

## 分区表（`partitions.csv`，16MB）

| 分区 | 类型 | 偏移 | 大小 |
|---|---|---|---|
| otadata | data/ota | 0x9000 | 8 KB |
| ota_0 | app/ota_0 | 0x10000 | 2.5 MB |
| ota_1 | app/ota_1 | 0x290000 | 2.5 MB |
| nvs | data/nvs | 0x510000 | 128 KB |
| custom_rules | data/spiffs | 0x530000 | 64 KB |
| rules | data/spiffs | 0x540000 | 4 MB |

`rules` 分区尾部固定预留 1MB 存上一版，写坏可回滚，实际可用约 3MB。`rules` 之后到 16MB 还有约 6.75MB 未分配。

NVS 命名空间：`dns`（配置与上游地址表）、`stats`（键 `q` 累计查询 / `b` 累计拦截）、`srcs`（规则源表）。

## 编译与烧录

```bash
idf.py build
```

改 `main/assets/*.html` 后必须删掉 `build/admin.html.S` 和 `build/esp-idf/main/CMakeFiles/__idf_main.dir/__/__/admin.html.S.obj`，否则嵌入的网页不更新；改 `partitions.csv` 后删 `build/partition_table/` 强制重建。

```bash
esptool.py --chip esp32s3 -p /dev/ttyUSB0 -b 921600 \
  write-flash 0x8000 build/partition_table/partition-table.bin \
              0x10000 build/ESP32-DNS-AdBlock.bin
```

换过分区表或从别的固件切过来时，先 `erase-region 0x9000 0x2000` 擦掉 otadata，否则可能停在旧槽。

## 目录

```
main/
  main.c          启动：WiFi/配网 → SNTP → HTTP → DNS
  dns_server.c    53 端口 UDP/TCP、规则匹配、应答缓存、DoT 上游
  rules_store.c   rules 分区读写、双区块与尾部备份
  stats_store.c   NVS 累计计数 + PSRAM 域名排行
  admin_web.c     后台页面与 JSON API
  portal_web.c    配网门户（扫描、提交、保存）
  wifi_prov.c     AP 配网 + STA 多网络
  assets/         admin.html（后台）、wifi_cfg.html（配网页）
```

## HTTP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/status` | 运行状态、累计查询/拦截、规则数、缓存命中、内存、上游 |
| POST | `/api/protection` | 拦截总开关 |
| POST | `/api/filters/add\|del\|edit\|toggle` | 规则源增删改、启停 |
| POST | `/api/rules/update` | 触发规则更新，后台任务立即返回 |
| GET | `/api/rules/status` | 更新进度 `busy/pct/stage/err` |
| POST | `/api/custom/add\|del` | 自定义黑/白名单 |
| GET | `/api/top` | 客户端域名排行 |
| GET | `/api/mem` | 内部 RAM / PSRAM / 任务栈分项占用 |
| POST | `/api/dns/set` | 上游与解析 DNS 设置 |
| POST | `/api/data/clear` | 清空累计与排行 |

## 已知限制

- 正则只跑 POSIX ERE：环视、非捕获组、`\b`、Unicode 类别这类 RE2/PCRE 扩展出现即丢弃
- 含 `*` 的规则只有纯域名形态能编译成正则，带路径或修饰符的直接丢弃
- 上游只区分 `tls://`（DoT）与其它（明文 UDP），不支持明文 TCP；逗号分隔多条时只取第一条
- `boot_target` 未设置解析 DNS 时固定回退 `119.29.29.29`
- TCP 53 每条连接起一个任务，并发数受内部 RAM 限制

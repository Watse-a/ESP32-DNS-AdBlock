# 双板叠板（S3 host + C3 co-processor）

S3（ESP32-S3 Super Mini N4R2，4MB Flash / 2MB PSRAM）跑原 DNS 过滤业务，
Wi-Fi 由上层 C3（ESP32-C3 Mini）通过 SPI 提供，ESP-Hosted v3.1.0，
`esp_wifi_*` 走远端 RPC，应用层代码零改动。

## 硬件连接（唯一真源）

| 信号 | S3 | C3 |
| :-- | :-- | :-- |
| SPI CLK | GP13 | GPIO4 |
| SPI MOSI | GP12 | GPIO3 |
| SPI MISO | GP10 | GPIO1 |
| SPI CS | GP1 | GPIO7 |
| HANDSHAKE | GP4 | GPIO10 |
| DATA_READY | GP5 | GPIO20 |
| 备用（未启用） | GP6 | GPIO21 |
| 备用 MOSI（未启用，走 S3 底部焊点） | GP21 | GPIO3 |
| GND | GND | G |

- **备用 MOSI 的用法与禁区**：C3 GPIO3 是 slave 的 MOSI 输入脚，同时接 S3 GP12（主用）和 GP21（备用）。
  S3 侧固件只把 GP12 配成 MOSI 输出，**GP21 必须保持未配置（浮空输入）**，
  否则 GP12 与 GP21 两个输出脚会在同一根网线上互相顶，10 MHz 下直接打架。
  将来若 GP12 焊盘/走线出问题，只需把 `CONFIG_ESP_HOSTED_HOST_SPI_MOSI_GPIO` 从 12 改 21 重烧，
  C3 侧不用动。

- **3.3V 与 3V3 不连**：两块板各自的 LDO，输出对顶会反向灌电。
- **5V**：S3 的 5V 焊盘已损坏，5V 从 S3 的 USB VBUS/LDO 输入脚引出到 C3 的 5V 焊盘；
  同一时刻只插一个 USB，避免 VBUS 对 VBUS 交叉灌电。
- 不用 S3 GP48（WS2818 灯线）、C3 GPIO0/2/8/9（strap/BOOT/板载灯）。
- 未接 RESET 线（`CONFIG_ESP_HOSTED_HOST_RESET_GPIO=-1`），C3 复位靠自身 EN/USB。

## 通信参数

- SPI Full-Duplex，**Mode 1**（CP 侧 slave 明确拒绝 mode 0），10 MHz。
- S3 侧 console 走 USB-Serial-JTAG；C3 侧 console 也切到 USB-Serial-JTAG，
  否则 UART0 会占用 GPIO20（即 DATA_READY）。

## 分区表（S3，4MB，单 app 无 OTA）

`partitions_4mb.csv`：

| 名称 | 类型 | 偏移 | 大小 |
| :-- | :-- | :-- | :-- |
| factory | app | 0x10000 | 0x200000 (2MB) |
| nvs | data | 0x210000 | 0x20000 (128KB) |
| custom_rules | data | 0x230000 | 0x10000 (64KB) |
| rules | data | 0x240000 | 0x1C0000 (1.75MB) |

无 otadata、无 ota_1：固件更新只能串口烧录。当前 app 1.43MB，剩余约 29%。

## 构建

S3（host）：

```powershell
cd D:\APP\ESP32-DNS-AdBlock
idf.py -B build-n4r2 build
idf.py -B build-n4r2 -p COM<x> -b 921600 flash
```

C3（co-processor）：工程来自 esp-hosted 仓库 `examples/wifi/sta/cp`，
本机放在 `D:\APP\espressif__esp_hosted`（目录名必须是 `espressif__esp_hosted`，
`main/idf_component.yml` 的 `override_path` 指向该仓库根）。已在该工程的
`sdkconfig.defaults.esp32c3` 追加本板卡配置（SPI mode 1、HSPI、上述 GPIO）。

```powershell
cd D:\APP\espressif__esp_hosted\examples\wifi\sta\cp
idf.py -B build-cp set-target esp32c3
idf.py -B build-cp build
idf.py -B build-cp -p COM<x> -b 921600 flash
```

产物 `eh_cp_wifi_sta.bin`，分区表为 `partitions_eh_cp_ota_4m.csv`（C3 自己的 OTA 布局，与 S3 无关）。

## 生效状态

- C3 CP 固件已烧写并确认启动：`Transport used :: SPI only`，
  `SPI ctrl=1 mode=1 MOSI=3 MISO=1 CLK=4 CS=7 HANDSHAKE=10 DATA_READY=20`，
  发送 `slave up` 事件等待 host。
- S3 host 固件已编出（1,495,616 字节），需接 S3 的 USB 后烧写。

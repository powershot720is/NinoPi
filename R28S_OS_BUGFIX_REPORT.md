# Отчёт об аудите и исправлении багов R28S-OS (NanoPi R28S)

**Дата:** 30 декабря 2026 г.  
**Базовый релиз:** [`galolonca/NinoPi` — `r28s-os-v1.0.0-run13`](https://github.com/galolonca/NinoPi/releases/tag/r28s-os-v1.0.0-run13) (коммит `5353385`, run `#52080539668`)  
**Рабочий форк и ветка:** [`powershot720is/NinoPi`](https://github.com/powershot720is/NinoPi), ветка `fix/r28s-os-run14` (`5353385` → `2d5b443`)  
**Актуальный релиз:** [`r28s-os-v1.0.0-run6`](https://github.com/powershot720is/NinoPi/releases/tag/r28s-os-v1.0.0-run6) (run [`#52758821944`](https://github.com/powershot720is/NinoPi/actions/runs/52758821944), `11 PASS, 0 FAIL`, образ `178,63 МБ`)

---

## 1. Краткое резюме

Исходная сборка `galolonca/NinoPi` (`r28s-os-v1.0.0-run13`) представляет собой кастомную ОС **Alpine Linux `v3.23` (aarch64)** с ядром `6.18.67-r28s`, U-Boot `2026.10`, статическим Go WebUI (`r28s-webui`), `nftables`, OOT-модулями `amneziawg.ko` и `aic8800` (SDIO Wi-Fi 6), а также Docker/Redroid.

В ходе статического аудита исходников, анализа CI/индекса Alpine `v3.23` и серии испытаний на реальной плате **FriendlyElec NanoPi R28S** было выявлено и исправлено **17 проблем** (критичные дефекты загрузки, сети, Ethernet/PHY, AmneziaWG, Docker/cgroups, прошивок ядра, `hostapd`, `dnsmasq`, `sing-box 1.12`, firewall/фидов и CI).

Сборка доведена до стабильного рабочего состояния: на реальной плате подтверждены загрузка, авторасширение rootfs, WebUI (`HTTP 200 OK`), SSH, Wi-Fi 6 (`AIC8800D80`), оба гигабитных Ethernet-контроллера (`RTL8211F` + `RTL8111H` с прошивкой `.fw.zst`), `zram0` и USB Hub.

---

## 2. Реестр багов исходного релиза `run13` и внесённых исправлений

### A. Ядро Linux, DTS и прошивки

| # | Серьёзность | Проблема в `run13` | Причина / доказательство | Исправление | Коммит |
|---|---|---|---|---|---|
| 1 | **Критичная** | Нестабильная / нерабочая инициализация `RTL8211F` (`rk_gmac-dwmac`) | В `patches/linux/0009-rockchip-rk3528-nanopi-r28s.patch` (`rk3528-nanopi.dtsi`) `reset-gpios = <&gpio4 RK_PC2 GPIO_ACTIVE_LOW>` был задан на узле PHY (`&mdio1`), а не на MAC (`&gmac1`) — `of_mdio` считывает PHY ID до выполнения reset | Добавлен патч `custom-os/config/kernel/patches/0011-r28s-gmac1-phy-reset.patch` (перенос `gmac1_rstn_l` и `snps,reset-gpio` на `&gmac1`, по аналогии с проверенным `akorshun/openwrt` `3776704f`) | `009aa16` |
| 2 | **Критичная** | Не загружалась прошивка PCIe Ethernet `r8169` (`Unable to load firmware rtl_nic/rtl8168h-2.fw (-2)`) | В Alpine `v3.23` (`linux-firmware-rtl_nic-20251125-r1`) все файлы прошивок сжаты в `.zst` (`rtl8168h-2.fw.zst`), а в ядре было выключено `CONFIG_FW_LOADER_COMPRESS` | Включены `CONFIG_FW_LOADER_COMPRESS=y` и `CONFIG_FW_LOADER_COMPRESS_ZSTD=y` в `r28s-router.fragment` и добавлены проверки в `02-build-kernel.sh` / `05-verify-image.sh` | `458904b` |
| 3 | **Высокая** | Пробелы в `kernel.config` для Docker, `iptables` и маршрутизации | Отсутствовали `NF_CONNTRACK_MARK`, `XT_MATCH_PHYSDEV`, `XT_TARGET_REDIRECT`, `IP_NF_TARGET_REDIRECT`, `XT_TARGET_TCPMSS`, `XT_MATCH_LIMIT/MAC/OWNER/IPRANGE/TCPMSS/CONNMARK`, `NFT_FIB_IPV4/IPV6`, `NF_LOG_IPV4/IPV6`, `NF_TABLES_BRIDGE`; по умолчанию стоял `cubic` | Все перечисленные опции включены в `r28s-router.fragment` (`=y`), добавлены `CONFIG_DEFAULT_BBR=y` / `CONFIG_DEFAULT_TCP_CONG="bbr"` и `assert_sym` в `02-build-kernel.sh` | `009aa16` |

### B. AmneziaWG и Wi-Fi (`AIC8800D80` / `hostapd`)

| # | Серьёзность | Проблема в `run13` | Причина / доказательство | Исправление | Коммит |
|---|---|---|---|---|---|
| 4 | **Критичная** | Утилита `awg` не запускалась (`-sh: awg: not found`), хотя `amneziawg.ko` загружался | `02-build-kernel.sh` собирал `amneziawg-tools` динамически на Ubuntu (`glibc` `/lib/ld-linux-aarch64.so.1`), а Alpine использует `musl`; плюс файлы лежали только в `/usr/local/bin/` | Статическая сборка `LDFLAGS="-static"` с проверкой `statically linked` в `02-build-kernel.sh` / `05-verify-image.sh` и симлинки `/usr/bin/awg`, `/usr/bin/awg-quick` в `04-build-rootfs-image.sh` | `458904b` |
| 5 | **Критичная** | `awg-quick up awg0` не находил конфиг | `r28s-vpnctl` сохранял конфиг в `/etc/wireguard/awg0.conf`, а upstream `awg-quick` при передаче имени `awg0` ищет `/etc/amnezia/amneziawg/awg0.conf`; также в `02-build-kernel.sh` был слепой `sed -i 's/\bwg\b/awg/g'` | Убран слепой `sed` (upstream `linux.bash` уже использует `awg`); в `r28s-vpnctl` передаётся явный путь `/etc/wireguard/awg0.conf` (и `wg0.conf`), создаётся симлинк `/etc/amnezia/amneziawg/awg0.conf`, добавлены `modprobe amneziawg` и удаление CRLF (`tr -d '\r'`) | `009aa16` |
| 6 | **Высокая** | `hostapd` всегда падал в упрощённый fallback при запуске Wi-Fi | Лог `netapply.log` на плате: `Line 12: unknown configuration item 'wps_state'` (пакет Alpine `hostapd 2.11-r4` собран без WPS) | Удалена строка `wps_state=0` из `r28s-netapply` и добавлена защитная проверка в `05-verify-image.sh` | `458904b` |
| 7 | **Средняя** | Wi-Fi был выключен по умолчанию, а при сбое `ax` причина не логировалась | В `config.default.json` стояло `"wifi_enabled": false`, `"wifi_pmf": "optional"`; при отказе `hostapd` fallback выполнялся с `\|\| true` | По умолчанию включён `2.4 ГГц / 802.11n / 20 МГц / ch 6 / WPA2-PSK / pmf=disabled` (SSID `R28S-Router`, пароль `r28s123456`), ожидание `aic8800_fdrv` до 10 с с автопоиском имени `wlan*` и логированием fallback | `009aa16`, `6a913e8` |

### C. Docker / cgroups v2

| # | Серьёзность | Проблема в `run13` | Причина / доказательство | Исправление | Коммит |
|---|---|---|---|---|---|
| 8 | **Критичная** | `docker [ failed ]` при загрузке | Лог на плате: `failed to start daemon: Devices cgroup isn't mounted`; проверка `mount \| grep cgroup` вернула **пусто** (`/sys/fs/cgroup` не монтировался, несмотря на `rc_cgroup_mode="unified"` и `cgroups [ started ]`) | В `etc/init.d/r28s-zram` (выполняется строго до `docker` и `r28s-webui`) добавлено явное монтирование `cgroup2` на `/sys/fs/cgroup`; в `boot.cmd` и `extlinux.conf` добавлен `cgroup_no_v1=all` | `458904b` |

### D. Сеть, `dnsmasq`, `udhcpc`, `firewall`, `secfeeds` и резервное копирование

| # | Серьёзность | Проблема в `run13` | Причина / доказательство | Исправление | Коммит |
|---|---|---|---|---|---|
| 9 | **Высокая** | Недетерминированная нумерация `eth0`/`eth1` и несоответствие подписям корпуса | После фикса `0011` (deferred probe `gmac1`) PCIe `r8169` стабильно получает `eth0`, а `rk_gmac-dwmac` (`RTL8211F`) — `eth1`. На корпусе и схеме WebUI **`WAN` = `RTL8111H` (`r8169`)**, **`LAN` = `GMAC` (`RTL8211F`)** | Добавлен скрипт `r28s-ifmap` (используется и в `r28s-netapply`, и в `r28s-fwapply`), который ожидает оба драйвера и привязывает роли WAN/LAN **по драйверу**, в соответствии с подписями корпуса и схемой WebUI | `03485d0`, `2d5b443` |
| 10 | **Высокая** | `udhcpc` перезаписывал `/etc/resolv.conf` | `r28s-netapply` запускал `udhcpc` со стандартным скриптом Alpine, хотя `dnsmasq` работает с `no-resolv` и `wan_dns` | Добавлен минимальный `r28s-udhcpc-script` (настраивает IP/MTU/маршрут, не трогая `/etc/resolv.conf`) | `009aa16` |
| 11 | **Средняя** | Неявные ошибки / ложные срабатывания при старте `dnsmasq` | `r28s-netapply` не запускал `dnsmasq --test`, а при слишком раннем `pgrep -x dnsmasq` печатал ложный `WARN` и `Address in use` | Добавлены `dnsmasq --test`, пауза `sleep 1` и проверка `rc-service dnsmasq status` / `pgrep -f '/usr/sbin/dnsmasq'`; убран `rc_need` (см. раздел 3) | `009aa16`, `03485d0`, `458904b` |
| 12 | **Высокая** | Тихий откат `nftables` и широкие правила `br-*` в `r28s-fwapply` | При ошибке `nft -c -f` скрипт молча вырезал `log prefix`, затем все фиды (`render_nft 0 0 0`) без логирования; правила `iifname "br-*"` совпадали в том числе с `br-lan` | Ошибки `nft -c -f` теперь пишутся в stderr/лог с причиной отката; правила `br-*` сужены до конкретного моста Android `${ANDROID_BR}` | `009aa16` |
| 13 | **Высокая** | Риск ложных блокировок, затирания списков и OOM в `r28s-secfeeds` / `r28s-adblock` | Из `.rules`-файлов regex-ом выдирались любые IP (включая комментарии и опции) и домены `content:"..."`; сбой загрузки затирал рабочий `elements.nft`; суммарный лимит `dnsmasq` доходил до 220 000 доменов на 1 ГБ RAM | Пропускаются комментарии, IP берутся только из заголовка правила до `(`, домены — только из `drop`/`reject` с `dns.query`/`tls.sni` и `bsize:`; при сбое загрузки сохраняются старые списки; добавлен откат при ошибке `dnsmasq --test`; лимиты снижены под 1 ГБ RAM (`ipbl` 25k, `geo` 40k, `dnsbl` 25k, `prov_block` 20k, `prov_mon` 10k, `ids_dbl` 20k, `adblock` 25k) | `009aa16` |
| 14 | **Средняя** | Неполный `r28s-backup` и лишний опрос `adb` в `r28s-androidctl` | В архив не попадали `etc/amnezia` и каталоги фидов `/var/lib/r28s/{ipblocklist,geoblock,dnsbl,providers}`; после `restore` не перезапускался `r28s-vpn-watch`; `route-sync` каждые 5 с дёргал `adb` даже при выключенном Docker | Добавлены отсутствующие пути и рестарт `r28s-vpn-watch`; `cmd_route_sync` сразу выходит, если Docker/контейнер не запущен | `009aa16` |

### E. WebUI, VPN-клиент и диагностика без консоли

| # | Серьёзность | Проблема в `run13` | Причина / доказательство | Исправление | Коммит |
|---|---|---|---|---|---|
| 15 | **Критичная** | Несовместимость конфига `sing-box` с версией `1.12.12` в Alpine `v3.23`, фейковые статусы и неработающий `AutoStart` | В `vpnclient.go`: устаревший формат `dns.servers` (`address`), нет `default_domain_resolver`, игнорировались `dns_hijack`/`dns_query`/вторые DNS; `handleVPNClientState` жёстко возвращал `running: false` для `wireguard`/`amneziawg`/`openvpn`; `AutoStart` нигде не запускался; `singbox-start`/`ovpn-start` не проверяли, что процесс реально стартовал | `buildSingBoxConfig()` обновлён под `sing-box 1.12.12` (`type: "https"/"udp"`, `strategy`, `dns.final`, `default_domain_resolver`, `sniff` + `hijack-dns`); добавлен реальный статус `wg0`/`awg0`/`openvpn`; реализован `startAutostartVPN()` в `main.go`; в `r28s-vpnctl` добавлены `sing-box check` и проверка `pgrep`; `handleVPNClientZapret` честно возвращает предупреждение об отсутствии `nfqws2` | `009aa16` |
| 16 | **Средняя** | Нехватка средств диагностики в WebUI и ошибка `conntrack -L -o extended` | Вкладка «Утилиты и Диагностика» не позволяла проверить `dmesg`, `rc-status`, `ip`, `nft`, `sing-box check`, модули и память; на плате `conntrack v1.4.8` выдавал `Operation failed: invalid parameters` | В `handlers.go` и `ui/index.html` добавлены 7 безопасных read-only диагностических пунктов; в `handleConntrack()` `-o extended` убран (оставлен `conntrack -L` + fallback на `/proc/net/nf_conntrack`) | `009aa16`, `2d5b443` |

### F. CI и верификация образа

| # | Серьёзность | Проблема в `run13` | Причина / доказательство | Исправление | Коммит |
|---|---|---|---|---|---|
| 17 | **Высокая** | CI скрывал провал `05-verify-image.sh`, а проверка `9/11` давала ложный `FAIL` (плюс скрывались ошибки `rc-update add`) | `05-verify-image.sh \| tee ...` шёл без `set -o pipefail`, поэтому run `#52080539668` завершился `success` при `10 PASS, 1 FAIL`; проверка `[ -e "${MNT}/${l}" ]` резолвила абсолютные симлинки OpenRC на хосте раннера; все `rc-update add` в `04-build-rootfs-image.sh` были обёрнуты в `>/dev/null 2>&1 \|\| true` | Добавлены `shell: bash` и `set -euo pipefail` в `.github/workflows/build-r28s-custom-os.yml`; симлинки в `05-verify-image.sh` резолвятся внутри `${MNT}`; добавлены проверки новых kernel-флагов, `awg` static, `r28s-ifmap`, `r28s-udhcpc-script`, `dnsmasq` без `rc_need`, `r28s-firstboot` без `parted ---pretend-input-tty` и `r28s-netapply` без `wps_state=`; убран `\|\| true` с `rc-update add` | `009aa16`, `03485d0`, `a87a1cc`, `458904b` |

---

## 3. Промежуточные регрессии, пойманные и устранённые в `run1`–`run5`

Для прозрачности истории изменений фиксируем 3 проблемы, возникшие при первой итерации правок и полностью исправленные:

1. **Циклическая зависимость OpenRC для `dnsmasq` (`009aa16` → исправлено в `03485d0`)**  
   Добавление `rc_need="r28s-network"` в `/etc/conf.d/dnsmasq` конфликтовало с вызовом `rc-service dnsmasq start` изнутри `r28s-netapply`. Заменено на `rc_after="r28s-network"` + `rc-service -D` + fallback.
2. **Зависание `r28s-firstboot` на интерактивном `parted` (`009aa16` → исправлено в `a87a1cc`)**  
   Удаление `-s` во втором вызове `parted "${disk}" ---pretend-input-tty resizepart 2 100%` приводило к ожиданию `Yes/No?` на смонтированном разделе и блокировало запуск `r28s-network`, Wi-Fi, DHCP, WebUI и SSH. Заменено на неинтерактивный `sfdisk --no-reread --force -N 2` + `partx -u` + `resize2fs` с жёсткими `timeout` (на `run5` отработало за `< 1 с`: `372736 → 443136 blocks`).
3. **Инверсия WAN/LAN в `r28s-ifmap` (`03485d0` → исправлено в `2d5b443`)**  
   По данным с реальной платы (`dmesg` и скриншот схемы WebUI) подтверждено, что физические подписи корпуса и SVG-схема WebUI соответствуют раскладке **`WAN` = `RTL8111H` (`r8169`)**, **`LAN` = `GMAC` (`RTL8211F` / `rk_gmac-dwmac`)**.

---

## 4. Статус проверки на реальном железе (по логам `run5`)

| Подсистема | Результат на плате (`run5`) |
|---|---|
| U-Boot / initrd / ext4 / `r28s-firstboot` | **OK** — загрузка, авторасширение `mmcblk1p2` (`372736 → 443136 blocks`) |
| Wi-Fi 6 (`AIC8800D80`) + `hostapd` | **OK** — `HT/VHT/HE supp 1`, AP `R28S-Router` на `wlan0` (`2437 МГц`), без ошибок `wps_state` |
| Ethernet `RTL8111H` (`r8169`) | **OK** — прошивка `rtl8168h-2.fw.zst` загружается без ошибок `-2`, линк `1Gbps/Full` |
| Ethernet `RTL8211F` (`rk_gmac-dwmac`) | **OK** — патч `0011` отработал, `PHY [stmmac-0:01]`, линк `1Gbps/Full` |
| `br-lan` + `dnsmasq` (DHCP/DNS) | **OK** — порты `53/tcp`, `53/udp`, `67/udp`, клиенты получают IP и выходят в WebUI/SSH |
| WebUI (`r28s-webui`) | **OK** — `:::80`, `HTTP/1.1 200 OK` (`79 961` Б), открывается в браузере смартфона |
| SSH (`sshd`) | **OK** — `:::22`, вход `root@192.168.10.1` |
| `zram0` swap | **OK** — `655356k` (`zstd`, `priority: 100`) |
| USB-C (Host / Hub) | **OK** — `USB2.0 HUB` (4 порта обнаружены) |
| `docker` / `cgroup2`, `awg`, `WAN`/`LAN` в `run6` | **Ожидают подтверждения после прошивки `run6`** |

---

## 5. Известные архитектурные ограничения (не исправлялись в этом цикле)

- **Zapret (`nfqws2`):** пакеты `zapret` / `nfqws2` отсутствуют в репозитории Alpine `v3.23` (aarch64). Интерфейс в WebUI теперь честно отображает предупреждение, что движок не установлен.
- **Redroid (Android APK Sandbox):** ядро собрано без `CONFIG_DRM`, поэтому Redroid работает в программном рендере (`gpu_mode=guest`) с лимитом `720 MiB` на плате с `1 ГБ RAM` — высокая нагрузка на CPU/zram.
- **USB Type-C (`0010-r28s-usb-host-mode.patch`):** порт принудительно переведён в `dr_mode = "host"` (режим OTG/device отключён; периферия требует хаб с внешним питанием).
- **Безопасность по умолчанию (оставлено для удобства отладки):** `wan_webui_rfc1918: true`, пустой пароль `root` и `PermitEmptyPasswords yes` в `sshd_config`, автологин `root` на `ttyS0`. Перед промышленной эксплуатацией рекомендуется задать пароль `root`, сменить пароль WebUI и закрыть `wan_webui_rfc1918`.
- **RTC (`hym8563`) и eMMC:** сообщения `no valid clock/calendar values available` (нет батарейки RTC) и `mmc0: Failed to initialize a non-removable card` (eMMC не распаяна) являются нормой.
- **DNS в `r28s-secfeeds`:** полноценного движка Suricata/Snort в образе нет — списки строятся извлечением индикаторов из правил (теперь с жёсткой фильтрацией для снижения ложных срабатываний).
- **Статический `awg` (glibc):** при указании **доменного имени** в `Endpoint = host:port` возможны нюансы резолвинга `libnss_dns` на Alpine/musl; для надёжной работы в будущем стоит собирать `amneziawg-tools` нативно под `musl` (для IP-адресов статическая сборка работает без ограничений).

---

## 6. История сборок и коммитов в `powershot720is/NinoPi`

| Коммит | Run | Релиз | Итог |
|---|---|---|---|
| `009aa16` | [`#52724267241`](https://github.com/powershot720is/NinoPi/actions/runs/52724267241) | `r28s-os-v1.0.0-run1` | `success` (11/11), но регрессии `rc_need` + `parted` |
| `03485d0` | [`#52733565316`](https://github.com/powershot720is/NinoPi/actions/runs/52733565316) | *(черновик `run2`)* | `cancelled` (заменён сборкой с Wi-Fi ON) |
| `6a913e8` | [`#52733935334`](https://github.com/powershot720is/NinoPi/actions/runs/52733935334) | `r28s-os-v1.0.0-run3` | `success` (11/11), Wi-Fi ON, но ещё был hang `parted` |
| `a87a1cc` | [`#52742058365`](https://github.com/powershot720is/NinoPi/actions/runs/52742058365) | `r28s-os-v1.0.0-run4` | `success` (11/11), **первый успешный вход по Wi-Fi + SSH** |
| `458904b` | [`#52752622475`](https://github.com/powershot720is/NinoPi/actions/runs/52752622475) | `r28s-os-v1.0.0-run5` | `success` (11/11), **WebUI `200 OK`, Wi-Fi 6, `rtl8168h-2.fw.zst`, `cgroup2`, static `awg`** |
| **`2d5b443`** | [`#52758821944`](https://github.com/powershot720is/NinoPi/actions/runs/52758821944) | [**`r28s-os-v1.0.0-run6`**](https://github.com/powershot720is/NinoPi/releases/tag/r28s-os-v1.0.0-run6) | **`success` (11/11), WAN/LAN приведены к корпусу, `conntrack -L`** |

### Артефакты актуального релиза `r28s-os-v1.0.0-run6`
- `r28s-os-1.0.0-nanopi-r28s-aarch64.img.xz` — **178,63 МБ** (+ `.sha256`)
- `r28s-webui` — **6,38 МБ**
- `kernel.config` — **0,19 МБ**
- `oot-modules.txt`: `amneziawg.ko: BUILT`, `amneziawg-tools: BUILT (static)`, `aic8800-sdio: BUILT (5.0+git20260123.5f7be68d-12)`
- `verify-r28s-os.log`: `=== Summary: 11 PASS, 0 FAIL ===`

---

## 7. Параметры подключения по умолчанию (`run6`)
- **WAN** (подпись `WAN`, `r8169` / RTL8111H): DHCP-клиент (`r28s-udhcpc-script`)
- **LAN** (подпись `LAN`, `rk_gmac-dwmac` / RTL8211F): мост `br-lan`, `192.168.10.1/24`, DHCP `192.168.10.100–240`
- **Wi-Fi (включён по умолчанию):** SSID `R28S-Router`, пароль `r28s123456` (`2.4 ГГц`, `802.11n`, `20 МГц`, канал `6`, `WPA2-PSK`, `pmf=disabled`)
- **WebUI:** `http://192.168.10.1` (`admin` / `r28s-admin`)
- **SSH:** `root@192.168.10.1` (без пароля)

### Рекомендованные финальные проверки на `run6`
1. Проверить кабель в порту **`LAN`** (DHCP и WebUI) и аплинк в **`WAN`** (получение IP от провайдера / выход в интернет).
2. В WebUI → «Утилиты и Диагностика»:
   - `Сервисы OpenRC (rc-status -a)` → убедиться, что `docker [ started ]`.
   - `Статус модулей Wi-Fi / WG / AWG` → убедиться, что `awg show` выполняется без `not found`.
   - `Активные соединения (conntrack)` → убедиться, что нет `Operation failed: invalid parameters`.
3. Проверить подключение профиля `sing-box` и/или `AmneziaWG` и переключение Wi-Fi на `5 ГГц`.

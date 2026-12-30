# R28S-OS (NanoPi R28S) — Памятка для продолжения разработки

Этот файл фиксирует текущее проверенное состояние форка [**`powershot720is/NinoPi`**](https://github.com/powershot720is/NinoPi), чтобы добавлять новые функции и выпускать сборки без повторного разбора уже решённых проблем.

## 1. Репозитории, ветки и релизы
- **Upstream:** `https://github.com/galolonca/NinoPi` (базовый коммит `53533857d0bee9b4e7633426c8cc81b5f4e12ca7`, релиз `r28s-os-v1.0.0-run13`)
- **Рабочий форк:** `https://github.com/powershot720is/NinoPi`
- **Рабочая ветка:** `fix/r28s-os-run14` (HEAD перед документацией: `2d5b443`)
- **Локальный клон:** `c:\Перенести1\AI\NinoPi` (remote `origin` → `galolonca/NinoPi`, remote `fork` → `powershot720is/NinoPi`)
- **Актуальный релиз:** [`r28s-os-v1.0.0-run6`](https://github.com/powershot720is/NinoPi/releases/tag/r28s-os-v1.0.0-run6) (`178,63 МБ`, run `#52758821944`, `11 PASS, 0 FAIL`)
- **Подробный отчёт по всем 17 исправлениям:** [R28S_OS_BUGFIX_REPORT.md](R28S_OS_BUGFIX_REPORT.md)

## 2. Подтверждённая аппаратная раскладка NanoPi R28S (Linux `6.18.67-r28s`)
- **WAN** (подпись `WAN` на корпусе и схема WebUI): PCIe Realtek **RTL8111H** (`r8169`, обычно `eth0`). Требует `CONFIG_FW_LOADER_COMPRESS_ZSTD=y` для `rtl_nic/rtl8168h-2.fw.zst`.
- **LAN** (подпись `LAN` на корпусе и схема WebUI): SoC **GMAC1 + RTL8211F** (`rk_gmac-dwmac`, обычно `eth1`). Требует патч `0011-r28s-gmac1-phy-reset.patch` (reset на `&gmac1`, иначе PHY не определяется).
- **Привязка портов:** выполняется динамически по драйверу скриптом `/usr/local/sbin/r28s-ifmap` (вызывается из `r28s-netapply` и `r28s-fwapply`). Не хардкодить `eth0`/`eth1` в новых скриптах.
- **Wi-Fi 6 / BT:** **AIC8800D80** SDIO (`radxa-pkg/aic8800`, `5.0+git20260123.5f7be68d-12`), прошивки в `/lib/firmware/aic8800_fw/SDIO/aic8800D80/`. Поддерживает `HT/VHT/HE`.
- **Важно про `hostapd` (Alpine `2.11-r4`):** собран без WPS — **не добавлять** `wps_state=0` в конфиг `hostapd`.
- **USB Type-C:** принудительный host mode (`0010-r28s-usb-host-mode.patch`), 4-портовый USB 2.0 хаб определяется корректно.
- **Хранилище:** SD = `mmcblk1`, eMMC = `mmcblk0` (если не распаяна, ошибка `mmc0: Failed to initialize a non-removable card` — норма).
- **RTC:** `hym8563` без батарейки при старте без времени — норма, синхронизируется через `chronyd`.
- **Swap:** `zram0` `640 MiB` (`zstd`, `priority: 100`).
- **Docker / cgroups:** OpenRC `cgroups` не монтировал `/sys/fs/cgroup` — явное монтирование `cgroup2` сделано в `/etc/init.d/r28s-zram` + `cgroup_no_v1=all` в `boot.cmd` и `extlinux.conf`.

## 3. Жёсткие правила, чтобы не сломать загрузку (проверяются в `05-verify-image.sh`)
1. **Только LF (`\n`)** в любых файлах под `custom-os/overlay/` и `custom-os/scripts/` — проверка `10/11` валит сборку при любом `\r`.
2. **Никогда не добавлять `rc_need="r28s-network"`** в `/etc/conf.d/dnsmasq` (циклический deadlock, т.к. `r28s-netapply` запускает `dnsmasq` сам). Используется `rc_after="r28s-network"`.
3. **Никогда не вызывать `parted ---pretend-input-tty`** без `-s` в `r28s-firstboot` — вешает всю загрузку до старта сети/Wi-Fi/WebUI/SSH. Используется `sfdisk --no-reread --force -N 2` + `timeout`.
4. **Все новые бинарники с Ubuntu-раннера** для Alpine (`musl`) собирать статически (`LDFLAGS="-static"` или `CGO_ENABLED=0`), либо внутри Alpine chroot.
5. **Не убирать `set -euo pipefail`** на шаге `Verify image` в `.github/workflows/build-r28s-custom-os.yml`.
6. **Новые скрипты в `custom-os/overlay/usr/local/sbin/r28s-*`** автоматически получают `chmod 0755` в `04-build-rootfs-image.sh`; в git лучше сразу ставить `git update-index --chmod=+x`.

## 4. Как быстро собирать новые версии на GitHub Actions
Workflow: `.github/workflows/build-r28s-custom-os.yml` (`ubuntu-24.04-arm`, `workflow_dispatch`).
- **Изменения только в `custom-os/overlay/**`, `custom-os/webui/**`, `04-build-rootfs-image.sh`, `05-verify-image.sh`:**
  - U-Boot и ядро берутся из кэша (`skip_cache=false`) → **~3–4 минуты** до готового `.img.xz` и GitHub Release.
- **Изменения в `custom-os/config/kernel/**`, `patches/linux/**`, `02-build-kernel.sh`:**
  - Ключ кэша ядра меняется автоматически, U-Boot остаётся в кэше → **~10–14 минут**.
- Команда запуска из PowerShell:
  ```powershell
  gh workflow run build-r28s-custom-os.yml --repo powershot720is/NinoPi --ref fix/r28s-os-run14 `
    -f build_amneziawg=true -f build_aic8800=true -f skip_cache=false -f xz_level=3 -f publish_release=true
  ```

## 5. Ключевые точки для добавления новых функций
- **WebUI backend (Go, `CGO_ENABLED=0`):** `custom-os/webui/`
  - `main.go` — маршруты API, автозапуск VPN (`go srv.startAutostartVPN()`)
  - `handlers.go` — система, сеть, диагностика (`/api/diag`), backup
  - `vpnclient.go` — подписки, `buildSingBoxConfig()` (формат **`sing-box 1.12.12`**), реальный статус `wg0`/`awg0`/`openvpn`
  - `security.go` — IPS/IDS/фиды/SSH/брутфорс
  - `webui_test.go` — unit-тесты (обязательно запускаются в CI на шаге `Test & build r28s-webui`)
- **WebUI frontend:** `custom-os/webui/ui/{index.html,app.js,i18n.js,style.css}` (встраивается через `go:embed`)
- **Системные скрипты:** `custom-os/overlay/usr/local/sbin/` (`r28s-ifmap`, `r28s-netapply`, `r28s-udhcpc-script`, `r28s-fwapply`, `r28s-vpnctl`, `r28s-secfeeds`, `r28s-adblock`, `r28s-dockerctl`, `r28s-androidctl`, `r28s-backup`, `r28s-wifictl`, `r28s-sysinfo`)
- **Конфиг по умолчанию:** `custom-os/overlay/etc/r28s/config.default.json` (Wi-Fi по умолчанию включён: `R28S-Router` / `r28s123456`)
- **Пакеты Alpine `v3.23`:** список `apk add` в `custom-os/scripts/04-build-rootfs-image.sh`

## 6. Бэклог следующих улучшений (идеи для развития)
1. **Проверить на живой плате `run6`:**
   - Порты `WAN` (`r8169`) и `LAN` (`rk_gmac-dwmac`) по подписям корпуса.
   - `docker [ started ]` и `mount | grep cgroup`.
   - `awg --version`, `awg show` и реальный туннель AmneziaWG (`awg0`).
   - `sing-box` с реальным VLESS/Reality/Hysteria2 профилем + `AutoStart`.
   - `conntrack` в WebUI (нет `invalid parameters`).
   - Переключение Wi-Fi на `5 ГГц` (`802.11ac`/`ax`).
2. **Сборка `amneziawg-tools` нативно под `musl`** (внутри Alpine chroot в `04-build-rootfs-image.sh`) — чтобы `Endpoint = domain:port` гарантированно резолвился через `musl`, без ограничений статического `glibc` `libnss_dns`.
3. **Опционально Zapret (`nfqws2` / `tpws`):** собрать из исходников под ARM64 `musl` (в Alpine `v3.23` готового пакета нет) и подключить к `handleVPNClientZapret`.
4. **Замена `nohup` на OpenRC-сервисы** для `sing-box`, `openvpn` и `pppd` (автоперезапуск при падении, нормальные статусы в `rc-status`).
5. **Усиление безопасности для продакшн-сборок:** мастер/переключатель закрытия `wan_webui_rfc1918`, принудительная смена паролей `admin`/`root` при первом входе.
6. **Оптимизация RAM (1 ГБ):** отключать ненужные фоновые сервисы (или вынести Docker/Redroid в профиль), если нагрузка вырастет; рассмотреть замену regex-парсинга `.rules` в `r28s-secfeeds` на проверенные curated IP/domain-фиды.
7. **Pull Request в `galolonca/NinoPi`:** при желании можно открыть PR из `powershot720is/NinoPi:fix/r28s-os-run14` в `galolonca/NinoPi:main`.

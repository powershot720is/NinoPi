"use strict";

const $ = (id) => document.getElementById(id);
let currentCfg = null;
let lastSys = null;
let screenTimer = null;
let dragStart = null;
let selectedBoardPort = "wan";

let vcData = null;
let subPage = 1;
let rpEditId = "default";
let advRules = [];
let advSel = -1;
let wifiMacList = [];
let lastSec = null;
let selIpbl = [];
let selGeo = [];
let selDnsbl = [];
let selProviders = [];

const IPFIRE_IDS_PROVIDERS = [
  { id: "emerging", name: "Emerging Threats Open", reqSub: false, cat: "IPS/IDS", desc: "Бесплатный набор правил Emerging Threats (Proofpoint) — рекомендуется в IPFire" },
  { id: "emerging_pro", name: "Emerging Threats Pro", reqSub: true, cat: "IPS/IDS (Pro)", desc: "Коммерческий набор правил Emerging Threats Pro (требуется код подписки)" },
  { id: "community", name: "Snort / VRT Community Rules", reqSub: false, cat: "IPS/IDS", desc: "Бесплатные правила сообщества Talos / Snort GPLv2" },
  { id: "registered", name: "Talos VRT (Registered)", reqSub: true, cat: "IPS/IDS (Oink)", desc: "Правила Talos для зарегистрированных пользователей (требуется Oinkcode)" },
  { id: "subscripted", name: "Talos VRT (Subscription)", reqSub: true, cat: "IPS/IDS (Sub)", desc: "Платная подписка Snort/Talos VRT (требуется Oinkcode)" },
  { id: "etnetera_aggressive", name: "Etnetera Aggressive Blacklist", reqSub: false, cat: "Blacklist", desc: "Агрессивный список вредоносных IP/хостов от Etnetera" },
  { id: "oisf_trafficid", name: "OISF Traffic ID Rules", reqSub: false, cat: "Traffic ID", desc: "Идентификация типов трафика и приложений (Open Information Security Foundation)" },
  { id: "threatfox", name: "abuse.ch ThreatFox IOC", reqSub: false, cat: "IOC / C&C", desc: "Индикаторы компрометации ThreatFox (при пустом коде — открытый CSV-фид)" },
  { id: "tgreen", name: "Travis Green Hunting Rules", reqSub: false, cat: "Hunting", desc: "Сигнатуры для поиска скрытых угроз и малвари" },
  { id: "julioliraup_antiphishing", name: "julioliraup / Antiphishing", reqSub: false, cat: "Phishing", desc: "Защита от фишинговых доменов и атак" },
  { id: "ipfire_dbl", name: "IPFire DBL (Domain Blocklist)", reqSub: false, cat: "DBL / DNS", desc: "Официальный список вредоносных доменов IPFire" },
];

const IPFIRE_IPBL_SOURCES = [
  { key: "EMERGING_FWRULE", name: "Emerging Threats Blocklist", cat: "composite", desc: "Сводный список вредоносных IP/подсетей (включает DROP/Feodo/DShield)" },
  { key: "EMERGING_COMPROMISED", name: "Emerging Threats Compromised", cat: "attacker", desc: "Скомпрометированные хосты и ботнеты" },
  { key: "SPAMHAUS_DROP", name: "Spamhaus DROP", cat: "reputation", desc: "Сети киберпреступников (Don't Route or Peer)" },
  { key: "DSHIELD", name: "DShield.org Recommended", cat: "attacker", desc: "ТОП-20 атакующих подсетей по данным SANS ISC" },
  { key: "FEODO_RECOMMENDED", name: "Feodo Tracker (abuse.ch)", cat: "c&c", desc: "Командные серверы троянов и ботнетов" },
  { key: "CIARMY", name: "CINS Army List", cat: "reputation", desc: "IP с плохой репутацией по данным сенсоров CINS" },
  { key: "TOR_ALL", name: "Known Tor Nodes", cat: "application", desc: "Все известные узлы сети Tor" },
  { key: "TOR_EXIT", name: "Known Tor Exit Nodes", cat: "application", desc: "Выходные ноды сети Tor" },
  { key: "BOGON", name: "Team Cymru Bogons", cat: "invalid", desc: "Немаршрутизируемые/поддельные IP-диапазоны" },
  { key: "BOGON_FULL", name: "Full Bogus Address List", cat: "invalid", desc: "Расширенный список нераспределённых подсетей IPv4" },
  { key: "SHODAN", name: "ISC Shodan Scanners", cat: "scanner", desc: "Известные сканеры Shodan" },
  { key: "BLOCKLIST_DE", name: "Blocklist.de All Attacks", cat: "attacker", desc: "IP, замеченные в SSH/FTP/HTTP брутфорсе" },
  { key: "THREATVIEW_IO_IP", name: "Threatview.io High Confidence", cat: "reputation", desc: "Вредоносные IP с высокой достоверностью" },
];

const IPFIRE_DNSBL_CATS = [
  { key: "malware", name: "Malware", desc: "Домены распространения вредоносного ПО (URLhaus)" },
  { key: "phishing", name: "Phishing", desc: "Фишинговые и мошеннические сайты" },
  { key: "ads", name: "Advertising", desc: "Реклама и трекеры (AdAway)" },
  { key: "doh", name: "DNS-over-HTTPS", desc: "Публичные DoH-резолверы (обход DNS-фильтра)" },
  { key: "gambling", name: "Gambling", desc: "Азартные игры и ставки" },
  { key: "porn", name: "Pornography", desc: "Контент для взрослых" },
  { key: "social", name: "Social Networks", desc: "Социальные сети" },
  { key: "smart_tv", name: "Smart TV", desc: "Телеметрия и слежка Smart TV" },
];

const IPFIRE_GEO_COUNTRIES = [
  ["CN", "Китай (CN)"], ["US", "США (US)"], ["RU", "Россия (RU)"], ["DE", "Германия (DE)"],
  ["NL", "Нидерланды (NL)"], ["FR", "Франция (FR)"], ["GB", "Великобритания (GB)"], ["IN", "Индия (IN)"],
  ["BR", "Бразилия (BR)"], ["IR", "Иран (IR)"], ["KP", "КНДР (KP)"], ["TR", "Турция (TR)"],
  ["VN", "Вьетнам (VN)"], ["ID", "Индонезия (ID)"], ["KR", "Южная Корея (KR)"], ["JP", "Япония (JP)"],
  ["HK", "Гонконг (HK)"], ["SG", "Сингапур (SG)"], ["TW", "Тайвань (TW)"], ["UA", "Украина (UA)"],
  ["BY", "Беларусь (BY)"], ["KZ", "Казахстан (KZ)"], ["PL", "Польша (PL)"], ["RO", "Румыния (RO)"],
  ["BG", "Болгария (BG)"], ["CZ", "Чехия (CZ)"], ["ES", "Испания (ES)"], ["IT", "Италия (IT)"],
  ["SE", "Швеция (SE)"], ["FI", "Финляндия (FI)"], ["CA", "Канада (CA)"], ["AU", "Австралия (AU)"],
  ["PK", "Пакистан (PK)"], ["NG", "Нигерия (NG)"], ["EG", "Египет (EG)"], ["MX", "Мексика (MX)"],
];

const BUILTIN_ZAPRET_STRATS = [
  { id: "general", name: "general", desc: "Базовая универсальная стратегия DPI-обхода", args: "--filter-tcp=443 --dpi-desync=fake,split2" },
  { id: "simple-fake", name: "SIMPLE FAKE", desc: "Простой fake-пакет для YouTube/Discord", args: "--filter-tcp=80,443 --dpi-desync=fake" },
  { id: "alt-quic", name: "ALT + QUIC", desc: "TCP multisplit + UDP 443 fake", args: "--filter-tcp=443 --dpi-desync=multisplit --new --filter-udp=443 --dpi-desync=fake" },
];

function esc(v) {
  return String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.toggle("err", isErr);
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 4000);
}

async function api(url, opts = {}) {
  const headers = opts.headers || {};
  if (opts.body && !(opts.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    if (typeof opts.body !== "string") opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(url, { ...opts, headers });
  if (res.status === 401 && url !== "/api/login" && url !== "/api/me" && url !== "/api/language") {
    showLogin();
    throw new Error("Требуется авторизация");
  }
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    throw new Error((data && data.error) || String(data) || "Ошибка запроса");
  }
  return data;
}

function fmtBytes(b) {
  if (!b) return "0 Б";
  const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let i = 0;
  let v = Number(b);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(i ? 1 : 0) + " " + u[i];
}

function fmtUptime(s) {
  s = Number(s || 0);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return `${d}д ${h}ч ${m}м`;
}

function showLogin() {
  $("login-view").classList.remove("hidden");
  $("app-view").classList.add("hidden");
  if (screenTimer) { clearInterval(screenTimer); screenTimer = null; }
}

function showApp() {
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  loadDash();
  loadConfig();
}

function switchTab(tab) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + tab));
  if (tab === "dash") loadDash();
  if (tab === "android") { loadAndroid(); loadDocker(); }
  if (tab === "vpn") { loadVPNClient(); loadNativeVPN(); }
  if (tab === "net") { loadConfig(); loadAdblock(); loadDash(); loadWiFiStatus(); }
  if (tab === "sec") { loadSecurity(); }
  if (tab === "diag") { loadLogs(); loadConntrack(); }
  if (tab === "sys") { loadDocker(); }
}

function ifaceByName(name) {
  if (!lastSys || !Array.isArray(lastSys.interfaces)) return null;
  return lastSys.interfaces.find((i) => i.name === name) || null;
}

function usbCatLabel(cat) {
  const m = {
    hub: "Хаб",
    wifi: "Wi-Fi",
    ethernet: "Ethernet",
    storage: "Накопитель",
    modem: "Модем / Serial",
    bluetooth: "Bluetooth",
    hid: "HID",
    printer: "Принтер",
    other: "USB",
  };
  return m[cat] || "USB";
}

function usbCatClass(cat) {
  if (cat === "hub") return "cat-hub";
  if (cat === "wifi" || cat === "ethernet") return "cat-net";
  if (cat === "storage") return "cat-storage";
  if (cat === "modem") return "cat-modem";
  return "cat-other";
}

function usbSpeedFmt(sp) {
  const n = Number(sp);
  if (!sp || !isFinite(n) || n <= 0) return "—";
  if (n >= 1000) return (n / 1000).toFixed(n % 1000 === 0 ? 0 : 1) + " Гбит/с";
  return n + " Мбит/с";
}

function usbDeviceResourceSummary(u) {
  const parts = [];
  if (Array.isArray(u.net_ifaces) && u.net_ifaces.length) {
    u.net_ifaces.forEach((n) => {
      const ni = ifaceByName(n);
      parts.push(ni && ni.ip ? `${n} (${ni.ip.split("/")[0]})` : n);
    });
  }
  if (Array.isArray(u.block_devs) && u.block_devs.length) {
    u.block_devs.forEach((b) => {
      parts.push(`${b.dev}${b.size ? " " + b.size : ""}${b.mounts ? " [" + b.mounts + "]" : ""}`);
    });
  }
  if (Array.isArray(u.tty_devs) && u.tty_devs.length) {
    u.tty_devs.forEach((t) => parts.push("/dev/" + t));
  }
  return parts.join(", ");
}

function usbShortChipLabel(u) {
  if (u.is_hub || u.category === "hub") {
    return `Хаб ${u.hub_ports || 0}п (${u.port || u.id})`;
  }
  if (u.category === "ethernet" && Array.isArray(u.net_ifaces) && u.net_ifaces.length) {
    return `USB Ethernet: ${u.net_ifaces[0]}`;
  }
  if (u.category === "wifi" && Array.isArray(u.net_ifaces) && u.net_ifaces.length) {
    return `USB Wi-Fi: ${u.net_ifaces[0]}`;
  }
  if (u.category === "storage" && Array.isArray(u.block_devs) && u.block_devs.length) {
    const b = u.block_devs[0];
    return `Накопитель: ${b.dev}${b.size ? " " + b.size : ""}`;
  }
  if (u.category === "modem" && Array.isArray(u.tty_devs) && u.tty_devs.length) {
    return `Модем: ${u.tty_devs[0]}`;
  }
  return `${usbCatLabel(u.category)}: ${u.product || u.id}`;
}

function renderBoardVisual() {
  if (!lastSys) return;
  const wanName = (currentCfg && currentCfg.wan_if) || "eth0";
  const lanName = (currentCfg && currentCfg.lan_if) || "eth1";
  const wifiName = (currentCfg && currentCfg.wifi_if) || "wlan0";

  const wanIf = ifaceByName(wanName);
  const lanIf = ifaceByName(lanName);
  const brIf = ifaceByName("br-lan");
  const wifiIf = ifaceByName(wifiName);
  const usbDevs = Array.isArray(lastSys.usb_devices) ? lastSys.usb_devices : [];
  const usbHostReady = !!lastSys.usb_host_ready || (Array.isArray(lastSys.usb_root_hubs) && lastSys.usb_root_hubs.length > 0);
  const usbHubs = usbDevs.filter((u) => u.is_hub || u.category === "hub");
  const usbPeriphs = usbDevs.filter((u) => !(u.is_hub || u.category === "hub"));
  const totalHubPorts = usbHubs.reduce((acc, h) => acc + (Number(h.hub_ports) || 0), 0);

  const wanUp = wanIf && (wanIf.carrier === 1 || wanIf.state === "up");
  const lanUp = lanIf && (lanIf.carrier === 1 || lanIf.state === "up");
  const wifiUp = wifiIf && wifiIf.state === "up";

  const setLed = (id, on, color = "#2ec27e") => {
    const el = $(id);
    if (el) el.setAttribute("fill", on ? color : "#4b5563");
  };
  setLed("svg-led-wan", wanUp, "#2ec27e");
  setLed("svg-led-lan", lanUp, "#2ec27e");
  setLed("svg-led-wifi", !!wifiIf, wifiUp ? "#2ec27e" : "#4f8cff");
  setLed("svg-led-sd", lastSys.sd_present || lastSys.emmc_present, "#2ec27e");
  setLed("svg-led-usb", usbHostReady || usbDevs.length > 0, usbDevs.length ? "#4f8cff" : "#2ec27e");

  $("svg-wan-stat").textContent = wanUp ? `${wanIf.speed > 0 ? wanIf.speed + "M" : "UP"} • ${(wanIf.ip || "—").split("/")[0]}` : "offline";
  $("svg-wan-stat").setAttribute("fill", wanUp ? "#7ae5b1" : "#8f98ad");
  $("svg-lan-stat").textContent = lanUp ? `${lanIf.speed > 0 ? lanIf.speed + "M" : "UP"} • ${((brIf && brIf.ip) || "192.168.10.1").split("/")[0]}` : "offline";
  $("svg-lan-stat").setAttribute("fill", lanUp ? "#7ae5b1" : "#8f98ad");
  $("svg-wifi-stat").textContent = wifiIf ? (wifiUp ? `${wifiName} • AP ON` : `${wifiName} • ready`) : "no driver";
  $("svg-wifi-stat").setAttribute("fill", wifiUp ? "#7ae5b1" : (wifiIf ? "#9bc0ff" : "#8f98ad"));
  if (usbHubs.length > 0) {
    $("svg-usb-stat").textContent = `Хаб (${totalHubPorts}п) • ${usbPeriphs.length} устр.`;
    $("svg-usb-stat").setAttribute("fill", "#9bc0ff");
  } else if (usbDevs.length > 0) {
    $("svg-usb-stat").textContent = `${usbDevs.length} устр.`;
    $("svg-usb-stat").setAttribute("fill", "#9bc0ff");
  } else {
    $("svg-usb-stat").textContent = usbHostReady ? "Host OK • 0 устр." : "Host выкл.";
    $("svg-usb-stat").setAttribute("fill", usbHostReady ? "#7ae5b1" : "#8f98ad");
  }
  $("svg-sd-stat").textContent = `${lastSys.sd_present ? "SD OK" : "no SD"} / ${lastSys.emmc_present ? "eMMC" : "no eMMC"}`;
  $("svg-soc-temp").textContent = lastSys.temp_c > 0 ? `${lastSys.temp_c.toFixed(1)} °C` : `CPU ${lastSys.cpu_pct || 0}%`;

  // Live "Currently Connected" strip
  const chips = [];
  chips.push(`<span class="chip click ${wanUp ? "ok" : ""}" data-bport="wan">WAN (${esc(wanName)}): ${wanUp ? esc((wanIf.speed > 0 ? wanIf.speed + " Мбит" : "link")) : "нет кабеля"}</span>`);
  chips.push(`<span class="chip click ${lanUp ? "ok" : ""}" data-bport="lan">LAN (${esc(lanName)}): ${lanUp ? esc((lanIf.speed > 0 ? lanIf.speed + " Мбит" : "link")) : "нет кабеля"}</span>`);
  chips.push(`<span class="chip click ${wifiIf ? "ok" : ""}" data-bport="wifi">Wi-Fi: ${wifiIf ? (wifiUp ? "активен" : "готов (выкл)") : "нет драйвера"}</span>`);
  chips.push(`<span class="chip click ${usbDevs.length || usbHostReady ? "ok" : ""}" data-bport="usb">USB-C: ${usbHubs.length ? `${usbHubs.length} хаб • ` : ""}${usbPeriphs.length} устр.${usbHostReady ? "" : " (нет host)"}</span>`);
  usbDevs.forEach((u) => {
    chips.push(`<span class="chip click ok" data-bport="usb">${esc(usbShortChipLabel(u))}</span>`);
  });
  if (Array.isArray(lastSys.leases) && lastSys.leases.length) {
    chips.push(`<span class="chip click ok" data-bport="lan">DHCP клиентов: ${lastSys.leases.length}</span>`);
  }
  $("board-conn-chips").innerHTML = chips.join("");
  document.querySelectorAll("[data-bport]").forEach((el) => {
    el.onclick = () => selectBoardPort(el.dataset.bport);
  });

  renderBoardInspector();
}

function selectBoardPort(port) {
  selectedBoardPort = port;
  document.querySelectorAll("#r28s-board-svg .board-port").forEach((g) => {
    g.classList.toggle("active", g.dataset.port === port);
  });
  document.querySelectorAll(".insp-pane").forEach((p) => {
    p.classList.toggle("active", p.id === "insp-" + port);
  });
  renderBoardInspector();
}

function renderBoardInspector() {
  const wanName = (currentCfg && currentCfg.wan_if) || "eth0";
  const lanName = (currentCfg && currentCfg.lan_if) || "eth1";
  const wifiName = (currentCfg && currentCfg.wifi_if) || "wlan0";
  const labels = {
    wan: `WAN (${wanName})`,
    lan: `LAN (${lanName} / br-lan)`,
    wifi: `Wi-Fi (${wifiName})`,
    usb: "USB-C (5V / OTG)",
    storage: "RK3528A / Storage",
  };
  $("insp-badge").textContent = labels[selectedBoardPort] || selectedBoardPort;
  if (!lastSys) { $("insp-live").textContent = "Загрузка телеметрии..."; return; }

  const fmtIf = (n) => {
    const i = ifaceByName(n);
    if (!i) return "интерфейс не найден";
    return `MAC: ${i.mac || "—"} | Драйвер: ${i.driver || "—"} | Статус: ${i.state} | ${i.speed > 0 ? i.speed + " Мбит" : "—"} | RX ${fmtBytes(i.rx_bytes)} / TX ${fmtBytes(i.tx_bytes)}`;
  };
  if (selectedBoardPort === "wan") {
    $("insp-live").textContent = fmtIf(wanName);
  } else if (selectedBoardPort === "lan") {
    $("insp-live").textContent = fmtIf(lanName);
    const leases = lastSys.leases || [];
    $("insp-lan-clients").textContent = leases.length
      ? "Подключены: " + leases.map((l) => `${l.host || "host"} (${l.ip})`).join(", ")
      : "DHCP-аренд пока нет";
  } else if (selectedBoardPort === "wifi") {
    $("insp-live").textContent = fmtIf(wifiName);
  } else if (selectedBoardPort === "usb") {
    const devs = Array.isArray(lastSys.usb_devices) ? lastSys.usb_devices : [];
    const rootHubs = Array.isArray(lastSys.usb_root_hubs) ? lastSys.usb_root_hubs : [];
    const hostReady = !!lastSys.usb_host_ready || rootHubs.length > 0;
    const hubs = devs.filter((u) => u.is_hub || u.category === "hub");
    const periphs = devs.filter((u) => !(u.is_hub || u.category === "hub"));

    const hs = $("insp-usb-host-status");
    if (hs) {
      hs.textContent = hostReady ? `USB Host готов (${rootHubs.length} root hub)` : "USB Host не активен";
      hs.className = "badge " + (hostReady ? "ok" : "err");
    }
    $("insp-live").textContent = `Root-хабов: ${rootHubs.length} | Внешних хабов: ${hubs.length} | Устройств: ${periphs.length}`;

    if (!devs.length) {
      $("insp-usb-list").innerHTML = `<div class="muted small">${hostReady
        ? "USB-контроллер активен, но внешние хабы и устройства не обнаружены. Подключите USB-C хаб с внешним питанием."
        : "USB Host контроллер не инициализирован (проверьте питание / хаб с внешним питанием и лог dmesg)."}</div>`;
    } else {
      const byPort = new Map();
      const childrenMap = new Map();
      devs.forEach((u) => {
        const p = u.port || u.id;
        byPort.set(p, u);
        const par = u.parent || "";
        if (!childrenMap.has(par)) childrenMap.set(par, []);
        childrenMap.get(par).push(u);
      });
      const roots = devs.filter((u) => !u.parent || !byPort.has(u.parent));
      const visited = new Set();

      const renderNode = (u) => {
        const p = u.port || u.id;
        if (visited.has(p)) return "";
        visited.add(p);
        const isHub = !!(u.is_hub || u.category === "hub");
        const kids = (childrenMap.get(p) || []).filter((c) => !visited.has(c.port || c.id));
        const tags = [];
        tags.push(`<span class="badge ${usbCatClass(u.category)}">${esc(usbCatLabel(u.category))}</span>`);
        if (u.id) tags.push(`<span class="badge">${esc(u.id)}</span>`);
        if (u.speed) tags.push(`<span class="badge">${esc(usbSpeedFmt(u.speed))}</span>`);
        if (u.max_power) tags.push(`<span class="badge">${esc(u.max_power)}</span>`);
        if (isHub) {
          const totalP = Number(u.hub_ports) || 0;
          tags.push(`<span class="badge ok">${kids.length}/${totalP} занято</span>`);
        }

        const resParts = [];
        if (Array.isArray(u.net_ifaces)) {
          u.net_ifaces.forEach((n) => {
            const ni = ifaceByName(n);
            const info = ni ? `${ni.state}${ni.ip ? " • " + ni.ip.split("/")[0] : ""}` : "down";
            const wifiBtn = u.category === "wifi"
              ? ` <button class="btn sm" data-usb-wifi="${esc(n)}">→ Wi-Fi</button>`
              : "";
            resParts.push(`<div class="usb-tags"><span class="badge ok">${esc(n)} (${esc(info)})</span><button class="btn sm" data-usb-wan="${esc(n)}">→ WAN</button>${wifiBtn}</div>`);
          });
        }
        if (Array.isArray(u.block_devs) && u.block_devs.length) {
          u.block_devs.forEach((b) => {
            resParts.push(`<div class="usb-meta">Диск: <strong>/dev/${esc(b.dev)}</strong>${b.size ? " • " + esc(b.size) : ""}${b.mounts ? " • " + esc(b.mounts) : ""}</div>`);
          });
        }
        if (Array.isArray(u.tty_devs) && u.tty_devs.length) {
          resParts.push(`<div class="usb-meta">Порты модема/Serial: ${u.tty_devs.map((t) => `<strong>/dev/${esc(t)}</strong>`).join(", ")}</div>`);
        }

        const meta = [];
        if (u.port) meta.push(`Порт: ${esc(u.port)}`);
        if (u.driver) meta.push(`Драйвер: ${esc(u.driver)}`);
        if (u.manufacturer) meta.push(esc(u.manufacturer));
        if (isHub && u.hub_ports) meta.push(`${esc(u.hub_ports)} порт.`);

        return `<div class="usb-node ${isHub ? "is-hub" : ""}">
          <div class="usb-node-head">
            <strong>${isHub ? "⊞ " : ""}${esc(u.product || "USB Device")}</strong>
            <span class="muted small">${esc(u.port || "")}</span>
          </div>
          <div class="usb-tags">${tags.join("")}</div>
          <div class="usb-meta">${meta.join(" • ") || "—"}</div>
          ${resParts.join("")}
          ${kids.length ? `<div class="usb-children">${kids.map(renderNode).join("")}</div>` : ""}
        </div>`;
      };

      $("insp-usb-list").innerHTML = roots.map(renderNode).join("");
      document.querySelectorAll("[data-usb-wan]").forEach((btn) => {
        btn.onclick = () => {
          $("cfg-wan-if").value = btn.dataset.usbWan;
          selectBoardPort("wan");
          toast(`WAN интерфейс: ${btn.dataset.usbWan} — нажмите «Сохранить и применить»`);
        };
      });
      document.querySelectorAll("[data-usb-wifi]").forEach((btn) => {
        btn.onclick = () => {
          if (!currentCfg) currentCfg = {};
          currentCfg.wifi_if = btn.dataset.usbWifi;
          if ($("cfg-wifi-if")) $("cfg-wifi-if").value = btn.dataset.usbWifi;
          selectBoardPort("wifi");
          toast(`Wi-Fi интерфейс: ${btn.dataset.usbWifi} — нажмите «Сохранить и применить»`);
        };
      });
    }
  } else if (selectedBoardPort === "storage") {
    const pct = lastSys.disk_total_mb ? Math.round((lastSys.disk_used_mb / lastSys.disk_total_mb) * 100) : 0;
    $("insp-live").textContent = `SoC: ${lastSys.temp_c ? lastSys.temp_c.toFixed(1) + " °C" : "—"} | Load: ${lastSys.load_avg}`;
    $("insp-storage-info").textContent = `microSD: ${lastSys.sd_present ? "есть" : "нет"} • eMMC: ${lastSys.emmc_present ? "есть" : "нет"} • Диск /: ${lastSys.disk_used_mb}/${lastSys.disk_total_mb} МБ (${pct}%)`;
    $("insp-disk-bar").style.width = Math.min(100, pct) + "%";
  }
}

async function loadDash() {
  try {
    const d = await api("/api/sysinfo");
    lastSys = d;
    $("sb-host").textContent = d.hostname + " • " + d.kernel;
    $("st-cpu").textContent = d.cpu_pct + "%";
    $("bar-cpu").style.width = Math.min(100, d.cpu_pct) + "%";
    const ramPct = d.mem_total_mb ? Math.round((d.mem_used_mb / d.mem_total_mb) * 100) : 0;
    $("st-ram").textContent = `${d.mem_used_mb}/${d.mem_total_mb} МБ`;
    $("bar-ram").style.width = Math.min(100, ramPct) + "%";
    const zPct = d.zram_total_mb ? Math.round((d.zram_used_mb / d.zram_total_mb) * 100) : 0;
    $("st-zram").textContent = `${d.zram_used_mb}/${d.zram_total_mb} МБ`;
    $("bar-zram").style.width = Math.min(100, zPct) + "%";
    $("st-temp").textContent = d.temp_c ? d.temp_c.toFixed(1) + " °C" : "—";
    $("st-uptime").textContent = "Uptime: " + fmtUptime(d.uptime_sec);
    $("st-meta").textContent = `Load: ${d.load_avg} | Диск: ${d.disk_used_mb}/${d.disk_total_mb} МБ | Conntrack: ${d.conntrack_count}/${d.conntrack_max}`;

    $("tbl-ifaces").innerHTML = (d.interfaces || []).map((i) =>
      `<tr><td><strong>${esc(i.name)}</strong></td><td>${esc(i.state)}</td><td>${esc(i.ip || "—")}</td><td>${i.speed > 0 ? esc(i.speed) + " Мбит" : "—"}</td><td>${fmtBytes(i.rx_bytes)} / ${fmtBytes(i.tx_bytes)}</td></tr>`
    ).join("");

    $("tbl-leases").innerHTML = (d.leases || []).length
      ? d.leases.map((l) => `<tr><td>${esc(l.host || "—")}</td><td>${esc(l.ip)}</td><td>${esc(l.mac)}</td></tr>`).join("")
      : `<tr><td colspan="3" class="muted">Нет активных DHCP-аренд</td></tr>`;

    $("st-services").innerHTML = Object.entries(d.services || {}).map(([k, v]) =>
      `<span class="chip ${v === "running" ? "ok" : ""}">${esc(k)}: ${esc(v)}</span>`
    ).join("");

    const usbDevs = Array.isArray(d.usb_devices) ? d.usb_devices : [];
    const usbHostReady = !!d.usb_host_ready || (Array.isArray(d.usb_root_hubs) && d.usb_root_hubs.length > 0);
    const usbHubs = usbDevs.filter((u) => u.is_hub || u.category === "hub").length;
    const usbBadge = $("dash-usb-badge");
    if (usbBadge) {
      usbBadge.textContent = usbHostReady
        ? (usbDevs.length ? `Host OK • ${usbHubs} хаб / ${usbDevs.length - usbHubs} устр.` : "Host OK • 0 устр.")
        : "Host выкл.";
      usbBadge.className = "badge " + (usbHostReady ? "ok" : "");
    }
    const usbTbl = $("tbl-usb");
    if (usbTbl) {
      usbTbl.innerHTML = usbDevs.length
        ? usbDevs.map((u) => {
          const depth = Math.max(0, Number(u.depth) || 0);
          const prefix = depth > 0 ? "↳ ".repeat(Math.min(depth, 4)) : "";
          const res = usbDeviceResourceSummary(u);
          const drv = [u.driver || "", res].filter(Boolean).join(" • ") || "—";
          const sp = [usbSpeedFmt(u.speed), u.max_power || ""].filter((x) => x && x !== "—").join(" / ") || "—";
          return `<tr class="usb-row-click" data-open-usb="1"><td><code>${esc(prefix + (u.port || "—"))}</code></td><td><strong>${esc(u.product || "USB Device")}</strong> <span class="muted small">${esc(u.id || "")}</span></td><td><span class="badge ${usbCatClass(u.category)}">${esc(usbCatLabel(u.category))}</span></td><td>${esc(sp)}</td><td>${esc(drv)}</td></tr>`;
        }).join("")
        : `<tr><td colspan="5" class="muted">${usbHostReady ? "USB Host активен, внешние хабы и устройства не подключены" : "USB Host не активен"}</td></tr>`;
      usbTbl.querySelectorAll("[data-open-usb]").forEach((tr) => {
        tr.onclick = () => { switchTab("net"); selectBoardPort("usb"); };
      });
    }

    renderBoardVisual();
  } catch (e) {
    toast(e.message, true);
  }
}

/* ==================== ANDROID APK SANDBOX ==================== */
function renderAndroid(st) {
  $("and-docker").textContent = st.docker_running
    ? `запущен${st.docker_version ? " (v" + st.docker_version + ")" : ""}`
    : (st.cgroups_mounted === false ? "остановлен (cgroups не смонтированы!)" : "остановлен");
  const dHint = $("and-docker-hint");
  if (dHint) {
    dHint.textContent = st.docker_running
      ? `Docker готов${st.docker_version ? " v" + st.docker_version : ""}${st.cgroups_mounted ? " • cgroups v2 OK" : ""}`
      : `Docker недоступен${st.cgroups_mounted === false ? " (нет cgroups v2)" : ""} — нажмите «Запустить Docker»`;
    dHint.style.color = st.docker_running ? "#7ae5b1" : "#f5a623";
  }
  $("and-state").textContent = st.container_state;
  $("and-mem").textContent = st.mem_used_mb ? st.mem_used_mb + " МБ" : "0 МБ";
  $("and-adb").textContent = st.adb_state + (st.boot_completed ? " (готов)" : "");
  $("and-tun").textContent = st.tun_if || "нет (VPN не активен)";
  $("and-microg").textContent = (st.microg_installed ? "установлен" : "нет") + " / " + (st.signature_spoofing || "—");
  $("route-enabled").checked = !!st.route_enabled;
  $("route-mode").value = st.route_mode || "all";
  $("route-ips").value = (st.route_ips || []).join(", ");

  const list = $("apk-list");
  if (!st.apks || !st.apks.length) {
    list.innerHTML = `<div class="muted small">Сторонние APK не установлены</div>`;
  } else {
    list.innerHTML = "";
    st.apks.forEach((pkg) => {
      const row = document.createElement("div");
      row.className = "apk-item";
      const name = document.createElement("span");
      name.textContent = pkg;
      const btns = document.createElement("div");
      btns.className = "row gap";
      btns.style.marginTop = "0";
      const bRun = document.createElement("button");
      bRun.className = "btn sm primary";
      bRun.textContent = "Открыть";
      bRun.onclick = async () => {
        try { await api("/api/android/app", { method: "POST", body: { action: "launch", package: pkg } }); toast("Запущено: " + pkg); setTimeout(refreshScreen, 800); }
        catch (e) { toast(e.message, true); }
      };
      const bDel = document.createElement("button");
      bDel.className = "btn sm danger";
      bDel.textContent = "Удалить";
      bDel.onclick = async () => {
        if (!confirm("Удалить " + pkg + "?")) return;
        try { await api("/api/android/app", { method: "POST", body: { action: "uninstall", package: pkg } }); toast("Удалено"); loadAndroid(); }
        catch (e) { toast(e.message, true); }
      };
      btns.append(bRun, bDel);
      row.append(name, btns);
      list.append(row);
    });
  }
}

async function loadAndroid() {
  try {
    const st = await api("/api/android/status");
    renderAndroid(st);
    if (st.adb_state === "connected") refreshScreen();
  } catch (e) { toast(e.message, true); }
}

function refreshScreen() {
  const img = $("and-screen");
  const hint = $("and-screen-hint");
  img.src = "/api/android/screen?t=" + Date.now();
  img.onload = () => hint.classList.add("hidden");
  img.onerror = () => hint.classList.remove("hidden");
}

function screenCoords(ev) {
  const img = $("and-screen");
  const r = img.getBoundingClientRect();
  return {
    x: Math.max(0, Math.round(((ev.clientX - r.left) / r.width) * (img.naturalWidth || 540))),
    y: Math.max(0, Math.round(((ev.clientY - r.top) / r.height) * (img.naturalHeight || 960))),
  };
}

async function uploadAPK(file) {
  if (!file) { toast("Выбери .apk файл", true); return; }
  const fd = new FormData();
  fd.append("apk", file);
  toast("Установка " + file.name + "...");
  try {
    const res = await api("/api/android/apk", { method: "POST", body: fd });
    toast("Установлено: " + (res.output || "OK"));
    loadAndroid();
  } catch (e) { toast(e.message, true); }
}

/* ==================== VPN CLIENT (src.rar UI) ==================== */
async function loadVPNClient() {
  try {
    vcData = await api("/api/vpnclient/state");
    renderVPNClient();
  } catch (e) { toast(e.message, true); }
}

function closeMoreMenus() {
  document.querySelectorAll(".more-menu").forEach((m) => m.remove());
}

function renderVPNClient() {
  if (!vcData || !vcData.store) return;
  const st = vcData.store;
  const bar = $("vpn-status-bar");
  const on = !!vcData.running;
  bar.classList.toggle("on", on);
  bar.classList.toggle("off", !on);
  $("vpn-bar-state").textContent = on ? window.t("connected") : window.t("disconnected");
  $("vpn-bar-state").className = "badge " + (on ? "ok" : "");
  $("vpn-bar-node").textContent = on && vcData.active_name ? ` • ${vcData.active_name} (${vcData.active_host})` : "";
  $("btn-vpn-bar-disc").classList.toggle("hidden", !on);

  renderManualProfiles(st);
  renderSubscriptions(st);
  renderVCSettings(st.settings || {});
  renderVCCores(vcData.cores || []);
  renderRouteProfiles(st);
  renderZapret(st.zapret || {});
}

function renderManualProfiles(st) {
  const q = ($("vc-man-filter").value || "").toLowerCase().trim();
  const sortBy = $("vc-man-sort").value;
  let rows = (st.manual_profiles || []).filter((p) =>
    !q || `${p.name} ${p.host} ${p.protocol} ${p.transport}`.toLowerCase().includes(q)
  );
  rows = rows.slice().sort((a, b) => {
    if (sortBy === "ping") return (a.ping_ok ? a.ping_ms : 99999) - (b.ping_ok ? b.ping_ms : 99999);
    return String(a[sortBy] || "").localeCompare(String(b[sortBy] || ""));
  });
  const tbody = $("vc-man-tbody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">Список пуст — добавьте ссылку выше</td></tr>`;
    return;
  }
  tbody.innerHTML = "";
  rows.forEach((p) => {
    const active = vcData.running && st.active_profile_id === p.id;
    const tr = document.createElement("tr");
    if (active) tr.className = "connected";
    const pingTxt = p.ping_ok ? `${p.ping_ms} мс` : (p.ping_ms === 0 ? "—" : "fail");
    tr.innerHTML = `
      <td><strong>${esc(p.name)}</strong><div class="small muted">${esc(p.protocol.toUpperCase())} • ${esc(p.engine)}${p.auto_start ? " • авто" : ""}</div></td>
      <td class="small">${esc(p.host)}:${esc(p.port)}</td>
      <td class="small">${esc(p.transport)} / ${esc(p.security)}</td>
      <td class="small">${esc(pingTxt)}</td>
      <td><span class="badge ${active ? "ok" : ""}">${active ? "Подключено" : "Отключено"}</span></td>
      <td></td>
    `;
    const tdAct = tr.lastElementChild;
    const wrap = document.createElement("div");
    wrap.className = "row wrap gap";
    wrap.style.marginTop = "0";

    const bConn = document.createElement("button");
    bConn.className = "btn sm " + (active ? "danger" : "primary");
    bConn.textContent = active ? "Откл." : "Подкл.";
    bConn.onclick = async () => {
      try {
        await api("/api/vpnclient/manual", { method: "POST", body: { action: active ? "disconnect" : "connect", id: p.id } });
        toast(active ? "Отключено" : "Подключено: " + p.name);
        loadVPNClient();
      } catch (e) { toast(e.message, true); }
    };

    const bPing = document.createElement("button");
    bPing.className = "btn sm";
    bPing.textContent = "Ping";
    bPing.onclick = async () => {
      try {
        const r = await api("/api/vpnclient/manual", { method: "POST", body: { action: "ping", id: p.id } });
        toast(r.ping_ok ? `Ping ${p.name}: ${r.ping_ms} мс` : `Ping ${p.name}: недоступен`, !r.ping_ok);
        loadVPNClient();
      } catch (e) { toast(e.message, true); }
    };

    const mWrap = document.createElement("div");
    mWrap.className = "more-wrap";
    const bMore = document.createElement("button");
    bMore.className = "btn sm";
    bMore.textContent = "…";
    bMore.onclick = (ev) => {
      ev.stopPropagation();
      closeMoreMenus();
      const menu = document.createElement("div");
      menu.className = "more-menu";
      const items = [
        ["Копировать ссылку", "", () => { navigator.clipboard?.writeText(p.uri || "").catch(() => {}); toast("Скопировано"); }],
        ["Дублировать", "", async () => { await api("/api/vpnclient/manual", { method: "POST", body: { action: "duplicate", id: p.id } }); loadVPNClient(); }],
        [p.auto_start ? "Убрать автозапуск" : "Автозапуск", "", async () => { await api("/api/vpnclient/manual", { method: "POST", body: { action: "autostart", id: p.id } }); loadVPNClient(); }],
        ["Удалить", "danger-txt", async () => { if (confirm("Удалить " + p.name + "?")) { await api("/api/vpnclient/manual", { method: "POST", body: { action: "remove", id: p.id } }); loadVPNClient(); } }],
      ];
      items.forEach(([label, cls, fn]) => {
        const b = document.createElement("button");
        b.textContent = label;
        if (cls) b.className = cls;
        b.onclick = () => { closeMoreMenus(); fn(); };
        menu.appendChild(b);
      });
      mWrap.appendChild(menu);
    };
    mWrap.appendChild(bMore);
    wrap.append(bConn, bPing, mWrap);
    tdAct.appendChild(wrap);
    tbody.appendChild(tr);
  });
}

function renderSubscriptions(st) {
  const subs = st.subscriptions || [];
  const sel = $("vc-sub-select");
  const curVal = sel.value;
  sel.innerHTML = subs.length
    ? subs.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${(s.nodes || []).length})</option>`).join("")
    : `<option value="">Нет подписок</option>`;
  if (curVal && subs.some((s) => s.id === curVal)) sel.value = curVal;

  const sub = subs.find((s) => s.id === sel.value) || subs[0];
  const tbody = $("vc-sub-tbody");
  if (!sub) {
    $("vc-sub-meta").textContent = "";
    $("vc-sub-page").textContent = "0 / 0";
    tbody.innerHTML = `<tr><td colspan="5" class="muted">Добавьте URL подписки выше</td></tr>`;
    return;
  }
  $("vc-sub-meta").textContent = `Статус: ${sub.status} • Обновлено: ${sub.synced_at || "—"}`;
  const q = ($("vc-sub-filter").value || "").toLowerCase().trim();
  const nodes = (sub.nodes || []).filter((n) => !q || `${n.name} ${n.host} ${n.protocol}`.toLowerCase().includes(q));
  const size = Number($("vc-sub-size").value) || 10;
  const pages = Math.max(1, Math.ceil(nodes.length / size));
  if (subPage > pages) subPage = pages;
  if (subPage < 1) subPage = 1;
  $("vc-sub-page").textContent = `${subPage} / ${pages} (${nodes.length})`;
  const slice = nodes.slice((subPage - 1) * size, subPage * size);

  if (!slice.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">Серверов нет</td></tr>`;
    return;
  }
  tbody.innerHTML = "";
  slice.forEach((n) => {
    const active = vcData.running && st.active_profile_id === n.id;
    const tr = document.createElement("tr");
    if (active) tr.className = "connected";
    tr.innerHTML = `
      <td><strong>[${esc(n.protocol.toUpperCase())}] ${esc(n.name)}</strong><div class="small muted">${esc(n.host)}:${esc(n.port)}</div></td>
      <td class="small">${esc(n.transport)} / ${esc(n.security)}</td>
      <td><span class="badge ${active ? "ok" : ""}">${active ? "Подключено" : "Отключено"}</span></td>
      <td class="small">${n.ping_ok ? n.ping_ms + " мс" : "—"}</td>
      <td></td>
    `;
    const td = tr.lastElementChild;
    const wrap = document.createElement("div");
    wrap.className = "row gap";
    wrap.style.marginTop = "0";
    const bConn = document.createElement("button");
    bConn.className = "btn sm " + (active ? "danger" : "primary");
    bConn.textContent = active ? "Откл." : "Подкл.";
    bConn.onclick = async () => {
      try {
        await api("/api/vpnclient/sub", { method: "POST", body: { action: active ? "disconnect" : "connect-node", sub_id: sub.id, node_id: n.id } });
        toast(active ? "Отключено" : "Подключено: " + n.name);
        loadVPNClient();
      } catch (e) { toast(e.message, true); }
    };
    const bPing = document.createElement("button");
    bPing.className = "btn sm";
    bPing.textContent = "Ping";
    bPing.onclick = async () => {
      try {
        const r = await api("/api/vpnclient/sub", { method: "POST", body: { action: "ping-node", sub_id: sub.id, node_id: n.id } });
        toast(r.ping_ok ? `${r.ping_ms} мс` : "недоступен", !r.ping_ok);
        loadVPNClient();
      } catch (e) { toast(e.message, true); }
    };
    wrap.append(bConn, bPing);
    td.appendChild(wrap);
    tbody.appendChild(tr);
  });
}

function renderVCSettings(s) {
  $("vc-set-engine").value = s.engine || "sing-box";
  $("vc-set-scope").value = s.route_scope || "shared";
  $("vc-set-routelan").checked = !!s.route_lan;
  $("vc-set-dnshijack").checked = s.dns_hijack !== false;
  $("vc-set-socks").value = s.socks_port || 10808;
  $("vc-set-http").value = s.http_port || 10809;
  $("vc-set-tproxy").value = s.tproxy_port || 12345;
  $("vc-set-dnsport").value = s.dns_port || 1053;
  $("vc-set-ds").value = s.domain_strategy || "IPIfNonMatch";
  $("vc-set-priv").value = s.private_outbound || "direct";
  $("vc-set-dns").value = s.dns_servers || "1.1.1.1, 8.8.8.8";
  $("vc-set-stack").value = s.tun_stack || "system";
  $("vc-set-mtu").value = String(s.tun_mtu || 1500);
  $("vc-set-autoif").checked = s.auto_detect_iface !== false;
  $("vc-set-strict").checked = !!s.tun_strict_route;
}

function renderVCCores(cores) {
  $("vc-cores-tbody").innerHTML = cores.map((c) => `
    <tr>
      <td><strong>${esc(c.name)}</strong></td>
      <td><span class="badge ${c.installed ? "ok" : "err"}">${c.installed ? (c.running ? "работает" : "установлен") : "нет"}</span></td>
      <td class="small muted">${esc(c.version || "—")}</td>
    </tr>
  `).join("");
}

function renderRouteProfiles(st) {
  const list = st.route_profiles || [];
  if (!list.some((r) => r.id === rpEditId) && list.length) rpEditId = st.active_route_id || list[0].id;
  const tbody = $("rp-list-tbody");
  tbody.innerHTML = "";
  list.forEach((rp) => {
    const isAct = rp.id === st.active_route_id;
    const tr = document.createElement("tr");
    if (isAct) tr.className = "connected";
    tr.innerHTML = `<td><strong>${esc(rp.name)}</strong></td><td>${esc(rp.final)}</td><td>${isAct ? '<span class="badge ok">Активен</span>' : "—"}</td><td></td>`;
    const wrap = document.createElement("div");
    wrap.className = "row gap";
    wrap.style.marginTop = "0";
    const bEdit = document.createElement("button");
    bEdit.className = "btn sm";
    bEdit.textContent = "Изменить";
    bEdit.onclick = () => { rpEditId = rp.id; renderRouteProfiles(st); };
    wrap.appendChild(bEdit);
    if (!isAct) {
      const bAct = document.createElement("button");
      bAct.className = "btn sm primary";
      bAct.textContent = "Активировать";
      bAct.onclick = async () => { await api("/api/vpnclient/routes", { method: "POST", body: { action: "activate", id: rp.id } }); loadVPNClient(); };
      wrap.appendChild(bAct);
    }
    if (list.length > 1) {
      const bDel = document.createElement("button");
      bDel.className = "btn sm danger";
      bDel.textContent = "Удалить";
      bDel.onclick = async () => { if (confirm("Удалить профиль?")) { await api("/api/vpnclient/routes", { method: "POST", body: { action: "remove", id: rp.id } }); loadVPNClient(); } };
      wrap.appendChild(bDel);
    }
    tr.lastElementChild.appendChild(wrap);
    tbody.appendChild(tr);
  });

  const cur = list.find((r) => r.id === rpEditId) || list[0];
  if (!cur) return;
  $("rp-edit-badge").textContent = cur.name;
  $("rp-edit-name").value = cur.name;
  $("rp-edit-final").value = cur.final || "proxy";
  $("rp-direct").value = cur.direct || "";
  $("rp-proxy").value = cur.proxy || "";
  $("rp-block").value = cur.block || "";
  advRules = Array.isArray(cur.advanced) ? JSON.parse(JSON.stringify(cur.advanced)) : [];
  advSel = advRules.length ? 0 : -1;
  renderAdvRules();
}

function syncAdvFromEditor() {
  if (advSel < 0 || !advRules[advSel]) return;
  const r = advRules[advSel];
  r.name = $("adv-rule-name").value;
  r.outbound = $("adv-rule-out").value;
  const suf = $("adv-rule-suffix").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const cid = $("adv-rule-cidr").value.split("\n").map((s) => s.trim()).filter(Boolean);
  if (suf.length) r.domain_suffix = suf; else delete r.domain_suffix;
  if (cid.length) r.ip_cidr = cid; else delete r.ip_cidr;
}

function renderAdvRules() {
  const list = $("rp-adv-list");
  list.innerHTML = "";
  advRules.forEach((r, i) => {
    const b = document.createElement("button");
    b.className = i === advSel ? "active" : "";
    b.textContent = r.name || `Rule ${i + 1}`;
    b.onclick = () => { syncAdvFromEditor(); advSel = i; renderAdvRules(); };
    list.appendChild(b);
  });
  const r = advRules[advSel];
  if (!r) {
    $("adv-rule-name").value = "";
    $("adv-rule-out").value = "proxy";
    $("adv-rule-suffix").value = "";
    $("adv-rule-cidr").value = "";
    $("rp-adv-preview").textContent = "[]";
    return;
  }
  $("adv-rule-name").value = r.name || "";
  $("adv-rule-out").value = r.outbound || "proxy";
  $("adv-rule-suffix").value = (r.domain_suffix || []).join("\n");
  $("adv-rule-cidr").value = (r.ip_cidr || []).join("\n");
  $("rp-adv-preview").textContent = JSON.stringify(r, null, 2);
}

function renderZapret(z) {
  const inst = !!vcData.zapret_installed;
  $("zp-status-badge").textContent = inst ? `установлен (${vcData.zapret_version})` : "nfqws2 не установлен (доступен sing-box)";
  $("zp-status-badge").className = "badge " + (inst ? "ok" : "");
  $("zp-auto").checked = !!z.auto_start;
  $("zp-fw").checked = z.apply_fw !== false;
  $("zp-no6").checked = z.disable_ipv6 !== false;
  $("zp-icmp").checked = z.filter_icmp !== false;
  $("zp-tcp").value = z.tcp_ports || "80,443";
  $("zp-udp").value = z.udp_ports || "443";
  $("zp-flow").value = z.flow_offload || "donttouch";
  $("zp-mode").value = z.mode_filter || "hostlist";

  const drawSimpleList = (elId, arr, action, listName) => {
    const el = $(elId);
    if (!arr || !arr.length) { el.innerHTML = `<div class="muted small">Пусто</div>`; return; }
    el.innerHTML = "";
    arr.forEach((v) => {
      const row = document.createElement("div");
      row.className = "tile-item";
      row.innerHTML = `<span>${esc(v)}</span>`;
      const b = document.createElement("button");
      b.className = "btn sm danger";
      b.textContent = "×";
      b.onclick = async () => { await api("/api/vpnclient/zapret", { method: "POST", body: { action, entry: v, list: listName } }); loadVPNClient(); };
      row.appendChild(b);
      el.appendChild(row);
    });
  };
  drawSimpleList("zp-hosts-list", z.hosts_user, "del-host", "user");
  drawSimpleList("zp-ips-list", z.ipset_user, "del-ip", "user");

  const allStrats = BUILTIN_ZAPRET_STRATS.concat(z.custom_strategies || []);
  const sList = $("zp-strat-list");
  sList.innerHTML = "";
  allStrats.forEach((s) => {
    const isAct = z.active_strategy === s.id;
    const isFav = (z.favorites || []).includes(s.id);
    const isCustom = s.id.startsWith("custom-");
    const row = document.createElement("div");
    row.className = "tile-item" + (isAct ? " active" : "");
    row.innerHTML = `<div><strong>${esc(s.name)}</strong><div class="small muted">${esc(s.desc || s.args)}</div></div>`;
    const btns = document.createElement("div");
    btns.className = "row gap";
    btns.style.marginTop = "0";
    const bSel = document.createElement("button");
    bSel.className = "btn sm " + (isAct ? "accent" : "primary");
    bSel.textContent = isAct ? "Выбрана" : "Выбрать";
    bSel.onclick = async () => { await api("/api/vpnclient/zapret", { method: "POST", body: { action: "strat-select", id: s.id } }); loadVPNClient(); };
    const bFav = document.createElement("button");
    bFav.className = "btn sm";
    bFav.textContent = isFav ? "★" : "☆";
    bFav.onclick = async () => { await api("/api/vpnclient/zapret", { method: "POST", body: { action: "strat-fav", id: s.id } }); loadVPNClient(); };
    btns.append(bSel, bFav);
    if (isCustom) {
      const bDel = document.createElement("button");
      bDel.className = "btn sm danger";
      bDel.textContent = "×";
      bDel.onclick = async () => { await api("/api/vpnclient/zapret", { method: "POST", body: { action: "strat-delete", id: s.id } }); loadVPNClient(); };
      btns.appendChild(bDel);
    }
    row.appendChild(btns);
    sList.appendChild(row);
  });
}

async function loadNativeVPN() {
  try {
    const v = await api("/api/vpn");
    $("cfg-wg").value = v.wg_conf || "";
    $("cfg-awg").value = v.awg_conf || "";
    $("cfg-sb").value = v.singbox_conf || "";
    $("cfg-ovpn").value = v.ovpn_conf || "";
    if ($("cfg-oc")) $("cfg-oc").value = v.openconnect_conf || "";
    const setBadge = (id, on, extra = "") => {
      const el = $(id);
      if (!el) return;
      el.textContent = (on ? "активен" : "выключен") + extra;
      el.classList.toggle("ok", !!on);
    };
    setBadge("badge-wg", v.wg_up);
    setBadge("badge-awg", v.awg_up, v.awg_available ? "" : " (модуль не собран)");
    setBadge("badge-sb", v.singbox_up);
    setBadge("badge-ovpn", v.ovpn_up);
    setBadge("badge-oc", v.openconnect_up, v.openconnect_available === false ? " (не установлен)" : "");
  } catch (e) { toast(e.message, true); }
}

function renderPortForwards() {
  const pf = (currentCfg && currentCfg.port_forwards) || [];
  $("tbl-pf").innerHTML = pf.length
    ? pf.map((p, idx) => `<tr><td>${esc(p.proto)}</td><td>${esc(p.ext_port)}</td><td>${esc(p.dest_ip)}</td><td>${esc(p.dest_port)}</td><td><button class="btn sm danger" data-del-pf="${idx}">×</button></td></tr>`).join("")
    : `<tr><td colspan="5" class="muted">Нет правил</td></tr>`;
  document.querySelectorAll("[data-del-pf]").forEach((b) => {
    b.onclick = () => {
      currentCfg.port_forwards.splice(Number(b.dataset.delPf), 1);
      renderPortForwards();
    };
  });
}

function populateWiFiChannels(band, currentCh) {
  const sel = $("cfg-wifi-ch");
  if (!sel) return;
  const opts = [{ v: 0, l: "Auto (ACS)" }];
  if (band === "5g") {
    const chs5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
    chs5.forEach((c) => {
      const dfs = (c >= 52 && c <= 144) ? " (DFS)" : "";
      opts.push({ v: c, l: `${c} — ${5000 + c * 5} МГц${dfs}` });
    });
  } else {
    for (let c = 1; c <= 13; c++) {
      opts.push({ v: c, l: `${c} — ${2407 + c * 5} МГц` });
    }
  }
  sel.innerHTML = opts.map((o) => `<option value="${o.v}">${esc(o.l)}</option>`).join("");
  const target = String(currentCh == null ? (band === "5g" ? 36 : 6) : currentCh);
  sel.value = opts.some((o) => String(o.v) === target) ? target : "0";
}

function syncWiFiBandUI() {
  const band = $("cfg-wifi-band").value;
  const wSel = $("cfg-wifi-width");
  const stdSel = $("cfg-wifi-std");
  if (wSel) {
    Array.from(wSel.options).forEach((o) => {
      const val = Number(o.value);
      o.disabled = band === "2.4g" && val > 40;
    });
    if (band === "2.4g" && Number(wSel.value) > 40) wSel.value = "20";
  }
  if (stdSel) {
    Array.from(stdSel.options).forEach((o) => {
      o.disabled = band === "2.4g" && o.value === "ac";
    });
    if (band === "2.4g" && stdSel.value === "ac") stdSel.value = "n";
  }
}

function renderWiFiMacList() {
  const box = $("wifi-mac-list");
  if (!box) return;
  if (!wifiMacList.length) {
    box.innerHTML = `<div class="muted small">Список пуст</div>`;
    return;
  }
  box.innerHTML = wifiMacList.map((m, idx) =>
    `<div class="tile-item"><span><code>${esc(m)}</code></span><button type="button" class="btn sm danger" data-del-mac="${idx}">×</button></div>`
  ).join("");
  box.querySelectorAll("[data-del-mac]").forEach((b) => {
    b.onclick = () => {
      wifiMacList.splice(Number(b.dataset.delMac), 1);
      renderWiFiMacList();
    };
  });
}

async function loadWiFiStatus() {
  try {
    const st = await api("/api/wifi/status");
    const badge = $("wifi-live-status");
    const ifSel = $("cfg-wifi-if-sel");
    const ifaces = Array.isArray(st.interfaces) ? st.interfaces : [];
    if (badge) {
      if (!ifaces.length) {
        badge.textContent = "Wi-Fi адаптер не найден";
        badge.className = "badge";
      } else {
        badge.textContent = st.hostapd_running ? `AP активна (${ifaces.length} адапт. • ${st.reg_country || "—"})` : `Адаптер готов (${ifaces.length} • AP выкл.)`;
        badge.className = "badge " + (st.hostapd_running ? "ok" : "");
      }
    }
    if (ifSel) {
      const cur = $("cfg-wifi-if").value || "wlan0";
      ifSel.innerHTML = ifaces.length
        ? ifaces.map((i) => `<option value="${esc(i.name)}">${esc(i.name)} (${esc(i.driver || "phy")}${i.supports_5g ? ", 2.4/5G" : ", 2.4G"})</option>`).join("")
        : `<option value="wlan0">wlan0 (нет драйвера)</option>`;
      if (ifaces.some((i) => i.name === cur)) ifSel.value = cur;
    }
    const clients = Array.isArray(st.clients) ? st.clients : [];
    const cTbl = $("tbl-wifi-clients");
    if (cTbl) {
      cTbl.innerHTML = clients.length
        ? clients.map((c) => `<tr><td><strong>${esc(c.host || c.ip || "—")}</strong><div class="muted small"><code>${esc(c.mac)}</code></div></td><td>${esc(c.signal || "—")}</td><td>${esc(c.tx_rate || "—")}</td><td><button type="button" class="btn sm danger" data-blk-mac="${esc(c.mac)}">Блок MAC</button></td></tr>`).join("")
        : `<tr><td colspan="4" class="muted">Нет подключённых Wi-Fi клиентов</td></tr>`;
      cTbl.querySelectorAll("[data-blk-mac]").forEach((b) => {
        b.onclick = () => {
          const mac = b.dataset.blkMac.toUpperCase();
          if (!wifiMacList.includes(mac)) wifiMacList.push(mac);
          if ($("cfg-wifi-mac-mode").value === "disabled") $("cfg-wifi-mac-mode").value = "deny";
          renderWiFiMacList();
          toast(`MAC ${mac} добавлен в чёрный список — нажмите «Сохранить и применить»`);
        };
      });
    }
    const hLog = $("wifi-hostapd-log");
    if (hLog) hLog.textContent = st.hostapd_log || "(лог hostapd пока пуст)";
  } catch (e) {
    if ($("wifi-live-status")) $("wifi-live-status").textContent = e.message;
  }
}

async function runWiFiScan() {
  const iface = ($("cfg-wifi-if").value || "wlan0").trim();
  const sTbl = $("tbl-wifi-scan");
  if (sTbl) sTbl.innerHTML = `<tr><td colspan="4" class="muted">Сканирование ${esc(iface)}...</td></tr>`;
  try {
    const r = await api("/api/wifi/scan", { method: "POST", body: { iface } });
    const rec = $("wifi-rec-ch");
    if (rec) {
      rec.innerHTML = `<span class="chip click ok" data-pick-ch="2.4g:${esc(r.recommended_24g || 6)}">Свободный 2.4G: кан. ${esc(r.recommended_24g || 6)}</span>` +
        `<span class="chip click ok" data-pick-ch="5g:${esc(r.recommended_5g || 36)}">Свободный 5G: кан. ${esc(r.recommended_5g || 36)}</span>`;
      rec.querySelectorAll("[data-pick-ch]").forEach((el) => {
        el.onclick = () => {
          const [b, ch] = el.dataset.pickCh.split(":");
          $("cfg-wifi-band").value = b;
          syncWiFiBandUI();
          populateWiFiChannels(b, Number(ch));
          toast(`Выбран канал ${ch} (${b}) — нажмите «Сохранить и применить»`);
        };
      });
    }
    const nets = Array.isArray(r.networks) ? r.networks : [];
    if (sTbl) {
      sTbl.innerHTML = nets.length
        ? nets.map((n) => `<tr><td>${esc(n.ssid)}<div class="muted small">${esc(n.bssid)}</div></td><td>${esc(n.channel)} (${esc(n.band)})</td><td>${esc(n.signal_dbm)} dBm</td><td>${esc(n.security)}</td></tr>`).join("")
        : `<tr><td colspan="4" class="muted">${esc(r.warning || "Сетей не обнаружено")}</td></tr>`;
    }
  } catch (e) {
    if (sTbl) sTbl.innerHTML = `<tr><td colspan="4" class="muted">${esc(e.message)}</td></tr>`;
  }
}

function renderDocker(d) {
  if (!d) return;
  const badge = $("dk-badge");
  const meta = $("dk-meta");
  const auto = $("dk-autostart");
  const tb = $("tbl-dk-containers");
  const log = $("dk-log");
  if (badge) {
    badge.textContent = d.running ? `Запущен${d.version ? " v" + d.version : ""}` : "Остановлен";
    badge.className = "badge " + (d.running ? "ok" : "");
  }
  if (meta) {
    meta.textContent = `cgroups v2: ${d.cgroups_mounted ? "OK" : "НЕТ"} • containerd: ${d.containerd_running ? "OK" : "выкл."} • драйвер: ${d.storage_driver || "overlay2"} • контейнеров: ${d.containers_running || 0}/${d.containers_total || 0} • образов: ${d.images_count || 0}${d.disk_usage ? " • " + d.disk_usage : ""}`;
  }
  if (auto) auto.checked = !!d.autostart;
  const dHint = $("and-docker-hint");
  if (dHint) {
    dHint.textContent = d.running
      ? `Docker готов${d.version ? " v" + d.version : ""}${d.cgroups_mounted ? " • cgroups v2 OK" : ""}`
      : `Docker остановлен${d.cgroups_mounted ? "" : " (нет cgroups v2)"} — нажмите «Запустить Docker»`;
    dHint.style.color = d.running ? "#7ae5b1" : "#f5a623";
  }
  if (tb) {
    const cs = Array.isArray(d.containers) ? d.containers : [];
    tb.innerHTML = cs.length
      ? cs.map((c) => `<tr><td><strong>${esc(c.name)}</strong><div class="muted small"><code>${esc((c.id || "").slice(0, 12))}</code></div></td><td class="small">${esc(c.image)}</td><td><span class="badge ${c.state === "running" ? "ok" : ""}">${esc(c.state)}</span></td><td class="small muted">${esc(c.status)}</td></tr>`).join("")
      : `<tr><td colspan="4" class="muted">${d.running ? "Контейнеры пока не созданы" : "Docker остановлен"}</td></tr>`;
  }
  if (log) log.textContent = d.log_tail || "(лог Docker пуст)";
}

async function loadDocker() {
  try {
    const d = await api("/api/docker/status");
    renderDocker(d);
  } catch (e) {
    if ($("dk-meta")) $("dk-meta").textContent = e.message;
  }
}

async function runDockerAction(action, label) {
  toast(`Docker: ${label}...`);
  try {
    const d = await api("/api/docker/action", { method: "POST", body: { action } });
    renderDocker(d);
    toast(`Docker: ${label} — OK`);
    if ($("tab-android") && $("tab-android").classList.contains("active")) loadAndroid();
  } catch (e) {
    toast(e.message, true);
    loadDocker();
  }
}

function populateProviderSelect() {
  const sel = $("sec-prov-select");
  if (!sel || sel.options.length > 0) return;
  sel.innerHTML = IPFIRE_IDS_PROVIDERS.map((p) =>
    `<option value="${esc(p.id)}">${esc(p.name)}${p.reqSub ? " [ключ]" : ""}</option>`
  ).join("");
  const updDesc = () => {
    const p = IPFIRE_IDS_PROVIDERS.find((x) => x.id === sel.value);
    const el = $("sec-prov-desc");
    if (el && p) el.textContent = `${p.cat}: ${p.desc}${p.reqSub ? " — требуется код подписки/Oinkcode." : " — бесплатный доступ."}`;
  };
  sel.onchange = updDesc;
  updDesc();
}

function renderProvidersTable(feeds) {
  populateProviderSelect();
  const tb = $("tbl-sec-providers");
  if (!tb) return;
  const per = (feeds && feeds.providers && feeds.providers.per_provider) || {};
  if (!selProviders.length) {
    tb.innerHTML = `<tr><td colspan="6" class="muted">Провайдеры не выбраны — добавьте провайдера ниже или нажмите «Рекомендуемые IPFire»</td></tr>`;
    return;
  }
  tb.innerHTML = selProviders.map((p, idx) => {
    const meta = IPFIRE_IDS_PROVIDERS.find((x) => x.id === p.id) || { name: p.id, cat: "IPS", reqSub: false };
    const st = per[p.id] || {};
    const statsTxt = st.status === "download_failed"
      ? "ошибка загрузки"
      : (st.status === "code_required" ? "нужен код" : `${st.rules || 0} пр. / ${st.ips || 0} IP / ${st.domains || 0} дом.`);
    return `<tr>
      <td><strong>${esc(meta.name)}</strong><div class="muted small"><code>${esc(p.id)}</code> • ${esc(meta.cat)}${p.subscription_code ? " • ключ задан" : ""}</div></td>
      <td><button type="button" class="btn sm" data-p-mon="${idx}">${p.monitor_only ? "IDS (лог)" : "IPS (блок)"}</button></td>
      <td><button type="button" class="btn sm" data-p-auto="${idx}">${p.autoupdate ? "Вкл" : "Выкл"}</button></td>
      <td><button type="button" class="btn sm ${p.enabled ? "primary" : ""}" data-p-en="${idx}">${p.enabled ? "Активен" : "Выключен"}</button></td>
      <td class="small muted">${esc(statsTxt)}</td>
      <td><div class="row gap" style="margin-top:0">
        <button type="button" class="btn sm" data-p-edit="${idx}">Ред.</button>
        <button type="button" class="btn sm danger" data-p-del="${idx}">×</button>
      </div></td>
    </tr>`;
  }).join("");
  tb.querySelectorAll("[data-p-en]").forEach((b) => {
    b.onclick = () => { const i = Number(b.dataset.pEn); selProviders[i].enabled = !selProviders[i].enabled; renderProvidersTable(lastSec && lastSec.feeds); };
  });
  tb.querySelectorAll("[data-p-mon]").forEach((b) => {
    b.onclick = () => { const i = Number(b.dataset.pMon); selProviders[i].monitor_only = !selProviders[i].monitor_only; renderProvidersTable(lastSec && lastSec.feeds); };
  });
  tb.querySelectorAll("[data-p-auto]").forEach((b) => {
    b.onclick = () => { const i = Number(b.dataset.pAuto); selProviders[i].autoupdate = !selProviders[i].autoupdate; renderProvidersTable(lastSec && lastSec.feeds); };
  });
  tb.querySelectorAll("[data-p-edit]").forEach((b) => {
    b.onclick = () => {
      const p = selProviders[Number(b.dataset.pEdit)];
      if (!p) return;
      $("sec-prov-select").value = p.id;
      $("sec-prov-select").dispatchEvent(new Event("change"));
      $("sec-prov-code").value = p.subscription_code || "";
      $("sec-prov-en").checked = !!p.enabled;
      $("sec-prov-mon").checked = !!p.monitor_only;
      $("sec-prov-auto").checked = !!p.autoupdate;
    };
  });
  tb.querySelectorAll("[data-p-del]").forEach((b) => {
    b.onclick = () => { selProviders.splice(Number(b.dataset.pDel), 1); renderProvidersTable(lastSec && lastSec.feeds); };
  });
}

function renderIpblTable(feeds) {
  const tb = $("tbl-sec-ipbl");
  if (!tb) return;
  const counts = (feeds && feeds.ipblocklist && feeds.ipblocklist.counts) || {};
  tb.innerHTML = IPFIRE_IPBL_SOURCES.map((s) => {
    const chk = selIpbl.includes(s.key) ? "checked" : "";
    const c = counts[s.key] != null ? counts[s.key] : "—";
    return `<tr><td><input type="checkbox" data-ipbl="${esc(s.key)}" ${chk} /></td><td><strong>${esc(s.name)}</strong><div class="muted small"><code>${esc(s.key)}</code></div></td><td><span class="cat-pill">${esc(s.cat)}</span></td><td class="muted small">${esc(s.desc)}</td><td>${esc(c)}</td></tr>`;
  }).join("");
  tb.querySelectorAll("[data-ipbl]").forEach((el) => {
    el.onchange = () => {
      const k = el.dataset.ipbl;
      if (el.checked) { if (!selIpbl.includes(k)) selIpbl.push(k); }
      else selIpbl = selIpbl.filter((x) => x !== k);
    };
  });
}

function renderDnsblTable(feeds) {
  const tb = $("tbl-sec-dnsbl");
  if (!tb) return;
  const counts = (feeds && feeds.dnsbl && feeds.dnsbl.counts) || {};
  tb.innerHTML = IPFIRE_DNSBL_CATS.map((c) => {
    const chk = selDnsbl.includes(c.key) ? "checked" : "";
    const n = counts[c.key] != null ? counts[c.key] : "—";
    return `<tr><td><input type="checkbox" data-dnsbl="${esc(c.key)}" ${chk} /></td><td><strong>${esc(c.name)}</strong></td><td class="muted small">${esc(c.desc)}</td><td>${esc(n)}</td></tr>`;
  }).join("");
  tb.querySelectorAll("[data-dnsbl]").forEach((el) => {
    el.onchange = () => {
      const k = el.dataset.dnsbl;
      if (el.checked) { if (!selDnsbl.includes(k)) selDnsbl.push(k); }
      else selDnsbl = selDnsbl.filter((x) => x !== k);
    };
  });
}

function renderGeoGrid() {
  const box = $("sec-geo-grid");
  if (!box) return;
  const q = ($("sec-geo-search") && $("sec-geo-search").value || "").trim().toLowerCase();
  const list = IPFIRE_GEO_COUNTRIES.filter(([cc, label]) => !q || cc.toLowerCase().includes(q) || label.toLowerCase().includes(q));
  box.innerHTML = list.map(([cc, label]) => {
    const chk = selGeo.includes(cc) ? "checked" : "";
    return `<label class="geo-item"><input type="checkbox" data-geo="${esc(cc)}" ${chk} /><span>${esc(label)}</span></label>`;
  }).join("");
  box.querySelectorAll("[data-geo]").forEach((el) => {
    el.onchange = () => {
      const cc = el.dataset.geo;
      if (el.checked) { if (!selGeo.includes(cc)) selGeo.push(cc); }
      else selGeo = selGeo.filter((x) => x !== cc);
    };
  });
}

function collectSecurityForm() {
  const wl = $("sec-whitelist").value.split(",").map((s) => s.trim()).filter(Boolean);
  const zones = [];
  if ($("sec-zone-wan") && $("sec-zone-wan").checked) zones.push("wan");
  if ($("sec-zone-lan") && $("sec-zone-lan").checked) zones.push("lan");
  if ($("sec-zone-vpn") && $("sec-zone-vpn").checked) zones.push("vpn");
  if (!zones.length) zones.push("wan");
  return {
    ids_enabled: $("sec-ids-en").checked,
    ids_mode: $("sec-ids-mode").value,
    ids_update_interval: $("sec-prov-interval") ? $("sec-prov-interval").value : "daily",
    ids_monitored_zones: zones,
    ids_providers: selProviders,
    fw_input_action: $("sec-fw-in").value,
    fw_forward_action: $("sec-fw-fwd").value,
    fw_outgoing_mode: $("sec-fw-out").value,
    syn_flood_protect: $("sec-syn-prot").checked,
    syn_rate_limit: Number($("sec-syn-limit").value) || 40,
    portscan_protect: $("sec-portscan").checked,
    invalid_drop: $("sec-invalid").checked,
    drop_new_not_syn: $("sec-newnotsyn").checked,
    drop_samba_wan: $("sec-samba").checked,
    icmp_stealth_wan: $("sec-icmp-stealth").checked,
    icmp_rate_limit: Number($("sec-icmp-limit").value) || 10,
    bruteforce_protect: $("sec-brute").checked,
    ssh_rate_limit: Number($("sec-ssh-limit").value) || 5,
    webui_max_attempts: Number($("sec-webui-max").value) || 5,
    ban_duration_min: Number($("sec-ban-min").value) || 30,
    wan_ssh_allow: $("sec-wan-ssh").checked,
    wan_webui_rfc1918: $("sec-wan-webui").checked,
    log_blocked: $("sec-log").checked,
    log_drop_input: $("sec-log-in").checked,
    log_drop_hostile: $("sec-log-hostile").checked,
    strict_rp_filter: $("sec-rpf").checked,
    ipblocklist_enabled: $("sec-ipbl-en").checked,
    ipblocklists: selIpbl,
    geoblock_enabled: $("sec-geo-en").checked,
    geoblock_mode: $("sec-geo-mode").value,
    geoblock_outbound: $("sec-geo-out").checked,
    geoblock_countries: selGeo,
    dnsbl_enabled: $("sec-dnsbl-en").checked,
    dnsbl_categories: selDnsbl,
    dns_rebind_protect: $("sec-dns-rebind").checked,
    dns_force_lan: $("sec-dns-force").checked,
    blacklist: (lastSec && Array.isArray(lastSec.blacklist)) ? lastSec.blacklist : [],
    whitelist: wl,
  };
}

function renderSecurity(d) {
  lastSec = d;
  const sc = d.config || {};
  const feeds = d.feeds || {};
  selIpbl = Array.isArray(sc.ipblocklists) ? [...sc.ipblocklists] : [];
  selGeo = Array.isArray(sc.geoblock_countries) ? [...sc.geoblock_countries] : [];
  selDnsbl = Array.isArray(sc.dnsbl_categories) ? [...sc.dnsbl_categories] : [];
  selProviders = Array.isArray(sc.ids_providers) ? sc.ids_providers.map((p) => ({ ...p })) : [];

  const score = Number(d.audit_score || 0);
  $("sec-score-val").textContent = `${score}%`;
  const bar = $("bar-sec-score");
  bar.style.width = Math.min(100, Math.max(0, score)) + "%";
  bar.style.background = score >= 75 ? "#2ec27e" : (score >= 45 ? "#f5a623" : "#e05d6f");

  const cnt = d.counters || {};
  const cntLabels = [
    ["sec_blacklist", "Чёрный список"],
    ["sec_autoban", "Автобан"],
    ["sec_provider", "Провайдеры IPS"],
    ["sec_provider_mon", "IDS монитор"],
    ["sec_ipbl", "IP-блоклисты"],
    ["sec_geoblock", "GeoIP"],
    ["sec_portscan", "Скан портов"],
    ["sec_synflood", "SYN-flood"],
    ["sec_smb", "SMB/MS"],
    ["sec_newnotsyn", "New!SYN"],
    ["sec_invalid", "Invalid"],
    ["sec_ssh_brute", "SSH брутфорс"],
  ];
  $("sec-counters").innerHTML = cntLabels.map(([k, lbl]) =>
    `<span class="chip">${esc(lbl)}: <strong>${esc(cnt[k] || 0)}</strong></span>`
  ).join("");

  const a = d.audit || {};
  const items = [
    { lbl: "Пароль веб-панели", ok: !a.default_webui_pass, txt: a.default_webui_pass ? "по умолчанию!" : "изменён" },
    { lbl: "Пароль root SSH", ok: !a.root_empty_pass, txt: a.root_empty_pass ? "без пароля!" : "установлен", warn: !!a.root_empty_pass },
    { lbl: "SSH на WAN", ok: !!a.wan_ssh_closed, txt: a.wan_ssh_closed ? "закрыт" : "открыт" },
    { lbl: "WebUI на WAN", ok: !!a.wan_webui_closed, txt: a.wan_webui_closed ? "закрыт" : "RFC1918", warn: !a.wan_webui_closed },
    { lbl: "IPS / Anti-DDoS", ok: !!a.ids_active, txt: a.ids_active ? (sc.ids_mode === "ids" ? "IDS (лог)" : "IPS (блок)") : "частично" },
    { lbl: "Провайдеры IPS", ok: !!a.providers_active, txt: a.providers_active ? `${selProviders.filter((p) => p.enabled).length} актив.` : "нет актив.", warn: !a.providers_active },
    { lbl: "Анти-брутфорс", ok: !!a.bruteforce_active, txt: a.bruteforce_active ? "активен" : "выкл." },
    { lbl: "IP-блоклисты IPFire", ok: !!a.ipbl_active, txt: a.ipbl_active ? `${selIpbl.length} списков` : "выкл.", warn: !a.ipbl_active },
    { lbl: "GeoIP Location Block", ok: !!a.geoblock_active, txt: a.geoblock_active ? `${selGeo.length} стран` : "выкл.", warn: !a.geoblock_active },
    { lbl: "DNSBL + Rebind", ok: !!a.dnsbl_active && !!a.dns_rebind_active, txt: a.dnsbl_active ? `${selDnsbl.length} катег.` : (a.dns_rebind_active ? "только rebind" : "выкл."), warn: !a.dnsbl_active },
    { lbl: "Защита Wi-Fi", ok: !!a.wifi_strong_sec, txt: a.wifi_strong_sec ? "OK" : "открытый!" },
  ];
  $("sec-audit-grid").innerHTML = items.map((it) =>
    `<div class="sec-audit-item ${it.ok ? "ok" : (it.warn ? "warn" : "bad")}"><span>${esc(it.lbl)}</span><strong>${esc(it.txt)}</strong></div>`
  ).join("");

  $("sec-ids-mode").value = sc.ids_mode || "ips";
  $("sec-fw-in").value = sc.fw_input_action || "drop";
  $("sec-fw-fwd").value = sc.fw_forward_action || "drop";
  $("sec-fw-out").value = sc.fw_outgoing_mode || "allowed";
  $("sec-ids-en").checked = sc.ids_enabled !== false;
  $("sec-syn-prot").checked = sc.syn_flood_protect !== false;
  $("sec-portscan").checked = sc.portscan_protect !== false;
  $("sec-invalid").checked = sc.invalid_drop !== false;
  $("sec-newnotsyn").checked = sc.drop_new_not_syn !== false;
  $("sec-samba").checked = sc.drop_samba_wan !== false;
  $("sec-icmp-stealth").checked = !!sc.icmp_stealth_wan;
  $("sec-rpf").checked = sc.strict_rp_filter !== false;
  $("sec-log").checked = sc.log_blocked !== false;
  $("sec-log-in").checked = !!sc.log_drop_input;
  $("sec-log-hostile").checked = sc.log_drop_hostile !== false;
  $("sec-syn-limit").value = sc.syn_rate_limit || 40;
  $("sec-icmp-limit").value = sc.icmp_rate_limit || 10;

  $("sec-brute").checked = sc.bruteforce_protect !== false;
  $("sec-wan-ssh").checked = !!sc.wan_ssh_allow;
  $("sec-wan-webui").checked = sc.wan_webui_rfc1918 !== false;
  $("sec-webui-max").value = sc.webui_max_attempts || 5;
  $("sec-ssh-limit").value = sc.ssh_rate_limit || 5;
  $("sec-ban-min").value = sc.ban_duration_min || 30;
  $("sec-whitelist").value = (sc.whitelist || []).join(", ");

  $("sec-ipbl-en").checked = !!sc.ipblocklist_enabled;
  $("sec-geo-en").checked = !!sc.geoblock_enabled;
  $("sec-geo-mode").value = sc.geoblock_mode || "block";
  $("sec-geo-out").checked = !!sc.geoblock_outbound;
  $("sec-dnsbl-en").checked = !!sc.dnsbl_enabled;
  $("sec-dns-rebind").checked = sc.dns_rebind_protect !== false;
  $("sec-dns-force").checked = !!sc.dns_force_lan;

  const ipblM = feeds.ipblocklist || {};
  $("sec-ipbl-meta").textContent = `${ipblM.entries || 0} записей${ipblM.updated ? " • " + ipblM.updated.slice(0, 16).replace("T", " ") : ""}`;
  const provM = feeds.providers || {};
  if ($("sec-prov-meta")) {
    $("sec-prov-meta").textContent = `${provM.rules || 0} правил • ${provM.ips || 0} IP • ${provM.domains || 0} дом.${provM.updated ? " • " + provM.updated.slice(0, 16).replace("T", " ") : ""}`;
  }
  const zones = Array.isArray(sc.ids_monitored_zones) && sc.ids_monitored_zones.length ? sc.ids_monitored_zones : ["wan"];
  if ($("sec-zone-wan")) $("sec-zone-wan").checked = zones.includes("wan");
  if ($("sec-zone-lan")) $("sec-zone-lan").checked = zones.includes("lan");
  if ($("sec-zone-vpn")) $("sec-zone-vpn").checked = zones.includes("vpn");
  if ($("sec-prov-interval")) $("sec-prov-interval").value = sc.ids_update_interval || "daily";
  const geoM = feeds.geoblock || {};
  $("sec-geo-meta").textContent = `${geoM.entries || 0} подсетей${geoM.updated ? " • " + geoM.updated.slice(0, 16).replace("T", " ") : ""}`;
  const dnsM = feeds.dnsbl || {};
  $("sec-dnsbl-meta").textContent = `${dnsM.domains || 0} доменов${dnsM.updated ? " • " + dnsM.updated.slice(0, 16).replace("T", " ") : ""}`;

  renderProvidersTable(feeds);
  renderIpblTable(feeds);
  renderDnsblTable(feeds);
  renderGeoGrid();

  const sshB = $("sec-ssh-badge");
  sshB.textContent = (d.ssh_running ? "включён" : "выключен") + (d.ssh_empty_pass ? " • без пароля" : " • с паролем");
  sshB.className = "badge " + (d.ssh_running ? "ok" : "");
  $("btn-ssh-toggle").dataset.next = d.ssh_running ? "0" : "1";
  $("btn-ssh-toggle").textContent = d.ssh_running ? "Выключить SSH" : "Включить SSH";

  const auto = Array.isArray(d.autoban) ? d.autoban : [];
  $("sec-autoban-list").innerHTML = auto.length
    ? auto.map((ip) => `<div class="tile-item"><span><code>${esc(ip)}</code></span><button type="button" class="btn sm" data-unban="${esc(ip)}">Разбанить</button></div>`).join("")
    : `<div class="muted small">Автоблокировок нет</div>`;

  const bl = Array.isArray(d.blacklist) ? d.blacklist : [];
  $("sec-blacklist").innerHTML = bl.length
    ? bl.map((ip) => `<div class="tile-item"><span><code>${esc(ip)}</code></span><button type="button" class="btn sm danger" data-unban="${esc(ip)}">Удалить</button></div>`).join("")
    : `<div class="muted small">Чёрный список пуст</div>`;

  document.querySelectorAll("[data-unban]").forEach((b) => {
    b.onclick = async () => {
      try {
        const res = await api("/api/security/ban", { method: "POST", body: { action: "unban", ip: b.dataset.unban } });
        renderSecurity(res);
        toast("Разблокирован: " + b.dataset.unban);
      } catch (e) { toast(e.message, true); }
    };
  });

  $("sec-events-out").textContent = d.events || "(событий безопасности пока нет)";
}

async function loadSecurity() {
  try {
    const d = await api("/api/security/status");
    renderSecurity(d);
  } catch (e) { toast(e.message, true); }
}

async function loadConfig() {
  try {
    currentCfg = await api("/api/config");
    $("cfg-hostname").value = currentCfg.hostname || "r28s-router";
    $("cfg-wan-if").value = currentCfg.wan_if || "eth0";
    $("cfg-wan-mode").value = currentCfg.wan_mode || "dhcp";
    $("cfg-wan-ip").value = currentCfg.wan_ip || "";
    $("cfg-wan-gw").value = currentCfg.wan_gw || "";
    $("cfg-wan-dns").value = currentCfg.wan_dns || "1.1.1.1,8.8.8.8";
    $("cfg-pppoe-user").value = currentCfg.pppoe_user || "";
    $("cfg-pppoe-pass").value = currentCfg.pppoe_pass || "";
    $("cfg-lan-if").value = currentCfg.lan_if || "eth1";
    $("cfg-lan-ip").value = currentCfg.lan_ip || "192.168.10.1";
    $("cfg-dhcp-start").value = currentCfg.dhcp_start || "192.168.10.100";
    $("cfg-dhcp-end").value = currentCfg.dhcp_end || "192.168.10.240";

    $("cfg-wifi-en").checked = !!currentCfg.wifi_enabled;
    $("cfg-wifi-if").value = currentCfg.wifi_if || "wlan0";
    $("cfg-wifi-ssid").value = currentCfg.wifi_ssid || "R28S-Router";
    $("cfg-wifi-hidden").checked = !!currentCfg.wifi_hidden;
    $("cfg-wifi-sec").value = currentCfg.wifi_security || "wpa2";
    $("cfg-wifi-pmf").value = currentCfg.wifi_pmf || "optional";
    $("cfg-wifi-pass").value = currentCfg.wifi_pass || "";
    const band = currentCfg.wifi_band || ((Number(currentCfg.wifi_channel) > 14) ? "5g" : "2.4g");
    $("cfg-wifi-band").value = band;
    $("cfg-wifi-std").value = currentCfg.wifi_standard || "n";
    $("cfg-wifi-width").value = String(currentCfg.wifi_width || 20);
    syncWiFiBandUI();
    populateWiFiChannels(band, currentCfg.wifi_channel != null ? currentCfg.wifi_channel : (band === "5g" ? 36 : 6));
    $("cfg-wifi-country").value = (currentCfg.wifi_country || "RU").toUpperCase();
    $("cfg-wifi-txpower").value = currentCfg.wifi_txpower != null ? currentCfg.wifi_txpower : 0;
    $("cfg-wifi-maxsta").value = currentCfg.wifi_max_sta || 32;
    $("cfg-wifi-beacon").value = currentCfg.wifi_beacon_int || 100;
    $("cfg-wifi-dtim").value = currentCfg.wifi_dtim || 2;
    $("cfg-wifi-isolate").checked = !!currentCfg.wifi_isolate;
    $("cfg-wifi-wmm").checked = currentCfg.wifi_wmm !== false;
    $("cfg-wifi-sgi").checked = currentCfg.wifi_short_gi !== false;
    $("cfg-wifi-mac-mode").value = currentCfg.wifi_mac_mode || "disabled";
    wifiMacList = Array.isArray(currentCfg.wifi_mac_list) ? [...currentCfg.wifi_mac_list] : [];
    renderWiFiMacList();

    if (currentCfg.language && window.setLang) window.setLang(currentCfg.language);
    renderPortForwards();
    renderBoardVisual();
  } catch (e) { toast(e.message, true); }
}

async function loadAdblock() {
  try {
    const a = await api("/api/adblock");
    $("adblock-info").textContent = `Статус: ${a.enabled ? "включён" : "выключен"} • Доменов: ${a.domains} • Обновлён: ${a.updated || "никогда"}`;
  } catch (e) { $("adblock-info").textContent = e.message; }
}

async function loadLogs() {
  try {
    const r = await api("/api/logs?source=" + encodeURIComponent($("log-src").value));
    $("log-out").textContent = r.text || "";
  } catch (e) { $("log-out").textContent = e.message; }
}

async function loadConntrack() {
  try {
    const r = await api("/api/conntrack");
    $("ct-out").textContent = r.text || "";
  } catch (e) { $("ct-out").textContent = e.message; }
}

function initLanguageSelector() {
  const sel = $("sys-lang-select");
  if (!sel || !window.R28S_LANGS) return;
  sel.innerHTML = window.R28S_LANGS.map((l) => `<option value="${l.code}">${l.label}</option>`).join("");
  sel.value = window.getLang();
}

document.addEventListener("DOMContentLoaded", async () => {
  initLanguageSelector();
  // Load server-persisted language even before login
  api("/api/language").then((r) => {
    if (r && r.language) window.setLang(r.language);
  }).catch(() => window.applyI18n());

  document.addEventListener("click", closeMoreMenus);
  document.querySelectorAll(".nav-btn").forEach((b) => { b.onclick = () => switchTab(b.dataset.tab); });

  // Board interactive SVG port clicks
  document.querySelectorAll("#r28s-board-svg .board-port").forEach((g) => {
    g.onclick = () => selectBoardPort(g.dataset.port);
    g.onkeydown = (ev) => { if (ev.key === "Enter" || ev.key === " ") selectBoardPort(g.dataset.port); };
  });

  // VPN Client tabs & sub-tabs
  document.querySelectorAll(".vless-tab-btn").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".vless-tab-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".vpanel").forEach((p) => p.classList.toggle("active", p.id === "vpanel-" + b.dataset.vtab));
    };
  });
  document.querySelectorAll(".vless-book-btn").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".vless-book-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".ossub").forEach((p) => p.classList.toggle("active", p.id === "ossub-" + b.dataset.ossub));
    };
  });
  document.querySelectorAll(".rp-sub-btn").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".rp-sub-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".rpsub").forEach((p) => p.classList.toggle("active", p.id === "rpsub-" + b.dataset.rpsub));
    };
  });
  document.querySelectorAll(".zp-sub-btn").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".zp-sub-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".zpsub").forEach((p) => p.classList.toggle("active", p.id === "zpsub-" + b.dataset.zpsub));
    };
  });

  $("login-form").onsubmit = async (ev) => {
    ev.preventDefault();
    $("login-err").classList.add("hidden");
    try {
      await api("/api/login", { method: "POST", body: { username: $("login-user").value, password: $("login-pass").value } });
      showApp();
    } catch (e) {
      $("login-err").textContent = e.message;
      $("login-err").classList.remove("hidden");
    }
  };
  $("btn-logout").onclick = async () => { await api("/api/logout", { method: "POST" }).catch(() => {}); showLogin(); };
  $("btn-refresh-dash").onclick = loadDash;
  $("btn-refresh-board").onclick = loadDash;
  $("btn-refresh-android").onclick = loadAndroid;
  $("btn-refresh-vpn").onclick = () => { loadVPNClient(); loadNativeVPN(); };
  $("btn-vpn-bar-refresh").onclick = loadVPNClient;
  $("btn-vpn-bar-disc").onclick = async () => {
    await api("/api/vpnclient/manual", { method: "POST", body: { action: "disconnect" } });
    toast("Отключено");
    loadVPNClient();
  };

  // Manual VPN profiles
  $("btn-vc-man-add").onclick = async () => {
    try {
      await api("/api/vpnclient/manual", { method: "POST", body: { action: "add", name: $("vc-man-name").value, uri: $("vc-man-uri").value } });
      $("vc-man-name").value = "";
      $("vc-man-uri").value = "";
      toast("Конфиг добавлен");
      loadVPNClient();
    } catch (e) { toast(e.message, true); }
  };
  $("vc-man-filter").oninput = () => vcData && renderManualProfiles(vcData.store);
  $("vc-man-sort").onchange = () => vcData && renderManualProfiles(vcData.store);

  // Subscriptions
  $("btn-vc-sub-add").onclick = async () => {
    toast("Загрузка подписки...");
    try {
      await api("/api/vpnclient/sub", { method: "POST", body: { action: "add", name: $("vc-sub-name").value, url: $("vc-sub-url").value } });
      $("vc-sub-name").value = "";
      $("vc-sub-url").value = "";
      toast("Подписка добавлена");
      loadVPNClient();
    } catch (e) { toast(e.message, true); }
  };
  $("vc-sub-select").onchange = () => { subPage = 1; vcData && renderSubscriptions(vcData.store); };
  $("vc-sub-filter").oninput = () => { subPage = 1; vcData && renderSubscriptions(vcData.store); };
  $("vc-sub-size").onchange = () => { subPage = 1; vcData && renderSubscriptions(vcData.store); };
  $("btn-vc-sub-prev").onclick = () => { subPage--; vcData && renderSubscriptions(vcData.store); };
  $("btn-vc-sub-next").onclick = () => { subPage++; vcData && renderSubscriptions(vcData.store); };
  $("btn-vc-sub-sync").onclick = async () => {
    const id = $("vc-sub-select").value;
    if (!id) return;
    toast("Обновление подписки...");
    try {
      const r = await api("/api/vpnclient/sub", { method: "POST", body: { action: "sync", sub_id: id } });
      toast(`Обновлено серверов: ${r.nodes}`);
      loadVPNClient();
    } catch (e) { toast(e.message, true); }
  };
  $("btn-vc-sub-del").onclick = async () => {
    const id = $("vc-sub-select").value;
    if (!id || !confirm("Удалить подписку?")) return;
    await api("/api/vpnclient/sub", { method: "POST", body: { action: "remove", sub_id: id } });
    loadVPNClient();
  };

  // VPN Client Settings
  $("btn-vc-set-save").onclick = async () => {
    const settings = {
      engine: $("vc-set-engine").value,
      route_scope: $("vc-set-scope").value,
      route_lan: $("vc-set-routelan").checked,
      dns_hijack: $("vc-set-dnshijack").checked,
      socks_port: Number($("vc-set-socks").value) || 10808,
      http_port: Number($("vc-set-http").value) || 10809,
      tproxy_port: Number($("vc-set-tproxy").value) || 12345,
      dns_port: Number($("vc-set-dnsport").value) || 1053,
      domain_strategy: $("vc-set-ds").value,
      private_outbound: $("vc-set-priv").value,
      dns_servers: $("vc-set-dns").value,
      dns_query: "UseIPv4",
      domain_resolver: "dns-direct",
      auto_detect_iface: $("vc-set-autoif").checked,
      tun_stack: $("vc-set-stack").value,
      tun_mtu: Number($("vc-set-mtu").value) || 1500,
      tun_strict_route: $("vc-set-strict").checked,
    };
    try { await api("/api/vpnclient/settings", { method: "POST", body: settings }); toast("Настройки VPN-клиента сохранены"); loadVPNClient(); }
    catch (e) { toast(e.message, true); }
  };
  $("btn-routing-help").onclick = () => $("routing-help-modal").classList.remove("hidden");
  $("btn-routing-help-close").onclick = () => $("routing-help-modal").classList.add("hidden");

  // Routing profiles
  $("btn-rp-create").onclick = async () => {
    const name = $("rp-new-name").value.trim() || "Profile";
    await api("/api/vpnclient/routes", { method: "POST", body: { action: "create", name } });
    $("rp-new-name").value = "";
    loadVPNClient();
  };
  $("btn-adv-new").onclick = () => { syncAdvFromEditor(); advRules.push({ name: "Rule " + (advRules.length + 1), outbound: "proxy" }); advSel = advRules.length - 1; renderAdvRules(); };
  $("btn-adv-up").onclick = () => { if (advSel > 0) { syncAdvFromEditor(); [advRules[advSel - 1], advRules[advSel]] = [advRules[advSel], advRules[advSel - 1]]; advSel--; renderAdvRules(); } };
  $("btn-adv-down").onclick = () => { if (advSel >= 0 && advSel < advRules.length - 1) { syncAdvFromEditor(); [advRules[advSel + 1], advRules[advSel]] = [advRules[advSel], advRules[advSel + 1]]; advSel++; renderAdvRules(); } };
  $("btn-adv-del").onclick = () => { if (advSel >= 0) { advRules.splice(advSel, 1); advSel = Math.min(advSel, advRules.length - 1); renderAdvRules(); } };
  $("btn-adv-import").onclick = () => {
    const txt = prompt("JSON array of rules:");
    if (!txt) return;
    try { const arr = JSON.parse(txt); advRules = Array.isArray(arr) ? arr : (arr.rules || []); advSel = advRules.length ? 0 : -1; renderAdvRules(); }
    catch { toast("Некорректный JSON", true); }
  };
  ["adv-rule-name", "adv-rule-out", "adv-rule-suffix", "adv-rule-cidr"].forEach((id) => {
    $(id).oninput = () => { syncAdvFromEditor(); if (advSel >= 0) $("rp-adv-preview").textContent = JSON.stringify(advRules[advSel], null, 2); };
  });
  $("btn-rp-save").onclick = async () => {
    syncAdvFromEditor();
    const profile = {
      id: rpEditId,
      name: $("rp-edit-name").value.trim() || "Profile",
      final: $("rp-edit-final").value,
      direct: $("rp-direct").value,
      proxy: $("rp-proxy").value,
      block: $("rp-block").value,
      advanced: advRules,
    };
    try { await api("/api/vpnclient/routes", { method: "POST", body: { action: "save", profile } }); toast("Профиль сохранён"); loadVPNClient(); }
    catch (e) { toast(e.message, true); }
  };

  // Zapret actions
  $("btn-zp-save-main").onclick = async () => {
    await api("/api/vpnclient/zapret", { method: "POST", body: { action: "save-main", config: {
      auto_start: $("zp-auto").checked, apply_fw: $("zp-fw").checked, disable_ipv6: $("zp-no6").checked,
      filter_icmp: $("zp-icmp").checked, flow_offload: $("zp-flow").value, tcp_ports: $("zp-tcp").value, udp_ports: $("zp-udp").value,
    } } });
    toast("Сохранено");
    loadVPNClient();
  };
  $("btn-zp-save-set").onclick = async () => {
    await api("/api/vpnclient/zapret", { method: "POST", body: { action: "save-settings", config: { mode_filter: $("zp-mode").value } } });
    toast("Сохранено");
  };
  $("btn-zp-host-add").onclick = async () => {
    const v = $("zp-host-in").value.trim(); if (!v) return;
    await api("/api/vpnclient/zapret", { method: "POST", body: { action: "add-host", entry: v, list: "user" } });
    $("zp-host-in").value = ""; loadVPNClient();
  };
  $("btn-zp-ip-add").onclick = async () => {
    const v = $("zp-ip-in").value.trim(); if (!v) return;
    await api("/api/vpnclient/zapret", { method: "POST", body: { action: "add-ip", entry: v } });
    $("zp-ip-in").value = ""; loadVPNClient();
  };
  $("btn-zp-st-create").onclick = async () => {
    try {
      await api("/api/vpnclient/zapret", { method: "POST", body: { action: "strat-create", strategy: { name: $("zp-st-name").value, desc: $("zp-st-desc").value, args: $("zp-st-args").value } } });
      $("zp-st-name").value = ""; $("zp-st-desc").value = ""; $("zp-st-args").value = "";
      toast("Стратегия создана"); loadVPNClient();
    } catch (e) { toast(e.message, true); }
  };

  // Android handlers
  const andAct = (action, confirmMsg) => async () => {
    if (confirmMsg && !confirm(confirmMsg)) return;
    toast("Выполняется: " + action + "...");
    try { const st = await api("/api/android/action", { method: "POST", body: { action } }); renderAndroid(st); toast("Готово: " + action); }
    catch (e) { toast(e.message, true); }
  };
  $("btn-and-start").onclick = andAct("start");
  $("btn-and-stop").onclick = andAct("stop");
  $("btn-and-restart").onclick = andAct("restart");
  $("btn-and-microg").onclick = andAct("install-microg");
  $("btn-and-reset").onclick = andAct("reset", "Удалить все данные Android (/data) и установленные APK?");
  $("btn-route-apply").onclick = async () => {
    const ips = $("route-ips").value.split(",").map((s) => s.trim()).filter(Boolean);
    try { const st = await api("/api/android/route", { method: "POST", body: { enabled: $("route-enabled").checked, mode: $("route-mode").value, ips } }); renderAndroid(st); toast("Маршрутизация обновлена"); }
    catch (e) { toast(e.message, true); }
  };
  $("btn-apk-upload").onclick = () => uploadAPK($("apk-file").files[0]);
  const dz = $("apk-drop");
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("drag"); };
  dz.ondragleave = () => dz.classList.remove("drag");
  dz.ondrop = (e) => { e.preventDefault(); dz.classList.remove("drag"); uploadAPK(e.dataTransfer.files[0]); };
  $("btn-screen-once").onclick = refreshScreen;
  $("screen-auto").onchange = (e) => {
    if (screenTimer) { clearInterval(screenTimer); screenTimer = null; }
    if (e.target.checked) { refreshScreen(); screenTimer = setInterval(refreshScreen, 1500); }
  };
  const img = $("and-screen");
  img.onmousedown = (e) => { dragStart = screenCoords(e); };
  img.onmouseup = async (e) => {
    if (!dragStart) return;
    const end = screenCoords(e);
    const dist = Math.hypot(end.x - dragStart.x, end.y - dragStart.y);
    try {
      if (dist < 12) await api("/api/android/input", { method: "POST", body: { action: "tap", x: end.x, y: end.y } });
      else await api("/api/android/input", { method: "POST", body: { action: "swipe", x: dragStart.x, y: dragStart.y, x2: end.x, y2: end.y, dur: 250 } });
      setTimeout(refreshScreen, 450);
    } catch (err) { toast(err.message, true); }
    dragStart = null;
  };
  document.querySelectorAll("[data-key]").forEach((b) => {
    b.onclick = async () => {
      try { await api("/api/android/input", { method: "POST", body: { action: "key", key: b.dataset.key } }); setTimeout(refreshScreen, 400); }
      catch (e) { toast(e.message, true); }
    };
  });
  $("btn-and-text").onclick = async () => {
    const txt = $("and-text").value; if (!txt) return;
    try { await api("/api/android/input", { method: "POST", body: { action: "text", text: txt } }); $("and-text").value = ""; setTimeout(refreshScreen, 400); }
    catch (e) { toast(e.message, true); }
  };

  // Native VPN raw editors
  document.querySelectorAll("[data-vpn]").forEach((b) => {
    b.onclick = async () => {
      const action = b.dataset.vpn;
      const body = { action };
      if (action === "wg-save") body.content = $("cfg-wg").value;
      if (action === "awg-save") body.content = $("cfg-awg").value;
      if (action === "singbox-save") body.content = $("cfg-sb").value;
      if (action === "ovpn-save") body.content = $("cfg-ovpn").value;
      if (action === "oc-save") body.content = $("cfg-oc").value;
      try { await api("/api/vpn", { method: "POST", body }); toast("Выполнено: " + action); loadNativeVPN(); }
      catch (e) { toast(e.message, true); }
    };
  });

  // Network config & Port forwarding
  $("btn-pf-add").onclick = () => {
    if (!currentCfg) currentCfg = {};
    if (!Array.isArray(currentCfg.port_forwards)) currentCfg.port_forwards = [];
    currentCfg.port_forwards.push({ proto: $("pf-proto").value, ext_port: Number($("pf-ext").value), dest_ip: $("pf-ip").value.trim(), dest_port: Number($("pf-int").value) });
    renderPortForwards();
  };
  $("btn-save-cfg").onclick = async () => {
    if (!currentCfg) return;
    Object.assign(currentCfg, {
      hostname: $("cfg-hostname").value.trim(),
      language: window.getLang(),
      wan_if: $("cfg-wan-if").value.trim(),
      wan_mode: $("cfg-wan-mode").value,
      wan_ip: $("cfg-wan-ip").value.trim(),
      wan_gw: $("cfg-wan-gw").value.trim(),
      wan_dns: $("cfg-wan-dns").value.trim(),
      pppoe_user: $("cfg-pppoe-user").value.trim(),
      pppoe_pass: $("cfg-pppoe-pass").value,
      lan_if: $("cfg-lan-if").value.trim(),
      lan_ip: $("cfg-lan-ip").value.trim(),
      dhcp_start: $("cfg-dhcp-start").value.trim(),
      dhcp_end: $("cfg-dhcp-end").value.trim(),
      wifi_enabled: $("cfg-wifi-en").checked,
      wifi_if: $("cfg-wifi-if").value.trim() || "wlan0",
      wifi_ssid: $("cfg-wifi-ssid").value,
      wifi_hidden: $("cfg-wifi-hidden").checked,
      wifi_security: $("cfg-wifi-sec").value,
      wifi_pmf: $("cfg-wifi-pmf").value,
      wifi_pass: $("cfg-wifi-pass").value,
      wifi_band: $("cfg-wifi-band").value,
      wifi_standard: $("cfg-wifi-std").value,
      wifi_channel: Number($("cfg-wifi-ch").value) || 0,
      wifi_width: Number($("cfg-wifi-width").value) || 20,
      wifi_country: $("cfg-wifi-country").value,
      wifi_txpower: Number($("cfg-wifi-txpower").value) || 0,
      wifi_max_sta: Number($("cfg-wifi-maxsta").value) || 32,
      wifi_beacon_int: Number($("cfg-wifi-beacon").value) || 100,
      wifi_dtim: Number($("cfg-wifi-dtim").value) || 2,
      wifi_isolate: $("cfg-wifi-isolate").checked,
      wifi_wmm: $("cfg-wifi-wmm").checked,
      wifi_short_gi: $("cfg-wifi-sgi").checked,
      wifi_mac_mode: $("cfg-wifi-mac-mode").value,
      wifi_mac_list: wifiMacList,
    });
    try {
      const r = await api("/api/config", { method: "POST", body: currentCfg });
      toast(r.warning ? "Сохранено с предупреждением: " + r.warning : "Настройки применены");
      loadDash();
    } catch (e) { toast(e.message, true); }
  };

  // AdBlock / Diag / Logs / System / Language
  const abAct = (action) => async () => {
    toast("AdBlock: " + action + "...");
    try {
      const a = await api("/api/adblock", { method: "POST", body: { action } });
      $("adblock-info").textContent = `Статус: ${a.enabled ? "включён" : "выключен"} • Доменов: ${a.domains} • Обновлён: ${a.updated || "никогда"}`;
      toast("AdBlock обновлён");
    } catch (e) { toast(e.message, true); }
  };
  $("btn-ab-en").onclick = abAct("enable");
  $("btn-ab-upd").onclick = abAct("update");
  $("btn-ab-dis").onclick = abAct("disable");
  $("btn-diag-run").onclick = async () => {
    $("diag-out").textContent = "Выполнение...";
    try { const r = await api("/api/diag", { method: "POST", body: { tool: $("diag-tool").value, target: $("diag-target").value.trim() } }); $("diag-out").textContent = r.output || "(пусто)"; }
    catch (e) { $("diag-out").textContent = e.message; }
  };
  $("btn-log-load").onclick = loadLogs;
  $("btn-ct-load").onclick = loadConntrack;

  // Wi-Fi fine-grained controls
  document.querySelectorAll(".wifi-sub-btn").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".wifi-sub-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".wifisub").forEach((p) => p.classList.toggle("active", p.id === "wsub-" + b.dataset.wsub));
      if (b.dataset.wsub === "scan") loadWiFiStatus();
    };
  });
  $("cfg-wifi-if-sel").onchange = () => { $("cfg-wifi-if").value = $("cfg-wifi-if-sel").value; };
  $("cfg-wifi-band").onchange = () => {
    const b = $("cfg-wifi-band").value;
    syncWiFiBandUI();
    populateWiFiChannels(b, b === "5g" ? 36 : 6);
  };
  $("btn-wifi-eye").onclick = () => {
    const p = $("cfg-wifi-pass");
    p.type = p.type === "password" ? "text" : "password";
  };
  $("btn-wifi-status").onclick = loadWiFiStatus;
  $("btn-wifi-scan").onclick = runWiFiScan;
  $("btn-wifi-mac-add").onclick = () => {
    const m = $("wifi-mac-in").value.trim().toUpperCase();
    if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(m)) { toast("Некорректный MAC (формат AA:BB:CC:DD:EE:FF)", true); return; }
    if (!wifiMacList.includes(m)) wifiMacList.push(m);
    $("wifi-mac-in").value = "";
    renderWiFiMacList();
  };

  // Security / Anti-Hacking (IPFire-style tabs & feeds)
  document.querySelectorAll(".sec-sub-btn").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".sec-sub-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".secsub").forEach((p) => p.classList.toggle("active", p.id === "secsub-" + b.dataset.secsub));
    };
  });
  $("sec-geo-search").oninput = renderGeoGrid;
  $("btn-sec-ipbl-rec").onclick = () => {
    selIpbl = ["SPAMHAUS_DROP", "FEODO_RECOMMENDED", "DSHIELD", "BOGON", "BLOCKLIST_DE"];
    $("sec-ipbl-en").checked = true;
    renderIpblTable(lastSec && lastSec.feeds);
  };
  $("btn-sec-ipbl-none").onclick = () => { selIpbl = []; renderIpblTable(lastSec && lastSec.feeds); };
  $("btn-sec-geo-all").onclick = () => { selGeo = IPFIRE_GEO_COUNTRIES.map(([cc]) => cc); renderGeoGrid(); };
  $("btn-sec-geo-none").onclick = () => { selGeo = []; renderGeoGrid(); };

  const saveAndUpdateFeed = (action, label) => async () => {
    toast(`Сохранение и обновление: ${label}...`);
    try {
      await api("/api/security/config", { method: "POST", body: collectSecurityForm() });
      const r = await api("/api/security/feeds", { method: "POST", body: { action } });
      renderSecurity(r);
      toast(r.warning ? "Обновлено с предупреждением: " + r.warning : `Готово: ${label}`);
    } catch (e) { toast(e.message, true); }
  };
  $("btn-sec-upd-ipbl").onclick = saveAndUpdateFeed("update-ipbl", "IP-блоклисты");
  $("btn-sec-upd-geo").onclick = saveAndUpdateFeed("update-geo", "GeoIP базы");
  $("btn-sec-upd-dnsbl").onclick = saveAndUpdateFeed("update-dnsbl", "DNSBL базы");
  $("btn-sec-upd-prov").onclick = saveAndUpdateFeed("update-providers", "Провайдеры IPS");
  $("btn-sec-prov-rec").onclick = () => {
    selProviders = [
      { id: "emerging", enabled: true, monitor_only: false, autoupdate: true, subscription_code: "" },
      { id: "ipfire_dbl", enabled: true, monitor_only: false, autoupdate: true, subscription_code: "" },
      { id: "threatfox", enabled: true, monitor_only: false, autoupdate: true, subscription_code: "" },
    ];
    renderProvidersTable(lastSec && lastSec.feeds);
    toast("Выбраны рекомендуемые провайдеры IPFire — нажмите «Сохранить и обновить провайдеров»");
  };
  $("btn-sec-prov-add").onclick = () => {
    const id = $("sec-prov-select").value;
    const code = $("sec-prov-code").value.trim();
    const meta = IPFIRE_IDS_PROVIDERS.find((x) => x.id === id);
    if (meta && meta.reqSub && !code) {
      toast("Для этого провайдера требуется код подписки / Oinkcode", true);
      return;
    }
    const entry = {
      id,
      enabled: $("sec-prov-en").checked,
      monitor_only: $("sec-prov-mon").checked,
      autoupdate: $("sec-prov-auto").checked,
      subscription_code: code,
    };
    const idx = selProviders.findIndex((p) => p.id === id);
    if (idx >= 0) selProviders[idx] = entry;
    else selProviders.push(entry);
    $("sec-prov-code").value = "";
    renderProvidersTable(lastSec && lastSec.feeds);
    toast(`Провайдер ${id} добавлен в список — нажмите «Сохранить и обновить провайдеров»`);
  };

  // Docker daemon controls (System & Android APK tabs)
  if ($("btn-dk-refresh")) $("btn-dk-refresh").onclick = loadDocker;
  if ($("btn-dk-start")) $("btn-dk-start").onclick = () => runDockerAction("start", "запуск");
  if ($("btn-dk-stop")) $("btn-dk-stop").onclick = () => runDockerAction("stop", "остановка");
  if ($("btn-dk-restart")) $("btn-dk-restart").onclick = () => runDockerAction("restart", "перезапуск");
  if ($("btn-dk-prune")) $("btn-dk-prune").onclick = () => { if (confirm("Удалить неиспользуемые образы и контейнеры Docker?")) runDockerAction("prune", "очистка кеша"); };
  if ($("dk-autostart")) $("dk-autostart").onchange = () => runDockerAction($("dk-autostart").checked ? "autostart-on" : "autostart-off", "автозапуск");
  if ($("btn-and-docker-start")) $("btn-and-docker-start").onclick = () => runDockerAction("start", "запуск");
  if ($("btn-and-docker-restart")) $("btn-and-docker-restart").onclick = () => runDockerAction("restart", "перезапуск");

  $("btn-sec-refresh").onclick = loadSecurity;
  $("btn-sec-save").onclick = async () => {
    try {
      const r = await api("/api/security/config", { method: "POST", body: collectSecurityForm() });
      renderSecurity(r);
      toast(r.warning ? "Сохранено с предупреждением: " + r.warning : "Политика безопасности применена");
    } catch (e) { toast(e.message, true); }
  };
  $("btn-sec-ban-add").onclick = async () => {
    const ip = $("sec-ban-ip").value.trim();
    if (!ip) return;
    try {
      const r = await api("/api/security/ban", { method: "POST", body: { action: "ban", ip } });
      $("sec-ban-ip").value = "";
      renderSecurity(r);
      toast("Заблокирован: " + ip);
    } catch (e) { toast(e.message, true); }
  };
  $("btn-sec-clear-auto").onclick = async () => {
    try {
      const r = await api("/api/security/ban", { method: "POST", body: { action: "clear-autoban" } });
      renderSecurity(r);
      toast("Автоблокировки очищены");
    } catch (e) { toast(e.message, true); }
  };
  $("btn-ssh-toggle").onclick = async () => {
    const enable = $("btn-ssh-toggle").dataset.next === "1";
    try {
      const r = await api("/api/security/ssh", { method: "POST", body: { action: "toggle", enable } });
      renderSecurity(r);
      toast(enable ? "SSH включён" : "SSH выключен");
    } catch (e) { toast(e.message, true); }
  };
  $("btn-ssh-pw-save").onclick = async () => {
    const pw = $("sec-ssh-pw").value;
    if (pw.length < 6) { toast("Пароль root должен быть не короче 6 символов", true); return; }
    try {
      const r = await api("/api/security/ssh", { method: "POST", body: { action: "set-root-pass", password: pw } });
      $("sec-ssh-pw").value = "";
      renderSecurity(r);
      toast("Пароль root SSH установлен");
    } catch (e) { toast(e.message, true); }
  };
  $("btn-ssh-pw-clear").onclick = async () => {
    if (!confirm("Разрешить вход по SSH без пароля?")) return;
    try {
      const r = await api("/api/security/ssh", { method: "POST", body: { action: "clear-root-pass" } });
      renderSecurity(r);
      toast("Пароль root SSH сброшен");
    } catch (e) { toast(e.message, true); }
  };
  const btnLsusb = $("btn-usb-lsusb");
  if (btnLsusb) {
    btnLsusb.onclick = () => {
      switchTab("diag");
      $("diag-tool").value = "lsusb";
      $("diag-target").value = "";
      $("btn-diag-run").click();
    };
  }

  $("btn-lang-save").onclick = async () => {
    const code = $("sys-lang-select").value;
    window.setLang(code);
    try {
      await api("/api/language", { method: "POST", body: { language: code } });
      toast("Язык сохранён: " + code.toUpperCase());
    } catch (e) { toast(e.message, true); }
  };

  $("btn-pw-save").onclick = async () => {
    try {
      await api("/api/password", { method: "POST", body: { current: $("pw-cur").value, next: $("pw-new").value } });
      $("pw-cur").value = ""; $("pw-new").value = ""; toast("Пароль обновлён");
    } catch (e) { toast(e.message, true); }
  };
  $("btn-restore").onclick = async () => {
    const f = $("restore-file").files[0]; if (!f) { toast("Выбери архив бэкапа", true); return; }
    const fd = new FormData(); fd.append("backup", f);
    try { await api("/api/backup", { method: "POST", body: fd }); toast("Бэкап восстановлен"); loadConfig(); }
    catch (e) { toast(e.message, true); }
  };
  $("btn-reboot").onclick = async () => { if (!confirm("Перезагрузить роутер?")) return; await api("/api/system/action", { method: "POST", body: { action: "reboot" } }).catch(() => {}); toast("Роутер перезагружается..."); };
  $("btn-poweroff").onclick = async () => { if (!confirm("Выключить роутер?")) return; await api("/api/system/action", { method: "POST", body: { action: "poweroff" } }).catch(() => {}); toast("Питание отключается..."); };

  try {
    await api("/api/me");
    showApp();
  } catch {
    showLogin();
  }
});

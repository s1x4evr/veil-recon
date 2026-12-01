# Rosreester-EGRN / NSPD phishing network graph (2026-10-05 — FINAL v3)

Масштабная тизсквем-фабрика «Росреестр/ЕГРН/НСПД». **Двухуровневый кластер**:
Кластер A (EGRN, Метрика 104115816) + Кластер B (NSPD, Метрика 94665667).
Общий знаменатель: инфраструктурный пул TIME-HOST (AS212913), NS Eurobyte, WAF Antibot Cloud, единый софт-стек.

## Сводная топология

```
[ Front-proxy: Cloudflare ] — nspd-rosreestr.ru (домен-донор, 2-й слой, AS13335)
        │
        ▼
  Control-Plane A: Yandex.Metrika 104115816          Control-Plane B: Yandex.Metrika 94665667
        │                                                     │
   ┌────┴────────────┬───────────────────┐                     ▼
   ▼                 ▼                   ▼          ┌───────────────────────┐
┌────────────────┐ ┌────────────────┐ ┌──────────────┐ │  УЗЕЛ 3 (Кластер B)   │
│ УЗЕЛ 1 WEB     │ │ УЗЕЛ 2 MAIL/   │ │ Ферма ASCII  │ │  NSPD WEB ORIGIN      │
│ 45.130.151.147 │ │ BACKEND        │ │ -karta-* .ru │ │  62.3.58.42           │
│ FASTPANEL+MySQL│ │ 130.49.181.70  │ │ → Узел 1     │ │  nspd-karta.com       │
│ rosreester-egrn│ │ FASTPANEL+MySQL│ └──────────────┘ │  тел 8 800 505-29-42  │
│ .com/.ru, ферма│ │ +SMTP/IMAP/POP3│                  │  адрес Волгогр. пр-т  │
└────────────────┘ │ geoinfo-portal │                  │  26с1 Москва          │
                   │ .ru, turmailn  │                  └───────────────────────┘
                   │ .online        │
                   └────────────────┘
            Хостинг всех узлов: AS212913 TIME-HOST LTD
```

## Узел 1 — Web Origin, Кластер A (сердце web-воронки EGRN)
- **IP:** `45.130.151[.]147` · ASN 212913 TIME-HOST LTD, CIDR `45.130.151.0/24`, upstream AS35196 (First Server).
- Server: nginx 1.28.3 + PHP 7.4.33, **FASTPANEL**; по `Host:` → фишинг-vhost, по IP/без Host → парковка панели.
- Порт `:7777` → `<title>FASTPANEL</title>`, nginx, text/html, **content_length 11694** (стандартная парковочная страница).
- Защита: **Antibot Cloud** (vhost-level, «click similar color»).
- Домены: `rosreester-egrn[.]com`, `rosreester-egrn[.]ru`, ферма `publichnaya-kadastrovaya-karta-{abc..yza}[.]ru` (10).
- Shodan hostnames: `com1.time-host.net`, `rosreester-egrn.com`. 7 портов, 22 CVE; CPE nginx+MySQL+**Exim 4.96**.
- Юрист. роль: публичная web-воронка «выписка ЕГРН», Метрика **104115816** в vhost (корректный движок Drupal 7).

## Узел 2 — Mail/Backend Origin, Кластер A (вскрыт Censys v3 2026-10-04)
- **IP:** `130.49.181[.]70` · ASN 212913 TIMEHOST, prefix `130.49.181.0/24`. Гео Moscow, RU.
- **Co-hosted домены (Censys):** 🔴 `geoinfo-portal[.]ru` (+`sitemap`/`www`), **`turmailn.online`**.
- Порт `:7777` → `<title>FASTPANEL</title>`, content_length **11694** (бит в бит совпадает с Узлом 1 → единая сборка панели).
- Порт `:8888` → **`<title>FASTPANEL HOSTING CONTROL</title>`**, HTTPS TLS1.2, **self-signed CN=FASTPANEL** → **веб-морда панели управления** (хостинговая control-panel).
- Сервисы (Censys): 25 SMTP, 80/443, 110 POP3, 143/993 IMAP, **3306 MySQL**, 7777, 8888.
- Вердикты: VT **2 malicious / Kaspersky: malware**; Shodan **empty**; OTX 0; Censys — полная картина (почта+MySQL+co-host).
- Роль: **почтовый/бэкенд-узел** — SMTP/IMAP/POP3 (сбор/рассылка), MySQL (БД жертв), FASTPANEL (control-plane).

## Узел 3 — NSPD Web Origin, Кластер B (вскрыт 2026-10-05)
- **IP:** `62.3.58[.]42` · ASN 212913 TIME-HOST, CIDR `62.3.58.0/24`, source ripe_stat.
- Domain: **`nspd-karta.com`**; registrar Dynadot Inc (reg 2026-02-24, exp 2027-02-24), NS `ns1-4.eurobyte.ru`.
- Server: nginx 1.28.3 + PHP 7.4.33, **HSTS + HTTP/3**; TLS1.3, issuer **Let's Encrypt YR1**, SAN nspd-karta.com + www.
- TLS fingerprint (httpx): md5 `ae364340ffe3ab3ef45109725aa67990`, CN=nspd-karta.com, serial `05:31:D4:DE:...`.
- favicon (автономный): Shodan `903047064` / MD5 `4f9de5ef2761c513d7a8a19804888a89` / SHA256 `f89707ea...` (image/x-icon, 10 462 B).
  - ⚠️ НЕ совпадает ни с FASTPANEL default (`-437285948`), ни с brand favicon Кластера A (`-1327954880`).
- Защита: **Antibot Cloud** (title-заглушка `104.28.243.190 <дата>`, 2146 B, кнопки `.antibot-btn-*`).
- Маркеры оператора: Метрика **`94665667`** (`ym(94665667,'init',...)`, `mc.yandex.ru/watch/94665667`), тел `8 800 505-29-42`, email `info@nspd-karta.com`, schema.org Organization (адрес `Волгоградский пр-т 26с1, Москва`, price **100–200 ₽**, рейтинг 4.9 / 6113 — фейковые).
- Роль: **вторая web-воронка «НСПД»** (публичная кадастровая карта/выписка НСПД) — **отдельный** control-plane от Кластера A.

## Control-Plane / Analytics (двухуровневый)
- **Кластер A:** Yandex.Metrika `104115816` — связывает Узел 1 + ферма; `ym(104115816,'init',...)` в шапке; **≥16 страниц** на счётчик (PublicWWW depth:all).
- **Кластер B:** Yandex.Metrika `94665667` — связывает Узел 3 (nspd-karta.com); проверено в HTML: счётчик `104115816` — **0 вхождений**.
- Вывод: **это НЕ одна кампания через единый счётчик.** Два независимых control-plane (два аккаунта Метрики), объединённые общей инфраструктурой и схемой. Отношение кластеров: «собратья-операторы» или одна группа с раздельными воронками.

## Front-proxy (второй слой)
- `nspd-rosreestr[.]ru` (домен-донор) — Cloudflare Anycast AS13335, не в TIME-HOST. Отдельный слой воронки Кластера A.

## Платформа / CMS — Hybrid «Frankenstein» (подтверждено 2026-10-05)
- **Ядро страницы Кластера A и B — 100% Drupal 7** (движок-генератор): body `page-node-3516 no-sidebars node-type-page`,
  ассеты модуля AdvAgg `/sites/default/files/advagg_css/...` и `/sites/default/files/advagg_js/...`, RDFa-префиксы `dc: foaf: sioc: sioct: skos:`.
- **Bitrix-ассеты — скопированная вёрстка коммерческого шаблона «Аспро: Макс»** `/bitrix/templates/aspro_max/...` + `/upload/CNext/...`
  → сценарий **«Франкенштейн»** (см. `web-artifacts-fingerprinting.md`, секция 5): Drupal-генератор + копипаст Bitrix-UI.
- ❗ **CMS = Drupal 7 (ядро); Bitrix-пути = маскирующий UI-копипаст, НЕ действующий бэкенд.**
- `<meta generator="1c bitrix">` — маскировка, ранне фиксился как ручная вставка.
- gobuster-пути `/bitrix/`, `/includes`, `/UserFiles` — **артефакты копипаста**, ранее неверно приняты за работающий Битрикс (пересмотрено).
- Хостинговая сборка на Узлах 1 и 2 — **FASTPANEL** (одинаковый content_length 11694 на :7777 и CN=FASTPANEL self-signed).
- **Кластер B — 2-й слой front-proxy (Cloudflare WAF)**: `nspd-karta.ru` (REGTIME-RU, 2025-03-11), `nspd-kadastr.ru` (REGRU, 2025-05-11) — оба 403 "Attention Required", wildcard-серты, sitemap*-шаблон — тизсквем-собратья Узла 3.

## MITRE ATT&CK
- Кластер A: T1583.001 (Domains) · T1583.003 (VPS) · T1606.001 (Web Cert) · T1566.001 (Phishing) · T1573 (почтовый канал Узла 2).
- Кластер B: T1583.001 (nspd-karta.com) · T1583.003 (62.3.58.42) · T1606.001 (Let's Encrypt) · T1566.001 (Phishing) · T1195.001 (фейковый schema.org/цена).

## Тактика снижения (takedown) — ТРИ адреса в одну жалобу TIME-HOST
- 1. Блокировать **ВСЕ ТРИ Origin**: `45.130.151[.]147` (Узел 1), `130.49.181[.]70` (Узел 2), **`62.3.58[.]42` (Узел 3/Kластер B)**.
     Закрывает web-воронки A и B + почтово-бэкенд узел. Роли чётко разделены в жалобе.
- 2. Уведомить NS-регистратора Eurobyte + регистраторов доменов (Dynadot для nspd-karta.com, DomainShop для домена-донора).
- 3. Мониторить оба счётчика Метрики: `104115816` (Кластер A) и `94665667` (Кластер B) — ловля новых доменов по каждому ID.
- 4. Отключить доступ к хостовым панелям :8888 (control-panel FASTPANEL).
- 5. Все домены (вкл. `turmailn[.]online`, `nspd-karta.com`) в фидер анти-фишинг / block-list.

## Гео / активы для продолжения
- Watch prefix-блоки: `45.130.151.0/24`, `130.49.181.0/24`, **`62.3.58.0/24`** для новых доменов.
- Через Метрики `104115816` и `94665667` — passive correlation на другие фишинг-сайты этих аккаунтов.
- Проверить `turmailn[.]online` (mail-инфраструктура Кластера A) и co-hosted `geoinfo-portal[.]ru`.

## Fingerprint-артефакты (favicon)
| Артефакт | Shodan (mmh3) | MD5 (Censys/FOFA) | Уровень |
|---|---|---|---|
| **FASTPANEL Default Host** (Origin IP) | `-437285948` | `b7759166a0f1807b202b45f510c2172e` | генерик-панель `45.130.151.147` (Узел 1) |
| **Campaign Brand Favicon** (vhost) | `-1327954880` | `3bcea292979b994235e3c1f52f69464c` | боевая иконка rosreester-egrn.com (image/x-icon, 93 062 B) |
| **NSPD favicon (Кластер B)** | `903047064` | `4f9de5ef2761c513d7a8a19804888a89` | nspd-karta.com (image/x-icon, 10 462 B) — отдельный от A |
| **Дорки A** | Shodan `http.favicon.hash:-1327954880` · FOFA `icon_hash="-1327954880"` | **Дорки B:** Shodan `http.favicon.hash:903047064` · FOFA `icon_hash="903047064"` | — |
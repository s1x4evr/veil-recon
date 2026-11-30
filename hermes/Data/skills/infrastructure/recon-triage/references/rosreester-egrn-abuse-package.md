# Takedown & Abuse Pack — rosreester-EGRN phishing farm
# Пакет заявлений на блокировку — фишинг-воронка «Росреестр/ЕГРН»

Готовые шаблоны обращений в провайдеры/регистраторов для удаления фишинговой инфраструктуры.
Заполнить `<...>` актуальными данными, приложить скриншоты сохранённой страницы и фактуру из
`references/rosreester-egrn-network-graph.md`.

> Статус кампании: **Confirmed Campaign — multi-domain tracking via Yandex.Metrika `104115816`.**

---

## Фактурная сводка (Evidence Summary)

| Индикатор | Значение |
|---|---|
| Origin IP 1 (ферма) | `45.130.151.147` (7 портов, 22 CVE; Shodan hostname `com1.time-host.net` + `rosreester-egrn.com`) |
| **Origin IP 2 (mail/web-узел)** | **`130.49.181.70`** (Censys: SMTP/POP3/IMAP/MySQL/HTTP 7777,8888; co-host: **geoinfo-portal.ru**, **turmailn.online**) |
| **Origin IP 3 (NSPD web-узел, Кластер B)** | **`62.3.58.42`** (AS212913, `62.3.58.0/24`; **nspd-karta.com**; тел `8 800 505-29-42`; Метрика **94665667**) |
| ASN / owner | AS212913 TIME-HOST LTD (reg GB; geo RU) |
| Площадка | nginx 1.28.3 + PHP 7.4.33, FASTPANEL, Antibot Cloud |
| 🖼 **FASTPANEL Default Host Fingerprint** | `-437285948` (Shodan `http.favicon.hash`) / MD5 `b7759166a0f1807b202b45f510c2172e` — **Origin IP `45.130.151.147`** (генерик-панель) |
| 🖼 **Campaign Brand Favicon (Кластер A)** | `-1327954880` (Shodan) / MD5 `3bcea292979b994235e3c1f52f69464c` — **vhost `rosreester-egrn.com`** (image/x-icon, **93 062 байта**, code 200) |
| 🖼 **NSPD favicon (Кластер B)** | Shodan `903047064` / MD5 `4f9de5ef2761c513d7a8a19804888a89` / SHA256 `f89707ea...` — **nspd-karta.com** (image/x-icon, **10 462 B**); ❗ НЕ совпадает с кластером A |
| 🔍 **Дорки (расширение графа)** | A: Shodan `http.favicon.hash:-1327954880` · FOFA `icon_hash="-1327954880"` · Censys `md5_hash:"3bcea292979b994235e3c1f52f69464c"`. B: `http.favicon.hash:903047064` |
| **CMS бэкенда** | **Кластер A (ферма/egrn): UNVERIFIED** — gobuster `/bitrix/` без `/bitrix/admin/` (см. плейбук `web-artifacts-fingerprinting.md`). **Кластер B (nspd-karta.com): Drupal 7 (ядро) + скопированный Bitrix-aspro_max UI = «Франкенштейн»** — Drupal-ядро CONFIRMED (AdvAgg), Bitrix-бэкенд НЕ подтверждён |
| Метрика владельца | **Кластер A: Yandex.Metrika counter `104115816`. Кластер B: Yandex.Metrika counter `94665667`** |
| Домены (бренд) | `rosreester-egrn.com`, `rosreester-egrn.ru`, `geoinfo-portal.ru`, `nspd-karta.com` |
| Домен-донор (2-й слой) | **Кластер A:** `nspd-rosreestr.ru`. **Кластер B:** `nspd-karta.ru` (REGTIME-RU), `nspd-kadastr.ru` (REGRU) |
| Доп. co-hosted | `turmailn.online` (Censys, узел `130.49.181.70`) |
| Ферма ASCII-тизсквемов | `publichnaya-kadastrovaya-karta-{abc..yza}.ru` (10 шт.) |
| Тип атаки | Фишинг/тизсквем под бренд Росреестр/ЕГРН; сбор ПДн + продажа фейковых «выписок» (100–200 ₽) |

---

## 1. Хостинг TIME-HOST (по Origin IP `45.130.151.147`)

### English
```
Subject: [ABUSE] Phishing hosting — counterfeit of Russian state land-registry (EGRN/NSPD) — IPs 45.130.151.147, 130.49.181.70, 62.3.58.42 (AS212913)

Dear TIME-HOST Ltd Abuse Team,

We are reporting a confirmed phishing/typosquatting operation hosted on your
infrastructure across THREE co-located Origin IPs. It consists of two linked
sub-campaigns (shared infra pool, same stack, Antibot WAF):

  Origin IP: 45.130.151.147  (AS212913) — WEB NODE 1 (Cluster A, EGRN)
  Origin IP: 130.49.181.70   (AS212913) — MAIL/BACKEND NODE (Cluster A)
  Origin IP: 62.3.58.42      (AS212913) — WEB NODE 3 (Cluster B, NSPD)
  Server (all): nginx/1.28.3 + PHP 7.4.33, FASTPANEL, Antibot Cloud

ROLE SPLIT:
  • 45.130.151.147 — "Rosreestr/EGRN" web farm: rosreester-egrn.com, .ru,
    geoinfo-portal.ru + ASCII-farm publichnaya-kadastrovaya-karta-{abc..yza}.ru.
    (nspd-karta.com was previously mis-listed here — see below)
  • 130.49.181.70 — mail/backend node of the same sub-campaign: geoinfo-portal.ru,
    turmailn.online; mail SMTP/POP3/IMAP, MySQL 3306, HTTP 7777/8888.
  • 62.3.58.42 — "NSPD" web funnel (second sub-campaign): nspd-karta.com,
    phone 8 800 505-29-42, address "Volgogradsky pr-t 26c1, Moscow".
    Tracked by a SEPARATE Metrika counter 94665667 (not 104115816).

These sites impersonate official Russian state services (Rosreestr/EGRN and the
NSPD national land map), harvest personal data and charge 100–200 RUB for fake
"extracts"/"cadastral records". Cluster A is tracked via Yandex.Metrika
104115816, Cluster B via 94665667.

Please suspend ALL THREE Origin IPs (45.130.151.147, 130.49.181.70, 62.3.58.42)
and remove the affected virtual hosts. Page captures, DNS/WHOIS/CT/Censys and
HTML-artifact evidence are attached.

Sincerely,
<name / organization>   <contact email>   <date>
```

### Русский
```
Тема: [ABUSE] Фишинговый хостинг — фальсификация Росреестра/ЕГРН/НСПД — IP 45.130.151.147, 130.49.181.70, 62.3.58.42 (AS212913)

Уважаемая команда безопасности TIME-HOST LTD,

Сообщаем о подтверждённой фишинг/тизсквем-операции, размещённой на вашей
инфраструктуре за тремя Origin IP. Операция состоит из двух связанных
подкампаний (единый инфраструктурный пул TIME-HOST, общий стек, WAF Antibot):

  Origin IP: 45.130.151.147  (AS212913, TIME-HOST LTD) — WEB-УЗЕЛ 1 (Кластер A, EGRN)
  Origin IP: 130.49.181.70   (AS212913, TIME-HOST LTD) — MAIL/BACKEND-УЗЕЛ (Кластер A)
  Origin IP: 62.3.58.42      (AS212913, TIME-HOST LTD) — WEB-УЗЕЛ 3 (Кластер B, NSPD)
  Сервер (везде): nginx/1.28.3 + PHP 7.4.33, панель FASTPANEL, Antibot Cloud

РАЗДЕЛЕНИЕ РОЛЕЙ (ОСНОВНЫЕ УЗЛЫ):
  • 45.130.151.147 — web-ферма «Росреестр/ЕГРН»: rosreester-egrn.com, .ru,
    geoinfo-portal.ru + ASCII-ферма publichnaya-kadastrovaya-karta-{abc..yza}.ru.
    (ранее в списке ошибочно указан nspd-karta.com — см. ниже)
  • 130.49.181.70 — почтовый/бэкенд-узел той же подкампании: geoinfo-portal.ru,
    turmailn.online; почта SMTP/POP3/IMAP, MySQL 3306, HTTP 7777/8888.
  • 62.3.58.42 — web-воронка «НСПД» (вторая подкампания): nspd-karta.com,
    тел 8 800 505-29-42, адрес «Волгоградский пр-т, 26с1, Москва».
    Отслеживается ОТДЕЛЬНОЙ Метрикой 94665667 (не 104115816).

Данные сайты подделывают официальные государственные сервисы РФ
(Росреестр/ЕГРН и Единую цифровую карту-НСПД), похищают персональные данные
граждан и берут 100–200 ₽ за фейковые «выписки»/«кадастровые сведения».
Кластер A отслеживается через Яндекс.Метрику 104115816, Кластер B — через
94665667.

Запрашиваем: приостановить/заблокировать ВСЕ ТРИ Origin IP
(45.130.151.147, 130.49.181.70, 62.3.58.42) и удалить пострадавшие виртуальные
хосты. Прилагаются снимки страниц и DNS/WHOIS/CT/Censys/HTML-артефакты.

С уважением,
<ФИО/организация>   <контактный e-mail>   <дата>
```

---

## 2. Регистратор Eurobyte (NS доменов `rosreester-egrn.*`)

### English
```
Subject: [ABUSE] Typosquatting domain used for phishing — rosreester-egrn.com / .ru (Eurobyte NS)

Dear Eurobyte Abuse Team,

The following domains registered under your nameservers are used for a
confirmed phishing/typosquatting campaign impersonating the Russian national
land registry (Rosreestr / "rosreestr" -> lookalike "rosreester"):

    rosreester-egrn.com   NS: ns1-3.eurobyte.ru
    rosreester-egrn.ru    NS: ns1-3.eurobyte.ru  (+ sitemap, www subdomains)

They resolve to 45.130.151.147 / 130.49.181.70 (AS212913 TIME-HOST) and are part of a
multi-domain farm tracked via Yandex.Metrika 104115816.

Requested action: suspend/terminate the abusive registrations and cooperate
with law-enforcement / CERT. Evidence attached.

Regards,
<name/org> <email> <date>
```

---

## 3. Регистратор DomainShop (домен-донор `nspd-rosreestr.ru`)

### English
```
Subject: [ABUSE] Suspicious phish-adjacent domain — nspd-rosreestr.ru (DomainShop)

Dear DomainShop Support,

The domain nspd-rosreestr.ru registered via your service is associated with a
confirmed phishing/typosquatting farm under the Russian land-registry brand.
Characteristics: same CMS template (Drupal 7 + sitemap/sitemap2 subdomains) as
the farm, served behind Cloudflare WAF, VT categories: filesharing/gambling.

    nspd-rosreestr.ru  created 2025-02-28  NS: Cloudflare

Requested action: verify the registrant and suspend the abusive registration.
Evidence attached.

Regards,
<name/org> <email> <date>
```

---

## 4. Команда безопасности Яндекса (злоупотребление Метрикой `104115816`)

### English
```
Subject: [MICROSOFT-STYLE ABUSE REPORT] Yandex.Metrika counter 104115816 — abuse in a
         phishing/typosquatting campaign (Russian Rosreestr/EGRN brand)

To: Yandex Security / abuse, Metrika support

We report the Yandex.Metrika counter with ID **104115816** being used to track
traffic of a confirmed phishing/typosquatting farm that impersonates the
Russian state land-registry (Rosreestr / EGRN). The same counter is embedded in
≥16 pages across multiple domains (PublicWWW evidence):

    rosreester-egrn.com/.ru, geoinfo-portal.ru,
    publichnaya-kadastrovaya-karta-{abc..yza}.ru, nspd-rosreestr.ru

(NSPD-подкампания — nspd-karta.com/.ru, nspd-kadastr.ru — отслеживается
ОТДЕЛЬНОЙ Метрикой 94665667 и в данный счётчик НЕ входит.)

The campaign harvests personal data and sells fake EGRN extracts. The single
counter across the whole farm is strong evidence of one control-plane / one
owner identity behind it.

Requested action: investigate the account bound to counter 104115816, freeze
the counter, and share any lawful indicators with CERT / LE on formal request.
Attached: page captures, Yandex.Metrika counter snippet (ym(104115816,'init',...)).

Regards,
<name/org> <email> <date>
```

### Русский
```
Тема: [ЗЛОУПОТРЕБЛЕНИЕ] Счётчик Яндекс.Метрики 104115816 — фишинг-воронка «Росреестр/ЕГРН»

Команде безопасности Яндекса,

Сообщаем, что счётчик Яндекс.Метрики с ID **104115816** используется для
учёта трафика подтверждённой фишинг/тизсквем-фермы, подделывающей
государственный реестр недвижимости РФ (Росреестр/ЕГРН). Тот же счётчик
зашит в ≥16 страницах множества доменов (доказательство PublicWWW):

    rosreester-egrn.com/.ru, geoinfo-portal.ru,
    publichnaya-kadastrovaya-karta-{abc..yza}.ru, nspd-rosreestr.ru

(Подкампания «НСПД» — nspd-karta.com/.ru, nspd-kadastr.ru — отслеживается
отдельной Метрикой 94665667 и не входит в 104115816.)

Кампания похищает персональные данные и продаёт фейковые «выписки ЕГРН».
Единый счётчик на всю ферму — весомое доказательство единого оператора
(одна владеющая учётная запись).

Запрашиваем: провести проверку аккаунта, привязанного к счётчику 104115816,
заблокировать счётчик и передать законные индикаторы в CERT/правоохранительные
органы по официальному запросу. Прилагаются снимки и фрагмент кода счётчика
(ym(104115816,'init',...)).

С уважением,
<ФИО/организация>   <контакт>   <дата>
```

---

## 5. Cloudflare Trust & Safety (домены-доноры обоих кластеров)

### English
```
Subject: [ABUSE] Phishing affiliates behind Cloudflare WAF — nspd-rosreestr.ru / nspd-karta.ru / nspd-kadastr.ru (AS13335)

Dear Cloudflare Trust & Safety,

The following domains are served exclusively through your network (Cloudflare
NS; WAF "Attention Required" shield) and belong to a confirmed
phishing/typosquatting operation impersonating Russian state land/cadastral
services (Rosreestr/EGRN and NSPD):

    Cluster A (Rosreestr/EGRN, Metrika 104115816):
      nspd-rosreestr.ru          (104.21.6.66 / 172.67.134.145)
    Cluster B (NSPD, Metrika 94665667):
      nspd-karta.ru              (104.21.92.35 / 172.67.186.13, wildcard *.sitemap2)
      nspd-kadastr.ru            (188.114.96.2 / 188.114.97.2, wildcard)

Physical origins (NOT behind proxy, for takedown coordination):
      45.130.151.147  (Cluster A web)   AS212913 TIME-HOST
      130.49.181.70   (Cluster A mail/backend) AS212913 TIME-HOST
      62.3.58.42      (Cluster B web)   AS212913 TIME-HOST

Requested action: investigate the proxied sites, disable origin-pinning/anycast
for these domains, and coordinate origin takedown with the hosting provider.
Evidence attached.

Regards,
<name/org> <email> <date>
```

### Русский
```
Тема: [ABUSE] Фишинговые домены за Cloudflare WAF — nspd-rosreestr.ru / nspd-karta.ru / nspd-kadastr.ru (AS13335)

Уважаемая команда Cloudflare Trust & Safety,

Следующие домены обслуживаются исключительно через вашу сеть (Cloudflare NS;
WAF-щит «Attention Required») и принадлежат подтверждённой фишинг/тизсквем-
операции, подделывающей государственные кадастровые сервисы РФ
(Росреестр/ЕГРН и НСПД):

    Кластер A (Росреестр/ЕГРН, Метрика 104115816):
      nspd-rosreestr.ru          (104.21.6.66 / 172.67.134.145)
    Кластер B (НСПД, Метрика 94665667):
      nspd-karta.ru              (104.21.92.35 / 172.67.186.13, wildcard *.sitemap2)
      nspd-kadastr.ru            (188.114.96.2 / 188.114.97.2, wildcard)

Физические Origin (не за прокси, для координации блокировки):
      45.130.151.147  (Кластер A, web)   AS212913 TIME-HOST
      130.49.181.70   (Кластер A, mail/backend) AS212913 TIME-HOST
      62.3.58.42      (Кластер B, web)   AS212913 TIME-HOST

Запрашиваем: провести проверку проксируемых сайтов, снять anycast/origin-pinning
по этим доменам и скоординировать блокировку Origin с хостинг-провайдером.
Прилагаются доказательства.

С уважением,
<ФИО/организация>   <контакт>   <дата>
```

---

## 6. Регистратор REGTIME (домен Кластера B `nspd-karta.ru`)

### Русский
```
Тема: [ABUSE] Тизсквем/фишинг-домен — nspd-karta.ru (REGTIME-RU)

Уважаемая команда REGTIME,

Домен nspd-karta.ru, зарегистрированный через ваш аккредитатор
(регистрация 2025-03-11, NS: Cloudflare), используется в подтверждённой
фишинг/тизсквем-операции, подделывающей государственную Единую цифровую
карту-НСПД (гос. сервис РФ).

Техническая фактура:
    - поддомены-воронки sitemap/sitemap2/*.sitemap2 (тизсквем-шаблон),
    - wildcard-сертификат (Google Trust Services),
    - WAF-щит Cloudflare (403 «Attention Required») скрывает Origin,
    - связан с физическим Origin 62.3.58.42 (AS212913 TIME-HOST, Кластер B)
      и отслеживается счётчиком Яндекс.Метрики 94665667.

Домен — брат-близнец nspd-kadastr.ru (REGRU) и принадлежит той же
подкампании «НСПД» (фейковые «выписки/кадастровые сведения» за 100–200 ₽).

Запрашиваем: проверить владельца, приостановить/аннулировать регистрацию
и передать сведения в CERT/правоохранительные органы по официальному запросу.

С уважением,
<ФИО/организация>   <контакт>   <дата>
```

---

## 7. Регистратор REGRU (домен Кластера B `nspd-kadastr.ru`)

### Русский
```
Тема: [ABUSE] Тизсквем/фишинг-домен — nspd-kadastr.ru (REGRU-RU)

Уважаемая команда REG.RU,

Домен nspd-kadastr.ru, зарегистрированный через ваш сервис
(регистрация 2025-05-11, NS: Cloudflare), используется в подтверждённой
фишинг/тизсквем-операции, подделывающей государственную кадастровую службу РФ.

Техническая фактура:
    - wildcard-сертификат (Google Trust Services),
    - WAF-щит Cloudflare (403 «Attention Required»),
    - связан с физическим Origin 62.3.58.42 (AS212913 TIME-HOST, Кластер B)
      и счётчиком Яндекс.Метрики 94665667,
    - брат-близнец nspd-karta.ru (REGTIME) — та же подкампания «НСПД».

Запрашиваем: проверить владельца, приостановить/аннулировать регистрацию
и передать сведения в CERT/правоохранительные органы по официальному запросу.

С уважением,
<ФИО/организация>   <контакт>   <дата>
```

---

## Приложения (Appendices to attach)
- Снимок сохранённой страницы (DOM + title-заглушка) — `doc_636de2433058_...`
- Таблица co-hosted доменов (hackertarget_reverse 45.130.151.147 → 13 доменов)
- CT-логи (crtsh) по `rosreester-egrn.com` / `.ru` / `nspd-rosreestr.ru`
- WHOIS (registrar, NS, dates)
- PublicWWW-вывод `"104115816" depth:all` → 16 страниц
- Фрагмент кода Метрики `ym(104115816, 'init', ...)` из HTML страницы

---

## Чек-лист перед отправкой
- [ ] Заполнены `<...>` (отправитель, контакты, дата)
- [ ] Приложены скриншоты сохранённой страницы
- [ ] Включена таблица co-hosted доменов
- [ ] Для Яндекса — обязательно фрагмент `ym(...)` кода
- [ ] Копии направлены: CERT (RU), ГосСОПКА, регистратор + хостинг
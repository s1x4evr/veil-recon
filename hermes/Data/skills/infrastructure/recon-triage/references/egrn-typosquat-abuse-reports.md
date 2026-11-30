# EGRN typosquat factory — abuse report pack (reestorgos.com cluster)

**Дата формирования: 2026-10-05 (финализировано 2026-10-05).** Кейс OSINT по фишинг-фабрике
«Выписка ЕГРН», маскирующейся под ФГИС Росреестр. Пакет из четырёх адресатов:
Selectel (node), AWS Trust & Safety (308-redirect hub), Dynadot (registrar),
PQ HOSTING / AEZA (canonical center egrn-24.com). Тексты RU + EN с подставленными
техническими доказательствами.

**Разделение операторских групп (подтверждено):** данный пул (Метрики 110082992 / 100959954 /
112804713) — **отдельная** группа Dynadot+AWS+Caddy, НЕ связанная с кейсом TIME-HOST
(Метрика 104115816).

---

## 1. SELECTEL — узел reestorgos.com

**Получатель:** abuse@selectel.ru (и форма тикетов https://selectel.ru/support/tickets/)

### Русский
```
Тема: [ABUSE] Фишинг персональных данных/платежей под видом ФГИС ЕГРН — 5.188.117.143 (reestorgos.com)

Уважаемые коллеги из Selectel,

С вашей инфраструктуры (IP 5.188.117.143, AS50340 Selectel-MSK) обслуживается
фишинг-сайт reestorgos.com, мимикрирующий под официальный государственный сервис
«ФГИС ЕГРН» (Федеральный закон № 218-ФЗ «О государственной регистрации недвижимости»).

ДОКАЗАТЕЛЬСТВА:
- Адрес: 5.188.117.143 (AS50340, SELECTEL-MSK, RU, prefix 5.188.116.0/23)
- WHOIS: registrar Dynadot Inc, создан 2026-06-23 (свежий фишинг-прогон)
- NS: a.ns.selectel.ru, b.ns.selectel.ru, c.ns.selectel.ru, d.ns.selectel.ru
- Содержимое сайта: «Выписка из ЕГРН онлайн из Росреестра», бренд «РеестрГос»,
  имитация официального запроса к Росреестру, цены 100–850 ₽, контакт mail@reestorgos.com
- Трекеры оператора: Яндекс.Метрика ID 110082992; Google Analytics G-GTBRDJGVZ5

ХАРАКТЕР НАРУШЕНИЯ:
- Фишинг персональных данных граждан (ФИО, паспорт, адрес, кадастровые сведения),
  вводимых в форму заказа под видом государственной услуги.
- Сбор оплаты за фейковые «выписки ЕГРН», не предоставляемые Росреестром
  (нарушение порядка предоставления сведений из ЕГРН, введение в заблуждение
  потребителей, использование официальной символики без прав).
- Указание недостоверных реквизитов на сайте не является авторизацией на
  обработку ПДн (ст. 6, 9 152-ФЗ «О персональных данных»).

ЗАПРОС:
- Немедленная приостановка/блокировка IP 5.188.117.143 и виртуальных хостов
  домена reestorgos.com.
- Сохранение метаданных арендатора (аренда VPS, паспортные/банковские данные
  арендатора) для передачи правоохранительным органам по официальному запросу.

С уважением,
<ФИО/организация>
<контактный e-mail>
<дата>
```

### English
```
Subject: [ABUSE] Phishing of PII/payments masquerading as EGRN (Rosreestr) — 5.188.117.143 (reestorgos.com)

Dear Selectel Abuse Team,

Your infrastructure (IP 5.188.117.143, AS50340 SELECTEL-MSK, RU) is serving a
phishing site reestorgos.com that impersonates the official Russian state service
"EGRN" (Federal Law #218-FZ on state cadastral registration).

EVIDENCE:
- Host: 5.188.117.143 (AS50340, SELECTEL-MSK, RU; prefix 5.188.116.0/23)
- WHOIS: registrar Dynadot Inc, created 2026-06-23 (fresh phishing run)
- NS: a.ns.selectel.ru, b.ns.selectel.ru, c.ns.selectel.ru, d.ns.selectel.ru
- Content: "EGRN extract online from Rosreestr", brand "ReestrGos", fake official
  EGRN request flow, prices 100–850 RUB, contact mail@reestorgos.com
- Operator trackers: Yandex.Metrika ID 110082992; Google Analytics G-GTBRDJGVZ5

NATURE OF ABUSE:
- Harvesting personal data (full name, passport, address, cadastral data) through a
  fake state-service order form.
- Collecting payment for fraudulent "EGRN extracts" that are NOT issued by Rosreestr.
- Unauthorized use of state branding and misleading consumers.

ACTION REQUESTED:
- Immediately suspend/block IP 5.188.117.143 and the reestorgos.com vhosts.
- Preserve tenant metadata (VPS subscription, KYC/identifying data) for delivery to
  law enforcement on official request.

Sincerely,
<name / organization>
<contact email>
<date>
```

---

## 2. AWS Trust & Safety — хаб 18.185.91.244 (308-редирект-фабрика Caddy)

**Получатель:** aws-abuse-report@amazon.com / trust-and-safety@amazon.com

### Русский
```
Тема: [ABUSE] AWS EC2 308-redirect farm for Russian EGRN/Rosreestr phishing — 18.185.91.244

Уважаемая команда AWS Trust & Safety,

На вашем ресурсе (IP 18.185.91.244, регион eu-central-1 / Франкфурт, AMAZON-02
AS16509) размещена 308-редирект-ферма крупной тайпсквот-сети, имитирующей
государственный сервис РФ «Выписка из ЕГРН» (Росреестр). Проверка 2026-10-05
подтвердила: все 42 тайпосквот-домена разрешаются в этот IP и отдают
перманентный редирект (HTTP 308, сервер Caddy) на «канонические» фишинг-центры,
расположенные на отдельных адресах.

ДОКАЗАТЕЛЬСТВА (чекер 42 хостов, 2026-10-05):
- Хаб: 18.185.91.244 (AS16509, AMAZON-02; prefix 18.184.0.0/15), Caddy
- ВЕСЬ пул жив и резолвится в 18.185.91.244 (0 NXDOMAIN):
  egrn24.com, egrn365.org, egrnpro.com, egrnru.com, egrpru.net, gos-egrn.com,
  gosreesstor.com, gosreesstr.com, gosreestrs.com, gosrreestr.com, reesster.com,
  reesstr.com, reestergov.com, reestres.com, reestros.com, reestros.net, resstr.com,
  ros-egrn.com, rosestros.com, roskadast.com, roskadastor.com, roskadastr.net,
  roskadostr.com, roskodastr.com, roskodastr.net, rosreesstr.com, rosreestor.net,
  rosreestors.com, rosreestrs.com, rosresster.com, rosresstor.com, rosresstr.com,
  rosresters.com, rosrestor.com, rosrestrr.com, rosrreestr.com, rossestrs.com,
  rossestrs.info, rosskadastr.com, rossreestr.com, rossrestr.com
- ПРИМЕРЫ редиректов (308, Caddy):
  egrn24.com → egrn-24.com (45.89.188.80), egrn365.org → egrn-24.com,
  gos-egrn.com → egrn-gos.com (111.88.119.240), rossreestr.com → reestorgos.com
  (5.188.117.143), ros-egrn.com → egrn-gov.com, roskadast.com → goskadastor.com
- ВЫЯВЛЕННЫЕ ЦЕНТРЫ (получатели трафика): egrn-24.com, egrn-gos.com,
  reestorgos.com, egrn-gov.com, reestergos.com, goskadastor.com.
  Трекеры оператора: Метрика 100959954 + GA G-E352XNS84S (egrn-24.com),
  Метрика 110082992 + GA G-GTBRDJGVZ5 (reestorgos.com).
- Схема: сбор ПДн + оплата 850–1250 ₽ за подложные «отчёты».

ХАРАКТЕР НАРУШЕНИЯ:
- Массовая редирект-ферма под государственный бренд (Росреестр/ЕГРН): координация
  сотен тайпосквотов с одного EC2, сбор ПДн и оплат за фиктивные «выписки».
- Нарушение AWS Acceptable Use Policy (deceptive/phishing/referral content) и использование
  государственной символики без права.

ЗАПРОС:
- Незамедлительно проверить EC2-инстанс с IP 18.185.91.244 и приостановить его
  вместе со смежными инстансами этой доменной фабрики.
- Сохранить метаданные аккаунта (Yandex/Google-трекеры + доменная сетка =
  свидетельства единого оператора).

С уважением,
<ФИО/организация>
<контактный e-mail>
<дата>
```

### English
```
Subject: [ABUSE] AWS EC2 308-redirect farm for Russian EGRN/Rosreestr phishing — 18.185.91.244

Dear AWS Trust & Safety Team,

Your resource (IP 18.185.91.244, eu-central-1 / Frankfurt, AMAZON-02 AS16509) hosts
a 308-redirect farm of a large typosquat network impersonating the Russian state
service "EGRN / Rosreestr extract". A full check on 2026-10-05 confirmed that all
42 typosquat domains resolve to this IP and issue a permanent redirect (HTTP 308,
Caddy) to "canonical" phishing centers hosted on separate addresses.

EVIDENCE (42-host check, 2026-10-05):
- Hub: 18.185.91.244 (AS16509, AMAZON-02; prefix 18.184.0.0/15), Caddy
- ENTIRE pool alive, all resolve to 18.185.91.244 (0 NXDOMAIN):
  egrn24.com, egrn365.org, egrnpro.com, egrnru.com, egrpru.net, gos-egrn.com,
  gosreesstor.com, gosreesstr.com, gosreestrs.com, gosrreestr.com, reesster.com,
  reesstr.com, reestergov.com, reestres.com, reestros.com, reestros.net, resstr.com,
  ros-egrn.com, rosestros.com, roskadast.com, roskadastor.com, roskadastr.net,
  roskadostr.com, roskodastr.com, roskodastr.net, rosreesstr.com, rosreestor.net,
  rosreestors.com, rosreestrs.com, rosresster.com, rosresstor.com, rosresstr.com,
  rosresters.com, rosrestor.com, rosrestrr.com, rosrreestr.com, rossestrs.com,
  rossestrs.info, rosskadastr.com, rossreestr.com, rossrestr.com
- EXAMPLE REDIRECTS (308, Caddy):
  egrn24.com → egrn-24.com (45.89.188.80), egrn365.org → egrn-24.com,
  gos-egrn.com → egrn-gos.com (111.88.119.240), rossreestr.com → reestorgos.com
  (5.188.117.143), ros-egrn.com → egrn-gov.com, roskadast.com → goskadastor.com
- CANONICAL CENTERS (traffic destination): egrn-24.com, egrn-gos.com,
  reestorgos.com, egrn-gov.com, reestergos.com, goskadastor.com.
  Operator trackers: Metrika 100959954 + GA G-E352XNS84S (egrn-24.com),
  Metrika 110082992 + GA G-GTBRDJGVZ5 (reestorgos.com).
- Scheme: PII harvest + payment 850–1250 RUB for fraudulent "reports".

NATURE OF ABUSE:
- Mass redirect farm under a government brand (Rosreestr/EGRN): coordinating hundreds
  of typosquats from a single EC2, harvesting PII and payments for fake "extracts".
- Breach of AWS Acceptable Use Policy (deceptive/phishing/referral content) and
  unauthorized use of state branding.

ACTION REQUESTED:
- Immediately review the EC2 instance with IP 18.185.91.244 and suspend it together
  with related instances of this domain factory.
- Preserve account metadata (Yandex/Google trackers + domain net as evidence of a
  single operator).

Sincerely,
<name / organization>
<contact email>
<date>
```

---

## 3. DYNADOT — отзыв делегирования доменного пула

**Получатель:** abuse@dynadot.com (и форма саппорта)

### Русский
```
Тема: [ABUSE] Phishing domain pool under Dynadot registrar — reestor/egrn/ros typosquats

Уважаемая команда Dynadot Abuse,

Информируем, что через вашего регистратора зарегистрирована вредоносная сеть
доменов-тайпосквотов, эксплуатирующих бренд государственного сервиса РФ
Росреестр/ЕГРН для фишинга персональных данных и платежей.

ДОКАЗАТЕЛЬСТВА (WHOIS/RDAP, registrar = Dynadot Inc):
- reestorgos.com — 3113902372_DOMAIN_COM-VRSN (создан 2026-06-23)
- gov-egrn.com — 3015875425_DOMAIN_COM-VRSN
- egrn-gov.com — 3144020876_DOMAIN_COM-VRSN
- Общий NS-рисунок: a.ns.selectel.ru / b.ns.selectel.ru / c.ns.selectel.ru / d.ns.selectel.ru
- Хостинг: Selectel 5.188.117.143 (reestorgos) и AWS 18.185.91.244 (хаб, 42 домена)
- Канонический центр сетки: egrn-24.com (45.89.188.80, PQ HOSTING AS210644;
  Метрика 100959954, GA G-E352XNS84S) — на него ведут egrn24/365/pro/ru/egrpru.net через 308

ХАРАКТЕР НАРУШЕНИЯ:
- Взлом-мимикрия бренда государственного органа (ФГИС ЕГРН) — фишинг ПДн/денег.
- Тайпосквот-семейства: reestor-*, egrn-*, ros-*, gos-*, gossreestr-* (42 на одном IP).
- Нарушение UDRP-принципов (Registrars, section 3.7.7.7.2: недопущение вредоносного
  использования доменов) и вашей Acceptable Use (phishing).

ЗАПРОС:
- Отзыв делегирования (withhold/suspend) перечисленных доменов и проверка
  аккаунта-владельца на предмет прочей фишинговой регистрации в том же пуле.
- Информирование о решении в ответ на данное письмо.

С уважением,
<ФИО/организация>
<контактный e-mail>
<дата>
```

### English
```
Subject: [ABUSE] Phishing domain pool under Dynadot — reestor/egrn/ros typosquats

Dear Dynadot Abuse Team,

We are reporting a malicious network of typosquat domains registered through your
registrar, exploiting the Russian state brand "Rosreestr / EGRN" for PII and
payment phishing.

EVIDENCE (WHOIS/RDAP, registrar = Dynadot Inc):
- reestorgos.com — 3113902372_DOMAIN_COM-VRSN (created 2026-06-23)
- gov-egrn.com — 3015875425_DOMAIN_COM-VRSN
- egrn-gov.com — 3144020876_DOMAIN_COM-VRSN
- Shared NS pattern: a.ns.selectel.ru / b / c / d.ns.selectel.ru
- Hosting: Selectel 5.188.117.143 (reestorgos) and AWS 18.185.91.244 (hub, 42 domains)
- Canonical center of the net: egrn-24.com (45.89.188.80, PQ HOSTING AS210644;
  Metrika 100959954, GA G-E352XNS84S) — fed by egrn24/365/pro/ru/egrpru.net via 308

NATURE OF ABUSE:
- Impersonation of a government agency brand (EGRN/Rosreestr) for phishing.
- Typosquat families: reestor-*, egrn-*, ros-*, gos-*, gossreestr-* (42 on one IP).
- Violation of UDRP registrar obligations (3.7.7.7.2 abuse prevention) and your
  Acceptable Use (phishing).

ACTION REQUESTED:
- Withhold/suspend delegation of the listed domains and review the owning account
  for further phishing registrations within the same pool.
- Reply with the disposition of this report.

Sincerely,
<name / organization>
<contact email>
<date>
```

---

## 4. PQ HOSTING / AEZA — хостинг центра egrn-24.com (45.89.188.80)

**Получатель:** abuse@pq.hosting (ABUSE-почта хостинга PQ HOSTING, AS210644)

### Русский
```
Тема: [ABUSE] Фишинг под ФГИС ЕГРН/Росреестр — egrn-24.com (45.89.188.80, AS210644 PQ HOSTING)

Уважаемая команда поддержки PQ HOSTING,

С вашей инфраструктуры (IP 45.89.188.80, AS210644 PQ HOSTING / AEZA) обслуживается
фишинг-сайт egrn-24.com — «канонический» центр тайпосквот-сети, имитирующей
государственный сервис РФ «Выписка из ЕГРН» (Росреестр). Этот узел — конечный
получатель трафика из редирект-фермы (308, Caddy) на AWS-хабе 18.185.91.244,
который раскручивает на него ~5 тайпосквот-доменов одной сети.

ДОКАЗАТЕЛЬСТВА:
- Хост: 45.89.188.80 (AS210644, PQ HOSTING / AEZA)
- Домен: egrn-24.com; на него с 308-редиректом ведут egrn24.com, egrn365.org,
  egrnpro.com, egrnru.com, egrpru.net (все резолвятся в 18.185.91.244, AWS)
- Содержимое: «Выписка из ЕГРН онлайн», сбор ПДн + оплат за подложные «отчёты»
  (цены 850–1250 ₽), контакт support@egrn-24.com
- Трекеры оператора: Яндекс.Метрика ID 100959954; Google Analytics G-E352XNS84S
- Нарушение: фишинг персональных данных и платежей под видом государственной
  услуги ФГИС ЕГРН (218-ФЗ), введение потребителей в заблуждение.

ЗАПРОС:
- Немедленная приостановка/блокировка IP 45.89.188.80 и виртуальных хостов
  домена egrn-24.com.
- Предоставление данных арендатора по официальному запросу правоохранительных
  органов.

С уважением,
<ФИО/организация>
<контактный e-mail>
<дата>
```

---

## Пакет-чекалист
- [ ] Selectel: 5.188.117.143, reestorgos.com, 218-ФЗ, ПДн+платежи.
- [ ] AWS: 18.185.91.244, **308-редирект-ферма**, 42 домена, AUP.
- [ ] Dynadot: 3 RDAP-ID, NS-рисунок Selectel, отзыв делегирования.
- [ ] PQ HOSTING: 45.89.188.80, egrn-24.com, Метрика 100959954 + GA G-E352XNS84S.
- Плейсхолдеры <ФИО>/<email>/<дата> — заполнить перед отправкой.
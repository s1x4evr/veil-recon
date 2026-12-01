# EGRN typosquat factory — reestorgos.com cluster (Selectel + AWS hub)

**Кейс OSINT: 2026-10-05.** Целевой узел `reestorgos.com` — свежий (2026-06) фишинг-дорвей «Выписка ЕГРН
онлайн», часть крупной международной тайпсквот-фабрики под ФГИС Росреестр/ЕГРН. Раскрыт через связку
`browser_fetch` (снятие трекеров) + `robtex_ip`/`whois` (инфраструктурный pivot). Узлы на прямых IP, без WAF.

## Сводная топология

```
           ┌──────────────── OPERATOR GROUP ────────────────┐
           │ Common fingerprint: registrar Dynadot + NS Selectel │
           └───────────────┬────────────────────────────────┘
                  ┌────────┴─────────┐
          ┌───────▼────────┐  ┌──────▼──────────────┐
          │ reestorgos.com │  │  hub 18.185.91.244  │
          │ Selectel MSK   │  │  AWS eu-central-1   │
          │ 5.188.117.143  │  │  gov-egrn.com + 42 typoskvat-domains │
          └────────────────┘  └──────────┬──────────┘
                                         ▼
                               egrn-gov.com (donor, 2026-09-19)
                               111.88.229.118, Dynadot+Selectel
```

## Индикаторы (IoC)

### Узел 1 — reestorgos.com (Selectel)
- IP: `5.188.117.143` (AS50340 JSC Selectel, RU; range `5.188.116.0/23`)
- Registry: `3113902372_DOMAIN_COM-VRSN` · registrar **Dynadot Inc**
- Created 2026-06-23, expires 2027-06-23 (свежий прогон)
- NS: `a.ns.selectel.ru, b.ns.selectel.ru, c.ns.selectel.ru, d.ns.selectel.ru`
- Порты (Shodan InternetDB): `[80]`; VT: 0/91 (не детектится)
- Email: `mail@reestorgos.com`; бренд «РеестрГос»
- Аналитика (browser_fetch): **Яндекс.Метрика `110082992`** · **GA `G-GTBRDJGVZ5`**
- Защита: **нет Antibot** (`challenge_detected:false`)

### Узел 2 — hub (AWS)
- IP: `18.185.91.244` (AS16509 Amazon, eu-central-1 Frankfurt DE; range `18.184.0.0/15`)
- Пассивные hostname (robtex, **42 шт.** — вся тайпсквот-фабрика):
  `egrn24.com, egrn365.org, egrnpro.com, egrnru.com, egrpru.net, gos-egrn.com,
  gosreesstor.com, gosreesstr.com, gosreestrs.com, gosrreestr.com, reesster.com,
  reesstr.com, reestergov.com, reestres.com, reestros.com, reestros.net, resstr.com,
  ros-egrn.com, rosestros.com, roskadast.com, roskadastor.com, roskadastr.net,
  roskadostr.com, roskodastr.com, roskodastr.net, rosreesstr.com, rosreestor.net,
  rosreestors.com, rosreestrs.com, rosresster.com, rosresstor.com, rosresstr.com,
  rosresters.com, rosrestor.com, rosrestrr.com, rosrreestr.com, rossestrs.com,
  rossestrs.info, rosskadastr.com, rossreestr.com, rossrestr.com`
- gov-egrn.com: registry `3015875425_DOMAIN_COM-VRSN` · Dynadot · NS Selectel ·
  Метрика `112804713` · GA `G-FNSH8HQ1PQ` · support@egrn-gov.com
- egrn-gov.com (donor): registry `3144020876_DOMAIN_COM-VRSN` · Dynadot · NS Selectel · `111.88.229.118` (SG)

## Фингерпринт оператора (attr. anchors)
- **Регистратор: Dynadot Inc** — все проверенные узлы
- **NS: SELECTEL** `a-d.ns.selectel.ru` — все проверенные узлы
- **Шаблон контента** (дословные повторы): «Выписка ЕГРН онлайн из Росреестра»,
  «218-ФЗ», «ЭЦП/электронная печать», «за 5 минут», price 100–850 ₽
- **Бренд-семейство**: `reestor-*`, `egrn-*`, `ros-*`, `gos-*`, `gosreestr-*`
- **Разная аналитика на узел** (отдельные Метрику/GA на воронку) — один оператор, несколько счётчиков
  (тот же паттерн, что и в кластерах Мертика 104115816 / 94665667, но **иной** — Selectel/AWS, не TIME-HOST)

## Методология (что сработало)
1. `dns A`/`whois` → IP, registrar, NS.
2. `browser_fetch <url>` → снятие трекеров (YM/GA/GTM) + challenge-статус. (Открытые узлы — вся фактура.)
3. Поиск по ID через `web_search` — **НЕ работает** (счётчики не индексируются) → НЕ тратить.
4. **Инфраструктурный pivot**: `robtex_ip <hub-IP>` раскрыл 42 co-hosted тайпсквот-домена одной фабрики;
   `robtex_ip <node-IP>` — 1 hostname.
5. `crtsh`/`rapiddns`/`ht_reverse` — мало/пусто/лимит (второстепенно).
6. Censys — платный, на прямостоящих IP избыточен (НЕ жечь кредиты без WAF).

## Абуз-поверхность
- **Selectel** — abuse@selectel.ru: узел `5.188.117.143`. Фишинг ПДн/платежей под видом ФГИС ЕГРН (218-ФЗ).
- **AWS Trust & Safety** — hub `18.185.91.244` + 42 тайпсквот-домена.
- **Dynadot** — отзыв делегирования пула за вредоносную активность.
- (При неответе хостинга) Яндекс/Cloudflare — второстепенно.

См. также: `../../network-surface-recon/references/web-artifacts-fingerprinting.md` (плейбук), `rosreester-egrn-abuse-package.md` (шаблон формата).
## Обнаруженная архитектура — «редирект-хуб» 18.185.91.244 (2026-10-05, чекер пула)
ПОЛНЫЙ прогон 42 доменов (dns A): **все живы, все разрешаются в 18.185.91.244**. Ноль NXDOMAIN.
Ключ: хаб — это НЕ сам фишинг, а **фабрика 308-редиректов**: каждый тизсквем — Caddy-шлюз,
redirectирует на свой «канонический» центр-домен (живущий на ОТДЕЛЬНОМ IP):
- egrn24.com → **egrn-24.com** (45.89.188.80; Метрика 100959954, GA G-E352XNS84S)
- gos-egrn.com → **egrn-gos.com** (111.88.119.240; support@egrn-gos.com, тел 8 385 000-0341; нет трекеров)
- egrn365.org / egrnpro.com / egrnru.com / egrpru.net → egrn-24.com (единый центр)
- rossreestr.com / reestres.com / rosreestors.com / reesster.com(→reestergos.com) → **reestorgos.com** (5.188.117.143)
- ros-egrn.com → **egrn-gov.com**
- roskadast.com → **goskadastor.com**
Итого выявлены центры: reestorgos.com, egrn-24.com, egrn-gos.com, egrn-gov.com, reestergos.com, goskadastor.com
Пересечение ID: **110082992 (reestorgos) — подтверждён как центр пула**; 104115816 — НЕ в этой сети.
Вывод атрибуции: **ОТДЕЛЬНАЯ операторская группа** (не TIME-HOST/Метрика 104115816), та же ЕГРН-схема,
инфраструктура Dynadot + NS Selectel + AWS-хуб редиректов + центры на разных IP.

# Report template — Profile 2 (C2 / Incident DFIR Investigation)

Return this shape for `investigate ioc <domain/ip>`. Load at the final aggregation stage.

```markdown
# Технический отчет исследования C2 / Вредоносной инфраструктуры

**Анализируемый IoC:** [IP / Домен]
**Классификация:** Command & Control (C2) Node / Distribution Point
**Дата анализа:** YYYY-MM-DD HH:MM UTC

## 1. Карточка индикатора (IoC Profile)
* **Индикатор:** `198.51.100.24` / `c2.malicious-domain[.]com`
* **Автономная система (ASN):** ASXXXXX (abuse-устойчивый/Bulletproof-хостинг)
* **Геолокация:** Страна, Город
* **Репутация (VT / AbuseIPDB):** 42/89 детектов; Abuse Score 100%.

## 2. Инфраструктурные связи и мутации (Pivoting & Infrastructure)
* **Пассивный DNS (история смены IP):**
  * `2026-09-15` -> `198.51.100.24`
  * `2026-08-01` -> `203.0.113.10`
* **Связанные домены на одном IP (Co-hosted):**
  * `panel-auth-gateway[.]net`
  * `update-service-cdn[.]xyz`
* **Сертификаты SSL/TLS:**
  * Common Name: `localhost` (самоподписанный, сгенерирован YYYY-MM-DD).
  * JARM / TLS-отпечаток совпадает с типовыми конфигурациями C2-фреймворков.

## 3. Сетевой профиль узла (Active Fingerprint)
* **Открытые порты:** `80/tcp`, `443/tcp`, `8443/tcp`.
* **Характеристики ответов (HTTP/HTTPS):**
  * `Server`: нестандартный баннер или пустой заголовок.
  * Код на дефолтный запрос: `404 Not Found` (типично для Malleable C2 при запросе без нужного
    URI/User-Agent).

## 4. Сопоставление с угрозами и атрибуция (Threat Attribution)
* **Семейство ВПО:** связано с **[название трояна/лоадера]** (подтверждено коммуникациями семплов, VT).
* **Связанная группа (Threat Actor):** по паттернам инфраструктуры (провайдер, схожие домены в CT,
  конкретный C2) коррелирует с **UNCXXXX / APTXX**.
* **Матрица MITRE ATT&CK:**
  * `T1071.001` (Web Protocols — HTTPS C2)
  * `T1568.002` (DGA / Fast-Flux признаки)
  * `T1583.003` (VPS арендован у хостинга с минимальной верификацией)

## 5. Рекомендации для группы реагирования (Containment & Hunting)
1. **Блокировка:** внести IP `198.51.100.24` и доменную зону в списки запрета на NGFW и DNS Sinkhole.
2. **Threat Hunting (SIEM/EDR):**
   * Ретроспективный поиск DNS-запросов к `*.malicious-domain[.]com` за 90 дней.
   * Проверить сетевые сессии внутренней сети к порту 8443 анализируемого IP.

## 6. Пакет для инициирования блокировки (Takedown & Abuse Pack) — ОПЦИОНАЛЬНО
Заполняется, когда по результатам расследования есть юридически достаточная фактура для удаления
инфраструктуры. Готовые шаблоны писем: `../../recon-triage/references/rosreester-egrn-abuse-package.md` (копировать
структуру под свою цель).

### 6.1 Формируемая фактура (Evidence Summary)
| Индикатор | Значение |
|---|---|
| Origin IP / ASN | `198.51.100.24` / ASXXXXX (owner) |
| Площадка | nginx/Server-баннер, панель, WAF/антибот-слой |
| Идентификатор владельца | **Yandex.Metrika counter ID / другой tracking-ID** (если найден в HTML/JS) |
| Домены воронки | `a-malicious[.]com`, `b-phish[.]net`, ... (сводка co-hosting/CT) |

### 6.2 Куда направлять
| Получатель | Повод |
|---|---|
| Хостинг-провайдер (ASN owner) | Блокировка Origin IP / удаление vhost |
| Регистратор доменов | Тизсквоттинг / фишинг-регистрация, передача CERT/ЛО |
| CDN/WAF (Cloudflare и т.п.) | По доменам за их сетью |
| Аналитический провайдер (Яндекс и т.п.) | Злоупотребление tracking-ID в фишинге |
| CERT / ГосСОПКА / правоохранительные | Официальная передача индикаторов |

### 6.3 Минимальный комплект писем (шаблон: RU + EN)
* **Хостинг (ASN owner):** Origin IP, список доменов, сетевой баннер, просьба suspend IP/vhost.
* **Регистратор:** домены, NS, даты, указание на тизсквоттинг.
* **Аналит-провайдер (tracking-ID):** фрагмент кода `ym(...)` / `ga(...)` как доказательство.
* **CDN:** домен за его Anycast/WAF + связь с воронкой.
```

### Fill-in notes
- Passive-first: no aggressive packets toward a live C2 host (avoid premature infra rotation by the
  attacker). Rely on VT/AbuseIPDB/BGP/CT/co-hosting passive links; `network check`/`httpx` only when
  necessary and gentle.
- Only attribute to a group when infra/behaviour matches a documented campaign. Otherwise label
  "uncorrelated / infrastructure similarity only".
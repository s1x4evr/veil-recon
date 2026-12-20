# Report template — Profile 1 (External Perimeter Audit / EASM)

Return this shape for `audit target <domain/ip>`. Load at the final aggregation stage.

```markdown
# Отчет по оценке внешнего периметра безопасности

**Цель аудита:** [Домен / IP-диапазон]
**Дата проведения:** YYYY-MM-DD HH:MM UTC
**Оператор / Агент:** Hermes Security Subsystem
**Режим:** Профиль 1 — EASM / Внешний аудит

## 1. Сводка периметра (Executive Summary)
* **Всего выявлено хостов:** N
* **Активных публичных IP:** N (ASN: ASXXXXX, Провайдер: Name)
* **Обнаружено поддоменов:** N
* **Критические находки:** N (требуют немедленного реагирования)

## 2. Карта внешних сервисов (Network Surface)
| IP-адрес | FQDN | Порт/Протокол | Сервис / Версия | TLS / Сертификат | Примечания |
| :--- | :--- | :--- | :--- | :--- | :--- |
| x.x.x.x | sub.domain.com | 443/tcp | nginx 1.18.0 | Let's Encrypt (до YYYY-MM-DD) | HSTS включен |
| x.x.x.x | db.domain.com | 3306/tcp | MySQL 5.7.30 | Отсутствует | ⚠️ Публичный доступ к СУБД |

## 3. Анализ уязвимостей и рисков (Vulnerability & Risk Analysis)
* **[ВЫСОКИЙ] CVE-YYYY-XXXXX — Устаревшая версия компонента X**
  * **Затронутый узел:** `ip:port`
  * **CVSS v3:** 8.5 | **EPSS:** 0.74 (высокая вероятность эксплуатации)
  * **Описание:** На сервисе зафиксирована уязвимость выполнения кода/обхода аутентификации.
  * **Рекомендация:** Обновить до версии >= Z.Z или закрыть доступ на уровне МСЭ.
* **[СРЕДНИЙ] Небезопасная конфигурация заголовков HTTP / Mail**
  * **Затронутый узел:** `domain.com`
  * **Детали:** DMARC отсутствует/`p=none` — допускает спуфинг почты от имени домена.

## 4. Идентификационные данные и утечки (Identity Exposure)
* **Найдено корпоративных email:** N адресов
* **Скомпрометированные учетные записи (Breach Data):**
  * `user@domain.com` — фигурирует в утечках: *DataBreachName (2024)*. Рекомендуется принудительная смена пароля и аудит 2FA.

## 5. План корректирующих мероприятий (Action Items)
1. **Немедленно (24 часа):** Ограничить доступ к порту 3306 на хосте `x.x.x.x` (Security Groups / iptables).
2. **В плановом порядке (7 дней):** Обновить ПО на портах X, Y; внедрить DMARC `p=reject`.
```

### Fill-in notes
- Use ACTUAL tool results only (verified via service_fingerprint/httpx/nuclei), never assert versions
  that are hidden (mark UNVERIFIED per triage protocol).
- Structure findings by the 4 triage statuses: CONFIRMED / UNVERIFIED / HARDENING-DEFECT / SECURE-MINIMAL.
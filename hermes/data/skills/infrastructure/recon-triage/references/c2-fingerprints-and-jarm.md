# C2 Fingerprints, JARM & Malicious Infrastructure Reference

## 1. Известные C2-фреймворки и дефолтные сетевые артефакты

### Cobalt Strike
* **Порты по умолчанию:** `50050` (Teamserver communication), `80/tcp`, `443/tcp` (Beacon listener), `8080/tcp`.
* **SSL/TLS сертификаты (дефолтные / утечки):**
  * `CN=Major Cobalt Strike`, `OU=AdvancedPenTesting`, `O=CobaltStrike`, `L=Washington`, `ST=D.C.`, `C=US`.
  * Серийный номер сертификата: `146473198` (исторический дефолт).
  * Валидность сертификата часто ровно на 3650 дней (10 лет).
* **Поведение HTTP/HTTPS:**
  * Код ответа на невалидный запрос (без Beacon cookie/метаданных): строго `404 Not Found`.
  * Тело 404-ответа: пустой контент (`Content-Length: 0`) либо дефолтная строка `404 Not Found` с `Content-Type: text/plain`.
  * Заголовок `Server`: часто отсутствует либо жестко имитирует старые версии `Apache/2.4.x`, `nginx/1.10.x`.
* **JARM-отпечатки:**
  * `07d14d16d21d21d00042d41d00041de5fb30381c0edd883ecd65ac76a064d9` (дефолтный CS, Java 11)
  * `07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1` (CS, Java 8)

### Sliver (Bishop Fox)
* **Порты по умолчанию:** `8888/tcp` (mTLS операторов), `31337/tcp`, `80/tcp`, `443/tcp`.
* **SSL/TLS сертификаты:**
  * Динамически генерируемые случайные CN (UUID-подобные или псевдо-легитимные домены).
  * Часто самоподписанные с коротким сроком жизни либо Let's Encrypt для staging-доменов.
* **JARM-отпечатки:**
  * `28d28d28d00028d00042d42d000000e31846b82531db8b99cf0686ec504ea2` (дефолтный Go runtime mTLS)

### Mythic C2
* **Порты по умолчанию:** `7443/tcp` (Web UI/API), `80/tcp`, `443/tcp`.
* **Поведение HTTP/HTTPS:**
  * API-эндпоинты используют JSON RPC.
  * На корневой странице `404` или редирект на `/login` с характерными React/Vue JS-бандлами.
* **JARM-отпечатки:**
  * `29d29d15d29d29d00042d42d00042d0a07297e59b584022a107ef4f85e49ad`

### Havoc C2
* **Порты по умолчанию:** `40056/tcp` (Demon listener / Teamserver), `443/tcp`.
* **SSL/TLS:** Самоподписанные сертификаты с полями `CN=Havoc`, `O=Havoc`.

### Metasploit Framework (Meterpreter)
* **Порты по умолчанию:** `4444/tcp`, `8443/tcp`.
* **SSL/TLS сертификаты:**
  * Случайные CN из двух слов (например, `CN=example-c2.com`, `OU=xbv`).
  * Срок действия — от 365 до 3650 дней.
* **JARM-отпечатки:**
  * `20d20d00020d20d00042d42d000000...` (зависит от OpenSSL/Ruby)

---

## 2. Сводная таблица JARM вредоносной инфраструктуры

| JARM Hash | Описание / Связанная угроза |
| :--- | :--- |
| `07d14d16d21d21d00042d41d00041de5fb30381c0edd883ecd65ac76a064d9` | Cobalt Strike (Java 11) |
| `07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1` | Cobalt Strike (Java 8) |
| `28d28d28d00028d00042d42d000000e31846b82531db8b99cf0686ec504ea2` | Sliver C2 / Go-based listeners |
| `29d29d15d29d29d00042d42d00042d0a07297e59b584022a107ef4f85e49ad` | Mythic C2 Web/Listener |
| `1dd1dd0001dd1dd00042d42d00042da7596541620ee8568600c6d59ce6b251` | AsyncRAT / DcRAT |
| `00000000000000000000000000000000000000000000000000000000000000` | Порт закрыт / TCP RST / блокировка сканера |

---

## 3. Эвристика детекта C2 (C2 Behavioral Heuristics)

1. **Аномалии TLS-сертификатов:**
   * Self-signed (Issuer == Subject) на публичном HTTPS-порте (`443/8443`).
   * `Issuer` = плейсхолдеры: `localhost`, `test`, `example.com`, `default`.
   * `Not Before` совпадает с днем регистрации домена.
2. **Аномалии HTTP-ответов:**
   * `404 Not Found` на `GET /`, но `Server: Microsoft-IIS/10.0` (не соответствует дефолтному IIS).
   * `Content-Length: 0` при статусах `200` или `404`.
   * Ответ без заголовка `Date` (типовая ошибка кастомных Python/C++ C2).
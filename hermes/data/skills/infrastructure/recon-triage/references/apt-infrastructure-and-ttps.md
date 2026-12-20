# APT Infrastructure Patterns, Threat Actor TTPs & MITRE ATT&CK Reference

## 1. Сквозная таблица алиасов и атрибуции (Vendor Cross-Reference)

| Канонический актор | Альтернативные имена (Microsoft / CrowdStrike / Mandiant / CERT-UA / Others) | Страна / Спонсор | Основная мотивация |
| :--- | :--- | :--- | :--- |
| **APT29** | Midnight Blizzard, Nobelium, Cozy Bear, UNC2452, Dark Halo, The Dukes, Cloaked Ursa | Россия (СВР) | Кибершпионаж |
| **APT28** | Forest Blizzard, Fancy Bear, Strontium, Sednit, Sofacy, Pawn Storm, UAC-0028 | Россия (ГРУ в/ч 26165) | Военный шпионаж / Саботаж |
| **Sandworm** | Seashell Blizzard, TeleBots, Voodoo Bear, FROZENBARE, IRIDIUM, UAC-0002 | Россия (ГРУ Unit 74455) | КИИ / Вайперы / Диверсии |
| **Turla** | Secret Blizzard, Venomous Bear, Waterbug, Krypton, Snake, UAC-0003 | Россия (ФСБ) | Высокоскрытный шпионаж |
| **Dragonfly** | Berserk Bear, Crouching Yeti, Iron Liberty, DYMALLOY | Россия (ФСБ) | Энергетика / КИИ / Разведка |
| **Gamaredon** | Aqua Blizzard, Primitive Bear, Shuckworm, ACTINIUM, UAC-0010, Armageddon | Россия (ФСБ Центр 18) | Региональный тактический шпионаж |
| **APT41** | Brass Typhoon, Barium, Winnti, Wicked Panda, Red Kelpie | Китай (MSS) | Шпионаж + Финансовые кражи |
| **Volt Typhoon** | Vanguard Panda, Insidious Taurus, Bronze Silhouette | Китай (PLA/State) | Скрытное закрепление в КИИ |
| **Salt Typhoon** | GhostEmperor, FamousSparrow-adjacent | Китай (MSS) | Шпионаж в опорном телекоме |
| **UNC3886** | — (China-nexus кластер гипервизоров) | Китай | Шпионаж через VMware ESXi / сетевое ПО |
| **Mustang Panda** | Bronze President, Camaro Dragon, RedDelta, Earth Preta | Китай | Геополитический шпионаж / Госсектор |
| **Hafnium** | Silk Typhoon | Китай | Эксплуатация 0-day периметра (Exchange/VPN) |
| **APT31** | Zirconium, Judgment Panda, Bronze Vinewood | Китай (MSS Хубэй / Wuhan XRZ) | Политический и экономический шпионаж |
| **Lazarus Group** | Diamond Sleet, HIDDEN COBRA, Zinc, Labyrinth Chollima | КНДР (RGB) | Кража криптовалюты / Шпионаж / Саботаж |
| **APT38** | BlueNoroff, Stardust Chollima | КНДР (RGB финдиректорат) | Финансовые кибератаки / SWIFT / Банки |
| **Kimsuky** | Emerald Sleet, Thallium, Velvet Chollima, Black Banshee | КНДР (RGB) | Сбор разведывательных данных / Фишинг |
| **APT37** | Opal Sleet, ScarCruft, Reaper, Ricochet Chollima | КНДР (RGB) | Таргетированный и мобильный шпионаж |
| **MuddyWater** | Mango Sandstorm, Static Kitten, MERCURY, Yellow Garuda | Иран (MOIS) | Государственный шпионаж через RMM |
| **APT34 / OilRig** | Helix Kitten, EUROPIUM, Hazel Sandstorm | Иран (MOIS) | Нефтегаз / КИИ / DNS-туннели |
| **APT35** | Charming Kitten, Phosphorus, Newscaster | Иран (IRGC) | Сбор учетных данных / Фишинг |
| **Agrius** | Agonizing Serpens, BlackShadow, Pink Sandstorm | Иран | Псевдо-вымогательство / Вайпинг |
| **Moses Staff** | Cobalt Sapling | Иран | Деструктивные антиизраильские атаки / Утечки |
| **Sidewinder** | Rattlesnake, Razor Tiger, T-APT-04 | Индия | Региональный военный шпионаж |
| **Scattered Spider** | Starfraud, UNC3944, Scatter Swine, Oktapus | США / Великобритания | Социальная инженерия / Okta / Azure AD |
| **FIN7** | Sangria Tempest, Carbanak, Carbon Spider, ELBRUS | Россия / СНГ | Финансовые преступления / IAB / POS |

---

## 2. Глобальные инфраструктурные профили

### А. Российский кластер (RU-aligned)

* **APT29 (Midnight Blizzard / Cozy Bear):**
  * *Инфраструктура:* Тотальная ориентация на Living-off-the-Cloud (LotC). C2 через легитимные API: Microsoft Graph, Notion, Trello, Google Drive. Ротация пулов Residential/Cellular прокси. Взломанные сайты WordPress под Reverse Proxy.
  * *Инструменты:* WellMess, WellMail, GoldMax (SUNSHUTTLE), MagicWeb, Cobalt Strike.
  * *Сетевые маркеры:* Порты `443/tcp`, `80/tcp`, `8443/tcp`. Чистые IP AWS, Azure, DigitalOcean.
* **APT28 (Forest Blizzard / Fancy Bear):**
  * *Инфраструктура:* Взломанные роутеры Ubiquiti EdgeRouter, MikroTik и серверы Cisco под C2-relay. Тайпсквоттинг доменов под веб-почту (Roundcube, Zimbra, OWA).
  * *Инструменты:* X-Agent (Sofacy), Zebrocy, GooseEgg, NotDoor (Outlook-бэкдор). Туннели Chisel, FRP.
  * *Сетевые маркеры:* Порты `443/tcp`, `8080/tcp`, `8443/tcp`. Самоподписанные TLS или Let's Encrypt.
* **Sandworm (Seashell Blizzard):**
  * *Инфраструктура:* Пулы серверов на восточноевропейских VPS. Фокус на отказ КИИ, вайпинг и протоколы АСУ ТП/SCADA.
  * *Инструменты:* Industroyer/CrashOverride, CaddyWiper, SwiftSlicer, Chisel, DarkComet.
  * *Сетевые маркеры:* Динамический DNS; порты туннелирования `2222/tcp`, `9999/tcp`, `443/tcp`.
* **Turla (Secret Blizzard / Snake):**
  * *Инфраструктура:* Эксплуатация спутниковых каналов (перехват DVB-S трафика), перехват чужой C2-инфраструктуры, watering holes. Зафиксировано использование доступов Gamaredon.
  * *Инструменты:* Snake/Uroburos, Carbon, Gazer, Kazuar, TinyTurla.
  * *Сетевые маркеры:* Кастомный TLS-трафик поверх стандартных портов; пассивные веб-шеллы.
* **Gamaredon (Aqua Blizzard):**
  * *Инфраструктура:* Агрессивный Fast-Flux DNS, массовая ротация поддоменов на бесплатных DDNS (No-IP, DuckDNS, ClouDNS).
  * *Инструменты:* Семейство Pterodo (Pteranodon), GammaSteel, GamaWiper, UltraVNC.
  * *Сетевые маркеры:* Числовые пути в URI; открытые порты `80/tcp`, `8080/tcp`, `8088/tcp`.

---

### Б. Китайский кластер (CN-aligned)

* **Volt Typhoon (Vanguard Panda):**
  * *Инфраструктура:* **KV-botnet** — сеть сотен скомпрометированных SOHO/SMB роутеров (Cisco RV, Netgear ProSAFE, Fortinet FortiGate, DrayTek). Отказ от VPS; egress строго из домашней ISP-подсети жертвы.
  * *Инструменты:* Исключительно Living off the Land (LotL) — `certutil`, `netsh`, WMI, PowerShell, SSH.
  * *Сетевые маркеры:* Стандартные порты `22/tcp`, `443/tcp`, `8443/tcp`.
* **UNC3886 (Кластер гипервизоров и Edge-систем):**
  * *Инфраструктура:* Эксплуатация 0-day в VMware ESXi, vCenter, Fortinet FortiOS, Juniper MX. Персистентность на уровне хостовой ОС гипервизора через VIB-пакеты.
  * *Инструменты:* VIRTUALPITA, VIRTUALPIE, MOPSLED, RIFLESPINE. Коммуникация через сокеты VMCI (без сетевых TCP-сокетов).
  * *Сетевые маркеры:* Порты `443/tcp`, `902/tcp` (ESXi).
* **Salt Typhoon (GhostEmperor / Demodex):**
  * *Инфраструктура:* Масштабный взлом опорных сетей телеком-операторов и систем законного перехвата трафика (CALEA).
  * *Инструменты:* Demodex (kernel rootkit), GhostSpider, SparrowDoor, SquawkDoor.
  * *Сетевые маркеры:* Скрытный трафик внутри протоколов маршрутизации телекома.
* **APT41 / Winnti Group (Brass Typhoon):**
  * *Инфраструктура:* Хостинг в Гонконге, Сингапуре, Токио. Повторное использование уникальных SSL-сертификатов на пулах несвязанных IP.
  * *Инструменты:* ShadowPad, Spyder, PlugX, Winnti rootkit, Cobalt Strike.
  * *Сетевые маркеры:* Порты `443/tcp`, `8080/tcp`, `8443/tcp` с нестандартным TLS-хэндшейком.
* **Mustang Panda (Bronze President / Camaro Dragon):**
  * *Инфраструктура:* Аренда у азиатских облачных провайдеров (Alibaba Cloud, Tencent, UCloud). Доставка через DLL Side-Loading на USB.
  * *Инструменты:* PlugX/Korplug, Hodur. Имитация заголовков Google/Microsoft.

---

### В. Корейский кластер (DPRK-aligned)

* **Lazarus Group (Diamond Sleet) & APT38 (BlueNoroff):**
  * *Инфраструктура:* Взлом сайтов e-commerce и блогов WordPress под C2-узлы. Домены с бесплатными сертификатами Let's Encrypt под видом Web3/криптопроектов.
  * *Инструменты:* Manuscrypt, BLINDINGCAN, MagicRAT, Dtrack, DYEPACK/HERMES (SWIFT).
  * *Сетевые маркеры:* Порты `443/tcp`, `8443/tcp`, `8080/tcp`.
* **Kimsuky (Emerald Sleet / Thallium):**
  * *Инфраструктура:* Фермы фишинговых сайтов, имитирующих формы входа Google, Naver, Daum. C2-панели на базе PHP-скриптов.
  * *Инструменты:* GoldDragon, BabyShark, AppleSeed.
  * *Сетевые маркеры:* Нешифрованный HTTP (`80/tcp`) с POST-запросами к скриптам вида `view.php`, `login.php?id=...`.

---

### Г. Ближневосточный кластер (IR-aligned)

* **MuddyWater (Mango Sandstorm):**
  * *Инфраструктура:* Злоупотребление легитимным софтом удаленного управления (RMM): SimpleHelp, ScreenConnect, Atera, RemoteUtilities. Бюджетные VPS в ЕС (Hetzner, OVH).
  * *Инструменты:* PowerShell-бэкдоры (PowerLess, Mori), Ligolo-ng, Chisel.
  * *Сетевые маркеры:* Трафик ведет на доверенные шлюзы RMM-провайдеров на портах `443/tcp`, `8080/tcp`.
* **APT34 / OilRig (Helix Kitten):**
  * *Инфраструктура:* Компрометация серверов Microsoft Exchange. DNS-туннелирование как основной или резервный C2.
  * *Инструменты:* BONDUPDATER, POWRUNER, Karkoff, Saitama.
  * *Сетевые маркеры:* Интенсивные TXT/A DNS-запросы (`53/udp`) с высокой энтропией (Base64) к подконтрольным NS-серверам.

---

### Д. Киберкриминальный сегмент, IAB и RaaS-вымогатели

* **Scattered Spider (Starfraud / UNC3944):**
  * *Инфраструктура:* Vishing (фишинг Help Desk), SIM-swapping, компрометация Okta, Azure AD и AWS IAM. Обратные туннели (Ngrok, Cloudflare Tunnels).
  * *Инструменты:* Обход EDR через технику BYOVD (уязвимые драйверы), Chisel, RustDesk.
* **FIN7 (Sangria Tempest / Carbanak):**
  * *Инфраструктура:* Фиктивные IT-компании для аренды серверов и цифровой подписи кода.
  * *Инструменты:* Carbanak, Lizar/Tirion, PowerShell/JScript бэкдоры, Cobalt Strike.
* **Ransomware-экосистема (LockBit, BlackCat/ALPHV, RansomHub, Black Basta, Akira):**
  * *Инфраструктура:* Закупка доступов у брокеров (IAB) по уязвимым VPN/RDP/Citrix. C2 на базе Cobalt Strike / Sliver / Brute Ratel.
  * *Инструменты:* Mimikatz, AdFind, MegaSync, Rclone (эксфильтрация в публичные облака перед шифрованием).
  * *Сетевые маркеры:* Порты `445/tcp` (SMB), `135/tcp` (RPC), `3389/tcp` (RDP), `443/tcp` (Cloud Storage exfil).

---

## 3. Кластер атак на РФ и СНГ: «Звериные» и региональные семейства (2021–2026)

Сводка по аналитике компаний «Гарда», BI.ZONE, Positive Technologies, Kaspersky и RED Security. Характерная черта: первичный вектор — таргетированный фишинг, минимизация кастомной малвари в пользу легитимных утилит и открытых C2-фреймворков.

| Группа / Семейство | Вектор доставки и TTP | Инструментарий и C2 | Сетевой след / Инфраструктура |
| :--- | :--- | :--- | :--- |
| **Awaken Likho** (Core Werewolf, PseudoGamaredon) | Фишинг: SFX-архивы, приманки DOCX/PDF (приказы, методички, резюме). Долгое скрытое присутствие. | MeshAgent/MeshCentral, UltraVNC, RClone, Reverse SSH, Goodbye-wiper. | Трафик легитимного софта администрирования; конфиги `.msh` с адресами C2. |
| **Angry Likho** | Фишинговые архивы `.rar`/`.zip` с исполняемым файлом под видом документа; обфускация. | Ozone RAT, DarkTrack RAT, Quasar RAT, Sliver C2, стилер Rhadamanthys, Lumma. | Порты управления RAT; получение нагрузки с Bitbucket/GitHub. |
| **Mythic Likho** (Arcane Werewolf) | Фишинг с приманкой и LNK; открытый C2-фреймворк Mythic с приватными агентами. | Агент Loki 2.0/2.1, Merlin (Go, HTTP/3 QUIC), gTunnel, Ngrok, CPP-дропперы. | HTTPS POST к эндпоинтам Mythic, туннелирование через Ngrok. |
| **GOFFEE** (Paper Werewolf) | Архивы с `.pdf.exe` или Word с VBA; до 3 разных C2-агентов в одной атаке. | PowerTaskel (PowerShell-агент Mythic), Owowa (модуль IIS под OWA), USBWorm. | SMB-трафик внутри периметра, обращения к локальным веб-серверам IIS. |
| **XDSpy** (Silent Werewolf) | Фишинг: архив = приманка + LNK + вредоносная DLL; многостадийная доставка. | Стилер XDigo (версии адаптируются под цель). | Регулярные HTTP/HTTPS POST запросы на выделенные C2. |
| **Rezet** (Rare Werewolf) | PowerShell как средство доставки; почти 100% арсенала — легитимное ПО. | AnyDesk, Blat (отправка краденого по SMTP), Defender Control, Ngrok, XMRig. | Нестандартный SMTP-трафик наружу (Blat); майнинг-пулы; туннели Ngrok. |
| **Cloud Atlas** (Cloud Werewolf) | Многоэтапные атаки с собственными загрузчиками; C2 через публичные облака. | Inception Framework, PowerShower, VBShower/VBCloud (облака как C2). | HTTPS-трафик к CloudMe, WebDAV и Google Sheets (не отличим от штатного). |
| **YoroTrooper** (Cavalry Werewolf) | Поддельные сайты сбора кредов; C2 через мессенджеры (Telegram, Discord). | Havoc C2, AdaptixC2, StallionRAT (Telegram C2), реверс-шеллы на C++/Rust. | API Telegram (`api.telegram.org`) и Discord в качестве управляющего канала. |
| **Sticky Werewolf** (Phase Shifters) | Письма от «официальных лиц»; полезная нагрузка спрятана внутри стеганографии. | Rhadamanthys, DarkTrack RAT, MetaStealer, Ande Loader, Ozone RAT. | Загрузка Base64 из картинок/текстов; порты `6666`, `7777`, `8888` (сырой TCP/TLS). |
| **Cloaked Shadow** | Атаки на ОПК и IT-сектор; глубокий фокус на компрометацию **Linux**-серверов. | Маскировка под системные демоны (`/sbin/nvmei`, `/usr/sbin/zabbix-helper`). | DNS-туннели, кастомный ICMP; C2-домены `ns1.*/ns2.*`, порты `1443`, `9443`. |
| **UAC-0050 / UAC-0006** | Массовые фишинговые рассылки с LNK/HTA/ISO вложениями и фейковыми уведомлениями ведомств. | Remcos RAT, SmokeLoader, FormBook, AgentTesla. | Бюджетные VPS/VDS в ЕС, динамический DNS, порты `2404`, `443`, `8080`. |

---

## 4. Неатрибутированные кампании (Securelist Reference)

Кампании, не имеющие подтверждённой государственной или групповой атрибуции. В отчётах Hermes классифицируются исключительно по TTP и артефактам (атрибуция запрещена):

* **TajMahal:** Модульный фреймворк шпионажа из 80 модулей (пакеты Tokyo и Yokohama); кража документов из очереди печати и прожиг CD.
* **DarkUniverse:** Активен 2009–2017; атаки на Ближний Восток и СНГ; связь с эксплойтами ItaDuke к PDF.
* **PuzzleMaker:** Цепочки 0-day (Chrome RCE + эскалация ядра Windows); генерация уникального 4-модульного стейджера под каждую жертву.
* **ProjectSauron (Strider):** Высокоскрытный шпионаж в КИИ; уникальные бинарники под каждого клиента, фильтры паролей на контроллерах домена, преодоление Air-Gap через USB.
* **USB Thief:** Привязка запуска малвари к физическому серийному номеру USB-накопителя (ключ AES-128); маскировка под Portable-версии утилит.
* **TENSHO (White Tur):** Узкотаргетированные атаки в Сербии; троянизированный OpenHardwareMonitor.
* **PlexingEagle:** Модификация механизмов законной прослушки (lawful intercept) в GSM-сетях телеком-операторов (Solaris 10); использование скриптов LUA.
* **SinSono:** Пятилетний несанкционированный доступ к инфраструктуре Syniverse (маршрутизация SMS операторов США); перехват метаданных.
* **MagicScroll (AcidBox):** Внедрение в `lsass.exe` через уязвимый подписанный драйвер VirtualBox (техника BYOVD).
* **Metador:** Исключительно in-memory платформы metaMain и Mafalda (67 встроенных команд) в сетях телекома Ближнего Востока и Африки.

---

## 5. Сводная матрица C2-артефактов и привязка к MITRE ATT&CK

| Сигнатура / Артефакт | Сетевые индикаторы / Порты | MITRE ATT&CK (Tactic / Technique) | Вероятные группы / Источники |
| :--- | :--- | :--- | :--- |
| **ShadowPad** | `443`, `8080`, `8443` (кастомный зашифрованный TLS-хэндшейк) | `TA0011` (`T1071.001`, `T1573.002`) | APT41, Winnti, китайские военные кластеры |
| **Pterodo (VBS/HTTP)** | `80`, `8080`, `8088` (числовые URI, Fast-Flux DDNS) | `TA0042` (`T1568.002`), `TA0011` (`T1071.001`) | Gamaredon (Aqua Blizzard) |
| **KV-Botnet / Edge IoT** | `22`, `443`, `8443` (роутеры Fortinet, Cisco RV, Netgear) | `TA0042` (`T1584.005`), `TA0011` (`T1090.003`) | Volt Typhoon |
| **VMCI / ESXi Backdoors** | Порты `443`, `902`, связь гость-хост без открытого TCP-сокета | `TA0003` (`T1547`), `TA0011` (`T1095`) | UNC3886 |
| **Коммерческие RMM** | Сессии к `*.simple-help.com`, `*.screenconnect.com` | `TA0011` (`T1219` Remote Access Software) | MuddyWater, брокеры доступов (IAB) |
| **Мессенджер C2 (Telegram/Discord)** | HTTPS POST к `api.telegram.org/bot<token>/` или вебхукам Discord | `TA0011` (`T1102.002` Web Service) | YoroTrooper, криминальные инфостилеры |
| **DNS Tunneling (FQDN TXT)** | `53/udp` (высокая энтропия, длинные base64-субдомены) | `TA0011` (`T1071.004`), `TA0010` (`T1048.003`) | APT34 (OilRig), Cloaked Shadow |
| **Cloud-Only C2 (LotC)** | `443/tcp` к `graph.microsoft.com`, `api.notion.com`, `docs.google.com` | `TA0011` (`T1102.002`), `TA0010` (`T1567.002`) | APT29, Cloud Atlas |
| **AsyncRAT / Ozone RAT / Remcos** | `6666`, `7777`, `8888`, `2404` (сырой TCP или self-signed TLS) | `TA0011` (`T1095`, `T1573.001`) | Sticky Werewolf, Angry Likho, UAC-0050 |
| **Обратные туннели** | `443/tcp` к `*.ngrok.io`, Cloudflare Tunnels | `TA0011` (`T1572` Protocol Tunneling) | Scattered Spider, Mythic Likho, Rezet |

---

## 6. Алгоритм атрибуции для Hermes (Attribution Guardrails)

1. **Запрет категоричной атрибуции по одиночному признаку:**
   * Обнаружение Cobalt Strike, туннеля Chisel, сертификата Let's Encrypt или сервера в Hetzner/OVH **не** является поводом для привязки к конкретной APT (инструменты общедоступны).
2. **Имя ≠ Истина:**
   * Таксономии вендоров различаются: Microsoft использует «погодные» имена (Typhoon, Blizzard), CrowdStrike — фауну (Panda, Bear, Kitten), BI.ZONE — псовых (Werewolf), CERT-UA — префиксы UAC. В отчётах всегда указывать первоисточник классификации.
3. **Неатрибутированные кампании:**
   * Для целей, демонстрирующих артефакты TajMahal, ProjectSauron, PuzzleMaker, Metador и аналогичных, выставлять вердикт: **«Attribution: Unattributed Campaign / TTP Match Only»**.
4. **Формула достоверности (Confidence Scoring):**
   * **LOW (Низкая):** Использование публичного ПО (Cobalt Strike, Chisel, AsyncRAT, легитимный RMM) без уникальных инфраструктурных пересечений.
   * **MEDIUM (Средняя):** Совпадение инструмента + специфический сетевой профиль (JARM-хеш, паттерны URI, конфигурация Malleable C2) + профильная отрасль/география жертвы.
   * **HIGH (Высокая):** Уникальный проприетарный софт (ShadowPad, Industroyer, Pterodo, Manuscrypt, WellMess, VIRTUALPITA) + верифицированный C2-домен/IP из бюллетеней CTI либо совпадение со специализированной закрытой сетью (KV-botnet).

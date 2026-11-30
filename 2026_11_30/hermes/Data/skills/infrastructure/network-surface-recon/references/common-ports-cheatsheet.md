# Common Ports Cheat Sheet

Справочник портов (диапазоны IANA, системные и зарегистрированные сервисы, современные векторы атак и меры харденинга). Оперативный список для запуска `naabu` — в `references/port-scan-list.md`.

## 1. Диапазоны портов IANA
- **Well-known / System Ports (`0–1023`):** системные стандартизированные службы (требуют привилегированного сокета при привязке).
- **Registered Ports (`1024–49151`):** зарегистрированные IANA для прикладных сервисов, СУБД, оркестраторов и панелей управления.
- **Dynamic / Private Ports (`49152–65535`):** динамические (эфемеридные) клиентские порты.

---

## 2. Системные порты (`0–1023`)

| Port | Service | Transport | Description |
| :--- | :--- | :--- | :--- |
| 7 | Echo | TCP, UDP | Возврат полученных данных (устаревшая диагностика) |
| 19 | CHARGEN | TCP, UDP | Character Generator Protocol (вектор UDP amplification) |
| 20 / 21 | FTP-data / FTP | TCP | Передача файлов без шифрования (управляющий и канал данных) |
| 22 | SSH / SFTP / SCP | TCP | Защищённая оболочка, туннелирование и передача файлов |
| 23 | Telnet | TCP | Нешифрованный текстовый удалённый доступ |
| 25 | SMTP | TCP | Маршрутизация почты между MTA |
| 43 | WHOIS | TCP | Регистрационные данные доменов и IP-блоков |
| 49 | TACACS+ | TCP, UDP | Централизованная AAA-аутентификация сетевого оборудования |
| 53 | DNS | TCP, UDP | Разрешение доменных имён (UDP) и передача зон / крупные ответы (TCP) |
| 67 / 68 | DHCP | UDP | Автоматическая выдача сетевых параметров |
| 69 | TFTP | UDP | Упрощённая передача файлов без аутентификации |
| 80 | HTTP | TCP (UDP) | Веб-трафик без шифрования (HTTP/1.x, HTTP/2; HTTP/3 поверх QUIC/UDP) |
| 88 | Kerberos | TCP, UDP | Сетевая аутентификация Active Directory |
| 110 / 995 | POP3 / POP3S | TCP | Загрузка почты (открытая / поверх TLS) |
| 111 | RPCbind / Portmapper | TCP, UDP | Маппинг сервисов ONC RPC (маркер NFS) |
| 123 | NTP | UDP | Синхронизация времени |
| 135 | MS RPC EPMAP | TCP, UDP | Microsoft RPC Endpoint Mapper |
| 137–139 | NetBIOS | TCP, UDP | Служба имён, датаграмм и сессий NetBIOS (устаревший SMB) |
| 143 / 993 | IMAP / IMAPS | TCP | Управление почтой на сервере (открытое / поверх TLS) |
| 161 / 162 | SNMP / SNMP-trap | UDP | Мониторинг и управление сетевыми устройствами |
| 179 | BGP | TCP | Межавтономная маршрутизация |
| 389 / 636 | LDAP / LDAPS | TCP, UDP | Служба каталогов Active Directory / OpenLDAP |
| 443 | HTTPS | TCP, UDP | HTTP поверх TLS (TCP) и HTTP/3 QUIC (UDP) |
| 445 | Microsoft-DS SMB | TCP | Протокол общих папок Windows, IPC$, AD |
| 464 | Kerberos kpasswd | TCP, UDP | Смена паролей Kerberos |
| 465 / 587 | SMTPS / Submission | TCP | Клиентская отправка почты (Implicit TLS / STARTTLS) |
| 500 | ISAKMP / IKE | UDP | Установка ключей IPsec VPN |
| 512–514 | rexec / rlogin / rsh | TCP | Устаревшие нешифрованные удалённые команды Unix |
| 514 | Syslog | UDP | Приём системных журналов |
| 548 | AFP | TCP | Сетевая файловая система macOS |
| 554 | RTSP | TCP, UDP | Потоковое видео / IP-камеры |
| 623 | IPMI / RMCP | UDP, TCP | Внеполосное управление серверами (BMC / iLO / iDRAC) |
| 631 | IPP | TCP | Служба печати CUPS |
| 873 | rsync | TCP | Синхронизация файлов по сети |
| 902 | VMware Authd | TCP, UDP | Управление и консоль гипервизоров VMware ESXi |

---

## 3. Зарегистрированные порты (`1024–49151`)

| Port | Service | Transport | Description |
| :--- | :--- | :--- | :--- |
| 1080 | SOCKS | TCP, UDP | SOCKS4/5 прокси-сервер |
| 1194 | OpenVPN | TCP, UDP | VPN-туннели OpenVPN |
| 1433 / 1434 | MS SQL Server | TCP, UDP | СУБД Microsoft SQL Server и SQL Browser |
| 1521 / 2483 | Oracle Listener | TCP | СУБД Oracle Database |
| 1701 | L2TP | UDP | Туннелирование L2TP |
| 1723 | PPTP | TCP | Устаревший VPN-протокол PPTP |
| 1812 / 1813 | RADIUS | UDP | Аутентификация и аккаунтинг |
| 1883 / 8883 | MQTT / MQTTS | TCP | Брокер сообщений IoT |
| 1900 | SSDP / UPnP | UDP | Обнаружение сетевых устройств UPnP |
| 2049 | NFS | TCP, UDP | Network File System |
| 2082 / 2083 | cPanel | TCP | Панель управления хостингом cPanel (HTTP / HTTPS) |
| 2222 | DirectAdmin / Alt-SSH | TCP | Панель DirectAdmin или нестандартный порт SSH |
| 2375 / 2376 | Docker Daemon API | TCP | REST API управления Docker (без TLS / с TLS) |
| 2379 / 2380 | etcd | TCP | Распределённое хранилище ключей Kubernetes |
| 3000 | Dev / Grafana / Gitea | TCP | Веб-интерфейсы мониторинга, Git и dev-серверов |
| 3128 | Squid HTTP Proxy | TCP | Кеширующий HTTP/HTTPS прокси-сервер |
| 3306 | MySQL / MariaDB | TCP | Реляционная СУБД MySQL / MariaDB |
| 3389 | RDP | TCP, UDP | Удалённый рабочий стол Windows |
| 4444 | Metasploit / Selenium | TCP | Дефолтный листенер Metasploit либо Selenium Grid |
| 4500 | IPsec NAT-T | UDP | Инкапсуляция IPsec через NAT |
| 5000 | Docker Registry / Flask | TCP | Реестр образов Docker, UPnP или веб-приложения |
| 5060 / 5061 | SIP / SIP-TLS | TCP, UDP | Сигнализация IP-телефонии VoIP |
| 5432 | PostgreSQL | TCP | Реляционная СУБД PostgreSQL |
| 5672 / 15672 | RabbitMQ | TCP | AMQP-брокер и веб-консоль управления |
| 5900–5909 | VNC | TCP | Графический удалённый доступ RFB |
| 5984 | CouchDB | TCP | Документоориентированная СУБД Apache CouchDB |
| 5985 / 5986 | WinRM | TCP | Windows Remote Management (HTTP / HTTPS) |
| 6379 | Redis | TCP | In-memory хранилище ключей Redis |
| 6443 | Kubernetes API | TCP | Сервер API кластера Kubernetes |
| 7001 | WebLogic | TCP | Сервер приложений Oracle WebLogic |
| 8000 / 8080 | HTTP Alt / Tomcat | TCP | Альтернативные веб-порты, Tomcat, прокси |
| 8200 | HashiCorp Vault | TCP | Хранилище секретов Vault |
| 8443 | HTTPS Alt / Panels | TCP | Альтернативный HTTPS, панели управления |
| 8500 | HashiCorp Consul | TCP | Service Mesh и KV-конфигурации Consul |
| 8888 | FASTPANEL / Jupyter | TCP | Веб-панель хостинга или Jupyter Notebook |
| 9000 | Portainer / SonarQube / PHP-FPM | TCP | Управление контейнерами, анализ кода или FastCGI |
| 9042 | Apache Cassandra | TCP | Клиентский протокол CQL |
| 9090 | Cockpit / Prometheus | TCP | Веб-консоль Linux Cockpit или сервер метрик |
| 9100 | JetDirect / Node Exporter | TCP | Сетевая печать RAW или экспортёр метрик Prometheus |
| 9200 / 9300 | Elasticsearch | TCP | Поисковый движок Elasticsearch (HTTP API / транспорт) |
| 9443 | Portainer HTTPS / WSO2 | TCP | Защищённые панели управления |
| 10000 | Webmin / NDMP | TCP | Панель администрирования Linux Webmin |
| 10250 | Kubelet API | TCP | Агент узла Kubernetes (выполнение команд в подах) |
| 11211 | Memcached | TCP, UDP | Распределённый кеш памяти |
| 27017 | MongoDB | TCP | Документоориентированная СУБД MongoDB |
| 51820 | WireGuard | UDP | Современный VPN-туннель WireGuard |

---

## 4. Категории сервисов
- **Веб и прокси:** `80, 443, 3000, 3128, 8000, 8080, 8443, 8888, 9000, 9090, 9443`
- **Почта и VoIP:** `25, 110, 143, 465, 587, 993, 995, 5060, 5061`
- **Удалённое управление:** `22, 23, 623, 3389, 5900, 5985, 5986, 10000`
- **Active Directory и каталоги:** `88, 135, 139, 389, 445, 464, 636`
- **Файловые протоколы:** `20, 21, 69, 111, 548, 873, 2049`
- **СУБД и брокеры:** `1433, 1521, 1883, 3306, 5432, 5672, 5984, 6379, 9042, 9200, 11211, 15672, 27017`
- **Контейнеры и оркестрация:** `2375, 2376, 2379, 6443, 8200, 8500, 9000, 10250`

---

## 5. Векторы атак и харденинг (Периметр)

| Port | Service | Типовые векторы атак | Меры защиты (Hardening) |
| :--- | :--- | :--- | :--- |
| 20 / 21 | FTP | Перехват учётных данных в открытом виде, анонимный вход (`anonymous`), загрузка пейлоадов | Переход на SFTP (`22`) или FTPS; отключение anonymous login |
| 22 | SSH | Перебор паролей, утечка приватных ключей, устаревшие алгоритмы KEX/шифров | Аутентификация только по ключам; `PermitRootLogin no`; фильтрация по IP |
| 23 | Telnet | Перехват логинов и паролей в открытом виде, компрометация сетевых устройств | Полное отключение службы и замена на SSH |
| 25 / 587 | SMTP | Open Relay (рассылка спама/фишинга), перебор пользователей (`VRFY`/`EXPN`), устаревший TLS | Запрет Open Relay; настройка SPF, DKIM, DMARC и STARTTLS |
| 53 | DNS | Zone Transfer (`AXFR`), DNS Amplification DoS, Cache Poisoning | Запрет `AXFR` для внешних IP; отключение открытой рекурсии; DNSSEC |
| 111 / 2049 | RPC / NFS | Монтирование экспортированных каталогов без аутентификации (`showmount -e`) | Закрыть порты на периметре; ограничить экспорт по IP и `root_squash` |
| 135 / 139 / 445 | MSRPC / SMB | NTLM Relay, анонимное перечисление шар (`IPC$`), эксплуатация уязвимостей SMB | Полная блокировка на внешнем межсетевом экране; отключение SMBv1; включение SMB Signing |
| 161 | SNMP | Перебор community-строк (`public`/`private`), чтение конфигурации и топологии сети | Переход на SNMPv3 с шифрованием; фильтрация по ACL на периметре |
| 389 / 636 | LDAP / LDAPS | Анонимный bind, перечисление структуры домена, LDAP Injection | Запрет анонимного доступа; обязательный LDAP Signing и Channel Binding |
| 623 | IPMI / BMC | Утечка хэшей паролей (RAK-протокол), полный захват сервера на уровне железа | Вынос интерфейса управления в изолированный management-VLAN / VPN |
| 873 | rsync | Чтение и перезапись файлов без пароля при открытых модулях | Закрыть порт на периметре или включить обязательную аутентификацию |
| 2375 / 2376 | Docker API | Мгновенное выполнение кода (`RCE`) с правами `root` через запуск привилегированного контейнера | Отключить TCP-сокет Docker; при необходимости использовать только mTLS и VPN |
| 3306 / 5432 | MySQL / PostgreSQL | Перебор учётных данных, эксплуатация уязвимостей СУБД, утечка дампов | Привязка только к `127.0.0.1` или внутренней подсети; запрет внешнего доступа |
| 3389 | RDP | Перебор паролей, BlueKeep/RDP-уязвимости, компрометация сессий | Доступ исключительно через VPN / RD Gateway; включение NLA и MFA |
| 5985 / 5986 | WinRM | Удалённое выполнение PowerShell-команд при компрометации учётных данных | Блокировка на внешнем периметре; ограничение доступа доверенными подсетями |
| 6379 / 11211 | Redis / Memcached | Запись SSH-ключей/cron без пароля (`RCE`), UDP amplification (`11211`) | Включить `protected-mode yes` и `requirepass`; закрыть от интернета |
| 6443 / 10250 | K8s API / Kubelet | Неавторизованный доступ к подам (`10250`), компрометация всего кластера | Отключить анонимную аутентификацию Kubelet; ограничить API-сервер по IP |
| 9200 / 27017 | Elasticsearch / MongoDB | Чтение и удаление индексов/коллекций без аутентификации | Включить встроенную аутентификацию и TLS; убрать с публичного IP |

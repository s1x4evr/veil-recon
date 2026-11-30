# Краткая инструкция по `setup-warp-split.sh`

## Назначение

Скрипт `/usr/local/sbin/setup-warp-split.sh` настраивает выборочную (**split**) маршрутизацию на VPS с Docker-контейнером **AmneziaWG**:

* Трафик указанных VPN-клиентов (например, шлюза Hermes или выбранных устройств) заворачивается через интерфейс **Cloudflare WARP** (`warp0`).
* Все остальные клиенты продолжают выходить в интернет напрямую через белый IP самого сервера.
* Одновременно скрипт отключает двойной NAT внутри контейнера AmneziaWG (через фоновую службу `amnezia-no-nat.service`), корректирует TCP MSS под MTU `1280` и защищает правила policy-based routing (`fwmark 0x5182`) от сброса со стороны `systemd-networkd`.

---

## Порядок развёртывания на новом VPS

### 1. Установка скрипта
Сохраните скрипт в `/usr/local/sbin/setup-warp-split.sh` и выдайте права на выполнение:
```bash
sudo chmod +x /usr/local/sbin/setup-warp-split.sh
```

### 2. Первый запуск (генерация конфигурации)
Запустите скрипт без параметров:
```bash
sudo /usr/local/sbin/setup-warp-split.sh
```
Скрипт создаст файл `/etc/warp-routing.conf`, автоматически определит имя контейнера, подсеть `VPN_SUBNET` (например, `10.9.115.0/24`), порт `AWG_PORT`, подставит заготовку `HERMES_TUNNEL_IPS="10.9.115.0"` и выведет в консоль список активных клиентских IP внутри контейнера.

### 3. Указание клиентов для маршрутизации через WARP
Откройте конфигурационный файл:
```bash
sudo nano /etc/warp-routing.conf
```
Замените последний `0` в параметре `HERMES_TUNNEL_IPS` на реальный номер нужного клиента из списка (без маски `/32`):

* **Для одного клиента:**
  ```ini
  HERMES_TUNNEL_IPS="10.9.115.2"
  ```
* **Для нескольких клиентов (2, 3, 4 и более) — перечислите через пробел в одних кавычках:**
  ```ini
  HERMES_TUNNEL_IPS="10.9.115.2 10.9.115.3 10.9.115.5"
  ```

### 4. Второй запуск (установка и запуск служб)
Повторно выполните скрипт:
```bash
sudo /usr/local/sbin/setup-warp-split.sh
```
Скрипт установит недостающие пакеты (`wireguard-tools`, `networkd-dispatcher`, `iptables`, `wgcf`), зарегистрирует аккаунт Cloudflare WARP, поднимет интерфейс `wg-quick@warp0`, запустит службу `amnezia-no-nat.service` и выведет оба внешние адреса (`WARP IP` и `VPS IP`).

---

## Повседневное управление и диагностика

### Добавить или удалить клиента из WARP
Отредактируйте список IP в `HERMES_TUNNEL_IPS` в файле `/etc/warp-routing.conf` и повторно запустите скрипт:
```bash
sudo /usr/local/sbin/setup-warp-split.sh
```
*(Существующий аккаунт и ключи WARP при этом сохранятся, обновятся только правила `iptables`.)*

### Сменить выходной IP Cloudflare WARP (перерегистрация ключей)
```bash
sudo /usr/local/sbin/setup-warp-split.sh --rotate-warp
```

### Проверить статус служб и счётчики пакетов по клиентам
```bash
systemctl status wg-quick@warp0 amnezia-no-nat.service
sudo iptables -t mangle -L PREROUTING -n -v
```
*(В столбце `pkts` напротив каждого IP из `HERMES_TUNNEL_IPS` отображается количество пакетов, отправленных в туннель WARP.)*

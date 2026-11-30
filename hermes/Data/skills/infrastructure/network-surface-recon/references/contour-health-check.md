# Pitfalls контура `scanner` (`v1.30.0` / `fix×8`)

## 1. Актуальные сигнатуры вызова
- `naabu`, `naabu_status`, `nuclei_audit`, `nuclei_status`, `subfinder`, `subfinder_status`, `gobuster`, `gobuster_status`, `ffuf_status`, `testssl_status` — принимают `args=[...]`.
- `nuclei_audit` — позиционно: `args=[target_url, "tech,ssl,headers"]` (без CLI-флагов `-tags`).
- `nmap` — именованные `profile`, `target`, опционально `ports`, `mode`, `confirm_token`; опрос через `nmap_status(job_id="...")`.
- `service_fingerprint` — именованные `host` и `ports` (через запятую).
- `dnsx` — именованный `domain`; `doh_dns` — `domain` и `record_type` (`A|AAAA|MX|TXT|NS|CNAME|SOA`, возвращает raw-ответ Cloudflare DoH без фильтрации приватных IP).
- `gateway_switch(profile, confirm_token=None)` и `gateway_rotate(confirm_token=None)` — только именованные параметры (без `args`).

## 2. Питфолл: сканирование портов и сырой TCP через Cloudflare WARP
Профили с выходом через WARP (`01_awg_fr.conf`, `awg_de2`, выход `104.28.x.x`) терминально принимают TCP `SYN` на пограничном PoP и отвечают ранним `SYN-ACK`, а также блокируют не-HTTP порты (`25`, `445`, прямые порты СУБД):
- `naabu` через WARP возвращает десятки фантомных открытых портов (при `>50` портах `naabu_status` добавляет предупреждение `warning`).
- **Порядок переключения окна:**
  1. Вызвать `gateway_profiles()` (получить актуальный список профилей и их статус, не полагаясь на захардкоженные имена).
  2. Переключить шлюз на чистый L3-профиль **`06_awg_swe_no_WARP.conf`** через `gateway_switch(profile="06_awg_swe_no_WARP.conf", confirm_token="CNF-...")`.
  3. Сразу после переключения выполнить `gateway_check()` и `speedtest()` (внеслоевой инструмент): зафиксировать пару `exit_ip` + `Mbps` как подтверждение работоспособности чистого L3-канала перед запуском `naabu`, `nmap`, `usql` или не-HTTP проверок в `service_fingerprint` / `network(action="check")`.
  4. После завершения активной фазы вернуть `01_awg_fr.conf` и повторно выполнить `gateway_check()` + `speedtest()` для подтверждения восстановления WARP-канала.

## 3. Прочие особенности контура
- **Каталог артефактов `/opt/data/uploads`:** домашняя директория сканера (`/opt/data/scanner/home`) и рабочие каталоги лежат в смонтированном томе `./data` → `/opt/data`. Файлы с хоста для `exiftool` и `gitleaks` нужно помещать строго в `./data/uploads/...` (`/opt/data/uploads/...`): разрешённые корни в коде — `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools` (`exiftool`) и `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner` (`gitleaks`); `/tmp` и любые иные подкаталоги `/opt/data/...` отклоняются с `Path escapes allowed directories`.
- **`nuclei_audit`:** при IP-пиннинге передаёт и `-H Host: <domain>`, и `-sni <domain>` (для корректного виртуального хостинга по HTTPS). При достижении `worker_timeout` фиксирует статус `"partial"` и сохраняет уже собранные находки.
- **Лаг индекса клиента после пересборки контейнера:** если в `tools/list` (`http://scanner:8081/mcp`) все **70** инструментов на месте, а в сессии Hermes часть недоступна — вызывай их напрямую через JSON-RPC (`mcp-server-interaction`) или перезапусти контейнер `hermes`.
- **`asset_snapshot` и `asset_diff`:** `asset_snapshot` отклоняет запись снимка **только** при `status == "error"`; снимок со `status == "rejected"` (отказ в валидации цели/аргументов) проходит в baseline и отравляет дельту. Поэтому перед вызовом проверять, что `status == "success"`, а при `rejected`/`partial`/`blocked_nonpublic` снимок не сохранять. `asset_diff(target=None, include_acknowledged=False, limit=50)` фильтрует `target` по точному совпадению строки (`https://host` ≠ `host`), поэтому для полной сводки событий вызывай `asset_diff()` без `target`, а обработанные события подтверждай через `asset_manage(action="ack", target=..., event_ids=[...])`.

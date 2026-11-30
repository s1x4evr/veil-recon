# exiftool 12.76 — флаги (образ scanner)

Бинарник: `/usr/bin/exiftool` (apt `libimage-exiftool-perl 12.76+dfsg-1`).
Версия: `exiftool -ver` → `12.76`.

## Проверенные флаги

| Флаг | Эффект (проверено) |
| --- | --- |
| `-json` | JSON-массив объектов; ключи вида `File:FileType`, `System:FileSize`, `ExifTool:ExifToolVersion` |
| `-j` | то же, что `-json` |
| `-S` | «short» — только значения, без имён тегов |
| `-s` | короткие имена тегов (`FileType`, а не `File:FileType`) |
| `-G1` | префикс группы имени тега |
| `-a` | извлекать дублирующиеся/скрытые теги |
| `-g<n>` | группировка по категории (Info/Other/System) |
| `-common_args` | не используется в этом проекте |
| `-d <fmt>` | формат дат |
| `-csv` | CSV-вывод |
| `-t` | tab-delimited |
| `-h` | hex-представление бинарных тегов |
| `-m` | пропускать ошибки (не прерываться) |
| `-q` | тише |
| `-fileOrder` / `-api <opt>` | порядок обхода / API-опции |
| `-list` | список всех тегов |
| `-listw` | список записываемых тегов |

## Пример фактического вывода в образе

```sh
exiftool -json /opt/tools/bin/jarm
```

```json
[{"SourceFile":"/opt/tools/bin/jarm",
  "ExifTool:ExifToolVersion":12.76,
  "System:FileName":"jarm",
  "System:Directory":"/opt/tools/bin",
  "System:FileSize":"2.4 MB",
  "System:FileModifyDate":"2026:11:30 17:59:07+00:00",
  "System:FilePermissions":"-rwxr-xr-x",
  "File:FileType":"ELF executable",
  "File:FileTypeExtension":""}]
```

- ⚠️ `exiftool -list <file>` («список групп») печатает `No file specified` — для инвентаря тегов нужен
  `exiftool -list` **без** файла.
- При `-json` вывод — **массив**; при одном файле тоже массив из одного элемента — парсить единообразно.
- Даты возвращаются в формате `YYYY:MM:DD HH:MM:SS±HH:MM` (не ISO-8601) — нужен свой парсер.

## Allowlist-контур (из AGENTS.md)

Допустимые корни: `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`. Symlink'ы и `/tmp` — запрещены.
Проверять, что обёртка не передаёт `-@`/`-args_file` и не принимает пути вне allowlist.

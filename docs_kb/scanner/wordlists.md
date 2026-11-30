# Wordlists в образе scanner

## Что есть (проверено `du`/`ls`)

```text
/opt/tools/wordlists/seclists   — 485 MB
  sparse-checkout: Discovery/Web-Content, Discovery/DNS
  (каталог .git удалён на этапе сборки)
```

Web-Content (проверенные файлы):

```text
big.txt
common.txt
common_directories.txt
common-api-endpoints-mazen160.txt
common_pt-br.txt
raft-large-directories-lowercase.txt
```

DNS (проверенные файлы):

```text
bitquark-subdomains-top100000.txt
bug-bounty-program-subdomains-trickest-inventory.txt
FUZZSUBS_CYFARE_1.txt, FUZZSUBS_CYFARE_2.txt
```

## Чего нет

| Путь | Статус |
| --- | --- |
| `/usr/share/wordlists` | ❌ не существует (пакет `wordlists` не установлен) |
| `rockyou.txt` | ❌ нет нигде в образе |
| `directory-list-2.2-*`, `directory-list-3.0-*` | ❌ нет (в sparse-наборе `big.txt`/`common.txt` вместо них) |

## Для ревью

- Любые дефолты вида `rockyou.txt`, `directory-list-2.3-medium.txt` в коде — **мёртвые пути**.
- Пути словарей должны проходить `validate_path_within` (`/opt/tools` входит в allowlist exiftool-контура;
  для словарей проверять собственный allowlist обёртки).
- `big.txt` ≈ сотни тысяч строк: при `ffuf -t 40` / `gobuster -t 10` без `-rate`/`-delay` это
  мгновенный упор в квоты (`wrappers/quotas.py`) и в блокировку цели — дефолт должен быть `common.txt`.
- Обновление словарей = пересборка образа (`git clone --depth 1 --filter=blob:none --sparse`),
  версия SecLists **не запиннена** (плавающий `master`).

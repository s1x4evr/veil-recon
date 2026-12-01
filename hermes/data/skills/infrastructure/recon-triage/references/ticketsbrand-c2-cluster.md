# Кейс: C2-кластер ticketsbrand.com (Remcos/ClearFake, GCP) — 2026-10

## Резюме
Multi-доменный C2-кластер с подтверждённой фишинг-маскировкой. Ключевая точка: узел `185.218.71.46` (Avantel/СКстрой, AS49764) — резолвил C2-домены ticketsbrand.com и timeget.online. Кластер живёт в Google Cloud (AS396982).

## IoC
### C2-мейлер / домены
| Тип | Значение | Вердикт |
| :--- | :--- | :--- |
| IP (C2) | 34.41.139.193 (GCP US, AS396982) | 🔴 CONFIRMED C2 (Remcos/ClearFake, VT 7mal) |
| Домен | ticketsbrand.com (Dynadot) | 🔴 CONFIRMED (VT 4mal / Kaspersky:malware, rep -29) |
| Домен | akami-cdns.com | 🔴 CONFIRMED фишинг (VT 14mal: ESET/Fortinet/Sophos phishing, Kaspersky malware, тег dga) |
| Домен | att-webdesign.com | ⚠️ C2-сателлит (VT 0, но A=34.41.139.193, NS hwrn) |
| Домен | timeget.online (Namecheap, CF) | ⚠️ SUSPICIOUS (VT 0, скрыт за Cloudflare) |
| Домен | voicebusa544ejle.biz, *.coinlab.biz, .matsuro.ru, .virosat.ru (OTX) | ⚠️ второй слой (OTX-пулы) |

### NS/MX/SPF — фирменный шаблон кластера
```
NS  = ns1/ns2.hwrn.net  (GCP Anycast: 34.32.207.228 NL, 34.46.191.x US, 35.187.247.195 SG)
MX  = mx1/mx2.csof.net
SPF = "v=spf1 include:_incspfcheck.mailspike.net -all"   ← маркер всех доменов
JARM= 3fd3fd20d3fd3fd21c43d43d00043d… (общий у ticketsbrand/akami-cdns)
```

### GCP NS-узлы hwrn.net
| IP | Гео |
| :--- | :--- |
| 34.32.207.228 | NL (Groningen) |
| 34.46.191.x (.171/.248) | US (Council Bluffs) |
| 35.187.247.195 | SG (Singapore) (co-host: salestock.com — паркинг, VT 0) |

## Связь с узлом .46
```
185.218.71.46 ──DNS──▶ ticketsbrand.com  → A: 34.41.139.193 (C2)
185.218.71.46 ──DNS──▶ timeget.online    → CF (sima/yichun.ns.cloudflare.com)
```
Флаг: .46 — потребитель C2-DNS (заражённый узел или фишинг-контакт). Пассивно сам .46 CLEAN (VT 0).

## Атрибуция (Confidence MEDIUM, cybercrime)
- Инструменты: Remcos, AsyncRAT, ClearFake (публичное коммерческое ПО) — НЕ уникальный APT-арсенал.
- Инфраструктура: единый C2-хост + тройной NS/MX/SPF-шаблон + множество доменов + фишинг-детекты + DGA + JARM — сильный инфраструктурный профиль.
- Вердикт: **«Attribution: Unattributed / Cybercrime cluster (Remcos/ClearFake TTP match), Confidence MEDIUM»** — к конкретной APT-группе НЕ привязывается (по Attribution Guardrails).

## Ложные признаки / шум
- salestock.com — паркинг на GCP-IP (совпадение размещения, VT 0).
- Cloudflare-IP (108.162.x, 172.64.x, 173.245.x) — NS для timeget.online, легитимный edge.
- WoodyNet/Tucows (64.78.x, 64.96.2.1) — посторонние DNS-резолверы (registry.in/Uniregistry).

## Сравнение с gko73.ru-кластером (из MITRE-маппинга)
- Отличается: gko73 — cleptocracy/доступ-кампания; этот — фишинг-маскировка + широта инфраструктуры.

## Действия (takedown)
- Google Cloud (cloud-abuse@google.com): 34.41.139.193 + NS-nodes hwrn.net.
- Gandi: hwrn.net (NS-домен C2).
- Регистраторы: Dynadot (ticketsbrand), регистраторы akami-cdns/att-webdesign.
- AV-фиды: блокировка доменов как фишинг (уже детектируется).